package modules

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // the test checks NTLM hashes on its own, and those are MD4 by definition
)

// --- NTLMv2 known answers ---
//
// The values below are the worked example in MS-NLMP section 4.2.4: user
// "User" in domain "Domain" with password "Password", a fixed server challenge,
// client challenge and session key, and a zero timestamp.

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex in test: %v", err)
	}
	return b
}

func TestNTLMv2MatchesTheSpecificationExample(t *testing.T) {
	serverChallenge := unhex(t, "01 23 45 67 89 ab cd ef")
	clientChallenge := bytes.Repeat([]byte{0xaa}, 8)
	timestamp := make([]byte, 8)
	// MsvAvNbDomainName "Domain", MsvAvNbComputerName "Server", MsvAvEOL.
	targetInfo := unhex(t, "02 00 0c 00 44 00 6f 00 6d 00 61 00 69 00 6e 00"+
		"01 00 0c 00 53 00 65 00 72 00 76 00 65 00 72 00"+
		"00 00 00 00")

	responseKey := ntowfv2("Password", "User", "Domain")
	if want := unhex(t, "0c 86 8a 40 3b fd 7a 93 a3 00 1e f2 2e f0 2e 3f"); !bytes.Equal(responseKey, want) {
		t.Fatalf("NTOWFv2 = % x, want % x", responseKey, want)
	}

	ntResponse, sessionBaseKey := ntlmv2Response(responseKey, serverChallenge, clientChallenge, timestamp, targetInfo)
	if want := unhex(t, "68 cd 0a b8 51 e5 1c 96 aa bc 92 7b eb ef 6a 1c"); !bytes.Equal(ntResponse[:16], want) {
		t.Errorf("NTProofStr = % x, want % x", ntResponse[:16], want)
	}
	if want := unhex(t, "8d e4 0c ca db c1 4a 82 f1 5c b0 ad 0d e9 5c a3"); !bytes.Equal(sessionBaseKey, want) {
		t.Errorf("SessionBaseKey = % x, want % x", sessionBaseKey, want)
	}

	// Key exchange: the client's random session key travels RC4-encrypted
	// under the session base key.
	exported := bytes.Repeat([]byte{0x55}, 16)
	if got, want := rc4Once(sessionBaseKey, exported), unhex(t, "c5 da d2 54 4f c9 79 90 94 ce 1c e9 0b c9 d0 3e"); !bytes.Equal(got, want) {
		t.Errorf("EncryptedRandomSessionKey = % x, want % x", got, want)
	}

	// Sealing the UTF-16 text "Plaintext" as the first message of the session.
	flags := uint32(ntlmNegotiateKeyExch | ntlmNegotiate128 | ntlmNegotiate56 | ntlmNegotiateESS |
		ntlmNegotiateSeal | ntlmNegotiateSign | ntlmNegotiateNTLM | ntlmNegotiateUnicode)
	session, err := newNTLMSession(exported, flags)
	if err != nil {
		t.Fatalf("newNTLMSession: %v", err)
	}
	sealed := session.seal(toUTF16LE("Plaintext"))

	wantSignature := unhex(t, "01 00 00 00 7f b3 8e c5 c5 5d 49 76 00 00 00 00")
	wantCiphertext := unhex(t, "54 e5 01 65 bf 19 36 dc 99 60 20 c1 81 1b 0f 06 fb 5f")
	if !bytes.Equal(sealed[:16], wantSignature) {
		t.Errorf("signature = % x, want % x", sealed[:16], wantSignature)
	}
	if !bytes.Equal(sealed[16:], wantCiphertext) {
		t.Errorf("sealed message = % x, want % x", sealed[16:], wantCiphertext)
	}
}

// --- a Remote Desktop server reduced to Network Level Authentication ---

// fakeNLA plays the server side of what RDPHandler speaks: the X.224
// negotiation, TLS, and a CredSSP exchange that checks an NTLMv2 logon against
// one known account and the public-key binding against its own certificate.
// Everything it verifies is derived here, independently of the code under
// test, from MS-CSSP and MS-NLMP.
type fakeNLA struct {
	t *testing.T

	// What the server is.
	user, domain, password string
	selectedProtocol       uint32 // answer to the X.224 negotiation; 2 is NLA
	credSSPVersion         int
	withoutFlags           uint32    // NTLM options the client offers that this server turns down
	hangUpOnBadLogon       bool      // drop the connection on a bad logon instead of sending an error code
	refusalCode            uint32    // NTSTATUS sent for a bad logon; zero means STATUS_LOGON_FAILURE
	acceptAnyone           bool      // answer a bad logon as if it were a good one, as a honeypot does
	proof                  proofKind // what a good logon is answered with

	certificate tls.Certificate
	publicKey   []byte // the subjectPublicKey bits clients have to bind to

	mu       sync.Mutex
	problems []string // protocol violations seen from the client
	logons   []string // "DOMAIN\user" of every AUTHENTICATE received
}

// What a fakeNLA answers a good logon with.
type proofKind int

const (
	honestProof       proofKind = iota // its sealed proof of holding the TLS key
	unsealedProof                      // bytes of the right length that no key produced
	echoedProof                        // the client's own sealed proof, sent back
	proofOfAnotherKey                  // properly sealed, but for a different public key
	missignedProof                     // the honest proof with one bit of its signature flipped
	truncatedProof                     // too few bytes to hold a signature
)

func newFakeNLA(t *testing.T) *fakeNLA {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The subjectPublicKey bits of an elliptic-curve key are the uncompressed
	// point.
	point, err := key.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}

	return &fakeNLA{
		t:    t,
		user: "alice", domain: "", password: "Autumn2026!",
		selectedProtocol: 2,
		credSSPVersion:   6,
		certificate:      selfSignedBy(t, key),
		publicKey:        point.Bytes(),
	}
}

// useRSAKey gives the server the kind of certificate Windows generates for
// Remote Desktop. The subjectPublicKey bits of an RSA key are its DER-encoded
// RSAPublicKey.
func (f *fakeNLA) useRSAKey() {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.t.Fatal(err)
	}
	f.certificate = selfSignedBy(f.t, key)
	f.publicKey = x509.MarshalPKCS1PublicKey(&key.PublicKey)
}

func selfSignedBy(t *testing.T, key crypto.Signer) tls.Certificate {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fake-rdp"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (f *fakeNLA) problem(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.problems = append(f.problems, fmt.Sprintf(format, args...))
}

func (f *fakeNLA) target() *Target {
	return startServer(f.t, f.serve)
}

// The wire form of a TSRequest (MS-CSSP 2.2.1), kept separate from the
// production type on purpose.
type wireTSRequest struct {
	Version     int             `asn1:"explicit,tag:0"`
	NegoTokens  []wireNegoToken `asn1:"explicit,optional,omitempty,tag:1"`
	AuthInfo    []byte          `asn1:"explicit,optional,omitempty,tag:2"`
	PubKeyAuth  []byte          `asn1:"explicit,optional,omitempty,tag:3"`
	ErrorCode   int             `asn1:"explicit,optional,default:0,tag:4"`
	ClientNonce []byte          `asn1:"explicit,optional,omitempty,tag:5"`
}

type wireNegoToken struct {
	Token []byte `asn1:"explicit,tag:0"`
}

func readWireTSRequest(conn net.Conn) (wireTSRequest, error) {
	var req wireTSRequest

	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return req, err
	}
	length := int(header[1])
	raw := header
	if header[1]&0x80 != 0 {
		extra := make([]byte, header[1]&0x7f)
		if _, err := io.ReadFull(conn, extra); err != nil {
			return req, err
		}
		length = 0
		for _, b := range extra {
			length = length<<8 | int(b)
		}
		raw = append(raw, extra...)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(conn, body); err != nil {
		return req, err
	}
	_, err := asn1.Unmarshal(append(raw, body...), &req)
	return req, err
}

func writeWireTSRequest(conn net.Conn, req wireTSRequest) {
	der, err := asn1.Marshal(req)
	if err != nil {
		panic(err)
	}
	_, _ = conn.Write(der)
}

func (f *fakeNLA) serve(raw net.Conn) {
	// X.224 Connection Request inside a TPKT.
	tpkt := make([]byte, 4)
	if _, err := io.ReadFull(raw, tpkt); err != nil {
		return
	}
	request := make([]byte, int(binary.BigEndian.Uint16(tpkt[2:]))-4)
	if _, err := io.ReadFull(raw, request); err != nil {
		return
	}
	if tpkt[0] != 3 || len(request) < 15 || request[1] != 0xe0 {
		f.problem("not an X.224 connection request: % x % x", tpkt, request)
		return
	}
	if negotiation := request[len(request)-8:]; negotiation[0] != 0x01 || binary.LittleEndian.Uint32(negotiation[4:])&2 == 0 {
		f.problem("the connection request does not ask for NLA: % x", negotiation)
	}

	// Connection Confirm with the server's choice of protocol.
	confirm := []byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 0x02, 0, 8, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(confirm[15:], f.selectedProtocol)
	if _, err := raw.Write(confirm); err != nil || f.selectedProtocol&2 == 0 {
		return
	}

	conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{f.certificate}})
	if err := conn.Handshake(); err != nil {
		f.problem("TLS handshake failed: %v", err)
		return
	}

	// NEGOTIATE in, CHALLENGE out.
	first, err := readWireTSRequest(conn)
	if err != nil || len(first.NegoTokens) != 1 {
		f.problem("first TSRequest carries no NTLM token (%v)", err)
		return
	}
	negotiate := first.NegoTokens[0].Token
	if !bytes.HasPrefix(negotiate, []byte("NTLMSSP\x00\x01\x00\x00\x00")) {
		f.problem("first token is not an NTLM NEGOTIATE: % x", negotiate)
		return
	}
	clientFlags := binary.LittleEndian.Uint32(negotiate[12:])

	serverChallenge := make([]byte, 8)
	_, _ = rand.Read(serverChallenge)
	challenge := ntlmChallengeMessage(clientFlags&^f.withoutFlags, serverChallenge)
	writeWireTSRequest(conn, wireTSRequest{Version: f.credSSPVersion, NegoTokens: []wireNegoToken{{challenge}}})

	// AUTHENTICATE and the public-key binding in.
	second, err := readWireTSRequest(conn)
	if err != nil || len(second.NegoTokens) != 1 {
		f.problem("second TSRequest carries no NTLM token (%v)", err)
		return
	}
	if second.Version != first.Version {
		f.problem("the client changed its CredSSP version from %d to %d", first.Version, second.Version)
	}

	exportedKey, flags, ok := f.checkLogon(negotiate, challenge, second.NegoTokens[0].Token, serverChallenge)
	if !ok {
		switch {
		case f.acceptAnyone:
			// Without the account's password there are no session keys to seal
			// a proof with; all such a server can do is fill the field.
			writeWireTSRequest(conn, wireTSRequest{Version: f.credSSPVersion, PubKeyAuth: randomBytes(48)})
		case f.hangUpOnBadLogon:
		default:
			code := f.refusalCode
			if code == 0 {
				code = 0xC000006D // STATUS_LOGON_FAILURE
			}
			// An NTSTATUS has its top bit set, so as an ASN.1 INTEGER of four
			// bytes it is a negative number.
			writeWireTSRequest(conn, wireTSRequest{Version: f.credSSPVersion, ErrorCode: int(int32(code))})
		}
		return
	}

	version := min(first.Version, f.credSSPVersion)
	if !f.checkBinding(second, exportedKey, flags, version) {
		return
	}

	// The server answers with its own sealed proof that it holds the TLS key.
	proof := f.serverProof(f.publicKey, second.ClientNonce, exportedKey, flags, version)
	switch f.proof {
	case unsealedProof:
		proof = randomBytes(len(proof))
	case echoedProof:
		proof = second.PubKeyAuth
	case proofOfAnotherKey:
		other := bytes.Clone(f.publicKey)
		other[len(other)-1] ^= 1
		proof = f.serverProof(other, second.ClientNonce, exportedKey, flags, version)
	case missignedProof:
		proof[4] ^= 1
	case truncatedProof:
		proof = proof[:8]
	}
	writeWireTSRequest(conn, wireTSRequest{Version: f.credSSPVersion, PubKeyAuth: proof})
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// serverProof builds the pubKeyAuth a server answers a good logon with
// (MS-CSSP 3.1.5): from version 5 a hash over the client's nonce and the public
// key, before that the public key with its first byte incremented. It is sealed
// under the server-to-client keys as the first message in that direction.
func (f *fakeNLA) serverProof(publicKey, nonce, exportedKey []byte, flags uint32, version int) []byte {
	plaintext := bytes.Clone(publicKey)
	if version >= 5 {
		digest := sha256.New()
		digest.Write([]byte("CredSSP Server-To-Client Binding Hash\x00"))
		digest.Write(nonce)
		digest.Write(publicKey)
		plaintext = digest.Sum(nil)
	} else {
		plaintext[0]++
	}

	signKey := md5.Sum(append(append([]byte(nil), exportedKey...), "session key to server-to-client signing key magic constant\x00"...))
	sealInput := exportedKey
	switch {
	case flags&0x20000000 != 0:
	case flags&0x80000000 != 0:
		sealInput = exportedKey[:7]
	default:
		sealInput = exportedKey[:5]
	}
	sealKey := md5.Sum(append(append([]byte(nil), sealInput...), "session key to server-to-client sealing key magic constant\x00"...))

	cipher, _ := rc4.NewCipher(sealKey[:])
	ciphertext := make([]byte, len(plaintext))
	cipher.XORKeyStream(ciphertext, plaintext)

	checksum := hmacMD5Sum(signKey[:], []byte{0, 0, 0, 0}, plaintext)[:8]
	if flags&0x40000000 != 0 {
		cipher.XORKeyStream(checksum, checksum)
	}
	sealed := append([]byte{1, 0, 0, 0}, checksum...)
	sealed = append(sealed, 0, 0, 0, 0)
	return append(sealed, ciphertext...)
}

func utf16le(s string) []byte {
	out := make([]byte, 0, 2*len(s))
	for _, unit := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return out
}

func fromUTF16LE(b []byte) string {
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(units))
}

func avPair(id uint16, value []byte) []byte {
	out := binary.LittleEndian.AppendUint16(nil, id)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...)
}

// ntlmChallengeMessage builds a CHALLENGE_MESSAGE (MS-NLMP 2.2.1.2) the way a
// current Windows server does: every flag the client asked for, and target
// information that includes a timestamp.
func ntlmChallengeMessage(clientFlags uint32, serverChallenge []byte) []byte {
	targetName := utf16le("FAKERDP")

	var info []byte
	info = append(info, avPair(2, utf16le("FAKERDP"))...) // MsvAvNbDomainName
	info = append(info, avPair(1, utf16le("FAKERDP"))...) // MsvAvNbComputerName
	info = append(info, avPair(7, binary.LittleEndian.AppendUint64(nil, 0x01db4a1e00000000))...)
	info = append(info, avPair(0, nil)...) // MsvAvEOL

	const headerLen = 56
	msg := make([]byte, headerLen, headerLen+len(targetName)+len(info))
	copy(msg, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:], 2)
	binary.LittleEndian.PutUint16(msg[12:], uint16(len(targetName)))
	binary.LittleEndian.PutUint16(msg[14:], uint16(len(targetName)))
	binary.LittleEndian.PutUint32(msg[16:], headerLen)
	binary.LittleEndian.PutUint32(msg[20:], clientFlags|0x00800000|0x00020000) // + TARGET_INFO, TARGET_TYPE_SERVER
	copy(msg[24:], serverChallenge)
	binary.LittleEndian.PutUint16(msg[40:], uint16(len(info)))
	binary.LittleEndian.PutUint16(msg[42:], uint16(len(info)))
	binary.LittleEndian.PutUint32(msg[44:], uint32(headerLen+len(targetName)))
	copy(msg[48:], []byte{10, 0, 0x61, 0x4a, 0, 0, 0, 15}) // version
	msg = append(msg, targetName...)
	return append(msg, info...)
}

func hmacMD5Sum(key []byte, parts ...[]byte) []byte {
	mac := hmac.New(md5.New, key)
	for _, part := range parts {
		mac.Write(part)
	}
	return mac.Sum(nil)
}

// field reads one of the length/offset descriptors of an AUTHENTICATE_MESSAGE.
func field(msg []byte, at int) ([]byte, bool) {
	if len(msg) < at+8 {
		return nil, false
	}
	length := int(binary.LittleEndian.Uint16(msg[at:]))
	offset := int(binary.LittleEndian.Uint32(msg[at+4:]))
	if offset+length > len(msg) || (length > 0 && offset < 88) {
		return nil, false
	}
	return msg[offset : offset+length], true
}

// ntlmLogonSeen is what a server learns from an AUTHENTICATE_MESSAGE
// (MS-NLMP 2.2.1.3) when it checks it against an account's password.
type ntlmLogonSeen struct {
	account     string   // "DOMAIN\user" as the client named it
	ok          bool     // the response proves knowledge of the password
	exportedKey []byte   // the session key both sides now share
	flags       uint32   // the flags the client settled on
	problems    []string // departures from what a client of a current server must send
}

// verifyNTLMLogon checks an AUTHENTICATE_MESSAGE the way MS-NLMP 3.3.2
// prescribes, for the one account a fake server knows. It is derived from the
// specification, independently of the code under test.
func verifyNTLMLogon(user, password string, negotiate, challenge, authenticate, serverChallenge []byte) ntlmLogonSeen {
	var seen ntlmLogonSeen
	problem := func(format string, args ...any) {
		seen.problems = append(seen.problems, fmt.Sprintf(format, args...))
	}

	if !bytes.HasPrefix(authenticate, []byte("NTLMSSP\x00\x03\x00\x00\x00")) || len(authenticate) < 88 {
		problem("second token is not an NTLM AUTHENTICATE: % x", authenticate)
		return seen
	}
	lmResponse, ok1 := field(authenticate, 12)
	ntResponse, ok2 := field(authenticate, 20)
	domain, ok3 := field(authenticate, 28)
	name, ok4 := field(authenticate, 36)
	_, ok5 := field(authenticate, 44)
	encryptedKey, ok6 := field(authenticate, 52)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		problem("an AUTHENTICATE field points outside the message or into its 88-byte header")
		return seen
	}
	seen.flags = binary.LittleEndian.Uint32(authenticate[60:])
	seen.account = fromUTF16LE(domain) + `\` + fromUTF16LE(name)

	if len(ntResponse) < 16+28 {
		problem("NtChallengeResponse is %d bytes, too short for NTLMv2", len(ntResponse))
		return seen
	}
	if !bytes.Equal(lmResponse, make([]byte, 24)) {
		problem("LmChallengeResponse must be 24 zero bytes when the challenge carries a timestamp, got % x", lmResponse)
	}

	// NTOWFv2, then the proof over the server challenge and the client's blob.
	ntHash := md4.New()
	ntHash.Write(utf16le(password))
	responseKey := hmacMD5Sum(ntHash.Sum(nil), utf16le(strings.ToUpper(fromUTF16LE(name))), domain)
	proof, blob := ntResponse[:16], ntResponse[16:]
	if !strings.EqualFold(fromUTF16LE(name), user) || !bytes.Equal(proof, hmacMD5Sum(responseKey, serverChallenge, blob)) {
		return seen
	}

	sessionBaseKey := hmacMD5Sum(responseKey, proof)
	seen.exportedKey = sessionBaseKey
	if seen.flags&0x40000000 != 0 { // NEGOTIATE_KEY_EXCH
		if len(encryptedKey) != 16 {
			problem("key exchange was negotiated but EncryptedRandomSessionKey is %d bytes", len(encryptedKey))
			return seen
		}
		cipher, _ := rc4.NewCipher(sessionBaseKey)
		seen.exportedKey = make([]byte, 16)
		cipher.XORKeyStream(seen.exportedKey, encryptedKey)
	}

	// The blob says whether a MIC is present (MsvAvFlags, bit 2), and a client
	// that was sent a timestamp is expected to provide one.
	if !blobClaimsMIC(blob) {
		problem("the client was sent a timestamp but its response does not announce a MIC")
	} else {
		zeroed := append([]byte(nil), authenticate...)
		copy(zeroed[72:88], make([]byte, 16))
		if want := hmacMD5Sum(seen.exportedKey, negotiate, challenge, zeroed); !bytes.Equal(authenticate[72:88], want) {
			problem("MIC = % x, want % x", authenticate[72:88], want)
		}
	}
	seen.ok = true
	return seen
}

// checkLogon verifies the client's logon against the account this server
// knows, and holds the client to everything the protocol asks of it.
func (f *fakeNLA) checkLogon(negotiate, challenge, authenticate, serverChallenge []byte) (exportedKey []byte, flags uint32, ok bool) {
	seen := verifyNTLMLogon(f.user, f.password, negotiate, challenge, authenticate, serverChallenge)

	f.mu.Lock()
	f.problems = append(f.problems, seen.problems...)
	if seen.account != "" {
		f.logons = append(f.logons, seen.account)
	}
	f.mu.Unlock()

	return seen.exportedKey, seen.flags, seen.ok
}

func blobClaimsMIC(blob []byte) bool {
	for pairs := blob[28:]; len(pairs) >= 4; {
		id, length := binary.LittleEndian.Uint16(pairs), int(binary.LittleEndian.Uint16(pairs[2:]))
		if id == 0 || len(pairs) < 4+length {
			return false
		}
		if id == 6 && length == 4 {
			return binary.LittleEndian.Uint32(pairs[4:])&2 != 0
		}
		pairs = pairs[4+length:]
	}
	return false
}

// checkBinding unseals pubKeyAuth (MS-NLMP 3.4.4 with extended session
// security) and compares it with what MS-CSSP 3.1.5 says a client of that
// protocol version must send.
func (f *fakeNLA) checkBinding(req wireTSRequest, exportedKey []byte, flags uint32, version int) bool {
	if len(req.PubKeyAuth) < 16 {
		f.problem("pubKeyAuth is %d bytes; there is no room for a signature", len(req.PubKeyAuth))
		return false
	}
	signature, ciphertext := req.PubKeyAuth[:16], req.PubKeyAuth[16:]

	signKey := md5.Sum(append(append([]byte(nil), exportedKey...), "session key to client-to-server signing key magic constant\x00"...))
	sealInput := exportedKey
	switch {
	case flags&0x20000000 != 0: // 128-bit
	case flags&0x80000000 != 0: // 56-bit
		sealInput = exportedKey[:7]
	default:
		sealInput = exportedKey[:5]
	}
	sealKey := md5.Sum(append(append([]byte(nil), sealInput...), "session key to client-to-server sealing key magic constant\x00"...))

	cipher, _ := rc4.NewCipher(sealKey[:])
	plaintext := make([]byte, len(ciphertext))
	cipher.XORKeyStream(plaintext, ciphertext)

	checksum := hmacMD5Sum(signKey[:], []byte{0, 0, 0, 0}, plaintext)[:8]
	if flags&0x40000000 != 0 {
		cipher.XORKeyStream(checksum, checksum)
	}
	wantSignature := append(append([]byte{1, 0, 0, 0}, checksum...), 0, 0, 0, 0)
	if !bytes.Equal(signature, wantSignature) {
		f.problem("pubKeyAuth signature = % x, want % x", signature, wantSignature)
		return false
	}

	want := f.publicKey
	if version >= 5 {
		if len(req.ClientNonce) != 32 {
			f.problem("CredSSP version %d needs a 32-byte client nonce, got %d bytes", version, len(req.ClientNonce))
			return false
		}
		digest := sha256.New()
		digest.Write([]byte("CredSSP Client-To-Server Binding Hash\x00"))
		digest.Write(req.ClientNonce)
		digest.Write(f.publicKey)
		want = digest.Sum(nil)
	}
	if !bytes.Equal(plaintext, want) {
		f.problem("pubKeyAuth for CredSSP version %d decrypts to % x, want % x", version, plaintext, want)
		return false
	}
	return true
}

func TestRDPHandlerLogsOnThroughCredSSP(t *testing.T) {
	cases := []struct {
		name      string
		configure func(f *fakeNLA)
		username  string
		password  string
		want      bool
		wantLogon string
	}{
		{
			name:     "valid credentials",
			username: "alice", password: "Autumn2026!",
			want: true, wantLogon: `\alice`,
		},
		{
			name:     "valid credentials with a domain",
			username: `CORP\alice`, password: "Autumn2026!",
			want: true, wantLogon: `CORP\alice`,
		},
		{
			name:     "wrong password",
			username: "alice", password: "Winter2026!",
			want: false, wantLogon: `\alice`,
		},
		{
			name:     "unknown account",
			username: "mallory", password: "Autumn2026!",
			want: false, wantLogon: `\mallory`,
		},
		{
			name:      "wrong password on a server that just hangs up",
			configure: func(f *fakeNLA) { f.hangUpOnBadLogon = true },
			username:  "alice", password: "Winter2026!",
			want: false, wantLogon: `\alice`,
		},
		{
			// Before CredSSP version 5 the binding is the public key itself.
			name:      "valid credentials on a CredSSP version 2 server",
			configure: func(f *fakeNLA) { f.credSSPVersion = 2 },
			username:  "alice", password: "Autumn2026!",
			want: true, wantLogon: `\alice`,
		},
		{
			name:      "valid credentials on a server with an RSA certificate",
			configure: func(f *fakeNLA) { f.useRSAKey() },
			username:  "alice", password: "Autumn2026!",
			want: true, wantLogon: `\alice`,
		},
		{
			name:      "valid credentials on a version 2 server with an RSA certificate",
			configure: func(f *fakeNLA) { f.useRSAKey(); f.credSSPVersion = 2 },
			username:  "alice", password: "Autumn2026!",
			want: true, wantLogon: `\alice`,
		},
		// The server chooses which of the offered NTLM options the session
		// runs with, and the sealing keys of both sides follow from them.
		{
			name:      "valid credentials without key exchange",
			configure: func(f *fakeNLA) { f.withoutFlags = 0x40000000 },
			username:  "alice", password: "Autumn2026!",
			want: true, wantLogon: `\alice`,
		},
		{
			name:      "valid credentials with 56-bit sealing",
			configure: func(f *fakeNLA) { f.withoutFlags = 0x20000000 },
			username:  "alice", password: "Autumn2026!",
			want: true, wantLogon: `\alice`,
		},
		{
			name:      "valid credentials with 40-bit sealing and no key exchange",
			configure: func(f *fakeNLA) { f.withoutFlags = 0x20000000 | 0x80000000 | 0x40000000 },
			username:  "alice", password: "Autumn2026!",
			want: true, wantLogon: `\alice`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newFakeNLA(t)
			if tc.configure != nil {
				tc.configure(server)
			}

			ok, err := attempt(t, RDPHandler, server.target(), tc.username, tc.password)
			if err != nil {
				t.Fatalf("handler returned an error: %v", err)
			}
			if ok != tc.want {
				t.Errorf("handler returned %v, want %v", ok, tc.want)
			}

			server.mu.Lock()
			defer server.mu.Unlock()
			for _, problem := range server.problems {
				t.Errorf("server: %s", problem)
			}
			if len(server.logons) != 1 || server.logons[0] != tc.wantLogon {
				t.Errorf("server saw logons %q, want [%q]", server.logons, tc.wantLogon)
			}
		})
	}
}

func TestRDPHandlerNeedsNetworkLevelAuthentication(t *testing.T) {
	// A server that selects plain TLS (1) or classic RDP security (0) puts its
	// logon inside the graphical session, where this module cannot follow.
	for _, selected := range []uint32{0, 1} {
		server := newFakeNLA(t)
		server.selectedProtocol = selected

		ok, err := attempt(t, RDPHandler, server.target(), "alice", "Autumn2026!")
		if ok || err == nil {
			t.Errorf("protocol %d: handler returned (%v, %v), want an error", selected, ok, err)
		} else if !strings.Contains(err.Error(), "Network Level Authentication") {
			t.Errorf("protocol %d: error = %v, want it to name Network Level Authentication", selected, err)
		}
	}
}

func TestRDPHandlerReportsAServerThatIsNotRDP(t *testing.T) {
	target := startServer(t, func(conn net.Conn) {
		_, _ = io.CopyN(io.Discard, conn, 19)
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	})

	ok, err := attempt(t, RDPHandler, target, "alice", "Autumn2026!")
	if ok || err == nil {
		t.Fatalf("handler returned (%v, %v), want an error", ok, err)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Errorf("handler waited for a timeout instead of rejecting the reply: %v", err)
	}
}

// TestRDPHandlerReadsTheServersStatusCode: the code a server refuses a logon
// with says more than "no". Some codes are only ever returned for the right
// password, and an unknown one is not a verdict on the password at all.
func TestRDPHandlerReadsTheServersStatusCode(t *testing.T) {
	cases := []struct {
		name    string
		code    uint32
		want    bool
		wantErr bool
	}{
		{"logon failure", 0xC000006D, false, false},
		{"wrong password", 0xC000006A, false, false},
		{"no such user", 0xC0000064, false, false},
		{"logon denied, as SSPI words it", 0x8009030C, false, false},
		// The password was right; the account just cannot log on with it.
		{"password expired", 0xC0000071, true, false},
		{"password must change", 0xC0000224, true, false},
		{"logon hours", 0xC000006F, true, false},
		{"logon type not granted", 0xC000015B, true, false},
		// A domain controller answers every NTLM logon of an account in
		// Protected Users this way, whatever the password. It is not a verdict
		// on the password, and not a fault of the server either.
		{"account restriction", 0xC000006E, false, false},
		// Windows looks at the password before it looks at whether the
		// account is in use: a wrong one is a logon failure on a disabled
		// account as on any other.
		{"account disabled", 0xC0000072, true, false},
		{"account expired", 0xC0000193, true, false},
		// A locked account is the exception: it gets this whatever the
		// password, which has not been tested then.
		{"account locked out", 0xC0000234, false, true},
		// Not about the credential: NTLM is blocked on this server.
		{"an unrelated status", 0xC0000418, false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newFakeNLA(t)
			server.refusalCode = tc.code

			// The fake refuses this password; the code it refuses with is what
			// the handler has to interpret.
			ok, err := attempt(t, RDPHandler, server.target(), "alice", "not-the-password")
			if ok != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("status 0x%08X: handler returned (%v, %v), want (%v, error: %v)", tc.code, ok, err, tc.want, tc.wantErr)
			}
			if locked := tc.code == 0xC0000234; errors.Is(err, ErrAccountLocked) != locked {
				t.Errorf("the error says that the account is locked: %v, want %v (%v)", !locked, locked, err)
			}
			if tc.wantErr && err != nil && !strings.Contains(err.Error(), fmt.Sprintf("0x%08X", tc.code)) {
				t.Errorf("error = %v, want it to name the status 0x%08X", err, tc.code)
			}
		})
	}
}

// TestRefusedByClosingRecognisesHowServersHangUp covers the ways a server that
// sends no status code turns a logon down: by closing the connection, by
// resetting it, or with the TLS alert access_denied.
func TestRefusedByClosingRecognisesHowServersHangUp(t *testing.T) {
	remoteAlert := func(text string) error {
		// The shape crypto/tls gives an alert received from the peer.
		return &net.OpError{Op: "remote error", Err: errors.New(text)}
	}
	timeout := &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"connection closed", io.EOF, true},
		{"connection closed mid-record", io.ErrUnexpectedEOF, true},
		{"connection reset", &net.OpError{Op: "read", Err: syscall.ECONNRESET}, true},
		{"connection reset, as Windows numbers it", &net.OpError{Op: "read", Err: syscall.Errno(10054)}, true},
		{"TLS alert access_denied", remoteAlert("tls: access denied"), true},
		// What Windows Server 2019 sends for a name it does not know when
		// its Guest account is enabled: NTLM lets the name in as a guest,
		// and the proof the client made with the password it has does not
		// verify.
		{"TLS alert internal_error", remoteAlert("tls: internal error"), true},
		{"another TLS alert", remoteAlert("tls: handshake failure"), false},
		{"timeout", timeout, false},
	}
	for _, tc := range cases {
		if got := refusedByClosing(tc.err); got != tc.want {
			t.Errorf("%s: refusedByClosing(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

// TestRDPHandlerChecksTheServersProof: a server accepts a logon by sending back
// a proof sealed with session keys that only come out of the account's
// password. Anything else in that field is not an acceptance, whoever sent it,
// and reporting it as one would invent a credential.
func TestRDPHandlerChecksTheServersProof(t *testing.T) {
	cases := []struct {
		name      string
		configure func(f *fakeNLA)
		password  string
	}{
		{"bytes that no key sealed", func(f *fakeNLA) { f.proof = unsealedProof }, "Autumn2026!"},
		{"the client's own proof, sent back", func(f *fakeNLA) { f.proof = echoedProof }, "Autumn2026!"},
		{"a proof for a different public key", func(f *fakeNLA) { f.proof = proofOfAnotherKey }, "Autumn2026!"},
		{"a proof whose signature does not match", func(f *fakeNLA) { f.proof = missignedProof }, "Autumn2026!"},
		{"a proof too short to be signed", func(f *fakeNLA) { f.proof = truncatedProof }, "Autumn2026!"},
		{"a server that says yes to a wrong password", func(f *fakeNLA) { f.acceptAnyone = true }, "Winter2026!"},
	}

	for _, tc := range cases {
		for _, version := range []int{6, 2} {
			t.Run(fmt.Sprintf("%s, CredSSP version %d", tc.name, version), func(t *testing.T) {
				server := newFakeNLA(t)
				server.credSSPVersion = version
				tc.configure(server)

				ok, err := attempt(t, RDPHandler, server.target(), "alice", tc.password)
				if ok || err == nil {
					t.Fatalf("handler returned (%v, %v), want an error", ok, err)
				}
				if !strings.Contains(err.Error(), "proof") {
					t.Errorf("error = %v, want it to say the server's proof is what failed", err)
				}

				server.mu.Lock()
				defer server.mu.Unlock()
				for _, problem := range server.problems {
					t.Errorf("server: %s", problem)
				}
			})
		}
	}
}
