package modules

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// Security protocols a client can ask for in the X.224 negotiation
// (MS-RDPBCGR 2.2.1.1.1).
const (
	rdpProtocolSSL      = 0x1
	rdpProtocolHybrid   = 0x2 // TLS, then CredSSP: Network Level Authentication
	rdpProtocolHybridEx = 0x8
)

// credSSPVersion is the protocol version this client announces (MS-CSSP
// 2.2.1). From version 5 on the public-key binding is a hash over a client
// nonce, which is what servers patched against CVE-2018-0886 insist on.
const credSSPVersion = 6

// RDPHandler is an implementation of ModuleHandler for Remote Desktop Protocol (RDP).
// Default port: 3389.
//
// It tests a credential through Network Level Authentication, which is where a
// current Windows host checks it: an X.224 negotiation, a TLS handshake, and
// then CredSSP carrying an NTLMv2 logon. The exchange stops once the server
// has accepted or refused the logon; no desktop session is opened.
//
// The username can be given as "DOMAIN\username" or just "username".
func RDPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	domain, username := "", credential.Username
	if before, after, found := strings.Cut(credential.Username, `\`); found {
		domain, username = before, after
	}

	conn, err := dialer.DialContext(ctx, "tcp", target.Addr())
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	if err := rdpRequestNLA(conn); err != nil {
		return false, err
	}

	tlsConn := tls.Client(conn, utils.GetTLSConfig())
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return false, fmt.Errorf("rdp: tls handshake: %w", err)
	}

	return credSSPLogon(tlsConn, target.Addr(), domain, username, credential.Password)
}

// rdpRequestNLA sends the X.224 Connection Request asking for Network Level
// Authentication and checks that the server agreed to it (MS-RDPBCGR 2.2.1.1
// and 2.2.1.2). After it returns nil the server expects a TLS handshake.
func rdpRequestNLA(conn net.Conn) error {
	request := []byte{
		3, 0, 0, 19, // TPKT: version 3, 19 bytes in all
		14, 0xe0, 0, 0, 0, 0, 0, // X.224 Connection Request, class 0
		1, 0, 8, 0, rdpProtocolSSL | rdpProtocolHybrid, 0, 0, 0, // RDP_NEG_REQ
	}
	if _, err := conn.Write(request); err != nil {
		return err
	}

	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("rdp: reading the connection confirm: %w", err)
	}
	length := int(binary.BigEndian.Uint16(header[2:]))
	if header[0] != 3 || length < 11 || length > 1024 {
		return fmt.Errorf("rdp: the reply is not from a Remote Desktop server (it starts % x)", header)
	}
	confirm := make([]byte, length-4)
	if _, err := io.ReadFull(conn, confirm); err != nil {
		return fmt.Errorf("rdp: reading the connection confirm: %w", err)
	}
	if confirm[1]&0xf0 != 0xd0 {
		return fmt.Errorf("rdp: expected an X.224 connection confirm, got type 0x%02x", confirm[1])
	}

	// The negotiation answer follows the seven-byte X.224 header. A server that
	// sends none only speaks classic RDP security.
	const noNLA = "rdp: the server does not use Network Level Authentication, so it has no CredSSP logon to test"
	if len(confirm) < 7+8 {
		return errors.New(noNLA)
	}
	answer := confirm[7:15]
	value := binary.LittleEndian.Uint32(answer[4:])
	switch answer[0] {
	case 2: // RDP_NEG_RSP: the protocol the server selected
		if value&(rdpProtocolHybrid|rdpProtocolHybridEx) == 0 {
			return errors.New(noNLA)
		}
		return nil
	case 3: // RDP_NEG_FAILURE
		return fmt.Errorf("%s (negotiation failure code %d)", noNLA, value)
	default:
		return fmt.Errorf("rdp: unexpected negotiation answer type 0x%02x", answer[0])
	}
}

// tsRequest is the one message type of CredSSP (MS-CSSP 2.2.1).
type tsRequest struct {
	Version     int           `asn1:"explicit,tag:0"`
	NegoTokens  []tsNegoToken `asn1:"explicit,optional,omitempty,tag:1"`
	AuthInfo    []byte        `asn1:"explicit,optional,omitempty,tag:2"`
	PubKeyAuth  []byte        `asn1:"explicit,optional,omitempty,tag:3"`
	ErrorCode   int64         `asn1:"explicit,optional,default:0,tag:4"`
	ClientNonce []byte        `asn1:"explicit,optional,omitempty,tag:5"`
}

type tsNegoToken struct {
	Token []byte `asn1:"explicit,tag:0"`
}

func writeTSRequest(conn net.Conn, request tsRequest) error {
	der, err := asn1.Marshal(request)
	if err != nil {
		return err
	}
	_, err = conn.Write(der)
	return err
}

// readTSRequest reads one DER-encoded TSRequest. CredSSP has no framing of its
// own: the length in the outer SEQUENCE header is what delimits a message.
func readTSRequest(conn net.Conn) (tsRequest, error) {
	var request tsRequest

	der := make([]byte, 2, 512)
	if _, err := io.ReadFull(conn, der); err != nil {
		return request, err
	}
	if der[0] != 0x30 {
		return request, fmt.Errorf("credssp: expected a TSRequest, got tag 0x%02x", der[0])
	}

	length := int(der[1])
	if der[1]&0x80 != 0 {
		octets := int(der[1] & 0x7f)
		if octets == 0 || octets > 3 {
			return request, errors.New("credssp: implausible TSRequest length")
		}
		der = append(der, make([]byte, octets)...)
		if _, err := io.ReadFull(conn, der[2:]); err != nil {
			return request, err
		}
		length = 0
		for _, b := range der[2:] {
			length = length<<8 | int(b)
		}
	}
	if length > 64*1024 {
		return request, fmt.Errorf("credssp: TSRequest of %d bytes is implausibly large", length)
	}

	header := len(der)
	der = append(der, make([]byte, length)...)
	if _, err := io.ReadFull(conn, der[header:]); err != nil {
		return request, err
	}
	if _, err := asn1.Unmarshal(der, &request); err != nil {
		return request, fmt.Errorf("credssp: malformed TSRequest: %w", err)
	}
	return request, nil
}

// credSSPLogon runs CredSSP (MS-CSSP 3.1.5) over an established TLS connection
// up to the point where the server has judged the credential.
//
// The client sends an NTLM NEGOTIATE, receives the CHALLENGE, and answers with
// the AUTHENTICATE message together with proof, sealed under the new NTLM
// session, that it is talking to the holder of the TLS certificate. A server
// that accepts the logon replies with its own sealed proof. One that rejects
// it replies with a status code, or says nothing and ends the connection.
//
// The server's proof is what makes an acceptance believable: the session keys
// it is sealed with come out of the account's password, so an endpoint that
// does not know the password cannot produce it.
//
// where names the server in log lines about what a status code revealed.
func credSSPLogon(conn *tls.Conn, where, domain, username, password string) (bool, error) {
	serverKey, err := tlsSubjectPublicKey(conn)
	if err != nil {
		return false, err
	}

	negotiate := ntlmNegotiateMessage()
	if err := writeTSRequest(conn, tsRequest{Version: credSSPVersion, NegoTokens: []tsNegoToken{{negotiate}}}); err != nil {
		return false, err
	}

	reply, err := readTSRequest(conn)
	if err != nil {
		return false, fmt.Errorf("credssp: reading the server's challenge: %w", err)
	}
	if len(reply.NegoTokens) == 0 {
		return false, fmt.Errorf("credssp: the server sent no NTLM challenge (error code 0x%08x)", uint32(reply.ErrorCode))
	}

	authenticate, session, err := ntlmLogon(negotiate, reply.NegoTokens[0].Token, domain, username, password)
	if err != nil {
		return false, err
	}

	// Each side shows the other that it sees the same TLS public key. From
	// version 5 that is a hash over the key and a nonce the client picks.
	// Older servers are sent the key itself and answer with its first byte
	// incremented.
	request := tsRequest{Version: credSSPVersion, NegoTokens: []tsNegoToken{{authenticate}}}
	var clientProof, serverProof []byte
	if min(reply.Version, credSSPVersion) >= 5 {
		request.ClientNonce = make([]byte, 32)
		if _, err := rand.Read(request.ClientNonce); err != nil {
			return false, err
		}
		clientProof = credSSPBindingHash("Client-To-Server", request.ClientNonce, serverKey)
		serverProof = credSSPBindingHash("Server-To-Client", request.ClientNonce, serverKey)
	} else {
		clientProof = serverKey
		serverProof = bytes.Clone(serverKey)
		serverProof[0]++
	}
	request.PubKeyAuth = session.seal(clientProof)
	if err := writeTSRequest(conn, request); err != nil {
		return false, err
	}

	verdict, err := readTSRequest(conn)
	switch {
	case err != nil && refusedByClosing(err):
		// A server that sends no status code turns a logon down by ending the
		// connection. That is also what a connection cut for any other reason
		// looks like here, and the two cannot be told apart.
		return false, nil
	case err != nil:
		return false, fmt.Errorf("credssp: reading the server's verdict: %w", err)
	case verdict.ErrorCode != 0:
		account := username
		if domain != "" {
			account = domain + `\` + username
		}
		return logonStatusVerdict(uint32(verdict.ErrorCode), where, account)
	case len(verdict.PubKeyAuth) > 0:
		proof, err := session.open(verdict.PubKeyAuth)
		if err != nil || !bytes.Equal(proof, serverProof) {
			return false, errors.New("credssp: the server accepted the logon without a valid proof that it holds the session keys, so its answer says nothing about the password")
		}
		return true, nil
	default:
		return false, errors.New("credssp: the server's reply neither accepts nor refuses the logon")
	}
}

// Status codes a server refuses a logon with (MS-ERREF 2.3.1).
const (
	statusNoSuchUser         = 0xC0000064
	statusWrongPassword      = 0xC000006A
	statusLogonFailure       = 0xC000006D
	statusAccountRestriction = 0xC000006E
	statusInvalidLogonHours  = 0xC000006F
	statusInvalidWorkstation = 0xC0000070
	statusPasswordExpired    = 0xC0000071
	statusAccountDisabled    = 0xC0000072
	statusAccountExpired     = 0xC0000193
	statusPasswordMustChange = 0xC0000224
	statusAccountLockedOut   = 0xC0000234

	// SEC_E_LOGON_DENIED, the same refusal as the security package words it.
	secLogonDenied = 0x8009030C
)

// logonStatusVerdict turns the status a server refused a logon with into a
// handler result. Windows checks the password before it checks whether the
// account may log on, so several refusals are only ever given for the right
// password; those are reported as the valid credentials they are, with a line
// saying why the logon still failed.
func logonStatusVerdict(status uint32, where, account string) (bool, error) {
	switch status {
	case statusLogonFailure, statusWrongPassword, statusNoSuchUser, secLogonDenied:
		return false, nil

	case statusPasswordExpired, statusPasswordMustChange:
		logger.Successf("%s: %s password is correct but has expired or must be changed", where, account)
		return true, nil
	case statusAccountRestriction, statusInvalidLogonHours, statusInvalidWorkstation:
		logger.Successf("%s: %s password is correct, but the account may not log on here (blank password, logon hours or workstation restriction)", where, account)
		return true, nil

	case statusAccountDisabled, statusAccountExpired:
		logger.Failf("%s: account %s is disabled or expired", where, account)
		return false, nil
	case statusAccountLockedOut:
		logger.Failf("%s: account %s is locked out", where, account)
		return false, nil

	default:
		// Not a statement about the credential: NTLM turned off, a policy
		// restriction, a fault in the exchange. Counting it as a wrong
		// password would work through the whole wordlist unnoticed.
		return false, fmt.Errorf("credssp: the server refused the logon with status 0x%08X", status)
	}
}

// credSSPBindingHash is the proof one side gives of the public key it sees
// (MS-CSSP 3.1.5, protocol version 5 and later). direction names the sender.
func credSSPBindingHash(direction string, nonce, publicKey []byte) []byte {
	binding := sha256.New()
	binding.Write([]byte("CredSSP " + direction + " Binding Hash\x00"))
	binding.Write(nonce)
	binding.Write(publicKey)
	return binding.Sum(nil)
}

// tlsSubjectPublicKey returns the server certificate's public key in the form
// CredSSP binds to: the contents of the subjectPublicKey bit string. A TLS
// handshake only completes with an RSA, ECDSA or Ed25519 certificate, so the
// key is never empty.
func tlsSubjectPublicKey(conn *tls.Conn) ([]byte, error) {
	certificates := conn.ConnectionState().PeerCertificates
	if len(certificates) == 0 {
		return nil, errors.New("rdp: the server presented no certificate")
	}

	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(certificates[0].RawSubjectPublicKeyInfo, &info); err != nil {
		return nil, fmt.Errorf("rdp: reading the server's public key: %w", err)
	}
	return info.PublicKey.RightAlign(), nil
}

// refusedByClosing reports whether a read failed in one of the ways a server
// ends a connection to turn a logon down: closing it, resetting it, or sending
// the TLS alert access_denied, which is what Windows versions without CredSSP
// status codes do.
func refusedByClosing(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}

	// A reset is ECONNRESET, except on Windows, where sockets report
	// WSAECONNRESET, a different number.
	const wsaConnectionReset = syscall.Errno(10054)
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == syscall.ECONNRESET || errno == wsaConnectionReset) {
		return true
	}

	// crypto/tls reports an alert from the peer as a "remote error".
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "remote error" && strings.Contains(opErr.Err.Error(), "access denied")
}
