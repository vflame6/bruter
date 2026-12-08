package modules

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"encoding/binary"
	"errors"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // NTLM defines the password hash as MD4; there is no alternative to offer
)

// NTLMv2 as far as CredSSP needs it: the three-message logon of MS-NLMP 3.1.5
// and message sealing in the client-to-server direction (MS-NLMP 3.4).

// NEGOTIATE flags (MS-NLMP 2.2.2.5).
const (
	ntlmNegotiateUnicode    = 0x00000001
	ntlmRequestTarget       = 0x00000004
	ntlmNegotiateSign       = 0x00000010
	ntlmNegotiateSeal       = 0x00000020
	ntlmNegotiateNTLM       = 0x00000200
	ntlmNegotiateAlwaysSign = 0x00008000
	ntlmNegotiateESS        = 0x00080000 // extended session security, which NTLMv2 sealing is built on
	ntlmNegotiateTargetInfo = 0x00800000
	ntlmNegotiateVersion    = 0x02000000
	ntlmNegotiate128        = 0x20000000
	ntlmNegotiateKeyExch    = 0x40000000
	ntlmNegotiate56         = 0x80000000

	// What this client asks for: signing and sealing under a session key of
	// its own choosing.
	ntlmClientFlags = ntlmNegotiateUnicode | ntlmRequestTarget | ntlmNegotiateSign | ntlmNegotiateSeal |
		ntlmNegotiateNTLM | ntlmNegotiateAlwaysSign | ntlmNegotiateESS | ntlmNegotiateVersion |
		ntlmNegotiate128 | ntlmNegotiateKeyExch | ntlmNegotiate56
)

// AV pair identifiers in target information (MS-NLMP 2.2.2.1).
const (
	avEOL       = 0
	avFlags     = 6
	avTimestamp = 7

	avFlagMIC = 0x2 // the AUTHENTICATE message carries a message integrity code
)

var (
	ntlmSignature = []byte("NTLMSSP\x00")

	// The version block names Windows 6.1 build 7601 with NTLM revision 15,
	// as a Windows 7 client does. It is informational on the wire, but its
	// presence fixes where the MIC sits in an AUTHENTICATE message.
	ntlmVersion = []byte{6, 1, 0xb1, 0x1d, 0, 0, 0, 15}
)

// ntlmNegotiateMessage builds the NEGOTIATE_MESSAGE (MS-NLMP 2.2.1.1) that
// opens a logon. It names no domain and no workstation.
func ntlmNegotiateMessage() []byte {
	const length = 40

	msg := make([]byte, length)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], 1)
	binary.LittleEndian.PutUint32(msg[12:], ntlmClientFlags)
	binary.LittleEndian.PutUint32(msg[20:], length) // empty domain name
	binary.LittleEndian.PutUint32(msg[28:], length) // empty workstation name
	copy(msg[32:], ntlmVersion)
	return msg
}

// ntlmChallenge is what the client acts on in a CHALLENGE_MESSAGE
// (MS-NLMP 2.2.1.2).
type ntlmChallenge struct {
	flags           uint32
	serverChallenge []byte
	targetInfo      []byte // AV pairs; empty when the server sent none
}

func parseNTLMChallenge(msg []byte) (ntlmChallenge, error) {
	var challenge ntlmChallenge

	if len(msg) < 32 || !bytes.HasPrefix(msg, ntlmSignature) || binary.LittleEndian.Uint32(msg[8:]) != 2 {
		return challenge, errors.New("ntlm: the server's reply is not a challenge message")
	}
	challenge.flags = binary.LittleEndian.Uint32(msg[20:])
	challenge.serverChallenge = msg[24:32]

	if challenge.flags&ntlmNegotiateTargetInfo != 0 && len(msg) >= 48 {
		length := uint64(binary.LittleEndian.Uint16(msg[40:]))
		offset := uint64(binary.LittleEndian.Uint32(msg[44:]))
		if offset+length > uint64(len(msg)) {
			return challenge, errors.New("ntlm: the challenge's target information lies outside the message")
		}
		challenge.targetInfo = msg[offset : offset+length]
	}
	return challenge, nil
}

// clientTargetInfo is the server's target information as the client hands it
// back inside its response: the same pairs, with MsvAvFlags announcing that a
// MIC follows. It also returns the server's timestamp, or nil if the server
// sent none.
func clientTargetInfo(info []byte) (echoed, timestamp []byte) {
	flags := uint32(avFlagMIC)

	for len(info) >= 4 {
		id := binary.LittleEndian.Uint16(info)
		length := int(binary.LittleEndian.Uint16(info[2:]))
		if id == avEOL || len(info) < 4+length {
			break
		}
		pair, value := info[:4+length], info[4:4+length]
		info = info[4+length:]

		switch {
		case id == avFlags && length == 4:
			flags |= binary.LittleEndian.Uint32(value)
			continue
		case id == avTimestamp && length == 8:
			timestamp = value
		}
		echoed = append(echoed, pair...)
	}

	echoed = binary.LittleEndian.AppendUint16(echoed, avFlags)
	echoed = binary.LittleEndian.AppendUint16(echoed, 4)
	echoed = binary.LittleEndian.AppendUint32(echoed, flags)
	echoed = append(echoed, 0, 0, 0, 0) // MsvAvEOL
	return echoed, timestamp
}

// ntowfv2 derives the NTLMv2 response key from a password (MS-NLMP 3.3.2):
// HMAC-MD5, keyed with the MD4 of the password, over the upper-cased user name
// and the domain.
func ntowfv2(password, user, domain string) []byte {
	hash := md4.New()
	hash.Write(toUTF16LE(password))
	return hmacMD5(hash.Sum(nil), toUTF16LE(strings.ToUpper(user)), toUTF16LE(domain))
}

// ntlmv2Response computes NtChallengeResponse and the session base key
// (MS-NLMP 3.3.2). targetInfo is the AV pairs to embed, terminator included.
func ntlmv2Response(responseKey, serverChallenge, clientChallenge, timestamp, targetInfo []byte) (ntResponse, sessionBaseKey []byte) {
	// NTLMv2_CLIENT_CHALLENGE (MS-NLMP 2.2.2.7), plus the four zero bytes the
	// computation appends.
	blob := make([]byte, 0, 28+len(targetInfo)+4)
	blob = append(blob, 1, 1, 0, 0, 0, 0, 0, 0) // response versions, reserved
	blob = append(blob, timestamp...)
	blob = append(blob, clientChallenge...)
	blob = append(blob, 0, 0, 0, 0)
	blob = append(blob, targetInfo...)
	blob = append(blob, 0, 0, 0, 0)

	proof := hmacMD5(responseKey, serverChallenge, blob)
	return append(proof[:len(proof):len(proof)], blob...), hmacMD5(responseKey, proof)
}

// ntlmLogon answers the server's CHALLENGE_MESSAGE. It returns the
// AUTHENTICATE_MESSAGE (MS-NLMP 2.2.1.3) and the session the logon sets up.
// negotiate is the message this client opened with: the integrity code covers
// all three.
func ntlmLogon(negotiate, challenge []byte, domain, user, password string) ([]byte, *ntlmSession, error) {
	server, err := parseNTLMChallenge(challenge)
	if err != nil {
		return nil, nil, err
	}
	if server.flags&ntlmNegotiateESS == 0 {
		return nil, nil, errors.New("ntlm: the server does not support extended session security, which sealing requires")
	}
	flags := server.flags&(ntlmClientFlags|ntlmNegotiateTargetInfo) | ntlmNegotiateVersion

	clientChallenge := make([]byte, 8)
	if _, err := rand.Read(clientChallenge); err != nil {
		return nil, nil, err
	}

	// A server that states its time expects that time back, and no LM response.
	targetInfo, timestamp := clientTargetInfo(server.targetInfo)
	serverGaveTime := timestamp != nil
	if !serverGaveTime {
		// Windows FILETIME: 100 ns intervals since 1601.
		filetime := uint64(time.Now().UnixNano()/100) + 116444736000000000
		timestamp = binary.LittleEndian.AppendUint64(nil, filetime)
	}

	responseKey := ntowfv2(password, user, domain)
	ntResponse, sessionBaseKey := ntlmv2Response(responseKey, server.serverChallenge, clientChallenge, timestamp, targetInfo)

	lmResponse := make([]byte, 24)
	if !serverGaveTime {
		lmResponse = append(hmacMD5(responseKey, server.serverChallenge, clientChallenge), clientChallenge...)
	}

	// With key exchange the session runs under a key the client picks and
	// sends encrypted; without it, under the key both sides derived.
	exportedKey := sessionBaseKey
	var encryptedKey []byte
	if flags&ntlmNegotiateKeyExch != 0 {
		exportedKey = make([]byte, 16)
		if _, err := rand.Read(exportedKey); err != nil {
			return nil, nil, err
		}
		encryptedKey = rc4Once(sessionBaseKey, exportedKey)
	}

	// Fixed header: six length/offset descriptors, flags, version, MIC.
	const headerLen = 88
	msg := make([]byte, headerLen)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], 3)
	binary.LittleEndian.PutUint32(msg[60:], flags)
	copy(msg[64:], ntlmVersion)

	// Each descriptor is length, capacity, offset; the data follows the header.
	place := func(descriptor int, data []byte) {
		binary.LittleEndian.PutUint16(msg[descriptor:], uint16(len(data)))
		binary.LittleEndian.PutUint16(msg[descriptor+2:], uint16(len(data)))
		binary.LittleEndian.PutUint32(msg[descriptor+4:], uint32(len(msg)))
		msg = append(msg, data...)
	}
	place(28, toUTF16LE(domain))
	place(36, toUTF16LE(user))
	place(44, nil) // workstation name
	place(12, lmResponse)
	place(20, ntResponse)
	place(52, encryptedKey)

	// The MIC is computed with its own field still zero.
	copy(msg[72:88], hmacMD5(exportedKey, negotiate, challenge, msg))

	session, err := newNTLMSession(exportedKey, flags)
	if err != nil {
		return nil, nil, err
	}
	return msg, session, nil
}

// ntlmSession seals messages from client to server under the keys an NTLMv2
// logon negotiated (MS-NLMP 3.4.4.2: signing with extended session security).
type ntlmSession struct {
	signKey     []byte
	cipher      *rc4.Cipher
	keyExchange bool
	sequence    uint32
}

func newNTLMSession(exportedSessionKey []byte, flags uint32) (*ntlmSession, error) {
	const (
		signMagic = "session key to client-to-server signing key magic constant\x00"
		sealMagic = "session key to client-to-server sealing key magic constant\x00"
	)

	// SEALKEY (MS-NLMP 3.4.5.3) uses the whole session key only when 128-bit
	// encryption was negotiated.
	sealInput := exportedSessionKey
	switch {
	case flags&ntlmNegotiate128 != 0:
	case flags&ntlmNegotiate56 != 0:
		sealInput = exportedSessionKey[:7]
	default:
		sealInput = exportedSessionKey[:5]
	}

	signKey := md5.Sum(append(append([]byte(nil), exportedSessionKey...), signMagic...))
	sealKey := md5.Sum(append(append([]byte(nil), sealInput...), sealMagic...))

	cipher, err := rc4.NewCipher(sealKey[:])
	if err != nil {
		return nil, err
	}
	return &ntlmSession{
		signKey:     signKey[:],
		cipher:      cipher,
		keyExchange: flags&ntlmNegotiateKeyExch != 0,
	}, nil
}

// seal encrypts and signs one message (MS-NLMP 3.4.3). It returns the 16-byte
// signature followed by the ciphertext, which is the order CredSSP puts them
// on the wire in.
func (s *ntlmSession) seal(message []byte) []byte {
	sequence := binary.LittleEndian.AppendUint32(nil, s.sequence)
	s.sequence++

	out := make([]byte, 16+len(message))
	s.cipher.XORKeyStream(out[16:], message)

	checksum := hmacMD5(s.signKey, sequence, message)[:8]
	if s.keyExchange {
		s.cipher.XORKeyStream(checksum, checksum)
	}

	out[0] = 1 // signature version
	copy(out[4:12], checksum)
	copy(out[12:16], sequence)
	return out
}

func hmacMD5(key []byte, parts ...[]byte) []byte {
	mac := hmac.New(md5.New, key)
	for _, part := range parts {
		mac.Write(part)
	}
	return mac.Sum(nil)
}

// rc4Once encrypts data under a key used for nothing else.
func rc4Once(key, data []byte) []byte {
	out := make([]byte, len(data))
	// The keys passed here are HMAC-MD5 outputs, always a valid RC4 key length.
	if cipher, err := rc4.NewCipher(key); err == nil {
		cipher.XORKeyStream(out, data)
	}
	return out
}

func toUTF16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, 2*len(units))
	for _, unit := range units {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return out
}
