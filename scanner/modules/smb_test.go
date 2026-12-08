package modules

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
)

// fakeSMB plays an SMB2 server through negotiation and session setup
// (MS-SMB2 3.3.5.4 and 3.3.5.5): dialect 2.1, NTLM inside SPNEGO, one known
// account. Like a real server it signs the reply that completes that
// account's logon, with a key that comes out of its password, and cannot sign
// what it grants to anyone else.
type fakeSMB struct {
	t *testing.T

	user, password string

	// What the server does with a logon it cannot verify.
	refusal          uint32 // NTSTATUS it is refused with; zero means STATUS_LOGON_FAILURE
	strangersAsGuest bool   // "map to guest = Bad User": an unknown name gets a guest session
	guestIsAnonymous bool   // the name "Guest" gets an anonymous session
	yesToEveryone    bool   // every logon "succeeds": nothing here knows a password
	namesNoMechanism bool   // the challenge comes without the mechanism it belongs to
	claimsEncryption bool   // a real logon is granted with the encrypt flag, which SMB 2.1 has no keys for

	mu     sync.Mutex
	logons []string // "DOMAIN\user" of every logon attempted
}

func newFakeSMB(t *testing.T) *fakeSMB {
	return &fakeSMB{t: t, user: "alice", password: "Autumn2026!"}
}

func (f *fakeSMB) target() *Target {
	return startServer(f.t, f.serve)
}

// SMB2 commands and session flags (MS-SMB2 2.2.1.2, 2.2.6).
const (
	smbNegotiate    = 0
	smbSessionSetup = 1
	smbLogoff       = 2

	smbSessionIsGuest = 1
	smbSessionIsNull  = 2
)

// readSMBPacket reads one packet from its 4-byte transport header on.
func readSMBPacket(conn net.Conn, command uint16) ([]byte, bool) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, false
	}
	packet := make([]byte, int(header[1])<<16|int(header[2])<<8|int(header[3]))
	if _, err := io.ReadFull(conn, packet); err != nil {
		return nil, false
	}
	ok := len(packet) >= 64 && bytes.HasPrefix(packet, []byte("\xfeSMB")) && binary.LittleEndian.Uint16(packet[12:]) == command
	return packet, ok
}

func writeSMBPacket(conn net.Conn, packet []byte) {
	header := []byte{0, byte(len(packet) >> 16), byte(len(packet) >> 8), byte(len(packet))}
	_, _ = conn.Write(append(header, packet...))
}

// smbReply builds the response to a request: the 64-byte header and a body.
func smbReply(request []byte, status uint32, sessionID uint64, body []byte) []byte {
	packet := make([]byte, 64, 64+len(body))
	copy(packet, "\xfeSMB")
	binary.LittleEndian.PutUint16(packet[4:], 64) // StructureSize
	binary.LittleEndian.PutUint32(packet[8:], status)
	copy(packet[12:14], request[12:14])            // Command
	binary.LittleEndian.PutUint16(packet[14:], 16) // credits granted
	binary.LittleEndian.PutUint32(packet[16:], 1)  // Flags: this is a response
	copy(packet[24:32], request[24:32])            // MessageId
	binary.LittleEndian.PutUint64(packet[40:], sessionID)
	return append(packet, body...)
}

// smbSessionReply is a SESSION_SETUP response body (MS-SMB2 2.2.6).
func smbSessionReply(flags uint16, token []byte) []byte {
	body := make([]byte, 8, 8+len(token)+1)
	binary.LittleEndian.PutUint16(body[0:], 9) // StructureSize
	binary.LittleEndian.PutUint16(body[2:], flags)
	binary.LittleEndian.PutUint16(body[4:], 64+8) // SecurityBufferOffset
	binary.LittleEndian.PutUint16(body[6:], uint16(len(token)))
	if len(token) == 0 {
		return append(body, 0)
	}
	return append(body, token...)
}

// signSMB signs a packet the SMB 2.1 way: HMAC-SHA256 under the session key,
// over the packet with the signed flag set and the signature field zero.
func signSMB(packet, sessionKey []byte) {
	packet[16] |= 0x08 // SMB2_FLAGS_SIGNED
	mac := hmac.New(sha256.New, sessionKey)
	mac.Write(packet)
	copy(packet[48:64], mac.Sum(nil))
}

// The SPNEGO reply that carries an NTLM message (RFC 4178, 4.2.2).
type spnegoReply struct {
	NegState      asn1.Enumerated       `asn1:"optional,explicit,tag:0"`
	SupportedMech asn1.ObjectIdentifier `asn1:"optional,explicit,tag:1"`
	ResponseToken []byte                `asn1:"optional,explicit,tag:2"`
	MechListMIC   []byte                `asn1:"optional,explicit,tag:3"`
}

var ntlmMechanism = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}

// securityBuffer returns the token a SESSION_SETUP request carries.
func securityBuffer(request []byte) []byte {
	if len(request) < 64+16 {
		return nil
	}
	offset := int(binary.LittleEndian.Uint16(request[64+12:]))
	length := int(binary.LittleEndian.Uint16(request[64+14:]))
	if offset+length > len(request) {
		return nil
	}
	return request[offset : offset+length]
}

func (f *fakeSMB) serve(conn net.Conn) {
	const sessionID = 0x0000040000000001

	request, ok := readSMBPacket(conn, smbNegotiate)
	if !ok {
		return
	}
	negotiated := make([]byte, 65)
	binary.LittleEndian.PutUint16(negotiated[0:], 65)     // StructureSize
	binary.LittleEndian.PutUint16(negotiated[2:], 1)      // SecurityMode: signing enabled
	binary.LittleEndian.PutUint16(negotiated[4:], 0x0210) // DialectRevision: SMB 2.1
	binary.LittleEndian.PutUint32(negotiated[28:], 1<<16) // MaxTransactSize
	binary.LittleEndian.PutUint32(negotiated[32:], 1<<16) // MaxReadSize
	binary.LittleEndian.PutUint32(negotiated[36:], 1<<16) // MaxWriteSize
	binary.LittleEndian.PutUint16(negotiated[56:], 64+64) // SecurityBufferOffset; the buffer is empty
	writeSMBPacket(conn, smbReply(request, 0, 0, negotiated))

	// First leg: the NTLM NEGOTIATE in, the CHALLENGE out.
	first, ok := readSMBPacket(conn, smbSessionSetup)
	if !ok {
		return
	}
	at := bytes.Index(first, []byte("NTLMSSP\x00\x01\x00\x00\x00"))
	if at < 0 || len(first) < at+16 {
		return
	}
	negotiate := first[at:]
	serverChallenge := randomBytes(8)
	challenge := ntlmChallengeMessage(binary.LittleEndian.Uint32(negotiate[12:]), serverChallenge)
	offer := spnegoReply{NegState: 1, SupportedMech: ntlmMechanism, ResponseToken: challenge}
	if f.namesNoMechanism {
		offer.SupportedMech = nil
	}
	token, err := asn1.MarshalWithParams(offer, "explicit,tag:1")
	if err != nil {
		panic(err)
	}
	const moreProcessingRequired = 0xC0000016
	writeSMBPacket(conn, smbReply(first, moreProcessingRequired, sessionID, smbSessionReply(0, token)))

	// Second leg: the AUTHENTICATE in, the verdict out.
	second, ok := readSMBPacket(conn, smbSessionSetup)
	if !ok {
		return
	}
	var answer spnegoReply
	if _, err := asn1.UnmarshalWithParams(securityBuffer(second), &answer, "explicit,tag:1"); err != nil {
		return
	}
	seen := verifyNTLMLogon(f.user, f.password, negotiate, challenge, answer.ResponseToken, serverChallenge)
	_, name, _ := strings.Cut(seen.account, `\`)

	f.mu.Lock()
	f.logons = append(f.logons, seen.account)
	f.mu.Unlock()

	// signingKey stays nil for every session the server cannot sign for.
	var signingKey []byte
	switch {
	case f.yesToEveryone:
		writeSMBPacket(conn, smbReply(second, 0, sessionID, smbSessionReply(0, nil)))
	case seen.ok:
		signingKey = seen.exportedKey
		var flags uint16
		if f.claimsEncryption {
			flags = 0x4 // SMB2_SESSION_FLAG_ENCRYPT_DATA
		}
		accepted := smbReply(second, 0, sessionID, smbSessionReply(flags, nil))
		signSMB(accepted, signingKey)
		writeSMBPacket(conn, accepted)
	case strings.EqualFold(name, "guest") && f.guestIsAnonymous:
		writeSMBPacket(conn, smbReply(second, 0, sessionID, smbSessionReply(smbSessionIsNull, nil)))
	case !strings.EqualFold(name, f.user) && f.strangersAsGuest:
		writeSMBPacket(conn, smbReply(second, 0, sessionID, smbSessionReply(smbSessionIsGuest, nil)))
	default:
		status := f.refusal
		if status == 0 {
			status = 0xC000006D // STATUS_LOGON_FAILURE
		}
		// An error response body (MS-SMB2 2.2.2) with no error data.
		writeSMBPacket(conn, smbReply(second, status, sessionID, []byte{9, 0, 0, 0, 0, 0, 0, 0, 0}))
		return
	}

	// The session is up. A client that logs off is answered (MS-SMB2 2.2.8),
	// with a signature where the session has a key to make one.
	logoff, ok := readSMBPacket(conn, smbLogoff)
	if !ok {
		return
	}
	goodbye := smbReply(logoff, 0, sessionID, []byte{4, 0, 0, 0})
	if signingKey != nil {
		signSMB(goodbye, signingKey)
	}
	writeSMBPacket(conn, goodbye)
}

func TestSMBHandlerReadsTheServersVerdict(t *testing.T) {
	cases := []struct {
		name      string
		configure func(f *fakeSMB)
		username  string
		password  string
		want      bool
	}{
		{name: "valid credentials", username: "alice", password: "Autumn2026!", want: true},
		{name: "wrong password", username: "alice", password: "Winter2026!"},
		{name: "unknown account", username: "mallory", password: "Autumn2026!"},
		{
			// Samba as Debian and Ubuntu install it, and Windows with the Guest
			// account enabled: a name the server does not know is let in as a
			// guest whatever the password. That is not this account's logon.
			name:      "unknown account on a server that lets strangers in as guests",
			configure: func(f *fakeSMB) { f.strangersAsGuest = true },
			username:  "mallory", password: "anything",
		},
		{
			name:      "wrong password on a server that lets strangers in as guests",
			configure: func(f *fakeSMB) { f.strangersAsGuest = true },
			username:  "alice", password: "Winter2026!",
		},
		{
			name:      "valid credentials on a server that lets strangers in as guests",
			configure: func(f *fakeSMB) { f.strangersAsGuest = true },
			username:  "alice", password: "Autumn2026!", want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newFakeSMB(t)
			if tc.configure != nil {
				tc.configure(server)
			}

			ok, err := attempt(t, SMBHandler, server.target(), tc.username, tc.password)
			if err != nil {
				t.Fatalf("handler returned an error: %v", err)
			}
			if ok != tc.want {
				t.Errorf("handler returned %v, want %v", ok, tc.want)
			}

			// No domain was given, so the logon is to the server's own, the one
			// it names in its challenge.
			server.mu.Lock()
			defer server.mu.Unlock()
			if want := `FAKERDP\` + tc.username; len(server.logons) != 1 || server.logons[0] != want {
				t.Errorf("server saw logons %q, want [%q]", server.logons, want)
			}
		})
	}
}

// TestSMBHandlerWantsProofOfAnAcceptedLogon: a "yes" has to be backed by a
// signature made with the key the account's password yields. Without one it
// says nothing about the password, whichever way.
func TestSMBHandlerWantsProofOfAnAcceptedLogon(t *testing.T) {
	server := newFakeSMB(t)
	server.yesToEveryone = true

	ok, err := attempt(t, SMBHandler, server.target(), "alice", "Winter2026!")
	if ok || err == nil {
		t.Fatalf("handler returned (%v, %v), want an error", ok, err)
	}
	if !strings.Contains(err.Error(), "sign") {
		t.Errorf("error = %v, want it to say that the server's signature is missing", err)
	}
}

// TestSMBNullSessionHandlerCountsAnySession: for the check that asks whether a
// server lets in clients without credentials, the guest and anonymous
// sessions that are no logon elsewhere are the finding.
func TestSMBNullSessionHandlerCountsAnySession(t *testing.T) {
	cases := []struct {
		name      string
		configure func(f *fakeSMB)
		username  string
		want      bool
	}{
		{"a server that lets strangers in as guests", func(f *fakeSMB) { f.strangersAsGuest = true }, "Guest", true},
		{"a server that logs the guest on as nobody", func(f *fakeSMB) { f.guestIsAnonymous = true }, "Guest", true},
		{"a server that refuses the guest", func(f *fakeSMB) {}, "Guest", false},
		{"a server that denies the guest access", func(f *fakeSMB) { f.refusal = 0xC0000022 }, "Guest", false},
		// A domain controller as it comes: Guest is disabled, and its empty
		// password is right. That makes a credential, and no session.
		{"a server whose guest account is disabled", func(f *fakeSMB) { f.refusal = 0xC0000072 }, "Guest", false},
		{"a server whose guest account is locked out", func(f *fakeSMB) { f.refusal = 0xC0000234 }, "Guest", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newFakeSMB(t)
			tc.configure(server)

			ok, err := attempt(t, SMBNullSessionHandler, server.target(), tc.username, "")
			if err != nil {
				t.Fatalf("handler returned an error: %v", err)
			}
			if ok != tc.want {
				t.Errorf("handler returned %v, want %v", ok, tc.want)
			}
		})
	}
}

// TestSMBHandlerReadsTheStatusOfARefusal: as with Remote Desktop, the status a
// logon is refused with says more than "no".
func TestSMBHandlerReadsTheStatusOfARefusal(t *testing.T) {
	cases := []struct {
		name    string
		status  uint32
		want    bool
		wantErr bool
	}{
		{"logon failure", 0xC000006D, false, false},
		{"access denied", 0xC0000022, false, false},
		// The password was right; the account just cannot log on with it.
		{"password expired", 0xC0000071, true, false},
		{"password must change", 0xC0000224, true, false},
		{"workstation restriction", 0xC0000070, true, false},
		// Given to every NTLM logon of an account in Protected Users, right
		// password or wrong: reported as cracked, such an account would be a
		// false finding with the first password tried.
		{"account restriction", 0xC000006E, false, false},
		// Windows looks at the password before it looks at whether the
		// account is in use: a wrong one is a logon failure on a disabled
		// account as on any other.
		{"account disabled", 0xC0000072, true, false},
		{"account expired", 0xC0000193, true, false},
		// A locked account is the exception: it gets this whatever the
		// password, which has not been tested then.
		{"account locked out", 0xC0000234, false, true},
		// Not about the credential: the server cannot reach a domain controller.
		{"no logon servers", 0xC000005E, false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newFakeSMB(t)
			server.refusal = tc.status

			ok, err := attempt(t, SMBHandler, server.target(), "alice", "not-the-password")
			if ok != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("status 0x%08X: handler returned (%v, %v), want (%v, error: %v)", tc.status, ok, err, tc.want, tc.wantErr)
			}
			if locked := tc.status == 0xC0000234; errors.Is(err, ErrAccountLocked) != locked {
				t.Errorf("the error says that the account is locked: %v, want %v (%v)", !locked, locked, err)
			}
			if tc.wantErr && err != nil && !strings.Contains(err.Error(), fmt.Sprintf("0x%08X", tc.status)) {
				t.Errorf("error = %v, want it to name the status 0x%08X", err, tc.status)
			}
		})
	}
}

func TestSMBHandlerReportsAServerThatIsNotSMB(t *testing.T) {
	target := startServer(t, func(conn net.Conn) {
		_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
		_, _ = io.Copy(io.Discard, conn)
	})

	ok, err := attempt(t, SMBHandler, target, "alice", "Autumn2026!")
	if ok || err == nil {
		t.Errorf("handler returned (%v, %v), want an error", ok, err)
	}
}

// TestSMBHandlerSurvivesWhatAServerCanSend: the client library takes a server
// at its word in places, and trips over replies that do not add up. None of
// them may take the whole run down: each has to come back as an error.
func TestSMBHandlerSurvivesWhatAServerCanSend(t *testing.T) {
	servers := map[string]func(t *testing.T) *Target{
		"a reply too short to be an SMB2 packet": func(t *testing.T) *Target {
			return startServer(t, func(conn net.Conn) {
				if _, ok := readSMBPacket(conn, smbNegotiate); ok {
					_, _ = conn.Write([]byte{0, 0, 0, 4, 0xfe, 'S', 'M', 'B'})
					_, _ = io.Copy(io.Discard, conn)
				}
			})
		},
		"a challenge that names no mechanism": func(t *testing.T) *Target {
			server := newFakeSMB(t)
			server.namesNoMechanism = true
			return server.target()
		},
		"a session with encryption on a dialect that has none": func(t *testing.T) *Target {
			server := newFakeSMB(t)
			server.claimsEncryption = true
			return server.target()
		},
	}

	for name, server := range servers {
		t.Run(name, func(t *testing.T) {
			ok, err := attempt(t, SMBHandler, server(t), "alice", "Autumn2026!")
			if ok || err == nil {
				t.Errorf("handler returned (%v, %v), want an error", ok, err)
			}
		})
	}
}

// TestSMBHandlerTurnsDownAnEmptyUserNameItself: the library refuses to log on
// without a user name, before it connects. A blank line in a list of users is
// not a reason to count the host as failing.
func TestSMBHandlerTurnsDownAnEmptyUserNameItself(t *testing.T) {
	server := newFakeSMB(t)

	ok, err := attempt(t, SMBHandler, server.target(), "", "Autumn2026!")
	if ok || err != nil {
		t.Errorf("handler returned (%v, %v), want (false, nil)", ok, err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.logons) != 0 {
		t.Errorf("the server saw logons %q, want none", server.logons)
	}
}
