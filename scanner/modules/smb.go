package modules

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/hirochachacha/go-smb2"
	"github.com/vflame6/bruter/utils"
)

// Session flags in a SESSION_SETUP response (MS-SMB2 2.2.6).
const (
	smbSessionGuest     = 0x1 // the server mapped the client to its guest account
	smbSessionAnonymous = 0x2 // the server logged the client on as nobody
)

// SMBHandler is an implementation of ModuleHandler for SMB2/3: an NTLM logon
// in a session setup. Default port: 445.
//
// A session the server grants is not yet the account's logon. Servers that map
// names they do not know to their guest account, as Samba is commonly set up
// to do, give one to anybody; such a session is marked in the reply and is
// reported as a refusal. A real one has to be backed up: the client requires
// signing, so the server's answer to the logoff that follows must carry a
// signature made with the session key, which only comes out of the account's
// password.
func SMBHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	if credential.Username == "" {
		// The library does not log on without a user name. Nothing to ask the
		// server, and no reason to count a blank line in a list of users
		// against the host.
		return false, nil
	}

	granted, err := smbLogon(ctx, dialer, timeout, target, credential, true)
	if err != nil {
		return smbRefusal(err, target.Addr(), credential.Username)
	}
	return granted&(smbSessionGuest|smbSessionAnonymous) == 0, nil
}

// SMBNullSessionHandler reports whether the server gives a session to a client
// with nothing to show for itself. Any session counts here, the guest and
// anonymous ones in particular.
//
// The library cannot log on without a user name, so the check is made as the
// guest account.
func SMBNullSessionHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	_, err := smbLogon(ctx, dialer, timeout, target, credential, false)
	if err == nil {
		return true, nil
	}

	// A status, whatever it says of the guest account, is no session, which
	// is all the check asks about. A domain controller answers that Guest is
	// disabled: its empty password was right, and nobody got in with it.
	var refusal *smb2.ResponseError
	if err == os.ErrPermission || errors.As(err, &refusal) { //nolint:errorlint // see smbRefusal
		return false, nil
	}
	return false, err
}

// smbLogon negotiates and sets up a session with the credential. It returns
// the flags the server granted the session with.
//
// With proof set, a session that is neither a guest's nor anonymous is only
// believed once the server has answered a signed logoff with a signature of
// its own.
func smbLogon(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential, proof bool) (flags uint16, err error) {
	conn, err := dialer.DialContext(ctx, "tcp", target.Addr())
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()

	// The library takes a server at its word in places and trips over replies
	// that do not add up. One such reply must not take the whole run down.
	defer func() {
		if r := recover(); r != nil {
			flags, err = 0, fmt.Errorf("smb: the client library failed on the server's reply: %v", r)
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	tap := &smbSessionTap{Conn: conn}
	tap.granted.Store(-1)

	client := &smb2.Dialer{
		Negotiator: smb2.Negotiator{RequireMessageSigning: proof},
		// With no domain named, the library logs on to the one the server
		// announces in its challenge: its own.
		Initiator: &smb2.NTLMInitiator{User: credential.Username, Password: credential.Password},
	}
	session, err := client.DialContext(ctx, tap)
	if err != nil {
		return 0, err
	}

	granted := tap.granted.Load()
	if granted < 0 {
		return 0, errors.New("smb: the session was set up, but the reply that granted it was not seen")
	}
	flags = uint16(granted)

	if proof && flags&(smbSessionGuest|smbSessionAnonymous) == 0 {
		if err := session.Logoff(); err != nil {
			return 0, fmt.Errorf("smb: the server accepted the logon but did not sign its next reply, so it has not shown that it knows the password: %w", err)
		}
	}
	// Otherwise the connection is simply dropped; the verdict is in.
	return flags, nil
}

// smbRefusal turns a failed session setup into a handler result.
func smbRefusal(err error, where, account string) (bool, error) {
	// STATUS_ACCESS_DENIED, which is what a server answers a guest logon it
	// does not permit. The library hands that status over as this very value,
	// so it is compared as such: a dial that the system refused wraps the
	// same error and must stay one.
	if err == os.ErrPermission { //nolint:errorlint // see above
		return false, nil
	}

	var refusal *smb2.ResponseError
	if !errors.As(err, &refusal) {
		return false, err
	}
	valid, err := logonStatusVerdict(refusal.Code, where, account)
	if err != nil {
		return false, fmt.Errorf("smb: %w", err)
	}
	return valid, nil
}

// smbSessionTap is a connection that reads the server's replies over the
// library's shoulder, for two things the library does not do itself.
//
// It notes the flags of the SESSION_SETUP response that completes a logon:
// the library keeps them to itself, and they are the one place a server says
// that the session it granted is a guest's. And it stops a packet too short
// to be SMB2 before the library gets to it, where it would crash a goroutine
// that nothing can recover.
type smbSessionTap struct {
	net.Conn

	// The stream is a sequence of packets, each behind a four-byte header
	// that holds its length (MS-SMB2 2.1).
	header [4]byte
	have   int    // bytes of the header read so far
	left   int    // bytes of the current packet still to come
	packet []byte // the current packet, kept while a logon is being watched for
	keep   bool

	broken  error        // set once the stream has stopped making sense
	granted atomic.Int32 // session flags of the completed logon; negative until it is seen
}

func (t *smbSessionTap) Read(p []byte) (int, error) {
	if t.broken != nil {
		return 0, t.broken
	}
	n, err := t.Conn.Read(p)
	t.note(p[:n])
	if t.broken != nil {
		return 0, t.broken
	}
	return n, err
}

// note takes the next bytes of the stream.
func (t *smbSessionTap) note(data []byte) {
	const (
		smallest = 64      // an SMB2 header (MS-SMB2 2.2.1)
		largest  = 1 << 16 // session setup happens in small packets
	)

	for len(data) > 0 {
		if t.left == 0 {
			n := copy(t.header[t.have:], data)
			t.have, data = t.have+n, data[n:]
			if t.have < len(t.header) {
				return
			}
			t.have = 0
			t.left = int(t.header[1])<<16 | int(t.header[2])<<8 | int(t.header[3])
			if t.left < smallest {
				t.broken = fmt.Errorf("smb: the server sent a packet of %d bytes, too short to be SMB2", t.left)
				return
			}
			t.keep, t.packet = t.granted.Load() < 0 && t.left <= largest, t.packet[:0]
			continue
		}

		n := min(len(data), t.left)
		if t.keep {
			t.packet = append(t.packet, data[:n]...)
		}
		t.left, data = t.left-n, data[n:]
		if t.left == 0 && t.keep {
			t.inspect(t.packet)
		}
	}
}

// inspect looks at one complete packet for the response that grants a
// session. The header (MS-SMB2 2.2.1.2) has the status at offset 8 and the
// command at 12; the response body (2.2.6) follows it with the flags in its
// third and fourth byte.
func (t *smbSessionTap) inspect(packet []byte) {
	const sessionSetup = 1 // SMB2 command

	if len(packet) >= 64+4 && string(packet[:4]) == "\xfeSMB" &&
		binary.LittleEndian.Uint16(packet[12:]) == sessionSetup &&
		binary.LittleEndian.Uint32(packet[8:]) == 0 {
		t.granted.Store(int32(binary.LittleEndian.Uint16(packet[64+2:])))
	}
}
