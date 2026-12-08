package modules

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// The BSD r-services: rexec (port 512), rlogin (513) and rsh (514). All three
// open the same way. The client sends a few NUL-terminated strings, and the
// server answers with one byte: 0 to go ahead, or 1 followed by a line saying
// what is wrong.

// RexecHandler is an implementation of ModuleHandler for BSD rexec, the one
// r-service that takes a password. Default port: 512.
//
// A logon runs a command, so every valid credential executes "id" on the
// target.
func RexecHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	conn, err := dialer.DialContext(ctx, "tcp", target.Addr())
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	return rexecLogon(conn, credential.Username, credential.Password)
}

// RshHandler is an implementation of ModuleHandler for BSD rsh. Default port:
// 514.
//
// rsh has no passwords. The server lets a user in when its trust files
// (hosts.equiv, .rhosts) name the client's host, so what is tested is whether
// this host is trusted for the given user, asking as the user of the same
// name. The password is not used. A trusted user runs "id" on the target.
func RshHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	conn, err := dialReserved(ctx, dialer, target)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	return rshTrusted(conn, credential.Username)
}

// RloginHandler is an implementation of ModuleHandler for BSD rlogin. Default
// port: 513.
//
// It tests the same host trust as RshHandler: whether the server gives the
// user a shell without asking for a password. The password is not used.
func RloginHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	conn, err := dialReserved(ctx, dialer, target)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	return rloginTrusted(conn, credential.Username, rloginSettle)
}

// rloginSettle is how long a session has to stay quiet before what it has
// printed is taken to be all there is.
const rloginSettle = time.Second

var reservedPortNotice sync.Once

// dialReserved connects from a source port below 1024, which rshd and rlogind
// require of a client before they consider what it says. The first time the
// system refuses to bind one, the operator is told: until that is fixed the
// module cannot test anything, and a run that quietly found nothing would
// read as "no trust here".
func dialReserved(ctx context.Context, dialer *utils.ProxyAwareDialer, target *Target) (net.Conn, error) {
	conn, err := dialer.DialReservedContext(ctx, "tcp", target.Addr())
	if errors.Is(err, utils.ErrReservedPortRefused) {
		reservedPortNotice.Do(func() {
			logger.Failf("rsh and rlogin servers only answer clients on a source port below 1024: %v", err)
		})
	}
	return conn, err
}

// rservRequest sends the opening strings of an r-service and reads the status
// byte the server answers with. The returned reader holds whatever follows.
func rservRequest(conn net.Conn, request string) (*bufio.Reader, byte, error) {
	if _, err := conn.Write([]byte(request)); err != nil {
		return nil, 0, err
	}
	reply := bufio.NewReader(conn)
	status, err := reply.ReadByte()
	return reply, status, err
}

// rservComplaint reads the line of text that follows a non-zero status, and
// reports whether it turns down the account that was asked for: it is a real
// error line and contains one of the given phrases. Every server also has a
// complaint of its own for a name it has no room for, usually 15 characters;
// such a name is nobody's there.
//
// A status other than 1 is no r-service reply at all, and is put back in
// front of the text it belongs to.
func rservComplaint(reply *bufio.Reader, status byte, refusals ...string) (text string, refused bool) {
	line, _ := reply.ReadString('\n')
	if status != 1 {
		return strings.TrimSpace(string(status) + line), false
	}

	text = strings.TrimSpace(line)
	lower := strings.ToLower(text)
	for _, phrase := range append(refusals, "too long") {
		if strings.Contains(lower, phrase) {
			return text, true
		}
	}
	return text, false
}

// rexecLogon asks for a command to be run as the given account (rexecd(8)):
// the port for a separate stderr stream, left empty for none, then user name,
// password and command.
func rexecLogon(conn net.Conn, username, password string) (bool, error) {
	reply, status, err := rservRequest(conn, "\x00"+username+"\x00"+password+"\x00id\x00")
	switch {
	case errors.Is(err, io.EOF):
		// A server built with PAM turns a logon down by ending the
		// connection, without the status byte.
		return false, nil
	case err != nil:
		return false, err
	case status == 0:
		return true, nil
	}

	// "Login incorrect." or "Password incorrect." Anything else is not about
	// the account, such as "Where are you?" from a server that cannot resolve
	// the client's address.
	complaint, refused := rservComplaint(reply, status, "incorrect")
	if refused {
		return false, nil
	}
	return false, fmt.Errorf("rexec: the server answered %q", complaint)
}

// rshTrusted asks for a command to be run as username, claiming to be the
// user of the same name on this host (rshd(8)): a port for stderr, the client
// user, the server user and the command.
func rshTrusted(conn net.Conn, username string) (bool, error) {
	reply, status, err := rservRequest(conn, "0\x00"+username+"\x00"+username+"\x00id\x00")
	switch {
	case errors.Is(err, io.EOF):
		return false, errors.New("rsh: the server hung up without an answer, which rshd does when a connection does not reach it from a source port below 1024, as when address translation on the way replaces the port")
	case err != nil:
		return false, err
	case status == 0:
		return true, nil
	}

	complaint, refused := rservComplaint(reply, status, "permission denied", "incorrect")
	if refused {
		return false, nil
	}
	return false, fmt.Errorf("rsh: the server answered %q", complaint)
}

// rloginTrusted opens a session as username, claiming to be the user of the
// same name on this host (rlogind(8)): an empty string, the client user, the
// server user and the terminal type.
//
// rlogind answers with a zero byte whoever asks, and then hands over to
// login: a trusted user gets a shell, everyone else a password prompt. So the
// verdict is in the text that follows. A prompt for a password means no trust;
// any other text, once the session has stayed quiet for settle, means the
// user was let in. Nothing is sent to the session either way.
func rloginTrusted(conn net.Conn, username string, settle time.Duration) (bool, error) {
	reply, status, err := rservRequest(conn, "\x00"+username+"\x00"+username+"\x00vt100/9600\x00")
	if err != nil {
		return false, fmt.Errorf("rlogin: no answer from the server: %w", err)
	}
	if status != 0 {
		complaint, refused := rservComplaint(reply, status)
		if refused {
			return false, nil
		}
		// The server will not deal with this client at all. From rlogind that
		// is "Permission denied." for a source port that is not below 1024.
		return false, fmt.Errorf("rlogin: the server answered %q", complaint)
	}

	const enough = 4096 // a banner this long with no prompt in it is a session
	var seen []byte
	buf := make([]byte, 512)
	for len(seen) < enough {
		n, err := reply.Read(buf)
		seen = append(seen, buf[:n]...)
		if bytes.Contains(bytes.ToLower(seen), []byte("password")) {
			return false, nil
		}
		if err != nil {
			if len(bytes.TrimSpace(seen)) > 0 {
				// The session printed something else and then went quiet or
				// ended: a shell, or the message of an account without one.
				return true, nil
			}
			return false, fmt.Errorf("rlogin: the server accepted the connection and then sent nothing: %w", err)
		}
		// From the first output on, wait only as long as it keeps coming.
		_ = conn.SetReadDeadline(time.Now().Add(settle))
	}
	return true, nil
}
