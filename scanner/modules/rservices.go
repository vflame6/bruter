package modules

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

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
	return rloginCheck(target, credential.Username, timeout, rloginSettle, func() (net.Conn, error) {
		return dialReserved(ctx, dialer, target)
	})
}

// rloginSettle is how long a session has to stay quiet before what it has
// printed is taken to be all there is.
const rloginSettle = time.Second

// What has been learnt about reading a server's rlogin sessions, kept on the
// target.
const (
	rloginReadingKey = "rlogin_reading"
	rloginReadable   = "works"
	rloginUnreadable = "fails"
)

var errRloginUnreadable = errors.New("rlogin: the server opens a session for a made-up user as it does for the one tested, so trust cannot be told on it")

// rloginCheck asks the server about one user, on a connection from dial.
//
// The verdict is read off what the server prints, and that only works on a
// server that asks a user it does not trust for a password. So the first user
// found trusted on a target is checked against a name made up on the spot: a
// server that lets that one in too says nothing about anybody.
func rloginCheck(target *Target, username string, timeout, settle time.Duration, dial func() (net.Conn, error)) (bool, error) {
	if state, _ := target.GetExtra(rloginReadingKey); state == rloginUnreadable {
		return false, errRloginUnreadable
	}

	ask := func(username string) (bool, error) {
		conn, err := dial()
		if err != nil {
			return false, err
		}
		defer func() { _ = conn.Close() }()

		deadline := time.Now().Add(timeout)
		_ = conn.SetDeadline(deadline)
		return rloginTrusted(conn, username, settle, deadline)
	}

	trusted, err := ask(username)
	if !trusted || err != nil {
		return false, err
	}

	if state, _ := target.GetExtra(rloginReadingKey); state != rloginReadable {
		anybody, err := ask(randomName(8))
		switch {
		case err != nil:
			// The server could not be asked just now. The finding stands,
			// and the next one is checked instead.
		case anybody:
			target.SetExtra(rloginReadingKey, rloginUnreadable)
			warnOnce("rlogin-unreadable/"+target.Addr(), "%s opens an rlogin session for a made-up user as well: trust cannot be told on it", target.Addr())
			return false, errRloginUnreadable
		default:
			target.SetExtra(rloginReadingKey, rloginReadable)
		}
	}
	return true, nil
}

// dialReserved connects from a source port below 1024, which rshd and rlogind
// require of a client before they consider what it says. The first time the
// system refuses to bind one, the operator is told: until that is fixed the
// module cannot test anything, and a run that quietly found nothing would
// read as "no trust here".
func dialReserved(ctx context.Context, dialer *utils.ProxyAwareDialer, target *Target) (net.Conn, error) {
	conn, err := dialer.DialReservedContext(ctx, "tcp", target.Addr())
	if errors.Is(err, utils.ErrReservedPortRefused) {
		warnOnce("reserved-port", "rsh and rlogin servers only answer clients on a source port below 1024: %v", err)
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

// rservComplaint reads the line of text that follows a non-zero status, a
// few hundred bytes of it at most. A status other than 1 is no r-service
// reply at all, and is put back in front of the text it belongs to.
func rservComplaint(reply *bufio.Reader, status byte) string {
	const longest = 512

	line, _ := bufio.NewReaderSize(io.LimitReader(reply, longest), longest).ReadString('\n')
	if status != 1 {
		line = string(status) + line
	}
	return strings.TrimSpace(line)
}

// rservTurnsClientAway reports whether a complaint is about the client's host
// and not about the account it asked for: "Where are you?" is what a server
// says that cannot resolve the client's address. Everything else a server
// answers a request with is taken for its refusal of the account, in whatever
// words its system has for that.
func rservTurnsClientAway(complaint string) bool {
	return strings.Contains(strings.ToLower(complaint), "where are you")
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

	// "Login incorrect.", "Password incorrect.", "username too long", or the
	// same in another system's words.
	complaint := rservComplaint(reply, status)
	if status == 1 && !rservTurnsClientAway(complaint) {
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

	// "Permission denied.", "Login incorrect.", "remuser too long", or the
	// same in another system's words.
	complaint := rservComplaint(reply, status)
	if status == 1 && !rservTurnsClientAway(complaint) {
		return false, nil
	}
	return false, fmt.Errorf("rsh: the server answered %q", complaint)
}

// rloginTrusted opens a session as username, claiming to be the user of the
// same name on this host (rlogind(8)): an empty string, the client user, the
// server user and the terminal type.
//
// rlogind answers with a zero byte whoever asks, and then hands over to
// login: a trusted user gets a shell, everyone else is asked for a password.
// So the verdict is in what the session is left waiting for, once it has
// stayed quiet for settle or deadline has come: a prompt for a password or a
// new login means no trust. Nothing is sent to the session either way.
func rloginTrusted(conn net.Conn, username string, settle time.Duration, deadline time.Time) (bool, error) {
	reply, status, err := rservRequest(conn, "\x00"+username+"\x00"+username+"\x00vt100/9600\x00")
	if err != nil {
		return false, fmt.Errorf("rlogin: no answer from the server: %w", err)
	}
	if status != 0 {
		complaint := rservComplaint(reply, status)
		if status == 1 && strings.Contains(strings.ToLower(complaint), "too long") {
			// A name the server has no room for is nobody's there.
			return false, nil
		}
		// The server will not deal with this client at all. From rlogind that
		// is "Permission denied." for a source port that is not below 1024.
		return false, fmt.Errorf("rlogin: the server answered %q", complaint)
	}

	const enough = 4096 // a session that has printed this much is not waiting at a prompt
	var (
		seen    []byte
		readErr error
	)
	buf := make([]byte, 512)
	for len(seen) < enough && readErr == nil {
		var n int
		n, readErr = reply.Read(buf)
		seen = append(seen, buf[:n]...)
		if rloginAtPrompt(seen) {
			// Waiting for a password: nothing more will come.
			return false, nil
		}
		// From the first output on, wait only as long as it keeps coming,
		// and never past the attempt's own deadline.
		next := time.Now().Add(settle)
		if next.After(deadline) {
			next = deadline
		}
		_ = conn.SetReadDeadline(next)
	}

	text := strings.TrimSpace(string(seen))
	lower := strings.ToLower(text)
	switch {
	case text == "":
		return false, fmt.Errorf("rlogin: the server accepted the connection and then sent nothing: %w", readErr)
	case strings.Contains(lower, "rlogind:"):
		// The server's own failure, such as running out of terminals, which
		// some send behind the zero byte.
		line, _, _ := strings.Cut(text, "\n")
		return false, fmt.Errorf("rlogin: the server answered %q", strings.TrimSpace(line))
	case strings.Contains(lower, "login incorrect"):
		return false, nil
	}
	return !rloginAsksToLogIn(lastLine(lower)), nil
}

// rloginAtPrompt reports whether the session so far ends in a prompt for a
// password, with nothing behind it: the usual answer to a user who is not
// trusted, and the end of what such a session has to say.
func rloginAtPrompt(seen []byte) bool {
	text := strings.ToLower(strings.TrimRight(string(seen), " "))
	return strings.HasSuffix(text, ":") && strings.Contains(lastLine(text), "password")
}

// rloginAsksToLogIn reports whether a line, in lower case, is login asking
// for something before it lets the user in.
func rloginAsksToLogIn(line string) bool {
	return strings.Contains(line, "password") || strings.Contains(line, "passcode") ||
		strings.HasSuffix(strings.TrimSpace(line), "login:")
}

// lastLine returns what follows the last line break in text.
func lastLine(text string) string {
	return text[strings.LastIndexAny(text, "\r\n")+1:]
}
