package modules

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// NNTPHandler is an implementation of ModuleHandler for NNTP AUTHINFO auth (RFC 4643).
// Supports plain TCP (port 119) and TLS (port 563).
func NNTPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	conn, reader, err := nntpConnect(ctx, dialer, timeout, target)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	// Send AUTHINFO USER. 381 asks for the password; 281 is a server that
	// needs none for this user, who is in.
	code, reply, err := nntpAsk(conn, reader, "AUTHINFO USER %s", credential.Username)
	if err != nil {
		return false, err
	}
	if code == nntpPasswordRequired {
		code, reply, err = nntpAsk(conn, reader, "AUTHINFO PASS %s", credential.Password)
		if err != nil {
			return false, err
		}
	}

	// The verdict is in the code (RFC 4643, 2.3.2).
	switch code {
	case nntpAccepted:
		return true, nil
	case nntpRejected:
		return false, nil
	case nntpEncryptionRequired:
		// The server will not look at a credential sent in the clear, so it
		// has not judged this one.
		err = fmt.Errorf("nntp: the server wants encryption before a logon, and none of what was sent was looked at (%w)", ErrNothingToTest)
		warnOnce("nntp-encryption/"+target.Addr(), "%v (%s; its TLS port, 563 as a rule, may take the logon)", err, target.Addr())
		return false, err
	}
	return false, fmt.Errorf("nntp: unexpected answer to the logon: %s", reply)
}

// Reply codes of an NNTP logon (RFC 4643).
const (
	nntpAccepted           = 281
	nntpPasswordRequired   = 381
	nntpRejected           = 481
	nntpEncryptionRequired = 483
)

// nntpAsk sends a command and reads the one line that answers it. It returns
// the reply's code and the line without its ending.
func nntpAsk(conn net.Conn, reader *bufio.Reader, format string, args ...any) (int, string, error) {
	if _, err := fmt.Fprintf(conn, format+"\r\n", args...); err != nil {
		return 0, "", err
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return 0, "", err
	}
	line = strings.TrimSpace(line)
	digits, _, _ := strings.Cut(line, " ")
	code, err := strconv.Atoi(digits)
	if err != nil {
		return 0, "", fmt.Errorf("nntp: not an NNTP reply: %q", line)
	}
	return code, line, nil
}

// NNTPNoAuthHandler checks if an NNTP server allows access without authentication.
func NNTPNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	conn, reader, err := nntpConnect(ctx, dialer, timeout, target)
	if errors.Is(err, errNNTPGreeting) {
		// For this check a server that is not taking clients is a plain "no",
		// where NNTPHandler has an error.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	if _, err = fmt.Fprintf(conn, "LIST\r\n"); err != nil {
		return false, err
	}

	resp, err := reader.ReadString('\n')
	if err != nil {
		return false, err
	}

	if strings.HasPrefix(resp, "215") {
		return true, nil
	}
	if strings.HasPrefix(resp, "480") {
		return false, nil
	}

	return false, nil
}

// errNNTPGreeting is nntpConnect's error for a server whose first line is not
// the greeting of an NNTP service that is taking clients.
var errNNTPGreeting = errors.New("unexpected NNTP greeting")

// nntpConnect opens the connection, in TLS for an encrypted target, sets the
// deadline for the whole exchange and reads the server's greeting. Anything
// but 200 (posting allowed) or 201 (no posting) there is an errNNTPGreeting.
func nntpConnect(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target) (net.Conn, *bufio.Reader, error) {
	conn, err := dialer.DialAutoContext(ctx, "tcp", target.Addr(), target.Encryption)
	if err != nil {
		return nil, nil, err
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))

	reader := bufio.NewReader(conn)
	greeting, err := reader.ReadString('\n')
	if err == nil && !strings.HasPrefix(greeting, "200") && !strings.HasPrefix(greeting, "201") {
		err = fmt.Errorf("%w: %q", errNNTPGreeting, strings.TrimSpace(greeting))
	}
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, reader, nil
}
