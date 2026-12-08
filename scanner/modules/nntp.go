package modules

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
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

	// Send AUTHINFO USER.
	if _, err = fmt.Fprintf(conn, "AUTHINFO USER %s\r\n", credential.Username); err != nil {
		return false, err
	}
	resp, err := reader.ReadString('\n')
	if err != nil {
		return false, err
	}
	// 381 = password required; anything else is taken for a refusal.
	if !strings.HasPrefix(resp, "381") {
		return false, nil
	}

	// Send AUTHINFO PASS.
	if _, err = fmt.Fprintf(conn, "AUTHINFO PASS %s\r\n", credential.Password); err != nil {
		return false, err
	}
	resp, err = reader.ReadString('\n')
	if err != nil {
		return false, err
	}

	// 281 = authentication accepted.
	if strings.HasPrefix(resp, "281") {
		return true, nil
	}
	return false, nil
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
