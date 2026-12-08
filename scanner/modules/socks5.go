package modules

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/vflame6/bruter/utils"
)

// SOCKS5Handler is an implementation of ModuleHandler for SOCKS5 username/password
// sub-negotiation (RFC 1928 + RFC 1929).
func SOCKS5Handler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// RFC 1929 gives each field one length byte. A longer value cannot be a
	// valid credential, and sending it with the length wrapped round would
	// test a different one.
	user := []byte(credential.Username)
	pass := []byte(credential.Password)
	if len(user) > 255 || len(pass) > 255 {
		return false, nil
	}

	// Step 1 — Method selection: propose Username/Password (0x02).
	conn, resp, err := socks5Offer(ctx, dialer, timeout, target, 0x02)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	switch resp[1] {
	case 0xFF:
		// No acceptable method: the proxy takes no user name and password
		// from anybody. It is open, or wants a logon of another kind.
		err = fmt.Errorf("socks5: the proxy does not take a user name and password, so there is none to find (%w)", ErrNothingToTest)
		warnOnce("socks5-method/"+target.Addr(), "%v (%s)", err, target.Addr())
		return false, err
	case 0x02:
		// continue to sub-negotiation
	default:
		return false, fmt.Errorf("server chose unexpected method 0x%02x", resp[1])
	}

	// Step 2 — Username/password sub-negotiation (RFC 1929).
	payload := make([]byte, 0, 3+len(user)+len(pass))
	payload = append(payload, 0x01) // VER
	payload = append(payload, byte(len(user)))
	payload = append(payload, user...)
	payload = append(payload, byte(len(pass)))
	payload = append(payload, pass...)

	if _, err = conn.Write(payload); err != nil {
		return false, err
	}

	authResp := make([]byte, 2)
	if _, err = io.ReadFull(conn, authResp); err != nil {
		return false, err
	}

	if authResp[1] == 0x00 {
		return true, nil // auth success
	}
	return false, nil // auth failure
}

// SOCKS5NoAuthHandler checks if a SOCKS5 proxy allows connections without authentication.
func SOCKS5NoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// Propose "no authentication" method (0x00)
	conn, resp, err := socks5Offer(ctx, dialer, timeout, target, 0x00)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	// Server accepted no-authentication method
	return resp[1] == 0x00, nil
}

// socks5Offer connects to a SOCKS5 server and proposes one authentication
// method to it (RFC 1928, section 3). It returns the connection, which the
// caller closes, and the server's answer: its protocol version and the method
// it selected. The deadline set here, timeout from now, also bounds whatever
// the caller goes on to exchange.
func socks5Offer(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, method byte) (conn net.Conn, resp [2]byte, err error) {
	conn, err = dialer.DialContext(ctx, "tcp", target.Addr())
	if err != nil {
		return nil, resp, err
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err = conn.Write([]byte{0x05, 0x01, method}); err == nil {
		_, err = io.ReadFull(conn, resp[:])
	}
	if err == nil && resp[0] != 0x05 {
		// Whatever answered does not speak SOCKS5, and has said nothing
		// about methods.
		err = fmt.Errorf("socks5: not a SOCKS5 reply: % x", resp)
	}
	if err != nil {
		_ = conn.Close()
		return nil, resp, err
	}
	return conn, resp, nil
}
