package modules

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// CiscoHandler is an implementation of ModuleHandler for Cisco IOS Telnet login.
// Uses the shared readUntilPrompt helper from telnet_util.go.
func CiscoHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	conn, reader, err := ciscoLogin(ctx, dialer, timeout, target, credential.Username, credential.Password)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	// Read response.
	banner, err := readUntilPrompt(reader, []string{">", "#", "% Login invalid", "% Bad passwords", "Authentication failed"})
	if err != nil {
		return false, err
	}

	b := banner
	if strings.Contains(b, ">") || strings.Contains(b, "#") {
		return true, nil
	}
	return false, nil
}

// ciscoLogin connects to an IOS device over Telnet and answers its login
// prompts: the user name if the device asks for one, then the password. It
// returns with the device's answer to the password still unread. The deadline
// it sets also covers whatever the caller goes on to do on the connection.
//
// The connection is plain TCP whatever target.Encryption says.
func ciscoLogin(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, username, password string) (net.Conn, *bufio.Reader, error) {
	conn, err := dialer.DialContext(ctx, "tcp", target.Addr())
	if err != nil {
		return nil, nil, err
	}
	// The connection becomes the caller's to close only once it is handed over.
	handedOver := false
	defer func() {
		if !handedOver {
			_ = conn.Close()
		}
	}()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	reader := bufio.NewReader(conn)

	// A line with only a password set never asks for a user name: it goes
	// straight to "Password:".
	initial, err := readUntilPrompt(reader, []string{"Username:", "login:", "Password:"})
	if err != nil {
		return nil, nil, err
	}

	lower := strings.ToLower(initial)
	if strings.Contains(lower, "username:") || strings.Contains(lower, "login:") {
		if _, err = fmt.Fprintf(conn, "%s\r\n", username); err != nil {
			return nil, nil, err
		}
		if _, err = readUntilPrompt(reader, []string{"Password:"}); err != nil {
			return nil, nil, err
		}
	}

	if _, err = fmt.Fprintf(conn, "%s\r\n", password); err != nil {
		return nil, nil, err
	}

	handedOver = true
	return conn, reader, nil
}
