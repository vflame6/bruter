package modules

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// CiscoEnableHandler is an implementation of ModuleHandler for Cisco IOS enable-mode
// password brute-force. It first logs in to reach user-mode ">", then sends "enable"
// and tries credential.Password as the enable secret.
//
// credential.Username = the login username (used to reach user-mode)
// credential.Password = the enable secret to test
func CiscoEnableHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// Step 1 — login to reach user mode ">". The username is sent as the login
	// password too (a common default): credential.Password is the enable secret.
	conn, reader, err := ciscoLogin(ctx, dialer, timeout, target, credential.Username, credential.Username)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	// Read until user-mode or failure.
	loginResp, err := readUntilPrompt(reader, []string{">", "#", "invalid", "failed", "Authentication failed"})
	if err != nil {
		return false, err
	}
	if !strings.Contains(loginResp, ">") && !strings.Contains(loginResp, "#") {
		// Could not reach user-mode — login failed, cannot test enable.
		return false, nil
	}

	// Step 2 — try enable.
	if _, err = fmt.Fprintf(conn, "enable\r\n"); err != nil {
		return false, err
	}

	if _, err = readUntilPrompt(reader, []string{"Password:"}); err != nil {
		return false, err
	}

	if _, err = fmt.Fprintf(conn, "%s\r\n", credential.Password); err != nil {
		return false, err
	}

	enableResp, err := readUntilPrompt(reader, []string{"#", "% Access denied", "% Bad passwords", "% No password set"})
	if err != nil {
		return false, err
	}

	if strings.Contains(enableResp, "#") {
		return true, nil
	}
	return false, nil
}
