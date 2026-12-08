package modules

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// What a login over Telnet shows the client.
var (
	telnetAsksName     = []string{"login:", "username:", "user:"}
	telnetAsksPassword = []string{"password:", "passwd:"}
	telnetShellPrompts = []string{"$", "#", ">"}
)

// telnetNoPasswordKey, with a user name after it, marks on a target an
// account that the server lets in without asking for a password.
const telnetNoPasswordKey = "telnet_no_password/"

// TelnetHandler is an implementation of ModuleHandler for Telnet login authentication.
// Handles IAC negotiation bytes and standard Unix login prompts.
func TelnetHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	addr := target.Addr()

	// An account the server lets in without a password was reported when
	// that came out. Its other passwords have nothing to add, and would each
	// be let in as well.
	if _, known := target.GetExtra(telnetNoPasswordKey + credential.Username); known {
		return false, nil
	}

	conn, err := dialer.DialAutoContext(ctx, "tcp", addr, target.Encryption)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	session := newTelnetSession(conn, timeout)

	// Wait for the login prompt. A server that shows a shell's instead asks
	// nobody for anything: the daemon was started with a shell where the
	// login belongs, as it is on many an embedded device.
	_, shell, err := session.untilPrompt(telnetShellPrompts, telnetAsksName...)
	if err != nil {
		return false, err
	}
	if shell {
		err := fmt.Errorf("telnet: the server hands out a shell without a login (%w)", ErrNothingToTest)
		warnOnce("telnet-open/"+addr, "%v: there is no credential to find on %s", err, addr)
		return false, err
	}

	// Send username.
	if err = session.send(credential.Username); err != nil {
		return false, err
	}

	// The password prompt comes next, as a rule. A login may also turn the
	// name down without asking, as BusyBox does for a locked account, or let
	// an account without a password straight in.
	text, err := session.until(append(append(telnetAsksPassword, telnetRefusals...), telnetShellPrompts...)...)
	if err != nil {
		return false, err
	}
	switch {
	case telnetSays(text, telnetAsksPassword...):
	case telnetSays(text, telnetRefusals...):
		return false, nil
	default:
		// A shell prompt, after the echo of the name. The account has no
		// password, so the one on trial was not what let the client in.
		if _, shell, _ := strings.Cut(text, "\n"); !telnetSays(shell, telnetShellPrompts...) {
			// The echo of a name with one of those characters in it.
			if text, err = session.until(append(telnetAsksPassword, telnetRefusals...)...); err != nil {
				return false, err
			}
			if !telnetSays(text, telnetAsksPassword...) {
				return false, nil
			}
			break
		}
		if !target.FirstTime(telnetNoPasswordKey + credential.Username) {
			return false, nil
		}
		logger.Successf("telnet %s: %s is let in without a password; the one reported with it is the one that was on trial", addr, credential.Username)
		return true, nil
	}

	// Send password.
	if err = session.send(credential.Password); err != nil {
		return false, err
	}

	// Read response until shell prompt or failure indicator. Whichever comes
	// first settles it: a login that fails says so at once, and one that
	// succeeds may print a good deal before its prompt.
	text, err = session.until(append(telnetRefusals, telnetShellPrompts...)...)
	if err != nil {
		return false, err
	}
	return !telnetSays(text, telnetRefusals...), nil
}

// TelnetNoPasswordHandler checks if a telnet service drops directly to a shell
// without requiring login or password prompts: it shows a shell's prompt
// and waits, where a login would have asked for a name.
func TelnetNoPasswordHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	addr := target.Addr()

	conn, err := dialer.DialAutoContext(ctx, "tcp", addr, target.Encryption)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	_, shell, err := newTelnetSession(conn, timeout).untilPrompt(telnetShellPrompts, append(telnetAsksName, telnetAsksPassword...)...)
	if err != nil {
		return false, err
	}
	return shell, nil
}
