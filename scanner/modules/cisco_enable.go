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
//
// A secret can only be put to a device that lets the client in first. For a
// name it does not let in, no secret is tried and none is found, and the
// console says so once: that is about the name, and other names may fare
// better. A device with no enable secret at all has nothing to test.
func CiscoEnableHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// Step 1 — login to reach user mode ">". The username is sent as the login
	// password too (a common default): credential.Password is the enable secret.
	// A line that asks for no login is in user mode already.
	conn, session, loginResp, err := ciscoLogin(ctx, dialer, timeout, target, credential.Username, credential.Username)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	loggedIn := loginResp == ""
	if loggedIn {
		// Read until user-mode or failure.
		markers := append(append(append([]string{iosNotAuthorized}, iosRefusals...), iosPrompts...), append(iosAsksForName, iosAsksForPassword...)...)
		if loginResp, err = session.until(markers...); err != nil {
			return false, err
		}
	}
	switch {
	case loggedIn && (telnetSays(loginResp, iosNotAuthorized) || telnetSays(loginResp, iosRefusals...) ||
		telnetSays(loginResp, iosAsksForName...) || telnetSays(loginResp, iosAsksForPassword...)):
		// Could not reach user-mode — login failed, cannot test enable.
		warnOnce("cisco-enable-login/"+target.Addr()+"/"+credential.Username,
			"cisco-enable %s: the device does not let %s in with the user name for a password, so no enable secret can be tried under that name", target.Addr(), credential.Username)
		return false, nil
	case strings.HasSuffix(strings.TrimRight(loginResp, " \t"), "#"):
		// Privileged already: nobody asks this user for a secret.
		warnOnce("cisco-enable-privileged/"+target.Addr()+"/"+credential.Username,
			"cisco-enable %s: %s is in privileged mode from the login on, and is asked for no enable secret", target.Addr(), credential.Username)
		return false, nil
	}

	// Step 2 — try enable.
	if err = session.send("enable"); err != nil {
		return false, err
	}

	asked, err := session.until(append(iosAsksForPassword, "% no password set", "% error in authentication")...)
	if err != nil {
		return false, err
	}
	if !telnetSays(asked, iosAsksForPassword...) {
		err := fmt.Errorf("cisco-enable: the device has no enable secret set (%w)", ErrNothingToTest)
		warnOnce("cisco-enable-none/"+target.Addr(), "%v (%s)", err, target.Addr())
		return false, err
	}

	if err = session.send(credential.Password); err != nil {
		return false, err
	}

	// The privileged prompt, or a refusal: in words, or by asking again.
	enableResp, err := session.until(append(append([]string{"#"}, iosRefusals...), iosAsksForPassword...)...)
	if err != nil {
		return false, err
	}
	return !telnetSays(enableResp, iosRefusals...) && !telnetSays(enableResp, iosAsksForPassword...), nil
}
