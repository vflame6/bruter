package modules

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// What IOS says at a login over Telnet.
var (
	iosAsksForName     = []string{"username:", "login:"}
	iosAsksForPassword = []string{"password:"}
	iosPrompts         = []string{">", "#"}
	// To a login it turns down. After the last of them IOS hangs up.
	iosRefusals = []string{"% login invalid", "% bad passwords", "% bad secrets", "% access denied", "authentication failed"}
	// To a user it has authenticated and may not give a session to.
	iosNotAuthorized = "% authorization failed"
)

// CiscoHandler is an implementation of ModuleHandler for Cisco IOS Telnet login.
func CiscoHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	conn, session, prompt, err := ciscoLogin(ctx, dialer, timeout, target, credential.Username, credential.Password)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	if prompt != "" {
		err := fmt.Errorf("cisco: the device gives a session without a login (%w)", ErrNothingToTest)
		warnOnce("cisco-open/"+target.Addr(), "%v: there is no credential to find on %s", err, target.Addr())
		return false, err
	}
	return ciscoLoginVerdict(session, target, credential.Username)
}

// CiscoNoPasswordHandler is the check for a line that lets a caller in for
// nothing: one that asks for no login at all, as "no login" has it, or one
// that takes an empty name and password.
func CiscoNoPasswordHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	conn, session, prompt, err := ciscoLogin(ctx, dialer, timeout, target, credential.Username, credential.Password)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	if prompt != "" {
		return true, nil
	}
	return ciscoLoginVerdict(session, target, credential.Username)
}

// ciscoLoginVerdict reads the device's answer to the password. A prompt is a
// session. A refusal in words, or the device asking for the name or password
// again, is a refusal: that is how IOS answers a wrong line password.
func ciscoLoginVerdict(session *telnetSession, target *Target, username string) (bool, error) {
	markers := append(append(append([]string{iosNotAuthorized}, iosRefusals...), iosPrompts...), append(iosAsksForName, iosAsksForPassword...)...)
	text, err := session.until(markers...)
	if err != nil {
		return false, err
	}

	switch {
	case telnetSays(text, iosNotAuthorized):
		// AAA took the password and then would not authorize a session.
		logger.Successf("cisco %s: %s's password is correct, but the account is not authorized for a session", target.Addr(), username)
		return true, nil
	case telnetSays(text, iosRefusals...), telnetSays(text, iosAsksForName...), telnetSays(text, iosAsksForPassword...):
		return false, nil
	}
	return true, nil
}

// ciscoLogin connects to an IOS device over Telnet and answers its login
// prompts: the user name if the device asks for one, then the password. It
// returns with the device's answer to the password still unread. The time
// the session has also covers whatever the caller goes on to do on it.
//
// A device that asks for neither shows the prompt of a session right away.
// What it said up to that prompt is then returned as prompt, and nothing has
// been sent.
//
// The connection is plain TCP whatever target.Encryption says.
func ciscoLogin(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, username, password string) (conn net.Conn, session *telnetSession, prompt string, err error) {
	conn, err = dialer.DialContext(ctx, "tcp", target.Addr())
	if err != nil {
		return nil, nil, "", err
	}
	// The connection becomes the caller's to close only once it is handed
	// over. Until then it is closed here, under a name of its own: a return
	// that hands back no connection has cleared conn by the time this runs.
	dialed, handedOver := conn, false
	defer func() {
		if !handedOver {
			_ = dialed.Close()
		}
	}()

	session = newTelnetSession(conn, timeout)

	// A line with only a password set never asks for a user name: it goes
	// straight to "Password:".
	initial, inSession, err := session.untilPrompt(iosPrompts, append(iosAsksForName, iosAsksForPassword...)...)
	if err != nil {
		return nil, nil, "", err
	}
	if inSession {
		handedOver = true
		return conn, session, initial, nil
	}

	if telnetSays(initial, iosAsksForName...) {
		if err = session.send(username); err != nil {
			return nil, nil, "", err
		}
		answer, err := session.until(append(iosAsksForPassword, iosRefusals...)...)
		if err != nil {
			return nil, nil, "", err
		}
		if !telnetSays(answer, iosAsksForPassword...) {
			return nil, nil, "", fmt.Errorf("cisco: the device answered the user name with a refusal and asked for no password")
		}
	}

	if err = session.send(password); err != nil {
		return nil, nil, "", err
	}

	handedOver = true
	return conn, session, "", nil
}
