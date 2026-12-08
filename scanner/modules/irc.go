package modules

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// IRCHandler is an implementation of ModuleHandler for the password of an IRC
// server. Sends PASS/NICK/USER and waits for 001 (welcome) or 464 (password
// mismatch).
//
// The password belongs to the server and to no user, so the credential's user
// name is not used: the client registers under a nickname made up for the
// attempt.
//
// A server with no password welcomes whatever PASS it is sent, and every word
// of a wordlist would come back as its password. So the first welcome on a
// target is checked: the server has to turn away a client that sends none.
func IRCHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	if state, _ := target.GetExtra(ircPasswordKey); state == ircPasswordNone {
		return false, errIRCNoPassword
	}

	// Behind a colon, where a parameter may hold spaces (RFC 2812, 2.3.1).
	welcomed, err := ircRegister(ctx, dialer, timeout, target, "PASS :"+credential.Password+"\r\n")
	if !welcomed || err != nil {
		return false, err
	}

	if state, _ := target.GetExtra(ircPasswordKey); state != ircPasswordRequired {
		open, err := ircRegister(ctx, dialer, timeout, target, "")
		switch {
		case err != nil:
			// The server could not be asked just now, as when it allows a
			// host only so many connections. The welcome stands, and the
			// next one is checked instead.
		case open:
			target.SetExtra(ircPasswordKey, ircPasswordNone)
			warnOnce("irc-open/"+target.Addr(), "%s asks for no IRC server password: there is none to test", target.Addr())
			return false, errIRCNoPassword
		default:
			target.SetExtra(ircPasswordKey, ircPasswordRequired)
		}
	}
	return true, nil
}

// What has been learnt about a server's password, kept on the target.
const (
	ircPasswordKey      = "irc_server_password"
	ircPasswordRequired = "required"
	ircPasswordNone     = "none"
)

var errIRCNoPassword = errors.New("irc: the server asks for no password, so there is none to find; --vulns reports a server like this")

// IRCNoPasswordHandler checks if an IRC server allows connections without a server password.
func IRCNoPasswordHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return ircRegister(ctx, dialer, timeout, target, "")
}

// newIRCNick returns the nickname for one attempt: a letter and seven more
// letters or digits, which every server takes. A new one each time, because
// attempts run side by side and a server lets a nickname in only once. It is
// a variable so that tests can pin the name.
var newIRCNick = func() string { return randomName(8) }

// ircRegister connects, sends the opening lines (the PASS line, if any) and
// its registration, and reads the server's replies until one of them settles
// whether the client is let in.
func ircRegister(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, opening string) (bool, error) {
	conn, err := dialer.DialAutoContext(ctx, "tcp", target.Addr(), target.Encryption)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	nick := newIRCNick()
	if _, err = io.WriteString(conn, opening+"NICK "+nick+"\r\nUSER "+nick+" 0 * :"+nick+"\r\n"); err != nil {
		return false, err
	}

	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return false, err
		}
		switch {
		case strings.Contains(line, " 001 "):
			return true, nil // RPL_WELCOME
		case strings.Contains(line, " 464 "):
			return false, nil // ERR_PASSWDMISMATCH
		case strings.Contains(line, " 433 "):
			// ERR_NICKNAMEINUSE: the server looks at the password only once
			// it has a nickname it can accept.
			_, _ = io.WriteString(conn, "NICK "+newIRCNick()+"\r\n")
		case strings.HasPrefix(line, "PING "):
			// Server requires PONG during registration (e.g. InspIRCd).
			token := strings.TrimSpace(strings.TrimPrefix(line, "PING "))
			_, _ = fmt.Fprintf(conn, "PONG %s\r\n", token)
		case strings.HasPrefix(line, "ERROR "):
			// The server is ending the connection. Some say this way, and
			// with no 464, that the password was wrong; any other reason,
			// such as too many connections from one host, is not a verdict
			// on the password.
			reason := strings.TrimSpace(strings.TrimPrefix(line, "ERROR "))
			if strings.Contains(strings.ToLower(reason), "password") {
				return false, nil
			}
			return false, fmt.Errorf("irc: the server ended the connection: %s", strings.TrimPrefix(reason, ":"))
		}
	}
}
