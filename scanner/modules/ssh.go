package modules

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
	"golang.org/x/crypto/ssh"
)

// SSHHandler is an implementation of ModuleHandler for SSH service
func SSHHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return sshAuthHandler(ctx, dialer, timeout, target, credential, ssh.Password(credential.Password))
}

// sshAuthHandler attempts a logon with a password method. A handshake that
// fails counts as the server refusing the password only where the password
// was put to it. A server that takes no passwords is an error, and the
// operator is told; so is a handshake that broke off earlier, as it does when
// the port is not SSH or the server drops a client it is holding off for
// earlier failures.
func sshAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential, auth ssh.AuthMethod) (bool, error) {
	return sshLogon(ctx, dialer, timeout, target, credential.Username, auth, "password is correct", func(err error) bool {
		refused, unavailable := sshPasswordFailure(err)
		if unavailable {
			logger.Infof("SSH server %s:%d does not support password authentication", target.IP, target.Port)
		}
		return refused
	})
}

// sshLogon connects to the target and runs the SSH handshake, which ends with
// the server's answer to the one authentication method offered. A connection
// that cannot be made is an error. A handshake that fails is put to refused,
// the calling module's test for the server having turned the credential down;
// any other failed handshake is returned as the error it is.
//
// A server set up for a logon in more than one step answers the credential
// it accepts with "partial success" and the methods it wants next (RFC 4252,
// 5.1), which this client does not have. The handshake fails then, and the
// credential was the right one: it is reported, and the console says, in the
// words of accepted ("password is correct"), what it does not do alone.
func sshLogon(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, username string, auth ssh.AuthMethod, accepted string, refused func(error) bool) (bool, error) {
	addr := target.Addr()

	supported := ssh.SupportedAlgorithms()
	insecure := ssh.InsecureAlgorithms()

	config := &ssh.ClientConfig{
		User:            username,
		Auth:            []ssh.AuthMethod{auth},
		Timeout:         timeout,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Config: ssh.Config{
			KeyExchanges: append(supported.KeyExchanges, insecure.KeyExchanges...),
			Ciphers:      append(supported.Ciphers, insecure.Ciphers...),
			MACs:         append(supported.MACs, insecure.MACs...),
		},
		HostKeyAlgorithms: append(supported.HostKeys, insecure.HostKeys...),
	}

	// The library asks before each step which method to take next, and says
	// what the server has made of the ones before. It is left to choose for
	// itself; what it says is kept.
	var passed, wanted []string
	config.AuthCallback = func(state *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
		passed, wanted = state.PartialSuccessMethods, state.AllowedMethods
		return nil, nil
	}

	// SSH is always encrypted, so we don't check for target.Encryption here
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		// failed to connect
		return false, err
	}
	// The handshake runs on a connection that is already open, where the
	// library's own timeout does not apply.
	_ = conn.SetDeadline(time.Now().Add(timeout))

	sshConn, _, _, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		_ = conn.Close()
		if len(passed) > 0 {
			logger.Successf("%s: %s's %s, but the server asks for a further step after it (%s)", addr, username, accepted, strings.Join(wanted, ", "))
			return true, nil
		}
		if refused(err) {
			return false, nil
		}
		return false, err
	}

	// authentication succeeded
	_ = sshConn.Close()
	_ = conn.Close()
	return true, nil
}

// sshPasswordFailure reads a handshake that failed, for a module that offers
// a password. refused: the server was offered the password and turned it
// down. unavailable: the server never let the client offer one, because it
// takes no passwords. Neither: the handshake failed before any of that.
func sshPasswordFailure(err error) (refused, unavailable bool) {
	msg := strings.ToLower(err.Error())

	// The client library's account of a logon that failed lists the methods
	// it got to try: "unable to authenticate, attempted methods [none
	// password], no supported methods remain".
	if _, attempted, found := strings.Cut(msg, "unable to authenticate, attempted methods ["); found {
		methods, _, _ := strings.Cut(attempted, "]")
		if slices.Contains(strings.Fields(methods), "password") {
			return true, false
		}
		return false, true
	}

	// A server that allows a connection few failed logons (sshd's
	// MaxAuthTries) answers the last of them by disconnecting. This client
	// makes one attempt per connection, so the failure it counts is this
	// password's.
	if strings.Contains(msg, "too many authentication failures") {
		return true, false
	}

	// A server that disconnects instead says so in words of its own:
	// - "No supported authentication methods available (server sent: publickey)"
	// - "Permission denied (publickey)"
	// - "Permission denied (publickey,keyboard-interactive)"
	if utils.ContainsAny(msg,
		"server sent: publickey",
		"no supported authentication methods available",
		"permission denied (publickey)",
		"permission denied (publickey,",
		"disconnected: no supported authentication") {
		return false, true
	}
	return false, false
}
