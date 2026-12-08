package modules

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/smtp"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// smtpLoginAuth implements the SMTP LOGIN authentication mechanism.
// Many Exchange/legacy servers only support LOGIN, not PLAIN.
type smtpLoginAuth struct {
	username, password string
}

func (a *smtpLoginAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	return "LOGIN", nil, nil
}

func (a *smtpLoginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	prompt := strings.ToLower(strings.TrimSpace(string(fromServer)))
	switch {
	case strings.Contains(prompt, "username"):
		return []byte(a.username), nil
	case strings.Contains(prompt, "password"):
		return []byte(a.password), nil
	default:
		return nil, fmt.Errorf("unexpected LOGIN prompt: %q", fromServer)
	}
}

// SMTPHandler is an implementation of ModuleHandler for SMTP AUTH service.
// Supports plain TCP (STARTTLS opportunistic) and direct TLS (port 465).
func SMTPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	client, err := smtpConnect(ctx, dialer, timeout, target)
	if err != nil {
		return false, err
	}
	defer func() { _ = client.Quit() }()

	// Try PLAIN auth first, and fall back to LOGIN if it fails for a reason
	// other than the credential.
	plainAuth := smtp.PlainAuth("", credential.Username, credential.Password, target.IP.String())
	authErr := client.Auth(plainAuth)
	if authErr == nil {
		return true, nil
	}
	if isSMTPAuthFailure(authErr) {
		// Definitive auth rejection on PLAIN — creds are wrong, no point trying LOGIN
		return false, nil
	}

	// PLAIN failed for a non-auth reason (unsupported mechanism, etc.), so try
	// LOGIN. One such reason is net/smtp itself, which does not send a PLAIN
	// password over a connection that is neither in TLS nor to localhost.
	// LOGIN gets a fresh connection, since the SMTP state may be broken after
	// a failed AUTH.
	client2, err := smtpConnect(ctx, dialer, timeout, target)
	if err != nil {
		return false, err
	}
	defer func() { _ = client2.Quit() }()

	loginAuth := &smtpLoginAuth{username: credential.Username, password: credential.Password}
	authErr = client2.Auth(loginAuth)
	if authErr == nil {
		return true, nil
	}
	if isSMTPAuthFailure(authErr) {
		return false, nil
	}

	return false, authErr
}

// smtpConnect opens an SMTP session and takes it to the point where AUTH can
// be sent: the connection, in TLS from the first byte for an encrypted
// target, its deadline, the server's greeting and, on a plaintext connection,
// STARTTLS if the server offers it.
func smtpConnect(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target) (*smtp.Client, error) {
	host := target.IP.String()

	// Direct TLS (implicit TLS, e.g. port 465) for an encrypted target
	conn, err := dialer.DialAutoContext(ctx, "tcp", target.Addr(), target.Encryption)
	if err != nil {
		return nil, err
	}

	if err = conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		_ = conn.Close()
		return nil, err
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	// Attempt STARTTLS if not already TLS and server advertises it
	if !target.Encryption {
		if ok, _ := client.Extension("STARTTLS"); ok {
			tlsCfg := &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         host,
			}
			_ = client.StartTLS(tlsCfg) // best-effort; don't fail if unavailable
		}
	}

	return client, nil
}

// isSMTPAuthFailure reports whether a failed AUTH is taken for the server's
// verdict on the credential, as opposed to trouble of some other kind. It goes
// by the text of the error alone: anything with 535 or 534 in it, or with one
// of the words below in whatever case.
func isSMTPAuthFailure(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "535") ||
		strings.Contains(msg, "534") ||
		strings.Contains(msg, "authentication") ||
		strings.Contains(msg, "credentials") ||
		strings.Contains(msg, "invalid") ||
		strings.Contains(msg, "denied")
}
