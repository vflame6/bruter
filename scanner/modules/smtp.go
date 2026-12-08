package modules

import (
	"context"
	"errors"
	"fmt"
	"net/smtp"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// smtpMechanisms are the AUTH mechanisms the module speaks, the one it would
// rather use first.
var smtpMechanisms = []string{"PLAIN", "LOGIN", "CRAM-MD5"}

// smtpPlainAuth is the PLAIN mechanism. The one in net/smtp sends a password
// inside TLS or to localhost only; this one sends it wherever the server
// offers the mechanism, which is what the server is being tested on.
type smtpPlainAuth struct {
	username, password string
}

func (a smtpPlainAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.username + "\x00" + a.password), nil
}

func (a smtpPlainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected challenge in a PLAIN exchange")
	}
	return nil, nil
}

// smtpLoginAuth implements the SMTP LOGIN authentication mechanism.
// Many Exchange/legacy servers only support LOGIN, not PLAIN. The server
// asks twice, for the user name and then for the password; what its prompts
// say varies with the server and its language, so their order is what counts.
type smtpLoginAuth struct {
	username, password string
	asked              int
}

func (a *smtpLoginAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	return "LOGIN", nil, nil
}

func (a *smtpLoginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.asked++
	switch a.asked {
	case 1:
		return []byte(a.username), nil
	case 2:
		return []byte(a.password), nil
	default:
		return nil, errors.New("a third prompt in a LOGIN exchange")
	}
}

// SMTPHandler is an implementation of ModuleHandler for SMTP AUTH service.
// Supports plain TCP (STARTTLS opportunistic) and direct TLS (port 465).
//
// It logs on with the first mechanism it speaks among those the server
// offers. A server that turns the mechanism itself down is asked again with
// the next, on a fresh connection, since the SMTP state may be broken after a
// failed AUTH.
func SMTPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	var (
		turnedDown []string // mechanisms the server would not have
		lastErr    error
	)
	for {
		client, offered, err := smtpConnect(ctx, dialer, timeout, target)
		if err != nil {
			return false, err
		}

		mechanism := smtpPick(offered, turnedDown)
		if mechanism == "" {
			smtpLeave(client)
			return false, smtpNothingToSend(target, offered, lastErr)
		}

		err = client.Auth(smtpAuth(mechanism, credential))
		smtpLeave(client)

		verdict, err := smtpVerdict(err, target, credential.Username)
		if verdict != smtpTryAnother {
			return verdict == smtpAccepted, err
		}
		turnedDown, lastErr = append(turnedDown, mechanism), err
	}
}

// smtpPick chooses the mechanism to log on with: the first the module speaks
// that the server offers and has not turned down. A server that names no
// mechanism at all, as one does that was greeted with HELO, is tried with
// PLAIN and LOGIN.
func smtpPick(offered, turnedDown []string) string {
	for _, mechanism := range smtpMechanisms {
		switch {
		case slices.Contains(turnedDown, mechanism):
		case len(offered) == 0 && mechanism != "CRAM-MD5", slices.Contains(offered, mechanism):
			return mechanism
		}
	}
	return ""
}

// smtpAuth is the client's side of a mechanism for one credential.
func smtpAuth(mechanism string, credential *Credential) smtp.Auth {
	switch mechanism {
	case "PLAIN":
		return smtpPlainAuth{credential.Username, credential.Password}
	case "LOGIN":
		return &smtpLoginAuth{username: credential.Username, password: credential.Password}
	default:
		return smtp.CRAMMD5Auth(credential.Username, credential.Password)
	}
}

// smtpNothingToSend is the error of an attempt that found no mechanism to
// log on with.
func smtpNothingToSend(target *Target, offered []string, lastErr error) error {
	if lastErr != nil {
		// Every mechanism tried was turned down as such.
		return lastErr
	}
	err := fmt.Errorf("smtp: the server offers %s for a logon, and this module speaks %s (%w)",
		strings.Join(offered, ", "), strings.Join(smtpMechanisms, ", "), ErrNothingToTest)
	warnOnce("smtp-mechanisms/"+target.Addr(), "%v (%s)", err, target.Addr())
	return err
}

// What a reply to AUTH means for the attempt.
const (
	smtpAccepted = iota
	smtpRefused
	smtpTryAnother // the mechanism was turned down, not the credential
	smtpNoVerdict
)

// smtpVerdict reads the server's reply to AUTH by its code (RFC 4954, 6).
// Only 535 is the server's word on the credential; the text of a reply is
// free, and the words in it prove nothing.
func smtpVerdict(err error, target *Target, account string) (int, error) {
	if err == nil {
		return smtpAccepted, nil
	}
	var reply *textproto.Error
	if !errors.As(err, &reply) {
		return smtpNoVerdict, err
	}
	message := strings.ToLower(reply.Msg)

	switch reply.Code {
	case 535:
		if strings.Contains(message, "5.7.139") {
			// Microsoft 365 with password logons switched off for the
			// tenant: said to every credential alike.
			err = fmt.Errorf("smtp: the server has password logons switched off (%s) (%w)", reply.Msg, ErrNothingToTest)
			warnOnce("smtp-disabled/"+target.Addr(), "%v (%s)", err, target.Addr())
			return smtpNoVerdict, err
		}
		return smtpRefused, nil
	case 534:
		if strings.Contains(message, "application-specific password") {
			// Google, to the right password of an account that has to
			// log on with a second factor.
			logger.Successf("smtp %s: %s's password is correct, but the account needs an application-specific password to log on", target.Addr(), account)
			return smtpAccepted, nil
		}
		return smtpTryAnother, err // the mechanism is too weak for the server's policy
	case 500, 502, 503, 504, 538:
		// Not offered, not implemented, not allowed here, or not without
		// encryption.
		return smtpTryAnother, err
	}
	return smtpNoVerdict, err
}

// smtpConnect opens an SMTP session and takes it to the point where AUTH can
// be sent: the connection, in TLS from the first byte for an encrypted
// target, its deadline, the server's greeting and, on a plaintext connection,
// STARTTLS if the server offers it. It returns the mechanisms the server
// then offers for AUTH, in capitals; none if it names none.
func smtpConnect(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target) (*smtp.Client, []string, error) {
	host := target.IP.String()

	// Direct TLS (implicit TLS, e.g. port 465) for an encrypted target
	conn, err := dialer.DialAutoContext(ctx, "tcp", target.Addr(), target.Encryption)
	if err != nil {
		return nil, nil, err
	}

	if err = conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	// The greeting of the client, by which the server says what it offers. A
	// server that takes neither EHLO nor HELO is not one to log on to, and
	// its reply to them is not one to AUTH.
	if err = client.Hello("localhost"); err != nil {
		_ = client.Close()
		return nil, nil, err
	}

	// Attempt STARTTLS if not already TLS and server advertises it
	if !target.Encryption {
		if ok, _ := client.Extension("STARTTLS"); ok {
			tlsCfg := utils.GetTLSConfig()
			tlsCfg.ServerName = host
			// A server that answers the command with a refusal stays on the
			// line in plaintext. A handshake that fails leaves nothing to
			// go on with.
			var refusal *textproto.Error
			if err = client.StartTLS(tlsCfg); err != nil && !errors.As(err, &refusal) {
				_ = client.Close()
				return nil, nil, err
			}
		}
	}

	return client, smtpOffered(client), nil
}

// smtpOffered lists the AUTH mechanisms of the server's EHLO answer. Besides
// "AUTH PLAIN LOGIN" there is the older spelling "AUTH=PLAIN LOGIN", which
// some servers send for the sake of old clients.
func smtpOffered(client *smtp.Client) []string {
	var offered []string
	if ok, mechanisms := client.Extension("AUTH"); ok {
		offered = strings.Fields(strings.ToUpper(mechanisms))
	}
	for _, mechanism := range smtpMechanisms {
		if ok, others := client.Extension("AUTH=" + mechanism); ok {
			offered = append(offered, mechanism)
			offered = append(offered, strings.Fields(strings.ToUpper(others))...)
		}
	}
	return offered
}

// smtpLeave ends a session: QUIT, and the connection closed whether or not
// the server took it.
func smtpLeave(client *smtp.Client) {
	_ = client.Quit()
	_ = client.Close()
}
