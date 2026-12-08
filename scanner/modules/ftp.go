package modules

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/textproto"
	"strings"
	"time"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// Reply codes of an FTP logon (RFC 959, 4.2 and 5.4; RFC 4217 for TLS).
const (
	ftpReady        = 220 // the greeting
	ftpTLSComing    = 234 // to AUTH TLS
	ftpLoggedIn     = 230
	ftpNoNeed       = 202 // "superfluous at this site": no password is asked for
	ftpNeedPassword = 331
	ftpNeedAccount  = 332
	ftpNotLoggedIn  = 530
	ftpBadLogon     = 430 // "invalid username or password", as some servers say it
)

// FTPHandler is an implementation of ModuleHandler for FTP service.
//
// The logon is spoken here and not through a client library. A library logs
// on and then sets the session up, and a server that takes the password and
// trips over one of those further commands would come back as a failed
// logon. USER and PASS are the whole of it, and the codes of the replies to
// them are the verdict.
func FTPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// A line break would end the command and begin another. No account has
	// one in its name or password.
	if strings.ContainsAny(credential.Username+credential.Password, "\r\n") {
		return false, nil
	}

	conn, err := dialer.DialContext(ctx, "tcp", target.Addr())
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	// One deadline for the whole logon.
	_ = conn.SetDeadline(time.Now().Add(timeout))

	text := textproto.NewConn(conn)
	if _, _, err = text.ReadResponse(ftpReady); err != nil {
		return false, err
	}

	if target.Encryption {
		// FTP switches to TLS on the connection it has.
		if _, _, err = ftpAsk(text, ftpTLSComing, "AUTH TLS"); err != nil {
			return false, err
		}
		config := utils.GetTLSConfig()
		config.ServerName = target.IP.String()
		secured := tls.Client(conn, config)
		if err = secured.HandshakeContext(ctx); err != nil {
			return false, err
		}
		text = textproto.NewConn(secured)
	}
	// Whatever the verdict, the server is told that this is all.
	defer func() { _, _ = text.Cmd("QUIT") }()

	code, message, err := ftpAsk(text, 0, "USER %s", credential.Username)
	if err != nil {
		return false, err
	}
	if code != ftpNeedPassword {
		// The user name alone settled it.
		switch code {
		case ftpLoggedIn:
			return true, nil
		case ftpNotLoggedIn, ftpBadLogon:
			return false, nil
		}
		return false, fmt.Errorf("ftp: the server answered the user name with %d %s", code, message)
	}

	code, message, err = ftpAsk(text, 0, "PASS %s", credential.Password)
	if err != nil {
		return false, err
	}
	where := "ftp " + target.Addr()
	switch {
	case code == ftpLoggedIn, code == ftpNoNeed:
		return true, nil
	case code == ftpNeedAccount:
		logger.Successf("%s: %s's password is correct, and the server asks for an account as well", where, credential.Username)
		return true, nil
	case code == ftpNotLoggedIn && strings.Contains(strings.ToLower(message), "home directory"):
		// IIS, of an account whose password was right and whose directory it
		// cannot open.
		logger.Successf("%s: %s's password is correct, but the server cannot open the account's home directory", where, credential.Username)
		return true, nil
	case code == ftpNotLoggedIn, code == ftpBadLogon:
		return false, nil
	}

	// Not a verdict on the password: 421 from a server that is turning the
	// client away, a fault on its side.
	return false, fmt.Errorf("ftp: the server answered the password with %d %s", code, message)
}

// ftpAsk sends a command and reads the reply to it. With expect set, a reply
// of another code is an error; with 0 the code is the caller's to read.
func ftpAsk(text *textproto.Conn, expect int, format string, args ...any) (int, string, error) {
	if _, err := text.Cmd(format, args...); err != nil {
		return 0, "", err
	}
	return text.ReadResponse(expect)
}
