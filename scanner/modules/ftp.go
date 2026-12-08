package modules

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/jlaffaye/ftp"
	"github.com/vflame6/bruter/utils"
)

// FTPHandler is an implementation of ModuleHandler for FTP service
func FTPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	var conn *ftp.ServerConn
	var err error

	connString := target.Addr()

	// Wrap dialer to respect ctx cancellation. The library applies its
	// timeout to connections it opens itself and to none it is handed, so
	// the deadline for the whole logon is set here.
	dialFn := func(network, addr string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		return conn, nil
	}

	if target.Encryption {
		conn, err = ftp.Dial(
			connString,
			ftp.DialWithTimeout(timeout),
			ftp.DialWithDialFunc(dialFn),
			ftp.DialWithExplicitTLS(utils.GetTLSConfig()),
		)
	} else {
		conn, err = ftp.Dial(
			connString,
			ftp.DialWithTimeout(timeout),
			ftp.DialWithDialFunc(dialFn),
		)
	}
	if err != nil {
		// not connected
		return false, err
	}
	defer func() { _ = conn.Quit() }()

	// test authentication
	err = conn.Login(credential.Username, credential.Password)
	switch {
	case err == nil:
		// connected and authenticated
		return true, nil
	case ftpWentUnanswered(err):
		// The server said nothing to the logon, so it has not refused it.
		return false, err
	default:
		// connected, but not authenticated
		return false, nil
	}
}

// ftpWentUnanswered reports whether a logon failed for want of an answer: the
// connection timed out or was closed under it. Any other failure is a reply
// of the server's.
func ftpWentUnanswered(err error) bool {
	var network net.Error
	return errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}
