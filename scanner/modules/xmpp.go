package modules

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
	"github.com/xmppo/go-xmpp"
)

// XMPPHandler is an implementation of ModuleHandler for XMPP SASL authentication.
// Supports plain XMPP (port 5222) and XMPP over TLS.
//
// The client library opens its connections itself and takes no dialer, so the
// module declines to run with --proxy or --iface: it could only go around
// them.
func XMPPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	if !dialer.Direct() {
		return false, errors.New("xmpp: the client library connects on its own, so the module cannot be used with --proxy or --iface")
	}

	// Use domain from OriginalTarget when available (for SASL JID construction).
	host := target.IP.String()
	if net.ParseIP(target.OriginalTarget) == nil {
		host = target.OriginalTarget
	}

	tlsCfg := utils.GetTLSConfig()
	tlsCfg.ServerName = host

	options := xmpp.Options{
		Host:                         target.Addr(),
		User:                         credential.Username + "@" + host,
		Password:                     credential.Password,
		NoTLS:                        !target.Encryption,
		InsecureAllowUnencryptedAuth: true,
		TLSConfig:                    tlsCfg,
		DialTimeout:                  timeout,
		// The password itself, where the server takes it. The library's SCRAM
		// announces channel binding in one message and denies it in the next;
		// a server that checks, as Prosody does, then refuses every logon,
		// the right password included.
		Mechanism: "PLAIN",
	}

	err := xmppLogon(ctx, timeout, options)
	if err != nil && strings.Contains(err.Error(), "no viable authentication method") {
		// PLAIN is not on offer here: whatever the library picks instead.
		options.Mechanism = ""
		err = xmppLogon(ctx, timeout, options)
	}
	if err == nil {
		return true, nil
	}

	msg := strings.ToLower(err.Error())
	// go-xmpp prefixes all SASL failures with "auth failure:" —
	// the suffix may be a human-readable <text> (e.g. "The response
	// provided by the client doesn't match...") instead of the SASL
	// element name (e.g. "not-authorized"). Match the prefix to
	// catch all authentication rejections.
	if strings.HasPrefix(msg, "auth failure") ||
		strings.Contains(msg, "not-authorized") ||
		strings.Contains(msg, "authentication failed") {
		return false, nil
	}
	return false, err
}

// xmppLogon opens a client stream with the options and logs on. The library
// bounds the connect alone and cannot be cancelled, so the wait for it is
// bounded here: when the time is up or the run is stopped, the attempt is
// given up, and the library's goroutine ends whenever the server lets go of
// the connection.
func xmppLogon(ctx context.Context, timeout time.Duration, options xmpp.Options) error {
	done := make(chan error, 1)
	go func() {
		client, err := options.NewClient()
		if err == nil {
			_ = client.Close()
		}
		done <- err
	}()

	limit := time.NewTimer(timeout)
	defer limit.Stop()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-limit.C:
		return fmt.Errorf("xmpp: no answer from the server within %s", timeout)
	}
}
