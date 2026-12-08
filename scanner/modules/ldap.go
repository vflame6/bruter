package modules

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/vflame6/bruter/utils"
)

// LDAPHandler is an implementation of ModuleHandler for LDAP/LDAPS simple bind authentication.
// Supports plain LDAP (port 389) and LDAPS (port 636) with TLS.
// Routes connections through ProxyAwareDialer for SOCKS5 proxy support.
func LDAPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// A DN with an empty password is an "unauthenticated bind" (RFC 4513,
	// 5.1.2). Servers either refuse it for any DN or accept it for any DN and
	// treat the session as anonymous, so its outcome says nothing about the
	// account named, and it is not sent. No DN and no password is the
	// anonymous bind proper, which is a real question to put to a server.
	anonymous := credential.Username == "" && credential.Password == ""
	if credential.Password == "" && !anonymous {
		return false, nil
	}

	addr := target.Addr()

	netConn, err := dialer.DialAutoContext(ctx, "tcp", addr, target.Encryption)
	if err != nil {
		return false, err
	}

	conn := ldap.NewConn(netConn, target.Encryption)
	conn.Start()
	defer func() { _ = conn.Close() }()

	// Close the connection if the run is cancelled mid-attempt, and stop
	// watching for that once this attempt is over: the context outlives it.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	conn.SetTimeout(timeout)

	if anonymous {
		err = conn.UnauthenticatedBind("")
	} else {
		err = conn.Bind(credential.Username, credential.Password)
	}
	if err == nil {
		return true, nil
	}

	var refusal *ldap.Error
	if errors.As(err, &refusal) && refusal.ResultCode == ldap.LDAPResultInvalidCredentials {
		// A wrong password, on most directories. Active Directory answers
		// so whenever a logon fails and gives its reason in the message.
		diagnostic := ""
		if refusal.Err != nil {
			diagnostic = refusal.Err.Error()
		}
		valid, err := adBindVerdict(diagnostic, addr, credential.Username)
		if err != nil {
			return false, fmt.Errorf("ldap: %w", err)
		}
		return valid, nil
	}
	return false, err
}
