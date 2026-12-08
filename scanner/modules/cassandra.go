package modules

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/gocql/gocql"
	"github.com/vflame6/bruter/utils"
)

// CassandraHandler is an implementation of ModuleHandler for Apache Cassandra CQL.
// Uses gocql to authenticate via the CQL native protocol (port 9042).
func CassandraHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	err := cassandraStartup(dialer, timeout, target, gocql.PasswordAuthenticator{
		Username: credential.Username,
		Password: credential.Password,
	})
	switch {
	case err == nil:
		return true, nil
	case cassandraSays(err, cqlBadCredentials...):
		return false, nil
	default:
		// Not the server's verdict on the password: nothing answered, or
		// the server wants a kind of logon the driver does not speak.
		return false, err
	}
}

// CassandraNoAuthHandler checks if Cassandra is accessible without authentication.
func CassandraNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	err := cassandraStartup(dialer, timeout, target, nil)
	switch {
	case err == nil:
		return true, nil
	case cassandraSays(err, cqlWantsLogon):
		return false, nil
	default:
		return false, err
	}
}

// The driver hands a server's answer on as text inside its own error, so the
// text is what there is to read. cqlBadCredentials is error 0x0100 in the
// words of Cassandra ("Provided username admin and/or password are
// incorrect"), ScyllaDB ("Username and/or password are incorrect") and
// DataStax Enterprise; cqlWantsLogon is the driver's own complaint about a
// server that asks a client without credentials to authenticate.
var cqlBadCredentials = []string{"password are incorrect", "failed to login"}

const cqlWantsLogon = "authentication required"

// cassandraSays reports whether the error carries one of the given texts.
func cassandraSays(err error, texts ...string) bool {
	return utils.ContainsAny(strings.ToLower(err.Error()), texts...)
}

// cassandraStartup opens a CQL session with the target and closes it again.
// Opening one takes gocql through the protocol's STARTUP exchange on every
// connection it makes, where the server either lets the client in or asks it
// to authenticate. A nil authenticator stands for a client with no credentials
// to answer that with. The error is gocql's, as returned.
func cassandraStartup(dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, authenticator gocql.Authenticator) error {
	cluster := gocql.NewCluster(target.IP.String())
	cluster.Port = target.Port
	cluster.Timeout = timeout
	cluster.ConnectTimeout = timeout
	cluster.Dialer = deadlineDialer{dialer, timeout} // proxy/interface support via ProxyAwareDialer
	cluster.Authenticator = authenticator
	cluster.Consistency = gocql.One
	cluster.DisableInitialHostLookup = true
	cluster.NumConns = 1
	cluster.RetryPolicy = &gocql.SimpleRetryPolicy{NumRetries: 0}
	cluster.ReconnectInterval = 0

	if target.Encryption {
		cluster.SslOpts = &gocql.SslOptions{
			EnableHostVerification: false,
		}
	}

	session, err := cluster.CreateSession()
	if err != nil {
		return err
	}
	session.Close()

	return nil
}

// deadlineDialer connects through the scanner's dialer and gives every
// connection a deadline to start with. gocql runs its TLS handshake on the
// connection with no limit of its own, so a server that accepts and then
// says nothing would hold the attempt for as long as it liked.
type deadlineDialer struct {
	dialer  *utils.ProxyAwareDialer
	timeout time.Duration
}

func (d deadlineDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := d.dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(d.timeout))
	return conn, nil
}
