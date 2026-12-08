package modules

import (
	"context"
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
	if err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "auth") || strings.Contains(msg, "credential") ||
			strings.Contains(msg, "username") || strings.Contains(msg, "password") {
			return false, nil
		}
		return false, err
	}

	return true, nil
}

// CassandraNoAuthHandler checks if Cassandra is accessible without authentication.
func CassandraNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	if err := cassandraStartup(dialer, timeout, target, nil); err != nil {
		return false, nil
	}

	return true, nil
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
	cluster.Dialer = dialer // proxy/interface support via ProxyAwareDialer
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
