package modules

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	neo4jconfig "github.com/neo4j/neo4j-go-driver/v5/neo4j/config"
	"github.com/vflame6/bruter/utils"
)

// Neo4jHandler is an implementation of ModuleHandler for Neo4j Bolt protocol.
// Uses the official neo4j-go-driver to authenticate (port 7687).
//
// The driver opens its connections itself and takes no dialer, so the module
// declines to run with --proxy or --iface: it could only go around them.
func Neo4jHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	auth := neo4j.BasicAuth(credential.Username, credential.Password, "")

	return neo4jVerify(ctx, dialer, timeout, target, auth, neo4jRefused)
}

// neo4jRefused reports whether the driver's error reads like the server
// turning a credential down.
func neo4jRefused(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unauthorized") || strings.Contains(msg, "authentication") ||
		strings.Contains(msg, "credentials") || strings.Contains(msg, "invalid")
}

// Neo4jNoAuthHandler checks if Neo4j has authentication disabled.
func Neo4jNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// Whatever keeps the logon from going through counts as the server
	// asking for authentication.
	anyFailure := func(error) bool { return true }

	return neo4jVerify(ctx, dialer, timeout, target, neo4j.NoAuth(), anyFailure)
}

// neo4jVerify connects to the target with the given token and has the server
// verify it. A failure for which refused holds is taken for the server's
// answer, that it will not have the token, and is not returned as an error. A
// driver that cannot be set up for the target is an error in any case: the
// server was not asked.
func neo4jVerify(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, auth neo4j.AuthToken, refused func(error) bool) (bool, error) {
	if !dialer.Direct() {
		return false, errors.New("neo4j: the database driver connects on its own, so the module cannot be used with --proxy or --iface")
	}

	scheme := "bolt"
	if target.Encryption {
		// "+ssc" has the driver take a certificate it cannot verify, the
		// self-signed one of most servers; with "+s" it overrides the TLS
		// settings below and turns such a server down before any logon.
		scheme = "bolt+ssc"
	}

	uri := scheme + "://" + target.Addr()

	driver, err := neo4j.NewDriverWithContext(uri, auth, func(cfg *neo4jconfig.Config) {
		cfg.SocketConnectTimeout = timeout
		cfg.ConnectionAcquisitionTimeout = timeout
		cfg.MaxConnectionPoolSize = 1
		if target.Encryption {
			cfg.TlsConfig = utils.GetTLSConfig()
		}
	})
	if err != nil {
		return false, err
	}
	defer func() { _ = driver.Close(ctx) }()

	authCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	err = driver.VerifyConnectivity(authCtx)
	switch {
	case err == nil:
		return true, nil
	case refused(err):
		return false, nil
	default:
		return false, err
	}
}
