package modules

import (
	"context"
	"errors"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	neo4jconfig "github.com/neo4j/neo4j-go-driver/v5/neo4j/config"
	"github.com/vflame6/bruter/utils"
)

// Status codes a Neo4j server answers a logon with.
const (
	neo4jUnauthorized = "Neo.ClientError.Security.Unauthorized"
	neo4jRateLimited  = "Neo.ClientError.Security.AuthenticationRateLimit"
)

// After three wrong passwords in a row a Neo4j server answers every logon for
// the account alike, the right password included, until neo4jLockTime is
// over: five seconds unless dbms.security.auth_lock_time says otherwise, and
// a little more here. An attempt that gets that answer waits and asks again,
// neo4jLockTries times in all.
const (
	neo4jLockTime  = 5500 * time.Millisecond
	neo4jLockTries = 4
)

// Neo4jHandler is an implementation of ModuleHandler for Neo4j Bolt protocol.
// Uses the official neo4j-go-driver to authenticate (port 7687).
//
// The driver opens its connections itself and takes no dialer, so the module
// declines to run with --proxy or --iface: it could only go around them.
func Neo4jHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	auth := neo4j.BasicAuth(credential.Username, credential.Password, "")

	for try := 1; ; try++ {
		valid, err := neo4jVerify(ctx, dialer, timeout, target, auth)
		if neo4jCode(err) != neo4jRateLimited || try == neo4jLockTries {
			return valid, err
		}

		// Not a verdict on this password: the account is locked for the
		// wrong ones before it. Read as a refusal it would be one for the
		// right password too.
		warnOnce("neo4j-lock/"+target.Addr(), "neo4j %s: the server locks an account for some seconds after three wrong passwords in a row; attempts wait for it to pass, which makes this slow", target.Addr())
		select {
		case <-time.After(neo4jLockTime):
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
}

// Neo4jNoAuthHandler checks if Neo4j has authentication disabled.
func Neo4jNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return neo4jVerify(ctx, dialer, timeout, target, neo4j.NoAuth())
}

// neo4jCode returns the status code of a server's answer, and "" for an
// error that is not one.
func neo4jCode(err error) string {
	var answer *neo4j.Neo4jError
	if errors.As(err, &answer) {
		return answer.Code
	}
	return ""
}

// neo4jVerify connects to the target with the given token and has the server
// verify it. A server that answers "unauthorized" has turned the token down,
// and that is no error; any other failure is returned as it is, the server's
// own included.
func neo4jVerify(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, auth neo4j.AuthToken) (bool, error) {
	if err := needsDirectDialing("neo4j", dialer); err != nil {
		return false, err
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
	case neo4jCode(err) == neo4jUnauthorized:
		return false, nil
	default:
		return false, err
	}
}
