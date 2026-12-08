package modules

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/vflame6/bruter/utils"
)

// PostgresHandler is an implementation of ModuleHandler for PostgreSQL service
func PostgresHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// PostgreSQL starts TLS from inside its own protocol: the client asks in
	// plaintext and the handshake follows the server's answer. The connection
	// is therefore always dialled plain, and lib/pq upgrades it when sslmode
	// says so. "require" encrypts without verifying the certificate.
	sslmode := "disable"
	if target.Encryption {
		sslmode = "require"
	}

	// The fixed settings go through the connection string, so that they take
	// precedence over PG* variables in the environment bruter runs in.
	//
	// passfile matters most: lib/pq fills in an empty password from the
	// password file of whoever is running it, which would send the operator's
	// own stored password to the target in place of the one under test.
	// Pointing it at the null device leaves nothing to find.
	address := target.IP.String()
	cfg, err := pq.NewConfig(fmt.Sprintf(
		"host=%s hostaddr=%s port=%d dbname=postgres sslmode=%s connect_timeout=%d passfile=%s",
		address, address, target.Port, sslmode, max(1, int(timeout.Seconds())), os.DevNull,
	))
	if err != nil {
		return false, err
	}
	// The credential is set on the parsed configuration rather than written
	// into the string, where spaces and quotes would need escaping and an
	// empty value would swallow the setting after it.
	cfg.User = credential.Username
	cfg.Password = credential.Password

	connector, err := pq.NewConnectorConfig(cfg)
	if err != nil {
		return false, err
	}
	connector.Dialer(dialer)

	// Connecting includes the logon, and connect_timeout covers all of it.
	// Nothing is asked of the server afterwards: a query would wait on its
	// reply for as long as the server cared to keep quiet.
	connectCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := connector.Connect(connectCtx)
	if err != nil {
		if strings.Contains(err.Error(), "password authentication failed for user") {
			// authentication error
			return false, nil
		}
		// not connected
		return false, err
	}

	// connected and authenticated
	_ = conn.Close()
	return true, nil
}
