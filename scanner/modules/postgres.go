package modules

import (
	"context"
	"database/sql"
	"fmt"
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
	// says so. "require" encrypts without verifying the certificate, which is
	// what every other module does.
	sslmode := "disable"
	if target.Encryption {
		sslmode = "require"
	}

	connStr := fmt.Sprintf(
		"host=%s port=%d user=%s password=%s dbname=postgres sslmode=%s connect_timeout=%d",
		pqQuote(target.IP.String()), target.Port, pqQuote(credential.Username), pqQuote(credential.Password),
		sslmode, max(1, int(timeout.Seconds())),
	)

	connector, err := pq.NewConnector(connStr)
	if err != nil {
		return false, err
	}
	connector.Dialer(dialer)

	db := sql.OpenDB(connector)
	defer func() { _ = db.Close() }()

	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err = db.PingContext(pingCtx); err != nil {
		if strings.Contains(err.Error(), "pq: password authentication failed for user") {
			// authentication error
			return false, nil
		}
		// not connected
		return false, err
	}

	// connected and authenticated
	return true, nil
}

// pqQuote quotes a value for a lib/pq connection string. Unquoted, a value
// ends at the first space, and an empty one swallows the setting that follows
// it, so a password has to be quoted to be tested as written.
func pqQuote(value string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(value) + "'"
}
