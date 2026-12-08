package modules

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/vflame6/bruter/utils"
)

// MySQLHandler is an implementation of ModuleHandler for MySQL service.
func MySQLHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// A configuration, not a DSN string: the credential then needs no
	// escaping, and the driver can be handed the dialer.
	config := mysql.NewConfig()
	config.User, config.Passwd = credential.Username, credential.Password
	config.Net, config.Addr = "tcp", target.Addr()
	config.DialFunc = dialer.DialContext
	if target.Encryption {
		config.TLSConfig = "skip-verify"
	}

	connector, err := mysql.NewConnector(config)
	if err != nil {
		return false, err
	}
	db := sql.OpenDB(connector)
	db.SetConnMaxLifetime(timeout)

	return pingSQL(ctx, db, timeout, mysqlRefused)
}

// mysqlRefused reports whether a failed ping is MySQL turning the credential
// down, which it does with error 1045, "Access denied for user". It reads the
// error whether or not the ping's time was up when it came back.
func mysqlRefused(err error, _ bool) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "access denied") || strings.Contains(msg, "1045")
}
