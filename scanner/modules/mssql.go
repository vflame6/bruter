package modules

import (
	"context"
	"database/sql"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/vflame6/bruter/utils"
)

// MSSQLHandler is an implementation of ModuleHandler for Microsoft SQL Server.
func MSSQLHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// The driver counts its timeouts in whole seconds, and takes zero for none.
	seconds := strconv.Itoa(max(1, int(math.Ceil(timeout.Seconds()))))
	options := url.Values{"dial timeout": {seconds}, "connection timeout": {seconds}}
	if !target.Encryption {
		options.Set("encrypt", "disable")
	}
	connection := url.URL{
		Scheme:   "sqlserver",
		User:     url.UserPassword(credential.Username, credential.Password),
		Host:     target.Addr(),
		RawQuery: options.Encode(),
	}

	connector, err := mssql.NewConnector(connection.String())
	if err != nil {
		return false, err
	}
	connector.Dialer = dialer

	return pingSQL(ctx, sql.OpenDB(connector), timeout, mssqlRefused)
}

// mssqlRefused reports whether a failed ping is SQL Server turning the
// credential down, which it does with error 18456, "Login failed for user".
// It reads the error whether or not the ping's time was up when it came back.
func mssqlRefused(err error, _ bool) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "login failed") || strings.Contains(msg, "18456")
}
