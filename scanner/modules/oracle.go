package modules

import (
	"context"
	"database/sql"
	"net/url"
	"strings"
	"time"

	go_ora "github.com/sijms/go-ora/v2"
	"github.com/vflame6/bruter/utils"
)

// OracleHandler is an implementation of ModuleHandler for Oracle Database.
// Uses go-ora to authenticate via Oracle Net protocol (port 1521).
// No external Oracle client libraries required.
func OracleHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	connection := url.URL{
		Scheme: "oracle",
		User:   url.UserPassword(credential.Username, credential.Password),
		Host:   target.Addr(),
		Path:   "/",
	}

	connector := go_ora.NewConnector(connection.String())
	if oraConn, ok := connector.(*go_ora.OracleConnector); ok {
		oraConn.Dialer(dialer) // proxy/interface support via ProxyAwareDialer
	}

	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(timeout)

	return pingSQL(ctx, db, timeout, oracleRefused)
}

// oracleRefused reports whether a failed ping is Oracle turning the
// credential down, which it does with ORA-01017, "invalid username/password;
// logon denied". An error that came back once the ping's time was up is not
// read: it may be about that alone.
func oracleRefused(err error, expired bool) bool {
	if expired {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "ora-01017") || strings.Contains(msg, "invalid username") ||
		strings.Contains(msg, "invalid password") || strings.Contains(msg, "logon denied")
}
