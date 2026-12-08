package modules

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"

	_ "github.com/nakagami/firebirdsql"
	"github.com/vflame6/bruter/utils"
)

// FirebirdHandler is an implementation of ModuleHandler for Firebird SQL database.
// Uses firebirdsql pure-Go driver (port 3050). No external Firebird client required.
//
// The driver opens its connections itself and takes no dialer, so the module
// declines to run with --proxy or --iface: it could only go around them.
func FirebirdHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	if !dialer.Direct() {
		return false, errors.New("firebird: the database driver connects on its own, so the module cannot be used with --proxy or --iface")
	}

	// The driver reads this as a URL: user:password@host:port/database, with
	// "employee" the example database every server is installed with.
	dsn := url.URL{
		User: url.UserPassword(credential.Username, credential.Password),
		Host: target.Addr(),
		Path: "/employee",
	}

	db, err := sql.Open("firebirdsql", strings.TrimPrefix(dsn.String(), "//"))
	if err != nil {
		return false, err
	}
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(timeout)

	return pingSQL(ctx, db, timeout, firebirdRefused)
}

// firebirdRefused reports whether a failed ping is Firebird turning the
// credential down, which it words as a user name and password that "are not
// defined". An error that came back once the ping's time was up is not read:
// it may be about that alone.
func firebirdRefused(err error, expired bool) bool {
	if expired {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "password") || strings.Contains(msg, "user name") ||
		strings.Contains(msg, "not defined") || strings.Contains(msg, "login")
}
