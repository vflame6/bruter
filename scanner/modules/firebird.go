package modules

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/nakagami/firebirdsql"
	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// firebirdExampleDatabase is the alias of the example database a full
// install of Firebird comes with, asked for when no database is named.
const firebirdExampleDatabase = "employee"

// FirebirdHandler is an implementation of ModuleHandler for Firebird SQL database.
// Uses firebirdsql pure-Go driver (port 3050). No external Firebird client required.
//
// A client attaches to a database, by path or alias: the one named with
// --database, or else the example database. It does not have to exist for a
// credential to be tested, because the server checks the logon first.
//
// The driver opens its connections itself and takes no dialer, so the module
// declines to run with --proxy or --iface: it could only go around them.
func FirebirdHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	if err := needsDirectDialing("firebird", dialer); err != nil {
		return false, err
	}

	db, err := sql.Open("firebirdsql", firebirdDSN(target, credential))
	if err != nil {
		return false, err
	}
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(timeout)

	return pingSQL(ctx, db, timeout, func(err error) (bool, error) {
		return firebirdVerdict(err, target, credential.Username, firebirdDatabase(target))
	})
}

// firebirdDatabase is the database the module attaches to on the target.
func firebirdDatabase(target *Target) string {
	if database, _ := target.GetExtra(TargetDatabaseKey); database != "" {
		return database
	}
	return firebirdExampleDatabase
}

// firebirdDSN is the driver's connection string for a logon, which it reads
// as a URL without a scheme: user:password@host:port/database. A database
// given by its path keeps the path's own slash after that one.
func firebirdDSN(target *Target, credential *Credential) string {
	dsn := url.URL{
		User: url.UserPassword(credential.Username, credential.Password),
		Host: target.Addr(),
		Path: "/" + firebirdDatabase(target),
	}
	return strings.TrimPrefix(dsn.String(), "//")
}

// firebirdVerdict turns the error a logon ended in into a handler result, by
// the codes of the server's status vector.
//
// The server checks the logon before it looks for the database. A complaint
// that the database cannot be opened is therefore made to the right password
// only, and that is reported as the valid credential it is.
func firebirdVerdict(err error, target *Target, account, database string) (bool, error) {
	var answer *firebirdsql.FbError
	if !errors.As(err, &answer) {
		return false, err
	}

	switch {
	case slices.Contains(answer.GDSCodes, firebirdsql.ISCLogin):
		return false, nil
	case slices.Contains(answer.GDSCodes, firebirdsql.ISCIoError):
		logger.Successf("firebird %s: %s's password is correct; the server has no database %q (name one with --database)", target.Addr(), account, database)
		return true, nil
	}
	return false, err
}
