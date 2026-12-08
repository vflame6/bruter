package modules

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"time"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// MSSQLHandler is an implementation of ModuleHandler for Microsoft SQL Server.
func MSSQLHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// A login has a name. The driver takes an empty one for a request to log
	// on as the Windows account this program runs as.
	if credential.Username == "" {
		return false, nil
	}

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

	return pingSQL(ctx, sql.OpenDB(connector), timeout, func(err error) (bool, error) {
		return mssqlVerdict(err, target, credential.Username)
	})
}

// Errors SQL Server answers a logon with.
const (
	mssqlLoginFailed       = 18456 // wrong login name or password
	mssqlUntrustedDomain   = 18452 // not a login this server authenticates
	mssqlDisabled          = 18470 // right password, login disabled
	mssqlLockedOut         = 18486 // whatever the password
	mssqlPasswordExpired   = 18487 // right password, expired
	mssqlMustChange        = 18488 // right password, to be changed at logon
	mssqlNoDatabase        = 4060  // right password; the database asked for cannot be opened
	mssqlDefaultToMaster   = 4062  // right password; default database gone, master used
	mssqlNoDefaultDatabase = 4064  // right password; default database gone
)

// mssqlVerdict turns the error a logon ended in into a handler result. It
// reads the server's error number: the text changes with version and
// language, and a number looked for in it turns up in addresses as well.
//
// SQL Server checks the password before it looks at the state of the login,
// and tells a client whose password was wrong nothing but 18456. The other
// refusals are therefore given to the right password only, and are reported
// as the valid credentials they are.
func mssqlVerdict(err error, target *Target, login string) (bool, error) {
	var answer mssql.Error
	if !errors.As(err, &answer) {
		return false, err
	}
	where := "mssql " + target.Addr()

	switch answer.Number {
	case mssqlLoginFailed, mssqlUntrustedDomain:
		return false, nil

	case mssqlMustChange, mssqlPasswordExpired:
		logger.Successf("%s: %s's password is correct but must be changed before the login can be used", where, login)
		return true, nil
	case mssqlDisabled:
		logger.Successf("%s: %s's password is correct, but the login is disabled", where, login)
		return true, nil
	case mssqlNoDatabase, mssqlDefaultToMaster, mssqlNoDefaultDatabase:
		logger.Successf("%s: %s's password is correct, but the login's default database cannot be opened", where, login)
		return true, nil

	case mssqlLockedOut:
		warnOnce("mssql-locked/"+target.Addr()+"/"+login, "%s: login %s is locked out; the server answers so whatever the password, and its passwords are not tested while that lasts", where, login)
		return false, fmt.Errorf("mssql: login %s is locked out (%w)", login, ErrAccountLocked)
	}
	return false, err
}
