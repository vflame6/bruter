package modules

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/vflame6/bruter/logger"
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

	return pingSQL(ctx, db, timeout, func(err error) (bool, error) {
		return mysqlVerdict(err, target, credential.Username)
	})
}

// Errors a MySQL server answers a logon with.
const (
	mysqlAccessDenied   = 1045 // wrong user name or password
	mysqlNoPasswordAuth = 1698 // the account does not log on with a password
	mysqlMustChangeOld  = 1820 // right password, expired
	mysqlMustChange     = 1862 // the same, at logon
	mysqlAccountLocked  = 3118 // right password, account locked
	mysqlAccountBlocked = 3955 // too many failed logons; whatever the password
)

// mysqlVerdict turns the error a logon ended in into a handler result. It
// reads the server's error number: the text changes with version and
// language, and a number looked for in it turns up in addresses as well.
//
// MySQL checks the password before it looks at the state of the account, so
// a locked or expired account says so to the right password only. Those are
// reported as the valid credentials they are.
func mysqlVerdict(err error, target *Target, account string) (bool, error) {
	var answer *mysql.MySQLError
	if !errors.As(err, &answer) {
		return false, err
	}
	where := "mysql " + target.Addr()

	switch answer.Number {
	case mysqlAccessDenied, mysqlNoPasswordAuth:
		return false, nil

	case mysqlAccountLocked:
		logger.Successf("%s: %s's password is correct, but the account is locked", where, account)
		return true, nil
	case mysqlMustChange, mysqlMustChangeOld:
		logger.Successf("%s: %s's password is correct but has expired and must be changed", where, account)
		return true, nil

	case mysqlAccountBlocked:
		// From here on the server answers every password alike. Said once:
		// the block may be this run's doing.
		warnOnce("mysql-blocked/"+target.Addr()+"/"+account, "%s: account %s is blocked for failed logons; the server answers so whatever the password, and its passwords are not tested while that lasts", where, account)
		return false, fmt.Errorf("mysql: account %s is blocked for failed logons (%w)", account, ErrAccountLocked)
	}
	return false, err
}
