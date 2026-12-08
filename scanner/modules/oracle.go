package modules

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	go_ora "github.com/sijms/go-ora/v2"
	"github.com/sijms/go-ora/v2/configurations"
	"github.com/sijms/go-ora/v2/network"
	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// TargetDatabaseKey is the Target.Extra key the scanner uses to pass
// --database through to the modules that log on to a named database.
const TargetDatabaseKey = "database"

// What the module tells a server about the client it is, in place of what
// the driver would find out about this machine.
const (
	oracleClientHost    = "localhost"
	oracleClientUser    = "user"
	oracleClientProgram = "client"
)

// Answers of an Oracle server or its listener that the module reads.
const (
	oraLogonDenied     = 1017  // wrong username or password
	oraNoCreateSession = 1045  // right password, no CREATE SESSION privilege
	oraAccountLocked   = 28000 // whatever the password
	oraPasswordExpired = 28001 // right password, to be changed at logon
	oraSysNeedsSysdba  = 28009 // right password for SYS, not connecting as SYSDBA
	oraUnknownSID      = 12505 // the listener knows no instance of that name
	oraUnknownService  = 12514 // the listener knows no service of that name
)

// OracleHandler is an implementation of ModuleHandler for Oracle Database.
// Uses go-ora to authenticate via Oracle Net protocol (port 1521).
// No external Oracle client libraries required.
//
// An Oracle listener serves several databases and lets nobody log on without
// naming one, so the module needs --database: a service name, or the SID of
// an instance.
func OracleHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	database, _ := target.GetExtra(TargetDatabaseKey)
	if database == "" {
		err := errors.New("oracle: a listener has to be told which database to log on to; name it with --database (a service name or SID, such as XEPDB1 or ORCL)")
		warnOnce("oracle-database", "%v", err)
		return false, err
	}

	// Oracle has no empty passwords, and the driver takes an empty one, or an
	// empty username, for a request to log on as the operating system user
	// running this program.
	if credential.Username == "" || credential.Password == "" {
		return false, nil
	}

	// The name is taken for a service name first. What an operator has is
	// often a SID, found by guessing, and no service need go by that name;
	// the listener says so before any logon, and the name is tried as a SID
	// then. Which of the two it was is remembered for the target.
	const formKey, sid = "oracle_database_is", "sid"
	form, _ := target.GetExtra(formKey)

	err := oracleLogon(ctx, dialer, timeout, target, credential, database, form == sid)
	if form != sid && oracleCode(err) == oraUnknownService {
		err = oracleLogon(ctx, dialer, timeout, target, credential, database, true)
		if oracleCode(err) != oraUnknownSID {
			target.SetExtra(formKey, sid)
		}
	}
	if err == nil {
		return true, nil
	}
	return oracleVerdict(err, target, database, credential.Username)
}

// oracleLogon makes one logon to the database, named to the listener by
// service name or by SID. It returns nil for a logon that went through, and
// otherwise the error it ended in: the server's answer where there was one.
func oracleLogon(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential, database string, bySID bool) error {
	connection := url.URL{
		Scheme: "oracle",
		User:   url.UserPassword(credential.Username, credential.Password),
		Host:   target.Addr(),
		Path:   "/" + database,
	}
	if bySID {
		connection.Path = "/"
		connection.RawQuery = url.Values{"SID": {database}}.Encode()
	}

	config, err := configurations.ParseConfig(connection.String())
	if err != nil {
		return err
	}
	config.Dialer = dialer // proxy/interface support via ProxyAwareDialer

	// The driver fills these in from the machine it runs on, and the server
	// writes them to the listener's log and to its audit trail: the name of
	// this host, of the account the program runs as, and the path of the
	// program. None of that is the tested party's to know.
	config.HostName = oracleClientHost
	config.OSUserName = oracleClientUser
	config.DomainName = ""
	config.ProgramPath = oracleClientProgram
	config.ProgramName = oracleClientProgram

	// A connection of the driver's own rather than one through database/sql,
	// which only takes the connection string and would build the settings
	// above again from it.
	conn, err := go_ora.NewConnection("", config)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	logonCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	return conn.OpenWithContext(logonCtx)
}

// oracleCode returns the ORA- code of a server's or listener's answer, and 0
// for an error that is not one.
func oracleCode(err error) int {
	var answer *network.OracleError
	if errors.As(err, &answer) {
		return answer.ErrCode
	}
	return 0
}

// oracleVerdict turns the error a logon ended in into a handler result. The
// server answers with a code, and the code is what is read: the text changes
// with the server's version and language.
//
// Oracle checks the password before it checks whether the account may log on,
// so some refusals are only ever given for the right password. Those are
// reported as the valid credentials they are, with a line saying why the
// logon still failed.
func oracleVerdict(err error, target *Target, database, account string) (bool, error) {
	where := "oracle " + target.Addr()

	switch oracleCode(err) {
	case oraLogonDenied:
		return false, nil

	case oraPasswordExpired:
		logger.Successf("%s: %s's password is correct but has expired and must be changed", where, account)
		return true, nil
	case oraNoCreateSession:
		logger.Successf("%s: %s's password is correct, but the account lacks the CREATE SESSION privilege", where, account)
		return true, nil
	case oraSysNeedsSysdba:
		logger.Successf("%s: %s's password is correct, but the account has to connect as SYSDBA", where, account)
		return true, nil

	case oraAccountLocked:
		// The server gives this answer whatever the password, so there is
		// nothing to learn from the attempts that get it. Said once per
		// account: a default profile locks one after ten failed logons, and
		// the lock may be this run's doing.
		warnOnce("oracle-locked/"+target.Addr()+"/"+account, "%s: account %s is locked; the server answers so whatever the password, and its passwords are not tested while that lasts", where, account)
		return false, fmt.Errorf("oracle: account %s is locked (%w)", account, ErrAccountLocked)

	case oraUnknownService, oraUnknownSID:
		err := fmt.Errorf("oracle: the listener at %s knows no database named %q; pass a service name or SID it serves with --database", target.Addr(), database)
		warnOnce("oracle-unknown/"+target.Addr(), "%v", err)
		return false, err
	}

	// Anything else is not a statement about the credential: no handler free
	// for the connection, a database that is starting up, a fault on the way.
	return false, err
}
