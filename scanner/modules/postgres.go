package modules

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// What PostgreSQL answers a logon with (SQLSTATE, appendix A of its manual).
const (
	pgInvalidPassword      = "28P01" // wrong password, or no such role where a password is asked
	pgInvalidAuthorization = "28000" // the role, or the client's place in pg_hba.conf
	pgNoSuchDatabase       = "3D000"
	pgNoPrivilege          = "42501" // no CONNECT privilege on the database
	pgNotAccepting         = "55000" // the database takes no connections
	pgTooManyConnections   = "53300"

	// pgDefaultDatabase is the database every server is set up with.
	pgDefaultDatabase = "postgres"
)

// pgPasswordMethods are the logons, besides the server's own, that ask the
// client for a password, as the server names them when one fails: "LDAP
// authentication failed for user ...". The names stand untranslated in the
// message of every language.
var pgPasswordMethods = []string{"LDAP", "PAM", "RADIUS", "BSD"}

// PostgresHandler is an implementation of ModuleHandler for PostgreSQL service.
// The logon is to the database --database names, and to "postgres" without.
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
		"host=%s hostaddr=%s port=%d sslmode=%s connect_timeout=%d passfile=%s",
		address, address, target.Port, sslmode, max(1, int(timeout.Seconds())), os.DevNull,
	))
	if err != nil {
		return false, err
	}
	// The credential and the database are set on the parsed configuration
	// rather than written into the string, where spaces and quotes would
	// need escaping and an empty value would swallow the setting after it.
	cfg.User = credential.Username
	cfg.Password = credential.Password
	cfg.Database = pgDefaultDatabase
	if database, _ := target.GetExtra(TargetDatabaseKey); database != "" {
		cfg.Database = database
	}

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
		return postgresVerdict(err, target, credential.Username, cfg.Database)
	}

	// connected and authenticated
	_ = conn.Close()
	return true, nil
}

// postgresVerdict reads a logon that failed. The server looks at the
// password first and at everything else after: whether the role may log in,
// whether the database is there and the role may connect to it, whether
// there is a connection left for it. A refusal for one of those is made to a
// client whose password was right, and is the password's finding.
//
// The codes are read, and the name of the routine that raised the error
// where a code stands for more than one thing. The text is only looked at
// for the two answers about a role that share both: it comes in the
// server's language, and a text that is not recognised settles nothing.
func postgresVerdict(err error, target *Target, role, database string) (bool, error) {
	var answer *pq.Error
	if !errors.As(err, &answer) {
		// not connected
		return false, err
	}
	addr := target.Addr()
	afterLogon := answer.Routine == "InitializeSessionUserId" || answer.Routine == "InitPostgres" || answer.Routine == "CheckMyDatabase"

	switch string(answer.Code) {
	case pgInvalidPassword:
		return false, nil

	case pgInvalidAuthorization:
		switch {
		case answer.Routine == "auth_failed" && utils.ContainsAny(answer.Message, pgPasswordMethods...):
			// The wrong password of a server that has somebody else check
			// it: only its own checks have a code of their own for that.
			return false, nil
		case answer.Routine != "InitializeSessionUserId":
			// The client's address, the role or the database has no line in
			// pg_hba.conf, or one that says reject.
			warnOnce("postgres-hba/"+addr, "postgres %s: the server turns this client down before it looks at a password (%s); nothing can be tested where it does", addr, answer.Message)
			return false, err
		case strings.Contains(answer.Message, "does not exist"):
			// Only a server that asks for no password gets this far with a
			// role it does not have.
			return false, nil
		case strings.Contains(answer.Message, "not permitted to log in"):
			logger.Successf("postgres %s: %s's password is correct, but the role is not permitted to log in", addr, role)
			return true, nil
		}

	case pgNoSuchDatabase:
		logger.Successf("postgres %s: %s's password is correct; the server has no database %q (name one with --database)", addr, role, database)
		return true, nil

	case pgNoPrivilege:
		logger.Successf("postgres %s: %s's password is correct, but the role may not connect to the database %q", addr, role, database)
		return true, nil

	case pgNotAccepting:
		logger.Successf("postgres %s: %s's password is correct, but the database %q takes no connections", addr, role, database)
		return true, nil

	case pgTooManyConnections:
		// "sorry, too many clients already" comes before the logon and says
		// nothing; the limits of a role and of a database, and the slots
		// kept for superusers, come after it.
		if afterLogon {
			logger.Successf("postgres %s: %s's password is correct, but the server has no connection left for the role or the database", addr, role)
			return true, nil
		}
	}
	return false, err
}
