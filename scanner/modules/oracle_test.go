package modules

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sijms/go-ora/v2/network"
)

// tnsRefusal is the packet an Oracle listener turns a connection request down
// with, carrying the given ORA- code.
func tnsRefusal(code int) []byte {
	message := fmt.Sprintf("(DESCRIPTION=(TMP=)(VSNNUM=0)(ERR=%d)(ERROR_STACK=(ERROR=(CODE=%d)(EMFI=4))))", code, code)

	packet := make([]byte, 12, 12+len(message))
	binary.BigEndian.PutUint16(packet, uint16(12+len(message)))
	packet[4] = 4 // REFUSE
	binary.BigEndian.PutUint16(packet[10:], uint16(len(message)))
	return append(packet, message...)
}

// tnsAskedFor finds the database a connection request names, and
// tnsWholeRequest the end of its connect data.
var (
	tnsAskedFor     = regexp.MustCompile(`\((SERVICE_NAME|SID)=([^)]*)\)`)
	tnsWholeRequest = regexp.MustCompile(`\(USER=[^)]*\)\)\)\)`)
)

// oracleListener stands in for an Oracle listener. It knows the databases it
// is given, each written the way a request names it, "SERVICE_NAME=FREEPDB1"
// or "SID=FREE", and turns a request for any other down as the real one does.
// No database stands behind it, so a request for one it knows is turned down
// too, with "no handler available". It returns the target and a function for
// the requests it has had so far.
func oracleListener(t *testing.T, knows ...string) (*Target, func() []string) {
	t.Helper()
	target, requests, _ := oracleListenerKeeping(t, knows...)
	return target, requests
}

// oracleListenerKeeping is oracleListener with a third result: the connect
// data of the last request, as the client sent it.
func oracleListenerKeeping(t *testing.T, knows ...string) (*Target, func() []string, func() string) {
	t.Helper()

	var (
		mu       sync.Mutex
		requests []string
		last     string
	)
	target := startServer(t, func(conn net.Conn) {
		// The connect data comes with the request or in a packet of its own,
		// and ends with the client's description of itself, which closes
		// four brackets.
		var request []byte
		buf := make([]byte, 4096)
		for !tnsWholeRequest.Match(request) {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			request = append(request, buf[:n]...)
		}

		asked := "no database"
		if found := tnsAskedFor.FindSubmatch(request); found != nil {
			asked = string(found[1]) + "=" + string(found[2])
		}
		mu.Lock()
		requests = append(requests, asked)
		if _, connectData, found := bytes.Cut(request, []byte("(DESCRIPTION=")); found {
			last = "(DESCRIPTION=" + string(connectData)
		}
		mu.Unlock()

		code := 12514 // the listener knows of no such service
		switch {
		case slices.Contains(knows, asked):
			code = 12516 // no handler for it
		case strings.HasPrefix(asked, "SID="):
			code = 12505 // nor of such a SID
		}
		_, _ = conn.Write(tnsRefusal(code))
	})

	return target, func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(requests)
		}, func() string {
			mu.Lock()
			defer mu.Unlock()
			return last
		}
}

// TestOracleHandlerTellsTheServerNothingAboutThisMachine: the driver puts the
// name of the machine it runs on, of the operating system account and the
// path of the program into every connection request, and the server writes
// them to the listener's log and the audit trail. Whoever is tested has no
// business knowing them.
func TestOracleHandlerTellsTheServerNothingAboutThisMachine(t *testing.T) {
	target, _, connectData := oracleListenerKeeping(t, "SERVICE_NAME=XEPDB1")
	target.SetExtra(TargetDatabaseKey, "XEPDB1")

	_, _ = attempt(t, OracleHandler, target, "system", "oracle")

	sent := connectData()
	if want := "(CID=(PROGRAM=client)(HOST=localhost)(USER=user))"; !strings.Contains(sent, want) {
		t.Errorf("connect data = %q, want it to describe the client as %q", sent, want)
	}
	if hostname, err := os.Hostname(); err == nil && hostname != "localhost" && strings.Contains(sent, hostname) {
		t.Errorf("connect data = %q, which names this machine (%s)", sent, hostname)
	}
	if account, err := user.Current(); err == nil && account.Username != "user" && strings.Contains(sent, "(USER="+account.Username+")") {
		t.Errorf("connect data = %q, which names the account this runs as (%s)", sent, account.Username)
	}
}

// TestOracleHandlerNeedsTheNameOfADatabase: an Oracle listener serves several
// databases and lets nobody log on without naming one. With no name there is
// nothing to send, and the handler has to say what is missing.
func TestOracleHandlerNeedsTheNameOfADatabase(t *testing.T) {
	warned.Clear()
	log := captureLog(t)

	var connections atomic.Int32
	target := startServer(t, func(net.Conn) { connections.Add(1) })

	for range 2 {
		ok, err := attempt(t, OracleHandler, target, "system", "oracle")
		if ok || err == nil || !strings.Contains(err.Error(), "--database") {
			t.Fatalf("handler returned (%v, %v), want an error that asks for --database", ok, err)
		}
	}
	if n := connections.Load(); n != 0 {
		t.Errorf("the target was contacted %d time(s), want none", n)
	}
	if got := strings.Count(log.String(), "--database"); got != 1 {
		t.Errorf("the console asks for --database %d time(s), want once: %q", got, log)
	}
}

// TestOracleHandlerAsksTheListenerForTheNamedDatabase: the name given with
// --database goes to the listener as a service name.
func TestOracleHandlerAsksTheListenerForTheNamedDatabase(t *testing.T) {
	target, requests := oracleListener(t, "SERVICE_NAME=XEPDB1")
	target.SetExtra(TargetDatabaseKey, "XEPDB1")

	if got := outcomeOf(attempt(t, OracleHandler, target, "system", "oracle")); got != errored {
		t.Errorf("handler returned %v from a listener with no database behind it, want %v", got, errored)
	}
	if got, want := requests(), []string{"SERVICE_NAME=XEPDB1"}; !slices.Equal(got, want) {
		t.Errorf("the listener was asked for %q, want %q", got, want)
	}
}

// TestOracleHandlerTakesTheNameForASIDWhenNoServiceHasIt: what an operator
// has for a database is often its SID, found by guessing, and with a domain
// set on the server no service goes by that name. The listener says so before
// any logon, so asking again by SID costs no attempt; which of the two it was
// is remembered for the target.
func TestOracleHandlerTakesTheNameForASIDWhenNoServiceHasIt(t *testing.T) {
	target, requests := oracleListener(t, "SID=ORCL")
	target.SetExtra(TargetDatabaseKey, "ORCL")

	for range 2 {
		if got := outcomeOf(attempt(t, OracleHandler, target, "system", "oracle")); got != errored {
			t.Fatalf("handler returned %v from a listener with no database behind it, want %v", got, errored)
		}
	}
	if got, want := requests(), []string{"SERVICE_NAME=ORCL", "SID=ORCL", "SID=ORCL"}; !slices.Equal(got, want) {
		t.Errorf("the listener was asked for %q, want %q", got, want)
	}
}

// TestOracleHandlerSaysWhenTheListenerKnowsNoSuchDatabase: a wrong name fails
// every attempt alike, and the handler's error reaches the console in debug
// mode only. The operator has to be told, once.
func TestOracleHandlerSaysWhenTheListenerKnowsNoSuchDatabase(t *testing.T) {
	warned.Clear()
	log := captureLog(t)

	target, requests := oracleListener(t)
	target.SetExtra(TargetDatabaseKey, "NOSUCH")

	for range 2 {
		ok, err := attempt(t, OracleHandler, target, "system", "oracle")
		if ok || err == nil || !strings.Contains(err.Error(), `"NOSUCH"`) || !strings.Contains(err.Error(), "--database") {
			t.Fatalf("handler returned (%v, %v), want an error that names the database and --database", ok, err)
		}
	}
	if got, want := requests(), []string{"SERVICE_NAME=NOSUCH", "SID=NOSUCH", "SERVICE_NAME=NOSUCH", "SID=NOSUCH"}; !slices.Equal(got, want) {
		t.Errorf("the listener was asked for %q, want %q", got, want)
	}
	if got := strings.Count(log.String(), `"NOSUCH"`); got != 1 {
		t.Errorf("the console names the database %d time(s), want once: %q", got, log)
	}
}

// TestOracleHandlerSendsNoLogonWithoutAUsernameOrPassword: Oracle has no empty
// passwords, and the driver takes an empty one, or an empty username, for a
// request to log on as the operating system user running this program. That
// is neither what was asked for nor anything to show a server.
func TestOracleHandlerSendsNoLogonWithoutAUsernameOrPassword(t *testing.T) {
	target, requests := oracleListener(t, "SERVICE_NAME=XEPDB1")
	target.SetExtra(TargetDatabaseKey, "XEPDB1")

	for _, credential := range []Credential{{Username: "system"}, {Password: "oracle"}, {}} {
		if got := outcomeOf(attempt(t, OracleHandler, target, credential.Username, credential.Password)); got != refused {
			t.Errorf("handler returned %v for %+v, want %v", got, credential, refused)
		}
	}
	if got := requests(); len(got) != 0 {
		t.Errorf("the listener was asked for %q, want nothing", got)
	}
}

// TestOracleAnswersToALogon: the server answers a logon with an ORA- code, and
// the code is what the module reads. The wording changes with the server's
// version and language. Checked against Oracle Database 23ai Free, except for
// ORA-28009, which that version no longer gives.
func TestOracleAnswersToALogon(t *testing.T) {
	answer := func(code int, text string) error { return &network.OracleError{ErrCode: code, ErrMsg: text} }

	cases := []struct {
		name string
		err  error
		want outcome
		says string // on the console; "" for nothing
	}{
		{"ORA-01017, logon denied", answer(1017, "ORA-01017: invalid credential or not authorized; logon denied"), refused, ""},
		{"ORA-01017 as servers before 23ai word it", answer(1017, "ORA-01017: invalid username/password; logon denied"), refused, ""},
		{"ORA-01017 from a server that speaks German", answer(1017, "ORA-01017: Benutzername/Kennwort ungültig; Anmeldung abgelehnt"), refused, ""},

		// Given for the right password only: a wrong one gets ORA-01017.
		{"ORA-28001, the password has expired", answer(28001, "ORA-28001: The account has expired. The password must be changed."), accepted, "scott's password is correct but has expired"},
		{"ORA-01045, the account may not open a session", answer(1045, "ORA-01045: Login denied. User SCOTT does not have CREATE SESSION privilege."), accepted, "scott's password is correct, but the account lacks the CREATE SESSION privilege"},
		{"ORA-28009, SYS has to connect as SYSDBA", answer(28009, "ORA-28009: connection as SYS should be as SYSDBA or SYSOPER"), accepted, "scott's password is correct, but the account has to connect as SYSDBA"},

		// Given whatever the password: it has not been tested.
		{"ORA-28000, the account is locked", answer(28000, "ORA-28000: The account is locked; login denied."), notTested, "account scott is locked"},

		{"ORA-12514, no such service", network.NewOracleError(12514), errored, `knows no database named "FREEPDB1"`},
		{"ORA-12505, no such SID", network.NewOracleError(12505), errored, `knows no database named "FREEPDB1"`},
		{"ORA-12516, no handler for the service", network.NewOracleError(12516), errored, ""},
		{"ORA-01033, the database is starting up or shutting down", answer(1033, "ORA-01033: ORACLE initialization or shutdown in progress"), errored, ""},
		{"ORA-28040, no matching authentication protocol", answer(28040, "ORA-28040: No matching authentication protocol"), errored, ""},
		{"ORA-01005, no password given", answer(1005, "ORA-01005: Login denied due to invalid password."), errored, ""},
		{"a connection that broke", io.EOF, errored, ""},
		{"a ping that ran out of time", context.DeadlineExceeded, errored, ""},
		{"a port nothing listens on", dialRefused(1521), errored, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			warned.Clear()
			log := captureLog(t)
			target := &Target{IP: net.IPv4(10, 0, 0, 5), Port: 1521}

			if got := outcomeOf(oracleVerdict(tc.err, target, "FREEPDB1", "scott")); got != tc.want {
				t.Errorf("%q read as %v, want %v", tc.err, got, tc.want)
			}
			switch said := log.String(); {
			case tc.says == "" && said != "":
				t.Errorf("the console says %q, want nothing", said)
			case !strings.Contains(said, tc.says):
				t.Errorf("the console says %q, want it to hold %q", said, tc.says)
			}
		})
	}
}
