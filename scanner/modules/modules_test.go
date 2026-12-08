package modules

import (
	"context"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vflame6/bruter/utils"
)

func TestModuleRegistryEntriesAreRunnable(t *testing.T) {
	for name, module := range Modules {
		t.Run(name, func(t *testing.T) {
			if strings.TrimSpace(name) != name || strings.ContainsAny(name, " \t\n") {
				t.Fatalf("service name %q must be CLI-safe", name)
			}
			if module.DefaultPort <= 0 || module.DefaultPort > 65535 {
				t.Fatalf("DefaultPort = %d, want 1..65535", module.DefaultPort)
			}
			if module.Handler == nil {
				t.Fatal("Handler is nil")
			}
			// The help line is the command's description, and it states the
			// port in prose: keep that in step with the port actually used.
			port := regexp.MustCompile(`\bport ` + strconv.Itoa(module.DefaultPort) + `\b`)
			if !port.MatchString(module.Help) {
				t.Errorf("Help = %q, want it to name the default port as %q", module.Help, "port "+strconv.Itoa(module.DefaultPort))
			}
		})
	}
}

func TestNamesListsEveryModuleSorted(t *testing.T) {
	names := Names()

	if len(names) != len(Modules) {
		t.Fatalf("Names() has %d entries, the registry has %d", len(names), len(Modules))
	}
	if !slices.IsSorted(names) {
		t.Errorf("Names() is not sorted: %v", names)
	}
	for _, name := range names {
		if _, ok := Modules[name]; !ok {
			t.Errorf("Names() lists %q, which is not registered", name)
		}
	}
}

// The svn module talks to Subversion behind a web server, so its default port
// is the web's, not svnserve's 3690.
func TestSVNModuleDefaultsToTheWebPort(t *testing.T) {
	if got := Modules["svn"].DefaultPort; got != 80 {
		t.Errorf("svn default port = %d, want 80", got)
	}
}

// TestAModuleThatPanicsEndsTheAttemptNotTheRun: handlers read what servers
// send, many of them through client libraries that take it on trust. A reply
// that makes one of those panic must come back as an error from that one
// attempt. The five bytes here are a MySQL greeting cut short, which the
// driver indexes past.
func TestAModuleThatPanicsEndsTheAttemptNotTheRun(t *testing.T) {
	target := startServer(t, func(conn net.Conn) {
		_, _ = conn.Write([]byte{0x01, 0x00, 0x00, 0x00, 0x0a})
		// The driver does not get as far as closing a connection it has
		// tripped over, so the server ends it.
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, _ = io.Copy(io.Discard, conn)
	})

	ok, err := attempt(t, Modules["mysql"].Handler, target, "root", "secret")
	if ok || err == nil {
		t.Fatalf("handler returned (%v, %v), want an error", ok, err)
	}
	if !strings.Contains(err.Error(), "mysql") {
		t.Errorf("error = %v, want it to name the module", err)
	}
}

// TestEveryRegisteredHandlerIsGuarded: the guard is put on when the registry
// is set up, on the handlers of the vulnerability checks as well.
func TestEveryRegisteredHandlerIsGuarded(t *testing.T) {
	boom := func(context.Context, *utils.ProxyAwareDialer, time.Duration, *Target, *Credential) (bool, error) {
		panic("boom")
	}
	original := Modules["ftp"]
	t.Cleanup(func() { Modules["ftp"] = original })

	Modules["ftp"] = Module{Handler: boom, VulnChecks: []VulnCheck{{Name: "check", Handler: boom}}}
	guardHandlers()

	for name, handler := range map[string]ModuleHandler{"module": Modules["ftp"].Handler, "check": Modules["ftp"].VulnChecks[0].Handler} {
		ok, err := handler(context.Background(), nil, time.Second, &Target{}, &Credential{})
		if ok || err == nil || !strings.Contains(err.Error(), "boom") {
			t.Errorf("%s handler returned (%v, %v), want the panic as an error", name, ok, err)
		}
	}
}

// silentHost is a host that takes every TCP connection and every UDP packet
// on its port and answers neither, for as long as the test runs.
func silentHost(t *testing.T) *Target {
	t.Helper()

	// The two sockets share a port number, so now and then the one that TCP
	// was given is taken for UDP.
	for range 20 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		packets, err := net.ListenPacket("udp", listener.Addr().String())
		if err != nil {
			_ = listener.Close()
			continue
		}

		accepted := make(chan net.Conn, 64)
		go func() {
			defer close(accepted)
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				accepted <- conn
			}
		}()
		t.Cleanup(func() {
			_ = listener.Close()
			_ = packets.Close()
			for conn := range accepted {
				_ = conn.Close()
			}
		})

		addr := listener.Addr().(*net.TCPAddr)
		return &Target{IP: addr.IP, Port: addr.Port, OriginalTarget: "127.0.0.1"}
	}
	t.Fatal("no port free for both TCP and UDP")
	return nil
}

// TestEveryHandlerGivesUpOnASilentServer: a host that accepts connections and
// then says nothing must cost a worker its timeout and no more, or one such
// host holds the run for good. Each module applies the timeout in code of its
// own, a deadline here and a library's setting there, so every handler in the
// registry is put to the test, over a plain connection and inside TLS.
func TestEveryHandlerGivesUpOnASilentServer(t *testing.T) {
	const (
		timeout  = 300 * time.Millisecond
		patience = 5 * time.Second // of the test: a handler still waiting then has no limit
	)

	// What a module needs before it gets as far as waiting for the server.
	key := newSSHKey(t)
	credentials := map[string]Credential{
		"sshkey": {Username: "alice", Password: key.pem},
	}
	timeouts := map[string]time.Duration{
		// The driver takes its timeout in whole seconds, and less than one
		// comes out as none.
		"mssql": time.Second,
	}
	// The handlers that take silence for an answer and report no error.
	const (
		asSNMPDoes = "an agent does not reply to a community string it does not know"
		pinned     = "pinned as-is: the check takes every failure to mean that authentication is on"
	)
	silenceIsAnAnswer := map[string]string{
		"snmp":                   asSNMPDoes,
		"snmp default-community": asSNMPDoes,
		"cassandra no-auth":      pinned,
		"neo4j no-auth":          pinned,
	}

	type attempt struct {
		name       string // of the module, with that of the check if it is one
		handler    ModuleHandler
		credential Credential
		timeout    time.Duration
		overTLS    bool
	}
	var attempts []attempt
	for _, name := range Names() {
		module := Modules[name]

		limit := timeout
		if longer, ok := timeouts[name]; ok {
			limit = longer
		}
		credential := Credential{Username: "alice", Password: "secret"}
		if special, ok := credentials[name]; ok {
			credential = special
		}

		for _, overTLS := range []bool{false, true} {
			attempts = append(attempts, attempt{name, module.Handler, credential, limit, overTLS})
			for _, check := range module.VulnChecks {
				attempts = append(attempts, attempt{name + " " + check.Name, check.Handler, check.Creds[0], limit, overTLS})
			}
		}
	}

	// All at once: each one mostly waits.
	type result struct {
		attempt
		outcome
		elapsed  time.Duration
		noAnswer bool // the handler was still waiting when the test gave up on it
	}
	results := make(chan result, len(attempts))
	for _, a := range attempts {
		target := silentHost(t)
		target.Encryption = a.overTLS
		target.SetExtra(TargetDomainKey, "corp.local")
		target.SetExtra(TargetDatabaseKey, "FREEPDB1")

		dialer, err := utils.NewProxyAwareDialer("", "", a.timeout, "bruter-test", nil)
		if err != nil {
			t.Fatalf("NewProxyAwareDialer: %v", err)
		}

		go func() {
			done := make(chan result, 1)
			go func() {
				start := time.Now()
				ok, err := a.handler(context.Background(), dialer, a.timeout, target, &a.credential)
				done <- result{attempt: a, outcome: outcomeOf(ok, err), elapsed: time.Since(start)}
			}()
			select {
			case r := <-done:
				results <- r
			case <-time.After(patience):
				results <- result{attempt: a, noAnswer: true}
			}
		}()
	}

	for range attempts {
		r := <-results
		where := fmt.Sprintf("%s (tls=%v)", r.name, r.overTLS)

		want := errored
		if _, ok := silenceIsAnAnswer[r.name]; ok {
			want = refused
		}
		switch {
		case r.noAnswer:
			t.Errorf("%s: still waiting after %s, with a timeout of %s", where, patience, r.timeout)
		case r.outcome != want:
			t.Errorf("%s: returned %v after %s, want %v", where, r.outcome, r.elapsed.Round(time.Millisecond), want)
		}
	}
}
