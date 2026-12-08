package modules

import (
	"context"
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
