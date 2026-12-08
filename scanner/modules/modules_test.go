package modules

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vflame6/bruter/utils"
)

// The tests in this package are about the registry and about what an operator
// types, which need no server to check. How a module speaks its protocol and
// reads a server's answer is tested against the real service, by the scripts
// in tests/.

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

// TestEveryRegisteredHandlerIsGuarded: handlers read what servers send, many
// of them through client libraries that take it on trust. A reply that makes
// one of those panic must come back as an error from that one attempt, with
// the module's name on it, and not end the run. The guard is put on when the
// registry is set up, on the handlers of the vulnerability checks as well.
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
		if ok || err == nil || !strings.Contains(err.Error(), "boom") || !strings.HasPrefix(err.Error(), "ftp: ") {
			t.Errorf("%s handler returned (%v, %v), want the panic as an error that names the module", name, ok, err)
		}
	}
}
