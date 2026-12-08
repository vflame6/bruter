package modules

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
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
