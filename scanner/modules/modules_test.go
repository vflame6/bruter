package modules

import (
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
		})
	}
}
