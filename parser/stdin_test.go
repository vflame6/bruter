package parser

import (
	"fmt"
	"strings"
	"testing"

	"github.com/vflame6/bruter/scanner/modules"
)

func TestParseStdin_FingerprintxJSON(t *testing.T) {
	input := `{"host":"192.168.1.1","port":22,"service":"ssh","transport":"tcp"}
{"host":"192.168.1.2","port":3306,"service":"mysql","transport":"tcp"}
{"host":"10.0.0.1","port":445,"service":"smb","transport":"tcp"}`

	targets, err := ParseStdin(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(targets) != 3 {
		t.Fatalf("expected 3 targets, got %d", len(targets))
	}

	expected := []struct {
		host    string
		port    int
		service string
	}{
		{"192.168.1.1", 22, "ssh"},
		{"192.168.1.2", 3306, "mysql"},
		{"10.0.0.1", 445, "smb"},
	}

	for i, e := range expected {
		if targets[i].Host != e.host || targets[i].Port != e.port || targets[i].Service != e.service {
			t.Errorf("target[%d] = %+v, want host=%s port=%d service=%s", i, targets[i], e.host, e.port, e.service)
		}
	}
}

func TestParseStdin_NaabuJSON(t *testing.T) {
	// naabu has no service field — should use port mapping
	input := `{"host":"10.0.0.5","port":22}
{"host":"10.0.0.5","port":3389}`

	targets, err := ParseStdin(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(targets))
	}
	if targets[0].Service != "ssh" {
		t.Errorf("expected ssh for port 22, got %s", targets[0].Service)
	}
	if targets[1].Service != "rdp" {
		t.Errorf("expected rdp for port 3389, got %s", targets[1].Service)
	}
}

func TestParseStdin_PlainText(t *testing.T) {
	input := `192.168.1.1:22
10.0.0.1:3306
10.0.0.2:5432`

	targets, err := ParseStdin(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(targets) != 3 {
		t.Fatalf("expected 3 targets, got %d", len(targets))
	}
	if targets[0].Service != "ssh" {
		t.Errorf("expected ssh, got %s", targets[0].Service)
	}
	if targets[1].Service != "mysql" {
		t.Errorf("expected mysql, got %s", targets[1].Service)
	}
	if targets[2].Service != "postgres" {
		t.Errorf("expected postgres, got %s", targets[2].Service)
	}
}

func TestParseStdin_MixedFormats(t *testing.T) {
	input := `{"host":"10.0.0.1","port":22,"service":"ssh"}
192.168.1.1:3306
{"ip":"10.0.0.2","port":445}

`

	targets, err := ParseStdin(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(targets) != 3 {
		t.Fatalf("expected 3 targets, got %d", len(targets))
	}
}

func TestParseStdin_EmptyInput(t *testing.T) {
	targets, err := ParseStdin(strings.NewReader(""))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(targets) != 0 {
		t.Fatalf("expected 0 targets, got %d", len(targets))
	}
}

func TestParseStdin_UnknownPort(t *testing.T) {
	// Port 12345 has no mapping — should be skipped
	input := `192.168.1.1:12345`
	targets, err := ParseStdin(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(targets) != 0 {
		t.Fatalf("expected 0 targets (unknown port), got %d", len(targets))
	}
}

func TestParseStdin_DirectModuleNames(t *testing.T) {
	// Modules passed directly as service name (e.g. from tools that output bruter module names)
	input := `{"host":"10.0.0.1","port":80,"service":"http-basic"}
{"host":"10.0.0.2","port":8200,"service":"vault"}
{"host":"10.0.0.3","port":50050,"service":"cobaltstrike"}
{"host":"10.0.0.4","port":23,"service":"cisco-enable"}`

	targets, err := ParseStdin(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(targets) != 4 {
		t.Fatalf("expected 4 targets, got %d", len(targets))
	}

	expected := []struct {
		host    string
		service string
	}{
		{"10.0.0.1", "http-basic"},
		{"10.0.0.2", "vault"},
		{"10.0.0.3", "cobaltstrike"},
		{"10.0.0.4", "cisco-enable"},
	}
	for i, e := range expected {
		if targets[i].Host != e.host || targets[i].Service != e.service {
			t.Errorf("target[%d]: got host=%s service=%s, want host=%s service=%s",
				i, targets[i].Host, targets[i].Service, e.host, e.service)
		}
	}
}

func TestParseStdin_IPv6PlainText(t *testing.T) {
	// IPv6 with brackets
	input := `[::1]:22`
	targets, err := ParseStdin(strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(targets))
	}
	if targets[0].Host != "[::1]" || targets[0].Port != 22 {
		t.Errorf("got %+v", targets[0])
	}
}

// TestParseStdin_EveryModuleNameIsAService: a tool that already knows which
// module it wants can name it in the service field, whatever the port. That
// has to hold for every module, so it is checked against the registry.
func TestParseStdin_EveryModuleNameIsAService(t *testing.T) {
	for name := range modules.Modules {
		input := fmt.Sprintf(`{"host":"192.0.2.7","port":61234,"service":%q}`, name)

		targets, err := ParseStdin(strings.NewReader(input))
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		if len(targets) != 1 || targets[0].Service != name {
			t.Errorf("service %q on an unassigned port parsed as %+v, want one target for module %q", name, targets, name)
		}
	}
}

// TestSvnserveIsNotRoutedToTheWebDAVModule: the svn module speaks Subversion
// over HTTP. svnserve, which nmap reports as "svn" or "svnserve" on port 3690,
// is a different protocol, and sending it HTTP requests can only fail.
func TestSvnserveIsNotRoutedToTheWebDAVModule(t *testing.T) {
	for _, name := range []string{"svn", "svnserve"} {
		if module, ok := MapService(name); ok {
			t.Errorf("nmap service %q is mapped to module %q", name, module)
		}
	}

	targets, err := ParseStdin(strings.NewReader("192.0.2.7:3690\n"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(targets) != 0 {
		t.Errorf("port 3690 was routed to %+v", targets)
	}

	// Tools that report in JSON name the service the same way.
	targets, err = ParseStdin(strings.NewReader(`{"ip":"192.0.2.7","port":3690,"service":"svn"}` + "\n"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(targets) != 0 {
		t.Errorf("the service \"svn\" on port 3690 was routed to %+v", targets)
	}
}
