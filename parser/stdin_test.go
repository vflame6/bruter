package parser

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/vflame6/bruter/scanner/modules"
)

func TestParseStdin(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []Target
	}{
		{
			name: "JSON lines that name the service, as fingerprintx writes them",
			input: `{"host":"192.168.1.1","port":22,"service":"ssh","transport":"tcp"}
{"host":"192.168.1.2","port":3306,"service":"mysql","transport":"tcp"}
{"host":"10.0.0.1","port":445,"service":"smb","transport":"tcp"}`,
			want: []Target{{"192.168.1.1", 22, "ssh"}, {"192.168.1.2", 3306, "mysql"}, {"10.0.0.1", 445, "smb"}},
		},
		{
			name: "JSON lines without a service, as naabu writes them: by port",
			input: `{"host":"10.0.0.5","port":22}
{"host":"10.0.0.5","port":3389}`,
			want: []Target{{"10.0.0.5", 22, "ssh"}, {"10.0.0.5", 3389, "rdp"}},
		},
		{
			name: "host:port lines: by port",
			input: `192.168.1.1:22
10.0.0.1:3306
10.0.0.2:5432`,
			want: []Target{{"192.168.1.1", 22, "ssh"}, {"10.0.0.1", 3306, "mysql"}, {"10.0.0.2", 5432, "postgres"}},
		},
		{
			name: "both kinds in one stream, and ip for host",
			input: `{"host":"10.0.0.1","port":22,"service":"ssh"}
192.168.1.1:3306
{"ip":"10.0.0.2","port":445}
`,
			want: []Target{{"10.0.0.1", 22, "ssh"}, {"192.168.1.1", 3306, "mysql"}, {"10.0.0.2", 445, "smb"}},
		},
		{name: "IPv6 in brackets", input: `[::1]:22`, want: []Target{{"[::1]", 22, "ssh"}}},
		{name: "a port no module is known for", input: `192.168.1.1:12345`},
		{name: "nothing", input: ``},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseStdin(strings.NewReader(tc.input))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tc.want) || (len(got) > 0 && !reflect.DeepEqual(got, tc.want)) {
				t.Errorf("ParseStdin = %+v, want %+v", got, tc.want)
			}
		})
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

	// By port, and the way tools that report in JSON name the service.
	for _, input := range []string{"192.0.2.7:3690\n", `{"ip":"192.0.2.7","port":3690,"service":"svn"}` + "\n"} {
		targets, err := ParseStdin(strings.NewReader(input))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(targets) != 0 {
			t.Errorf("%q was routed to %+v", strings.TrimSpace(input), targets)
		}
	}
}
