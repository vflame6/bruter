package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vflame6/bruter/mcpserver"
	"github.com/vflame6/bruter/scanner"
	"github.com/vflame6/bruter/scanner/modules"
)

func TestMissingCredentialsAsksOnlyForWhatTheModuleReads(t *testing.T) {
	cases := []struct {
		name    string
		command string
		have    credentialInputs
		want    string // a fragment of the complaint; "" means the inputs are enough
	}{
		// Ordinary modules need both halves, or something that supplies them.
		{"ssh with both", "ssh", credentialInputs{username: "root", password: "toor"}, ""},
		{"ssh with only a password", "ssh", credentialInputs{password: "toor"}, "--username and --password"},
		{"ssh with only a username", "ssh", credentialInputs{username: "root"}, "--username and --password"},
		{"ssh with a combo file", "ssh", credentialInputs{combo: "pairs.txt"}, ""},
		{"ssh with defaults", "ssh", credentialInputs{defaults: true}, ""},
		{"ssh with vulns only", "ssh", credentialInputs{vulns: true}, ""},
		{"ssh with a mutation and users", "ssh", credentialInputs{username: "users.txt", mutation: true}, ""},
		{"ssh with a mutation and no users", "ssh", credentialInputs{password: "toor", mutation: true}, "require --username"},

		// A protocol without user names must not ask for one.
		{"snmp with only a password", "snmp", credentialInputs{password: "public"}, ""},
		{"vnc with only a password", "vnc", credentialInputs{password: "passwords.txt"}, ""},
		{"vnc with nothing", "vnc", credentialInputs{}, "has no usernames and needs --password"},
		{"vnc with only a username", "vnc", credentialInputs{username: "root"}, "has no usernames and needs --password"},
		{"vnc with defaults", "vnc", credentialInputs{defaults: true}, ""},
		// Mutations turn usernames into passwords, so a username list plus a
		// mutation flag is a password source for these modules too.
		{"snmp with users as passwords", "snmp", credentialInputs{username: "words.txt", mutation: true}, ""},
		{"vnc with a mutation and no users", "vnc", credentialInputs{password: "x", mutation: true}, "require --username"},

		// A module that reads only the account must not ask for a password:
		// enumeration, and the trust checks of the r-services.
		{"kerberos-enum with only users", "kerberos-enum", credentialInputs{username: "users.txt"}, ""},
		{"kerberos-enum with nothing", "kerberos-enum", credentialInputs{}, "takes no password and needs --username"},
		{"kerberos-enum with only a password", "kerberos-enum", credentialInputs{password: "x"}, "takes no password and needs --username"},
		{"rsh with only users", "rsh", credentialInputs{username: "users.txt"}, ""},
		// --vulns is enough where the module has a check to run with it.
		{"rsh with vulns only", "rsh", credentialInputs{vulns: true}, ""},
		{"kerberos-enum with vulns only", "kerberos-enum", credentialInputs{vulns: true}, "takes no password and needs --username"},
		{"rlogin with only a password", "rlogin", credentialInputs{password: "x"}, "takes no password and needs --username"},

		// "all" runs whatever the scan file names, so it takes the general rule.
		{"all with defaults", "all", credentialInputs{defaults: true}, ""},
		{"all with nothing", "all", credentialInputs{}, "--username and --password"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := missingCredentials(tc.command, modules.Modules[tc.command], tc.have)
			switch {
			case tc.want == "" && got != "":
				t.Errorf("complained %q, want the inputs accepted", got)
			case tc.want != "" && !strings.Contains(got, tc.want):
				t.Errorf("complaint = %q, want it to contain %q", got, tc.want)
			}
		})
	}
}

// Every module flagged as having no user names really is one of the protocols
// that authenticate with a shared secret alone.
func TestPasswordOnlyModulesAreTheOnesWithoutUserNames(t *testing.T) {
	want := map[string]bool{"cobaltstrike": true, "irc": true, "radmin": true, "s7": true, "snmp": true, "vnc": true}

	for name, module := range modules.Modules {
		if module.PasswordOnly != want[name] {
			t.Errorf("%s: PasswordOnly = %v, want %v", name, module.PasswordOnly, want[name])
		}
		if module.PasswordOnly && module.DefaultUsername != "" {
			t.Errorf("%s has no user names but a default username %q", name, module.DefaultUsername)
		}
	}
}

// And the mirror image: modules that are given an account and nothing else.
func TestUsernameOnlyModulesAreTheOnesWithoutPasswords(t *testing.T) {
	want := map[string]bool{"kerberos-enum": true, "smtp-enum": true, "rlogin": true, "rsh": true}

	for name, module := range modules.Modules {
		if module.UsernameOnly != want[name] {
			t.Errorf("%s: UsernameOnly = %v, want %v", name, module.UsernameOnly, want[name])
		}
		if module.UsernameOnly && (module.DefaultUsername != "" || module.DefaultPassword != "") {
			t.Errorf("%s is never probed with default credentials, but has %q:%q", name, module.DefaultUsername, module.DefaultPassword)
		}
	}
}

func TestMCPStartupNoticeTellsTheOperatorWhatClientsMayTest(t *testing.T) {
	if got := mcpStartupNotice(nil); !strings.Contains(got, "without --mcp-scope") || !strings.Contains(got, "disabled") {
		t.Errorf("notice without a scope = %q, want it to say testing is disabled", got)
	}

	path := filepath.Join(t.TempDir(), "scope.txt")
	if err := os.WriteFile(path, []byte("192.0.2.0/24\ndc01.corp.local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	scope, err := mcpserver.LoadScope(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := mcpStartupNotice(scope); !strings.Contains(got, "192.0.2.0/24, dc01.corp.local") {
		t.Errorf("notice with a scope = %q, want it to list the scope entries", got)
	}
}

// parsed runs a command line through the flag parser, as main does, and
// returns the options the scanner would be started with.
func parsed(t *testing.T, args ...string) scanner.Options {
	t.Helper()
	if _, err := app.Parse(args); err != nil {
		t.Fatalf("parsing %q: %v", args, err)
	}
	return scannerOptions()
}

// TestCommandLineReachesTheScannerOptions gives every flag a value of its own
// and expects each one in the option it is documented to set.
func TestCommandLineReachesTheScannerOptions(t *testing.T) {
	got := parsed(t, "http-form", "-t", "10.0.0.5",
		"-u", "users.txt", "-p", "passwords.txt", "--combo", "pairs.txt",
		"--user-as-pass", "--blank", "--reversed",
		"-N", "7", "-C", "8", "-c", "9", "--no-stats",
		"-d", "11s", "--timeout", "12s", "-f", "-F", "--max-retries", "13",
		"--spray", "-O", "user", "--jitter", "3s", "--max-attempts-per-user", "4",
		"--domain", "corp.local", "--database", "XEPDB1", "--resume", "run.state",
		"--proxy", "127.0.0.1:1080", "--proxy-auth", "proxyuser:proxypass", "-I", "tun0",
		"--user-agent", "agent/1.0",
		"--form-path", "/auth", "--form-user", "login", "--form-pass", "pwd",
		"--form-fail", "Invalid", "--form-success", "Welcome", "--form-extra", "csrf=abc",
		"-s", "ssh,ftp", "-v", "-j", "-o", "hits.txt",
	)

	want := scanner.Options{
		Usernames: "users.txt", Passwords: "passwords.txt", Combo: "pairs.txt",
		UserAsPass: true, Blank: true, Reversed: true,
		ConcurrentServices: 7, Parallel: 8, Threads: 9, NoStats: true,
		Delay: 11 * time.Second, Timeout: 12 * time.Second,
		StopOnSuccess: true, GlobalStop: true, Retries: 13,
		Spray: true, Order: scanner.OrderUser, Jitter: 3 * time.Second, MaxAttemptsPerUser: 4,
		Domain: "corp.local", Database: "XEPDB1", ResumeFile: "run.state",
		Proxy: "127.0.0.1:1080", ProxyAuthentication: "proxyuser:proxypass", Iface: "tun0",
		UserAgent: "agent/1.0",
		FormPath:  "/auth", FormUser: "login", FormPass: "pwd",
		FormFail: "Invalid", FormSuccess: "Welcome", FormExtra: "csrf=abc",
		ServiceFilter: "ssh,ftp", Verbose: true, JSON: true, OutputFileName: "hits.txt",
	}

	gotFields, wantFields := reflect.ValueOf(got), reflect.ValueOf(want)
	for i := range gotFields.NumField() {
		name := gotFields.Type().Field(i).Name
		if g, w := gotFields.Field(i).Interface(), wantFields.Field(i).Interface(); !reflect.DeepEqual(g, w) {
			t.Errorf("Options.%s = %v, want %v", name, g, w)
		}
	}
}

// TestOracleNeedsADatabase: an Oracle listener lets nobody log on without the
// name of a database, so a run without one could only fail on every host.
func TestOracleNeedsADatabase(t *testing.T) {
	cases := []struct {
		command, database string
		wantComplaint     bool
	}{
		{"oracle", "", true},
		{"oracle", "XEPDB1", false},
		{"mysql", "", false},
		{"all", "", false},
	}
	for _, tc := range cases {
		complaint := missingDatabase(tc.command, tc.database)
		if got := complaint != ""; got != tc.wantComplaint {
			t.Errorf("missingDatabase(%q, %q) = %q, want a complaint: %v", tc.command, tc.database, complaint, tc.wantComplaint)
		}
		if tc.wantComplaint && !strings.Contains(complaint, "--database") {
			t.Errorf("missingDatabase(%q, %q) = %q, want it to name --database", tc.command, tc.database, complaint)
		}
	}
}

// TestDefaultsFlagAlsoRunsTheVulnerabilityStage: --defaults is documented as
// built-in wordlists plus the checks --vulns runs, while --vulns on its own
// must not pull the wordlists in.
func TestDefaultsFlagAlsoRunsTheVulnerabilityStage(t *testing.T) {
	cases := []struct {
		flag                    string
		wantDefaults, wantVulns bool
	}{
		{"--defaults", true, true},
		{"--vulns", false, true},
	}
	for _, tc := range cases {
		got := parsed(t, "ssh", "-t", "10.0.0.5", tc.flag)
		if got.Defaults != tc.wantDefaults || got.Vulns != tc.wantVulns {
			t.Errorf("%s: Defaults = %v, Vulns = %v, want %v and %v", tc.flag, got.Defaults, got.Vulns, tc.wantDefaults, tc.wantVulns)
		}
	}
}

// TestListServicesNeedsNoCommand: -L is one of the few flags that mean
// something on their own, and has to be recognised before the parser insists
// on a command.
func TestListServicesNeedsNoCommand(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"-L"}, "list-services"},
		{[]string{"--list-services"}, "list-services"},
		{[]string{"-q", "-L"}, "list-services"},
		{[]string{"--help"}, "help"},
		// Nothing to act on: this command line gets the usage text.
		{[]string{"-t", "10.0.0.5"}, ""},
		{nil, ""},
	}
	for _, tc := range cases {
		ctx, err := app.ParseContext(tc.args)
		if err != nil {
			t.Fatalf("parsing %q: %v", tc.args, err)
		}
		if ctx.SelectedCommand != nil {
			t.Fatalf("%q selected the command %q", tc.args, ctx.SelectedCommand.FullCommand())
		}
		if got := commandlessFlag(ctx); got != tc.want {
			t.Errorf("%q: flag acting without a command = %q, want %q", tc.args, got, tc.want)
		}
	}
}

func TestListServicesNamesEveryModuleAndItsPort(t *testing.T) {
	var out bytes.Buffer
	printServices(&out)
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")

	for name, module := range modules.Modules {
		if want := fmt.Sprintf("%-20s %d", name, module.DefaultPort); !slices.Contains(lines, want) {
			t.Errorf("no line %q in the service list", want)
		}
	}
	if want := fmt.Sprintf("%d services available", len(modules.Modules)); lines[len(lines)-1] != want {
		t.Errorf("last line = %q, want %q", lines[len(lines)-1], want)
	}

	// Sorted, so a service can be found by eye.
	names := make([]string, 0, len(modules.Modules))
	for _, line := range lines[2 : len(lines)-2] {
		names = append(names, strings.Fields(line)[0])
	}
	if !slices.IsSorted(names) || len(names) != len(modules.Modules) {
		t.Errorf("the list holds %d services in the order %v, want all %d sorted", len(names), names, len(modules.Modules))
	}
}
