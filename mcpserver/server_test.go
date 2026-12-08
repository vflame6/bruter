package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/scanner/modules"
	"github.com/vflame6/bruter/utils"
)

// Addresses in these tests come from the ranges RFC 5737 reserves for
// documentation, which are not routed anywhere. The tools that authenticate are
// additionally only ever pointed at a module registered by fakeModule, so a
// test whose guard is broken records an attempt instead of putting a real
// logon on the wire.
const (
	scopeFile     = "192.0.2.0/24\n"
	inScope       = "192.0.2.5"
	outOfScope    = "198.51.100.8"
	fakeModuleTag = "mcptest-"
)

func TestMain(m *testing.M) {
	// The server always runs with a quiet logger (see runMCPServer in main.go),
	// because stdout belongs to the protocol.
	if err := logger.Init(true, false); err != nil {
		panic(err)
	}
	logger.SetOutput(io.Discard)
	os.Exit(m.Run())
}

// connect starts the server on an in-memory transport and returns a connected
// client session.
func connect(t *testing.T, scope *Scope) *mcp.ClientSession {
	t.Helper()

	serverTransport, clientTransport := mcp.NewInMemoryTransports()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	serverSession, err := newServer("test", scope).Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { _ = serverSession.Close() })

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "test"}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = clientSession.Close() })

	return clientSession
}

func toolNames(t *testing.T, session *mcp.ClientSession) []string {
	t.Helper()
	result, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	names := make([]string, 0, len(result.Tools))
	for _, tool := range result.Tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	return names
}

// callText returns a tool call's text payload and whether the call was an error.
func callText(t *testing.T, session *mcp.ClientSession, name string, args any) (string, bool) {
	t.Helper()

	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(%s): %v", name, err)
	}

	var text strings.Builder
	for _, content := range result.Content {
		if tc, ok := content.(*mcp.TextContent); ok {
			text.WriteString(tc.Text)
		}
	}
	return text.String(), result.IsError
}

func testScope(t *testing.T, body string) *Scope {
	t.Helper()
	scope, err := LoadScope(writeScope(t, body))
	if err != nil {
		t.Fatalf("LoadScope: %v", err)
	}
	return scope
}

// fakeModule registers an inert protocol module for the duration of a test. It
// accepts exactly the credential in valid, opens no connection, and remembers
// every account it was asked to try.
type fakeModule struct {
	name string

	mu    sync.Mutex
	tried []modules.Credential
}

func registerFakeModule(t *testing.T, suffix string, valid modules.Credential) *fakeModule {
	t.Helper()

	fake := &fakeModule{name: fakeModuleTag + suffix}
	if _, exists := modules.Modules[fake.name]; exists {
		t.Fatalf("module %q already exists; pick a name that cannot collide", fake.name)
	}
	modules.Modules[fake.name] = modules.Module{
		DefaultPort: 9,
		// The reachability probe then uses a random principal, so what the
		// module records for a named account is exactly what the run tried.
		SkipDefaultCredProbe: true,
		Handler: func(_ context.Context, _ *utils.ProxyAwareDialer, _ time.Duration, _ *modules.Target, cred *modules.Credential) (bool, error) {
			fake.mu.Lock()
			fake.tried = append(fake.tried, *cred)
			fake.mu.Unlock()
			return *cred == valid, nil
		},
	}
	t.Cleanup(func() { delete(modules.Modules, fake.name) })
	return fake
}

// passwordsTriedFor lists the passwords the module was asked to try for one
// account, in order.
func (f *fakeModule) passwordsTriedFor(username string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	var out []string
	for _, cred := range f.tried {
		if cred.Username == username {
			out = append(out, cred.Password)
		}
	}
	return out
}

// attempts is how many times the module was called at all, probes included.
func (f *fakeModule) attempts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.tried)
}

// sprayArgs is a spray call that passes every rule, for tests to break one
// field of.
func sprayArgs(service string, overrides map[string]any) map[string]any {
	args := map[string]any{
		"service":               service,
		"targets":               []string{inScope},
		"usernames":             []string{"alice"},
		"passwords":             []string{"Autumn2026"},
		"delay_seconds":         60,
		"max_attempts_per_user": 3,
	}
	for key, value := range overrides {
		if value == nil {
			delete(args, key)
			continue
		}
		args[key] = value
	}
	return args
}

func TestWithoutScopeOnlyReadOnlyToolsExist(t *testing.T) {
	// The operator not configuring a scope is the operator not authorizing
	// anything, so the tools that put traffic on the wire must not exist at
	// all — an agent cannot be talked into calling a tool it cannot see.
	session := connect(t, nil)

	got := toolNames(t, session)
	want := []string{"check_scope", "list_services", "parse_scan"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("tools = %v, want %v", got, want)
	}
}

func TestWithScopeActiveToolsAppear(t *testing.T) {
	session := connect(t, testScope(t, scopeFile))

	got := toolNames(t, session)
	want := []string{"check_scope", "list_services", "parse_scan", "run_module", "spray"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("tools = %v, want %v", got, want)
	}
}

func TestListServicesMatchesRegistry(t *testing.T) {
	session := connect(t, nil)

	text, isErr := callText(t, session, "list_services", map[string]any{})
	if isErr {
		t.Fatalf("list_services failed: %s", text)
	}

	var out listServicesOutput
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("parse output %q: %v", text, err)
	}
	if len(out.Services) != len(modules.Modules) {
		t.Fatalf("reported %d services, registry has %d", len(out.Services), len(modules.Modules))
	}
	for _, svc := range out.Services {
		mod, ok := modules.Modules[svc.Name]
		if !ok {
			t.Errorf("reported unknown service %q", svc.Name)
			continue
		}
		if svc.DefaultPort != mod.DefaultPort {
			t.Errorf("%s default port = %d, want %d", svc.Name, svc.DefaultPort, mod.DefaultPort)
		}
	}
}

func TestCheckScopeSeparatesAllowedFromRejected(t *testing.T) {
	session := connect(t, testScope(t, scopeFile+"dc01.corp.local\n"))

	text, isErr := callText(t, session, "check_scope", map[string]any{
		"targets": []string{inScope, "dc01.corp.local", outOfScope},
	})
	if isErr {
		t.Fatalf("check_scope failed: %s", text)
	}

	var out checkScopeOutput
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("parse output %q: %v", text, err)
	}
	if !out.ScopeConfigured {
		t.Error("scope_configured = false with a scope loaded")
	}
	if len(out.Allowed) != 2 {
		t.Errorf("allowed = %v, want the two in-scope targets", out.Allowed)
	}
	if len(out.Rejected) != 1 || out.Rejected[0] != outOfScope {
		t.Errorf("rejected = %v, want [%s]", out.Rejected, outOfScope)
	}
}

func TestActiveToolsRefuseOutOfScopeTargets(t *testing.T) {
	tools := map[string]func(service string) map[string]any{
		"run_module": func(service string) map[string]any {
			return map[string]any{
				"service":   service,
				"targets":   []string{inScope, outOfScope},
				"usernames": []string{"root"},
				"passwords": []string{"toor"},
			}
		},
		"spray": func(service string) map[string]any {
			return sprayArgs(service, map[string]any{"targets": []string{inScope, outOfScope}})
		},
	}

	for tool, args := range tools {
		t.Run(tool, func(t *testing.T) {
			fake := registerFakeModule(t, "scope-"+tool, modules.Credential{})
			session := connect(t, testScope(t, scopeFile))

			text, isErr := callText(t, session, tool, args(fake.name))
			if !isErr {
				t.Fatalf("an out-of-scope target was accepted: %s", text)
			}
			if !strings.Contains(text, outOfScope) {
				t.Errorf("error does not name the offending target: %s", text)
			}
			// A partial run would teach an agent that over-asking is free.
			if !strings.Contains(text, "Nothing was tested") {
				t.Errorf("error does not state that nothing ran: %s", text)
			}
			if n := fake.attempts(); n != 0 {
				t.Errorf("the module was called %d time(s) for a refused request", n)
			}
		})
	}
}

func TestRunModuleReportsWhatItFound(t *testing.T) {
	valid := modules.Credential{Username: "admin", Password: "hunter2"}
	fake := registerFakeModule(t, "found", valid)
	session := connect(t, testScope(t, scopeFile))

	text, isErr := callText(t, session, "run_module", map[string]any{
		"service":   fake.name,
		"targets":   []string{inScope},
		"usernames": []string{"root", "admin"},
		"passwords": []string{"toor", "hunter2"},
	})
	if isErr {
		t.Fatalf("run_module failed: %s", text)
	}

	var out runOutput
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("parse output %q: %v", text, err)
	}

	want := credentialHit{Target: inScope, Port: 9, Service: fake.name, Username: valid.Username, Password: valid.Password}
	if len(out.Found) != 1 || out.Found[0] != want {
		t.Errorf("found = %+v, want exactly %+v", out.Found, want)
	}
	if out.Service != fake.name || out.Targets != 1 {
		t.Errorf("service = %q, targets = %d, want %q and 1", out.Service, out.Targets, fake.name)
	}
	// Four pairs were supplied; the probe is not counted as an attempt.
	if out.Attempts != 4 {
		t.Errorf("attempts = %d, want 4", out.Attempts)
	}
	if out.TimedOut {
		t.Error("timed_out = true for a run that finished")
	}
}

// TestActiveToolsPassTheDatabaseOn: the Oracle module cannot log on without
// the name of a database, so both tools that run a module have to take one
// and hand it over.
func TestActiveToolsPassTheDatabaseOn(t *testing.T) {
	var (
		mu   sync.Mutex
		seen []string
	)
	name := fakeModuleTag + "database"
	modules.Modules[name] = modules.Module{
		DefaultPort:          9,
		SkipDefaultCredProbe: true,
		Handler: func(_ context.Context, _ *utils.ProxyAwareDialer, _ time.Duration, target *modules.Target, _ *modules.Credential) (bool, error) {
			database, _ := target.GetExtra(modules.TargetDatabaseKey)
			mu.Lock()
			seen = append(seen, database)
			mu.Unlock()
			return false, nil
		},
	}
	t.Cleanup(func() { delete(modules.Modules, name) })

	session := connect(t, testScope(t, scopeFile))
	calls := map[string]map[string]any{
		"run_module": {
			"service": name, "targets": []string{inScope},
			"usernames": []string{"alice"}, "passwords": []string{"Autumn2026"},
			"database": "XEPDB1",
		},
		"spray": sprayArgs(name, map[string]any{"database": "XEPDB1"}),
	}

	for tool, args := range calls {
		t.Run(tool, func(t *testing.T) {
			mu.Lock()
			seen = nil
			mu.Unlock()

			if text, isErr := callText(t, session, tool, args); isErr {
				t.Fatalf("%s failed: %s", tool, text)
			}

			mu.Lock()
			defer mu.Unlock()
			if len(seen) == 0 {
				t.Fatal("the module was never called")
			}
			for i, database := range seen {
				if database != "XEPDB1" {
					t.Errorf("call %d saw the database %q, want XEPDB1", i+1, database)
				}
			}
		})
	}
}

// TestRunModuleSaysWhatItCouldNotTest: an attempt that got no answer has not
// tested its credential. A client that is only told what was found would take
// the rest for refused.
func TestRunModuleSaysWhatItCouldNotTest(t *testing.T) {
	name := fakeModuleTag + "untested"
	modules.Modules[name] = modules.Module{
		DefaultPort:          9,
		SkipDefaultCredProbe: true,
		Handler: func(_ context.Context, _ *utils.ProxyAwareDialer, _ time.Duration, _ *modules.Target, cred *modules.Credential) (bool, error) {
			if cred.Password == "hunter2" {
				return false, fmt.Errorf("connection reset by peer")
			}
			return false, nil
		},
	}
	t.Cleanup(func() { delete(modules.Modules, name) })
	session := connect(t, testScope(t, scopeFile))

	text, isErr := callText(t, session, "run_module", map[string]any{
		"service": name, "targets": []string{inScope},
		"usernames": []string{"admin"}, "passwords": []string{"toor", "hunter2"},
	})
	if isErr {
		t.Fatalf("run_module failed: %s", text)
	}
	var out runOutput
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("parse output %q: %v", text, err)
	}
	if out.Untested != 1 {
		t.Errorf("untested = %d, want 1: %s", out.Untested, text)
	}
	if !strings.Contains(out.Explanation, "got no answer") {
		t.Errorf("explanation = %q, want it to say that a credential got no answer", out.Explanation)
	}
}

func TestRunModuleRejectsUnknownService(t *testing.T) {
	session := connect(t, testScope(t, scopeFile))

	text, isErr := callText(t, session, "run_module", map[string]any{
		"service":   "not-a-protocol",
		"targets":   []string{inScope},
		"usernames": []string{"root"},
		"passwords": []string{"toor"},
	})
	if !isErr {
		t.Fatalf("an unknown service was accepted: %s", text)
	}
	if !strings.Contains(text, "list_services") {
		t.Errorf("error should point at list_services: %s", text)
	}
}

func TestRunModuleRequiresCredentials(t *testing.T) {
	fake := registerFakeModule(t, "nocreds", modules.Credential{})
	session := connect(t, testScope(t, scopeFile))

	text, isErr := callText(t, session, "run_module", map[string]any{
		"service": fake.name,
		"targets": []string{inScope},
	})
	if !isErr {
		t.Fatalf("a run with no credentials was accepted: %s", text)
	}
	if !strings.Contains(text, "use_defaults") {
		t.Errorf("error does not say how to supply credentials: %s", text)
	}
	if n := fake.attempts(); n != 0 {
		t.Errorf("the module was called %d time(s) for a refused request", n)
	}
}

// TestSprayRejectsUnsafeSettings covers the rules the spray handler applies
// itself. Each case is otherwise a valid call, so the rule under test is the
// only thing that can refuse it; leaving a required field out altogether is
// refused earlier, by the input schema, and is covered separately below.
func TestSprayRejectsUnsafeSettings(t *testing.T) {
	cases := []struct {
		name      string
		overrides map[string]any
		wantText  string
	}{
		{
			name:      "no pause between rounds",
			overrides: map[string]any{"delay_seconds": 0},
			wantText:  "delay_seconds is required and must be positive",
		},
		{
			name:      "jitter larger than the delay",
			overrides: map[string]any{"delay_seconds": 60, "jitter_seconds": 120},
			wantText:  "jitter_seconds (120) cannot exceed delay_seconds (60)",
		},
		{
			// A lockout-safe tool that defaults to unlimited attempts per
			// account is not lockout-safe.
			name:      "no per-account cap",
			overrides: map[string]any{"max_attempts_per_user": 0},
			wantText:  "max_attempts_per_user is required and must be positive",
		},
		{
			name:      "no passwords",
			overrides: map[string]any{"passwords": []string{}},
			wantText:  "spray needs both usernames and passwords",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := registerFakeModule(t, "unsafe", modules.Credential{})
			session := connect(t, testScope(t, scopeFile))

			text, isErr := callText(t, session, "spray", sprayArgs(fake.name, tc.overrides))
			if !isErr {
				t.Fatalf("the call was accepted: %s", text)
			}
			if !strings.Contains(text, tc.wantText) {
				t.Errorf("error = %q, want it to contain %q", text, tc.wantText)
			}
			if n := fake.attempts(); n != 0 {
				t.Errorf("the module was called %d time(s) for a refused request", n)
			}
		})
	}
}

// TestSprayInputSchemaRequiresTheSafetyFields pins the two fields a client must
// not be able to leave out: the schema marks them required because their
// struct tags carry no omitempty.
func TestSprayInputSchemaRequiresTheSafetyFields(t *testing.T) {
	for _, field := range []string{"delay_seconds", "max_attempts_per_user"} {
		t.Run(field, func(t *testing.T) {
			fake := registerFakeModule(t, "schema", modules.Credential{})
			session := connect(t, testScope(t, scopeFile))

			text, isErr := callText(t, session, "spray", sprayArgs(fake.name, map[string]any{field: nil}))
			if !isErr {
				t.Fatalf("a spray without %s was accepted: %s", field, text)
			}
			if !strings.Contains(text, field) {
				t.Errorf("error does not name %s: %s", field, text)
			}
			if n := fake.attempts(); n != 0 {
				t.Errorf("the module was called %d time(s) for a refused request", n)
			}
		})
	}
}

func TestParseScanFlagsOutOfScopeFindings(t *testing.T) {
	// A scan file routinely covers more than the engagement scope. The tool
	// must say which findings are actually testable rather than hiding them.
	scan := filepath.Join(t.TempDir(), "scan.gnmap")
	body := "# Nmap 7.95 scan initiated\n" +
		"Host: 192.0.2.14 ()\tPorts: 445/open/tcp//microsoft-ds///, 88/open/tcp//kerberos-sec///\n" +
		"Host: " + outOfScope + " ()\tPorts: 22/open/tcp//ssh///\n"
	if err := os.WriteFile(scan, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	session := connect(t, testScope(t, scopeFile))

	text, isErr := callText(t, session, "parse_scan", map[string]any{"path": scan})
	if isErr {
		t.Fatalf("parse_scan failed: %s", text)
	}

	var out parseScanOutput
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("parse output %q: %v", text, err)
	}
	if out.Format != "nmap-gnmap" {
		t.Errorf("format = %q, want nmap-gnmap", out.Format)
	}

	var inScopeCount, outOfScopeCount int
	for _, target := range out.Targets {
		if target.InScope {
			inScopeCount++
			continue
		}
		outOfScopeCount++
		if target.Host != outOfScope {
			t.Errorf("unexpected out-of-scope host %s", target.Host)
		}
	}
	if inScopeCount != 2 {
		t.Errorf("in-scope targets = %d, want 2 (smb and kerberos on 192.0.2.14)", inScopeCount)
	}
	if outOfScopeCount != 1 {
		t.Errorf("out-of-scope targets = %d, want 1", outOfScopeCount)
	}
}

func TestParseScanRequiresPath(t *testing.T) {
	session := connect(t, nil)

	text, isErr := callText(t, session, "parse_scan", map[string]any{"path": "  "})
	if !isErr {
		t.Fatalf("an empty path was accepted: %s", text)
	}
	if !strings.Contains(text, "path is required") {
		t.Errorf("error = %q, want it to say the path is required", text)
	}
}

func TestInstructionsStateHowManyProtocolsThereAre(t *testing.T) {
	want := fmt.Sprintf("against %d network protocols", len(modules.Modules))
	if !strings.Contains(instructions, want) {
		t.Errorf("server instructions do not say %q:\n%s", want, instructions)
	}
}

func TestInstructionsStateTheScopeRule(t *testing.T) {
	// The instructions are the only thing a model reads before choosing a
	// tool, so the scope rule and the lockout warning have to be in them.
	for _, want := range []string{"scope", "check_scope", "lockout"} {
		if !strings.Contains(strings.ToLower(instructions), want) {
			t.Errorf("server instructions never mention %q", want)
		}
	}
}

func TestSprayCapIsSharedAcrossCalls(t *testing.T) {
	// The budget must belong to the server, not the call, or an agent can
	// reset every account's allowance by calling spray again.
	fake := registerFakeModule(t, "budget", modules.Credential{})
	session := connect(t, testScope(t, scopeFile))

	spray := func(password string, limit int) (string, bool) {
		return callText(t, session, "spray", sprayArgs(fake.name, map[string]any{
			"passwords":             []string{password},
			"max_attempts_per_user": limit,
		}))
	}

	// The first call fixes the cap at one attempt per account and spends it.
	if text, isErr := spray("Autumn2026", 1); isErr {
		t.Fatalf("first spray failed: %s", text)
	}
	if got := fake.passwordsTriedFor("alice"); len(got) != 1 || got[0] != "Autumn2026" {
		t.Fatalf("first spray tried %v for alice, want [Autumn2026]", got)
	}

	// A second call asking for a different cap must be refused rather than
	// silently replacing the shared budget.
	text, isErr := spray("Winter2026", 10)
	if !isErr {
		t.Fatalf("a second spray silently changed the shared cap: %s", text)
	}
	if !strings.Contains(text, "shared across this session") {
		t.Errorf("error does not explain the shared budget: %s", text)
	}

	// Reusing the original cap is accepted, but alice's one attempt is spent:
	// a fresh allowance here is exactly the reset this guards against.
	if text, isErr := spray("Winter2026", 1); isErr {
		t.Fatalf("reusing the established cap was refused: %s", text)
	}
	if got := fake.passwordsTriedFor("alice"); len(got) != 1 {
		t.Errorf("alice was tried with %v across two calls under a cap of 1", got)
	}
}
