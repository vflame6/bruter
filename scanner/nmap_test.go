package scanner

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vflame6/bruter/parser"
	"github.com/vflame6/bruter/scanner/modules"
	"github.com/vflame6/bruter/utils"
)

// A scan of two hosts in the RFC 5737 documentation range. The http entry is
// deliberate: it maps to no module and has to be ignored.
const sampleGNMAP = `# Nmap 7.94SVN scan initiated
Host: 192.0.2.1 ()	Status: Up
Host: 192.0.2.1 ()	Ports: 22/open/tcp//ssh///, 80/open/tcp//http///	Ignored State: closed (998)
Host: 192.0.2.2 ()	Status: Up
Host: 192.0.2.2 ()	Ports: 21/open/tcp//ftp///, 3306/open/tcp//mysql///	Ignored State: closed (998)
`

func writeScan(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scan.gnmap")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write scan file: %v", err)
	}
	return path
}

// stubModules swaps the handlers of real modules for the duration of a test. A
// scan file can only name real services, so this is what lets the scheduling
// around them run without opening a connection. Vulnerability checks and
// default credentials are dropped because they carry handlers of their own,
// and the default pair is blanked so that the reachability probe's attempt is
// the same empty credential whatever the registry holds.
func stubModules(t *testing.T, handler modules.ModuleHandler, names ...string) {
	t.Helper()
	for _, name := range names {
		original, ok := modules.Modules[name]
		if !ok {
			t.Fatalf("no module named %q to stub", name)
		}
		stub := original
		stub.Handler = handler
		stub.VulnChecks = nil
		stub.DefaultCreds = nil
		stub.DefaultUsername, stub.DefaultPassword = "", ""
		modules.Modules[name] = stub
		t.Cleanup(func() { modules.Modules[name] = original })
	}
}

// accepting wraps a recorder's handler so that exactly one credential is valid.
func accepting(rec *recorder, valid modules.Credential) modules.ModuleHandler {
	record := rec.handler()
	return func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *modules.Target, cred *modules.Credential) (bool, error) {
		_, _ = record(ctx, dialer, timeout, target, cred)
		return *cred == valid, nil
	}
}

// returns runs one scan and fails the test if it is still going after five
// seconds: every entry point has to come back on its own, targets or not.
func returns(t *testing.T, run func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- run() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the run did not return")
		return nil
	}
}

func newAllModeScanner(opts *Options) *Scanner {
	opts.ConcurrentServices = 2
	opts.Parallel = 2
	opts.Timeout = time.Second
	opts.NoStats = true
	return newTestScanner(opts)
}

// triedOn lists the passwords a recorder saw for one account on one target.
func triedOn(rec *recorder, target, username string) []string {
	var out []string
	for _, attempt := range rec.snapshot() {
		if attempt.Target == target && attempt.Username == username {
			out = append(out, attempt.Password)
		}
	}
	return out
}

func TestRunNmapTriesEveryDiscoveredService(t *testing.T) {
	rec := &recorder{}
	stubModules(t, rec.handler(), "ssh", "ftp", "mysql")

	s := newAllModeScanner(&Options{Usernames: "admin", Passwords: "secret"})
	if err := returns(t, func() error { return s.RunNmap(context.Background(), writeScan(t, sampleGNMAP)) }); err != nil {
		t.Fatalf("run: %v", err)
	}

	for _, target := range []string{"192.0.2.1:22", "192.0.2.2:21", "192.0.2.2:3306"} {
		if got := triedOn(rec, target, "admin"); len(got) != 1 || got[0] != "secret" {
			t.Errorf("%s: tried %v for admin, want [secret]", target, got)
		}
	}
	for _, attempt := range rec.snapshot() {
		if strings.HasSuffix(attempt.Target, ":80") {
			t.Errorf("the unmapped http service was attempted: %+v", attempt)
		}
	}
	// One wordlist pair per service; the reachability probe is not an attempt.
	if got := s.Attempts.Load(); got != 3 {
		t.Errorf("attempts = %d, want 3", got)
	}
}

func TestRunNmapRecordsWhatItFinds(t *testing.T) {
	rec := &recorder{}
	stubModules(t, accepting(rec, modules.Credential{Username: "admin", Password: "secret"}), "ssh", "ftp", "mysql")

	output := filepath.Join(t.TempDir(), "found.txt")
	file, err := os.Create(output)
	if err != nil {
		t.Fatal(err)
	}

	s := newAllModeScanner(&Options{Usernames: "admin", Passwords: "secret", OutputFile: file})
	if err := returns(t, func() error { return s.RunNmap(context.Background(), writeScan(t, sampleGNMAP)) }); err != nil {
		t.Fatalf("run: %v", err)
	}

	if got := s.Successes.Load(); got != 3 {
		t.Errorf("successes = %d, want 3 (one per service)", got)
	}
	written, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"[ssh] 192.0.2.1:22 [admin] [secret]",
		"[ftp] 192.0.2.2:21 [admin] [secret]",
		"[mysql] 192.0.2.2:3306 [admin] [secret]",
	} {
		if !strings.Contains(string(written), want+"\n") {
			t.Errorf("output file is missing %q; it holds:\n%s", want, written)
		}
	}
}

// TestRunNmapReturnsWhenThereIsNothingToScan covers the ways a run can end
// before any service is tried. Each one has to return rather than wait on
// results that will never come.
func TestRunNmapReturnsWhenThereIsNothingToScan(t *testing.T) {
	rec := &recorder{}
	stubModules(t, rec.handler(), "ssh", "ftp", "mysql")

	cases := []struct {
		name    string
		path    func(t *testing.T) string
		filter  string
		wantErr bool
	}{
		{
			name:    "scan file does not exist",
			path:    func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing.gnmap") },
			wantErr: true,
		},
		{
			name: "scan lists no supported service",
			path: func(t *testing.T) string {
				return writeScan(t, "# Nmap 7.94SVN scan initiated\nHost: 192.0.2.9 ()\tPorts: 80/open/tcp//http///\n")
			},
		},
		{
			name:   "service filter matches nothing",
			path:   func(t *testing.T) string { return writeScan(t, sampleGNMAP) },
			filter: "redis",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newAllModeScanner(&Options{Usernames: "admin", Passwords: "secret", ServiceFilter: tc.filter})
			err := returns(t, func() error { return s.RunNmap(context.Background(), tc.path(t)) })
			if (err != nil) != tc.wantErr {
				t.Errorf("error = %v, want an error: %v", err, tc.wantErr)
			}
		})
	}
	if n := len(rec.snapshot()); n != 0 {
		t.Errorf("%d attempt(s) were made although no run had a target", n)
	}
}

func TestRunNmapTriesNothingOnceCancelled(t *testing.T) {
	rec := &recorder{}
	stubModules(t, rec.handler(), "ssh", "ftp", "mysql")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	s := newAllModeScanner(&Options{Usernames: "admin", Passwords: "secret"})
	if err := returns(t, func() error { return s.RunNmap(ctx, writeScan(t, sampleGNMAP)) }); err != nil {
		t.Fatalf("run: %v", err)
	}
	if n := len(rec.snapshot()); n != 0 {
		t.Errorf("%d attempt(s) were made after cancellation", n)
	}
}

func TestRunStdinRoutesPipedTargetsToModules(t *testing.T) {
	rec := &recorder{}
	stubModules(t, rec.handler(), "ssh", "ftp")

	s := newAllModeScanner(&Options{Usernames: "admin", Passwords: "secret"})
	input := strings.NewReader("192.0.2.3:22\n192.0.2.4:21\n")
	if err := returns(t, func() error { return s.RunStdin(context.Background(), input) }); err != nil {
		t.Fatalf("run: %v", err)
	}

	for _, target := range []string{"192.0.2.3:22", "192.0.2.4:21"} {
		if got := triedOn(rec, target, "admin"); len(got) != 1 || got[0] != "secret" {
			t.Errorf("%s: tried %v for admin, want [secret]", target, got)
		}
	}
}

func TestRunStdinReturnsWhenNothingUsableIsPiped(t *testing.T) {
	s := newAllModeScanner(&Options{Usernames: "admin", Passwords: "secret"})
	input := strings.NewReader("not a target\n")
	if err := returns(t, func() error { return s.RunStdin(context.Background(), input) }); err != nil {
		t.Fatalf("run: %v", err)
	}
}

// --- groupByHost tests ---

func TestGroupByHost_MultiHost(t *testing.T) {
	s := &Scanner{Opts: &Options{Defaults: false, ConcurrentServices: 5}}

	targets := []parser.Target{
		{Host: "10.0.0.1", Port: 22, Service: "ssh"},
		{Host: "10.0.0.1", Port: 3306, Service: "mysql"},
		{Host: "10.0.0.2", Port: 21, Service: "ftp"},
	}

	groups := s.groupByHost(targets)

	if len(groups) != 2 {
		t.Fatalf("expected 2 host groups, got %d", len(groups))
	}

	// First host should have 2 services, second should have 1
	if len(groups[0]) != 2 {
		t.Errorf("host 10.0.0.1: expected 2 services, got %d", len(groups[0]))
	}
	if len(groups[1]) != 1 {
		t.Errorf("host 10.0.0.2: expected 1 service, got %d", len(groups[1]))
	}
}

func TestGroupByHost_ServiceDedup(t *testing.T) {
	s := &Scanner{Opts: &Options{Defaults: false, ConcurrentServices: 5}}

	// Both ports 139 and 445 map to "smb" — dedup should keep 445
	targets := []parser.Target{
		{Host: "10.0.0.1", Port: 139, Service: "smb"},
		{Host: "10.0.0.1", Port: 445, Service: "smb"},
	}

	groups := s.groupByHost(targets)

	if len(groups) != 1 {
		t.Fatalf("expected 1 host group, got %d", len(groups))
	}
	if len(groups[0]) != 1 {
		t.Fatalf("expected 1 service after dedup, got %d", len(groups[0]))
	}
	if groups[0][0].target.Port != 445 {
		t.Errorf("expected port 445 (higher), got %d", groups[0][0].target.Port)
	}
	if groups[0][0].command != "smb" {
		t.Errorf("expected command 'smb', got %q", groups[0][0].command)
	}
}

func TestGroupByHost_SSHKeyExpansion(t *testing.T) {
	s := &Scanner{Opts: &Options{Defaults: true, ConcurrentServices: 5}}

	targets := []parser.Target{
		{Host: "10.0.0.1", Port: 22, Service: "ssh"},
	}

	groups := s.groupByHost(targets)

	if len(groups) != 1 {
		t.Fatalf("expected 1 host group, got %d", len(groups))
	}

	commands := make(map[string]bool)
	for _, svc := range groups[0] {
		commands[svc.command] = true
	}

	if !commands["ssh"] {
		t.Error("expected 'ssh' service to be present")
	}
	if !commands["sshkey"] {
		t.Error("expected 'sshkey' service to be auto-expanded")
	}
	if len(groups[0]) != 2 {
		t.Errorf("expected exactly 2 services (ssh + sshkey), got %d", len(groups[0]))
	}
}

func TestGroupByHost_SSHKeyNoDoubleExpansion(t *testing.T) {
	s := &Scanner{Opts: &Options{Defaults: true, ConcurrentServices: 5}}

	// Existing SSH-related services should not be duplicated.
	targets := []parser.Target{
		{Host: "10.0.0.1", Port: 22, Service: "ssh"},
		{Host: "10.0.0.1", Port: 22, Service: "sshkey"},
	}

	groups := s.groupByHost(targets)

	if len(groups) != 1 {
		t.Fatalf("expected 1 host group, got %d", len(groups))
	}

	sshkeyCount := 0
	for _, svc := range groups[0] {
		if svc.command == "sshkey" {
			sshkeyCount++
		}
	}
	if sshkeyCount != 1 {
		t.Errorf("expected exactly 1 sshkey entry, got %d", sshkeyCount)
	}
}

// TestAllModeGivesEachKindOfModuleTheCredentialsItReads: one -u and one -p
// serve every service found, and each module has to get them in its own shape.
func TestAllModeGivesEachKindOfModuleTheCredentialsItReads(t *testing.T) {
	key := filepath.Join(t.TempDir(), "id_test")
	if err := os.WriteFile(key, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := &recorder{}
	stubModules(t, rec.handler(), "ssh", "sshkey", "vnc", "smtp-enum")

	s := newAllModeScanner(&Options{Usernames: "root", Passwords: key})
	input := strings.NewReader(strings.Join([]string{
		`{"host":"192.0.2.3","port":22,"service":"ssh"}`,
		`{"host":"192.0.2.4","port":22,"service":"sshkey"}`,
		`{"host":"192.0.2.5","port":5900,"service":"vnc"}`,
		`{"host":"192.0.2.6","port":25,"service":"smtp-enum"}`,
	}, "\n"))
	if err := returns(t, func() error { return s.RunStdin(context.Background(), input) }); err != nil {
		t.Fatalf("run: %v", err)
	}

	keyLines := []string{"-----BEGIN OPENSSH PRIVATE KEY-----", "AAAA", "-----END OPENSSH PRIVATE KEY-----"}

	// A password module reads the file as a wordlist.
	if got := triedOn(rec, "192.0.2.3:22", "root"); !reflect.DeepEqual(got, keyLines) {
		t.Errorf("ssh tried %q for root, want the file's lines %q", got, keyLines)
	}
	// sshkey reads the same file as one key.
	if got := triedOn(rec, "192.0.2.4:22", "root"); !reflect.DeepEqual(got, []string{key}) {
		t.Errorf("sshkey tried %q for root, want the key file path", got)
	}
	// A module without user names tries each password once, with no username.
	// The blank attempt in front is the reachability probe.
	if got := triedOn(rec, "192.0.2.5:5900", ""); !reflect.DeepEqual(got, append([]string{""}, keyLines...)) {
		t.Errorf("vnc tried %q with no username, want the probe and then each line once", got)
	}
	if got := triedOn(rec, "192.0.2.5:5900", "root"); got != nil {
		t.Errorf("vnc was given the username root: %q", got)
	}
	// An enumeration module tries each account once, with no password.
	if got := triedOn(rec, "192.0.2.6:25", "root"); !reflect.DeepEqual(got, []string{""}) {
		t.Errorf("smtp-enum tried %q for root, want one attempt with no password", got)
	}
}

// TestAllModeWithADelayRunsOneAttemptAtATime: --delay promises a pause between
// attempts, which several threads per service would turn into a pause between
// bursts.
func TestAllModeWithADelayRunsOneAttemptAtATime(t *testing.T) {
	var running, peak atomic.Int32
	stubModules(t, func(_ context.Context, _ *utils.ProxyAwareDialer, _ time.Duration, _ *modules.Target, _ *modules.Credential) (bool, error) {
		now := running.Add(1)
		for {
			seen := peak.Load()
			if now <= seen || peak.CompareAndSwap(seen, now) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		running.Add(-1)
		return false, nil
	}, "ssh")

	s := newAllModeScanner(&Options{
		Usernames: "root",
		Passwords: writeScan(t, "p1\np2\np3\np4\np5\np6\n"),
		Threads:   4,
		Delay:     time.Millisecond,
	})
	if err := returns(t, func() error { return s.RunStdin(context.Background(), strings.NewReader("192.0.2.3:22\n")) }); err != nil {
		t.Fatalf("run: %v", err)
	}
	if got := peak.Load(); got != 1 {
		t.Errorf("up to %d attempts ran at once against one service with --delay set, want 1", got)
	}
}
