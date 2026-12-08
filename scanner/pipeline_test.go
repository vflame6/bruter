package scanner

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/scanner/modules"
	"github.com/vflame6/bruter/utils"
)

// These tests pin what happens to one target from start to finish: the
// reachability probe, then --vulns checks, then the module's known defaults,
// then the wordlist. They run the real ParallelHandler against scripted
// handlers and compare the exact sequence of attempts and reported results.

// call is one invocation of a handler: which handler, and with what.
type call struct {
	Via      string
	Username string
	Password string
}

// script hands out handlers that record every call and answer from a table.
type script struct {
	mu     sync.Mutex
	calls  []call
	accept map[call]bool
	errs   map[call]error
}

func newScript() *script {
	return &script{accept: map[call]bool{}, errs: map[call]error{}}
}

func (s *script) handler(via string) modules.ModuleHandler {
	return func(_ context.Context, _ *utils.ProxyAwareDialer, _ time.Duration, _ *modules.Target, cred *modules.Credential) (bool, error) {
		c := call{via, cred.Username, cred.Password}

		s.mu.Lock()
		defer s.mu.Unlock()
		s.calls = append(s.calls, c)
		return s.accept[c], s.errs[c]
	}
}

// found is a result reduced to what the output line shows.
type found struct {
	Command  string
	Username string
	Password string
}

// pipelineModule is a module with every kind of credential source: a default
// pair for the probe, two vulnerability checks with handlers of their own, and
// two known defaults.
func pipelineModule(s *script) *modules.Module {
	return &modules.Module{
		DefaultPort:     22,
		Handler:         s.handler("module"),
		DefaultUsername: "root",
		DefaultPassword: "root",
		VulnChecks: []modules.VulnCheck{
			{Name: "no-auth", Handler: s.handler("no-auth"), Creds: []modules.Credential{
				{Username: "", Password: ""},
				{Username: "guest", Password: ""},
				{Username: "anon", Password: "anon"},
			}},
			{Name: "backdoor", Handler: s.handler("backdoor"), Creds: []modules.Credential{
				{Username: "x", Password: "y"},
			}},
		},
		DefaultCreds: []modules.Credential{
			{Username: "admin", Password: "admin"},
			{Username: "admin", Password: "1234"},
		},
	}
}

// pipelineOptions supplies a small wordlist and one combo pair.
func pipelineOptions() *Options {
	return &Options{
		Command:      "svc",
		Threads:      1,
		UsernameList: []string{"alice", "bob"},
		PasswordList: []string{"p1", "p2"},
		ComboList:    []modules.Credential{{Username: "carol", Password: "c1"}},
	}
}

// runPipeline sends one target through ParallelHandler and returns the scanner
// and the results it reported, in order.
func runPipeline(t *testing.T, opts *Options, module *modules.Module) (*Scanner, []found) {
	t.Helper()

	s := newTestScanner(opts)
	s.Results = make(chan *Result, 64)
	s.Targets <- newTestTarget("127.0.0.1", 22)
	close(s.Targets)

	var wg sync.WaitGroup
	wg.Add(1)
	go s.ParallelHandler(context.Background(), &wg, module)
	wg.Wait()
	close(s.Results)

	var results []found
	for r := range s.Results {
		results = append(results, found{r.Command, r.Username, r.Password})
	}
	return s, results
}

func assertCalls(t *testing.T, s *script, want []call) {
	t.Helper()
	if !reflect.DeepEqual(s.calls, want) {
		t.Errorf("attempts, in order:\n got %+v\nwant %+v", s.calls, want)
	}
}

func assertFound(t *testing.T, got, want []found) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("results, in order:\n got %+v\nwant %+v", got, want)
	}
}

var (
	probeCall = call{"module", "root", "root"}

	wordlistCalls = []call{
		{"module", "carol", "c1"}, // combo pairs go first
		{"module", "alice", "p1"}, // then one password across every user
		{"module", "bob", "p1"},
		{"module", "alice", "p2"},
		{"module", "bob", "p2"},
	}
)

func TestPipelineWithoutVulnsProbesThenRunsTheWordlist(t *testing.T) {
	sc := newScript()
	sc.accept[call{"module", "bob", "p1"}] = true

	s, results := runPipeline(t, pipelineOptions(), pipelineModule(sc))

	assertCalls(t, sc, append([]call{probeCall}, wordlistCalls...))
	assertFound(t, results, []found{{"svc", "bob", "p1"}})
	// The probe is not counted as an attempt.
	if got := s.Attempts.Load(); got != 5 {
		t.Errorf("attempts = %d, want 5", got)
	}
}

func TestPipelineWithVulnsAndDefaultsRunsEveryStageInOrder(t *testing.T) {
	sc := newScript()
	sc.accept[call{"no-auth", "guest", ""}] = true
	sc.accept[call{"module", "admin", "admin"}] = true
	sc.accept[call{"module", "bob", "p2"}] = true

	opts := pipelineOptions()
	opts.Vulns, opts.Defaults = true, true
	s, results := runPipeline(t, opts, pipelineModule(sc))

	want := []call{
		probeCall,
		// A check stops at its first hit: anon:anon is never tried.
		{"no-auth", "", ""},
		{"no-auth", "guest", ""},
		{"backdoor", "x", "y"},
		// Known defaults are all tried, hit or not.
		{"module", "admin", "admin"},
		{"module", "admin", "1234"},
	}
	assertCalls(t, sc, append(want, wordlistCalls...))

	// A vulnerability is reported under the check's name, a credential under
	// the module's.
	assertFound(t, results, []found{
		{"no-auth", "guest", ""},
		{"svc", "admin", "admin"},
		{"svc", "bob", "p2"},
	})
	if got := s.Attempts.Load(); got != 10 {
		t.Errorf("attempts = %d, want 10 (3 check, 2 default, 5 wordlist)", got)
	}
}

func TestPipelineWithVulnsOnlySkipsTheWordlist(t *testing.T) {
	sc := newScript()

	opts := pipelineOptions()
	opts.Vulns = true
	s, results := runPipeline(t, opts, pipelineModule(sc))

	assertCalls(t, sc, []call{
		probeCall,
		{"no-auth", "", ""},
		{"no-auth", "guest", ""},
		{"no-auth", "anon", "anon"},
		{"backdoor", "x", "y"},
		{"module", "admin", "admin"},
		{"module", "admin", "1234"},
	})
	assertFound(t, results, nil)
	if got := s.Attempts.Load(); got != 6 {
		t.Errorf("attempts = %d, want 6", got)
	}
}

func TestPipelineReportsADefaultCredentialTheProbeFinds(t *testing.T) {
	sc := newScript()
	sc.accept[probeCall] = true

	_, results := runPipeline(t, pipelineOptions(), pipelineModule(sc))

	// Without -f the wordlist still runs after the probe's hit.
	assertCalls(t, sc, append([]call{probeCall}, wordlistCalls...))
	assertFound(t, results, []found{{"svc", "root", "root"}})
}

func TestPipelineStopOnSuccessEndsTheTargetAtTheFirstHit(t *testing.T) {
	stages := []struct {
		name      string
		hit       call
		wantCalls []call
		wantFound found
	}{
		{
			name:      "probe",
			hit:       probeCall,
			wantCalls: []call{probeCall},
			wantFound: found{"svc", "root", "root"},
		},
		{
			name:      "vulnerability check",
			hit:       call{"no-auth", "", ""},
			wantCalls: []call{probeCall, {"no-auth", "", ""}},
			wantFound: found{"no-auth", "", ""},
		},
		{
			name: "known default",
			hit:  call{"module", "admin", "admin"},
			wantCalls: []call{
				probeCall,
				{"no-auth", "", ""}, {"no-auth", "guest", ""}, {"no-auth", "anon", "anon"},
				{"backdoor", "x", "y"},
				{"module", "admin", "admin"},
			},
			wantFound: found{"svc", "admin", "admin"},
		},
	}

	for _, flag := range []string{"per host", "global"} {
		for _, stage := range stages {
			t.Run(flag+"/"+stage.name, func(t *testing.T) {
				sc := newScript()
				sc.accept[stage.hit] = true

				opts := pipelineOptions()
				opts.Vulns, opts.Defaults = true, true
				opts.StopOnSuccess = flag == "per host"
				opts.GlobalStop = flag == "global"
				s, results := runPipeline(t, opts, pipelineModule(sc))

				assertCalls(t, sc, stage.wantCalls)
				assertFound(t, results, []found{stage.wantFound})
				if got := s.globalDone.Load(); got != opts.GlobalStop {
					t.Errorf("run-wide stop = %v, want %v", got, opts.GlobalStop)
				}
			})
		}
	}
}

func TestPipelineDropsATargetThatNeverAnswers(t *testing.T) {
	sc := newScript()
	sc.errs[probeCall] = errors.New("connection refused")

	opts := pipelineOptions()
	opts.Vulns, opts.Defaults = true, true
	s, results := runPipeline(t, opts, pipelineModule(sc))

	// Once with encryption, once without, then nothing.
	assertCalls(t, sc, []call{probeCall, probeCall})
	assertFound(t, results, nil)
	if got := s.Attempts.Load(); got != 0 {
		t.Errorf("attempts = %d, want 0", got)
	}
}

func TestPipelineVerboseLinesNameTheStageAndOutcome(t *testing.T) {
	var out bytes.Buffer
	logger.SetOutput(&out)
	logger.SetVerbose(true)
	t.Cleanup(func() {
		logger.SetVerbose(false)
		logger.SetOutput(os.Stdout)
	})

	sc := newScript()
	sc.accept[call{"no-auth", "guest", ""}] = true
	sc.accept[call{"module", "admin", "admin"}] = true
	sc.errs[call{"module", "alice", "p1"}] = errors.New("connection reset")
	sc.accept[call{"module", "bob", "p2"}] = true

	opts := pipelineOptions()
	opts.Vulns, opts.Defaults, opts.Verbose = true, true, true
	runPipeline(t, opts, pipelineModule(sc))

	var verbose []string
	for line := range strings.SplitSeq(out.String(), "\n") {
		if attempt, ok := strings.CutPrefix(line, "[VERBOSE] "); ok {
			verbose = append(verbose, attempt)
		}
	}
	want := []string{
		"no-auth 127.0.0.1:22 : -> FAIL",
		"no-auth 127.0.0.1:22 guest: -> SUCCESS",
		"backdoor 127.0.0.1:22 x:y -> FAIL",
		"svc 127.0.0.1:22 admin:admin -> SUCCESS",
		"svc 127.0.0.1:22 admin:1234 -> FAIL",
		"svc 127.0.0.1:22 carol:c1 -> FAIL",
		"svc 127.0.0.1:22 alice:p1 -> ERROR",
		"svc 127.0.0.1:22 bob:p1 -> FAIL",
		"svc 127.0.0.1:22 alice:p2 -> FAIL",
		"svc 127.0.0.1:22 bob:p2 -> SUCCESS",
	}
	if !reflect.DeepEqual(verbose, want) {
		t.Errorf("verbose lines:\n got %q\nwant %q", verbose, want)
	}
}

// TestFormOptionsReachTheModule: the http-form module cannot take its settings
// through the handler signature, so the scanner hands them over on the target.
func TestFormOptionsReachTheModule(t *testing.T) {
	s := newTestScanner(&Options{
		FormPath: "/auth/signin", FormUser: "login", FormPass: "pwd",
		FormFail: "Invalid credentials", FormSuccess: "Welcome back", FormExtra: "csrf=abc",
	})
	target := newTestTarget("127.0.0.1", 80)
	s.annotateTarget(target)

	want := map[string]string{
		modules.FormPathKey:    "/auth/signin",
		modules.FormUserKey:    "login",
		modules.FormPassKey:    "pwd",
		modules.FormFailKey:    "Invalid credentials",
		modules.FormSuccessKey: "Welcome back",
		modules.FormExtraKey:   "csrf=abc",
	}
	for key, value := range want {
		if got, _ := target.GetExtra(key); got != value {
			t.Errorf("target extra %q = %q, want %q", key, got, value)
		}
	}

	// Options left empty must not shadow the module's own defaults.
	bare := newTestTarget("127.0.0.1", 80)
	newTestScanner(&Options{}).annotateTarget(bare)
	for key := range want {
		if got, set := bare.GetExtra(key); set {
			t.Errorf("target extra %q was set to %q although no option was given", key, got)
		}
	}
}

// TestGlobalStopLeavesTheRemainingTargetsAlone: -F ends the whole run at the
// first hit, so nothing may be sent to the hosts still queued behind the one
// that produced it.
func TestGlobalStopLeavesTheRemainingTargetsAlone(t *testing.T) {
	rec := &recorder{}
	module := &modules.Module{
		DefaultPort:     22,
		Handler:         accepting(rec, modules.Credential{Username: "root", Password: "root"}),
		DefaultUsername: "root",
		DefaultPassword: "root",
	}

	s := newTestScanner(&Options{
		Command: "svc", GlobalStop: true,
		UsernameList: []string{"a"}, PasswordList: []string{"b"},
	})
	for port := 22; port < 27; port++ {
		s.Targets <- newTestTarget("127.0.0.1", port)
	}
	close(s.Targets)

	var wg sync.WaitGroup
	wg.Add(1)
	go s.ParallelHandler(context.Background(), &wg, module)
	wg.Wait()
	close(s.Results)

	want := []recordedAttempt{{Target: "127.0.0.1:22", Username: "root", Password: "root"}}
	if got := rec.snapshot(); !reflect.DeepEqual(got, want) {
		t.Errorf("attempts after the first hit:\n got %+v\nwant %+v", got, want)
	}
	if got := len(s.Results); got != 1 {
		t.Errorf("%d results were reported, want 1", got)
	}
}

// TestPipelineNeverReportsTheReachabilityProbe: modules that are probed for
// reachability only are sent a principal made up on the spot. A service that
// says yes to it, as a catch-all mail server does to any address, has not
// handed over a credential.
func TestPipelineNeverReportsTheReachabilityProbe(t *testing.T) {
	kinds := map[string]modules.Module{
		"a module that is given no password":          {UsernameOnly: true},
		"a module that opts out of the default probe": {SkipDefaultCredProbe: true, DefaultUsername: "root", DefaultPassword: "root"},
	}

	for name, module := range kinds {
		t.Run(name, func(t *testing.T) {
			rec := &recorder{}
			record := rec.handler()
			module.DefaultPort = 25
			module.Handler = func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *modules.Target, cred *modules.Credential) (bool, error) {
				_, _ = record(ctx, dialer, timeout, target, cred)
				return true, nil
			}

			opts := &Options{Command: "svc", Threads: 1, UsernameList: []string{"alice"}, PasswordList: []string{"p1"}}
			_, results := runPipeline(t, opts, &module)

			attempts := rec.snapshot()
			if len(attempts) != 2 || attempts[0].Username == "alice" || attempts[0].Username == "root" {
				t.Fatalf("attempts = %+v, want a probe as a made-up principal and then alice", attempts)
			}
			assertFound(t, results, []found{{"svc", "alice", "p1"}})
		})
	}
}

// TestRunOptionsReachTheModuleFromTheFirstProbeOn: options such as --domain
// and --database travel to a module on the target. Whichever way a target
// reaches a module, it has to carry them already, the reachability probe
// included: the Kerberos modules cannot even ask without a realm, nor the
// Oracle one without a database.
func TestRunOptionsReachTheModuleFromTheFirstProbeOn(t *testing.T) {
	type options struct{ realm, database string }
	var (
		mu   sync.Mutex
		seen []options
	)
	handler := func(_ context.Context, _ *utils.ProxyAwareDialer, _ time.Duration, target *modules.Target, _ *modules.Credential) (bool, error) {
		realm, _ := target.GetExtra(modules.TargetDomainKey)
		database, _ := target.GetExtra(modules.TargetDatabaseKey)
		mu.Lock()
		seen = append(seen, options{realm, database})
		mu.Unlock()
		return false, nil
	}
	module := modules.Module{DefaultPort: 88, Handler: handler}

	paths := map[string]func(t *testing.T, opts *Options){
		"a module run": func(t *testing.T, opts *Options) {
			runPipeline(t, opts, &module)
		},
		"a spray": func(t *testing.T, opts *Options) {
			registerTestModule(t, "optionstest-spray", module)
			opts.Spray, opts.Delay, opts.NoStats, opts.Timeout = true, time.Millisecond, true, time.Second
			if err := newSprayScanner(opts).RunSpray(context.Background(), "optionstest-spray", "127.0.0.1:88"); err != nil {
				t.Fatalf("RunSpray: %v", err)
			}
		},
	}

	for name, run := range paths {
		t.Run(name, func(t *testing.T) {
			seen = nil
			run(t, &Options{
				Command: "svc", Threads: 1, Domain: "corp.local", Database: "XEPDB1",
				UsernameList: []string{"alice"}, PasswordList: []string{"p1"},
			})

			// The probe and the one wordlist pair.
			if len(seen) != 2 {
				t.Fatalf("the module was called %d time(s), want 2", len(seen))
			}
			for i, got := range seen {
				if want := (options{"corp.local", "XEPDB1"}); got != want {
					t.Errorf("call %d saw %+v, want %+v", i+1, got, want)
				}
			}
		})
	}
}
