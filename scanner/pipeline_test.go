package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
	mu      sync.Mutex
	calls   []call
	accept  map[call]bool
	errs    map[call]error
	errOnce map[call]error // for the first such call only
}

func newScript() *script {
	return &script{accept: map[call]bool{}, errs: map[call]error{}, errOnce: map[call]error{}}
}

// madeUp is how a script records a call with a credential the scanner made up
// on the spot, whatever random principal it was.
const madeUp = "<made up>"

func (s *script) handler(via string) modules.ModuleHandler {
	return func(_ context.Context, _ *utils.ProxyAwareDialer, _ time.Duration, _ *modules.Target, cred *modules.Credential) (bool, error) {
		c := call{via, cred.Username, cred.Password}
		if len(cred.Username) == 16 && len(cred.Password) == 16 {
			c = call{via, madeUp, madeUp}
		}

		s.mu.Lock()
		defer s.mu.Unlock()
		s.calls = append(s.calls, c)
		if err, ok := s.errOnce[c]; ok {
			delete(s.errOnce, c)
			return false, err
		}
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
	probeCall  = call{"module", "root", "root"}
	madeUpCall = call{"module", madeUp, madeUp}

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

	// A yes to the default credential is put to the test with a made-up one,
	// which this target turns down. Without -f the wordlist still runs after
	// the probe's hit.
	assertCalls(t, sc, append([]call{probeCall, madeUpCall}, wordlistCalls...))
	assertFound(t, results, []found{{"svc", "root", "root"}})
}

// TestPipelineReportsATargetThatAcceptsAnyCredential: a server with
// authentication switched off, or a honeypot, says yes to whatever it is sent.
// A yes from it names no credential, and reporting the first one tried, or the
// whole wordlist, would be wrong every time. The finding is that it checks
// none, and nothing more is tried on it.
func TestPipelineReportsATargetThatAcceptsAnyCredential(t *testing.T) {
	everything := func(sc *script) {
		sc.accept[probeCall], sc.accept[madeUpCall] = true, true
		for _, c := range wordlistCalls {
			sc.accept[c] = true
		}
		sc.accept[call{"module", "admin", "admin"}] = true
	}

	t.Run("a module run", func(t *testing.T) {
		sc := newScript()
		everything(sc)

		s, results := runPipeline(t, pipelineOptions(), pipelineModule(sc))

		assertCalls(t, sc, []call{probeCall, madeUpCall})
		assertFound(t, results, []found{{AnyCredentialCheck, "", ""}})
		if got := s.Attempts.Load(); got != 0 {
			t.Errorf("attempts = %d, want 0: the wordlist was not to run", got)
		}
	})

	// The module's checks have handlers of their own and still have their
	// say; its known defaults go through the handler that accepts anything.
	t.Run("with --vulns and --defaults", func(t *testing.T) {
		sc := newScript()
		everything(sc)

		opts := pipelineOptions()
		opts.Vulns, opts.Defaults = true, true
		_, results := runPipeline(t, opts, pipelineModule(sc))

		assertCalls(t, sc, []call{
			probeCall, madeUpCall,
			{"no-auth", "", ""}, {"no-auth", "guest", ""}, {"no-auth", "anon", "anon"},
			{"backdoor", "x", "y"},
		})
		assertFound(t, results, []found{{AnyCredentialCheck, "", ""}})
	})

	// The made-up credential could not be put to the target, so there is
	// nothing against the default one.
	t.Run("unless the made-up credential gets no answer", func(t *testing.T) {
		sc := newScript()
		sc.accept[probeCall] = true
		sc.errs[madeUpCall] = errors.New("connection reset by peer")

		_, results := runPipeline(t, pipelineOptions(), pipelineModule(sc))

		assertCalls(t, sc, append([]call{probeCall, madeUpCall}, wordlistCalls...))
		assertFound(t, results, []found{{"svc", "root", "root"}})
	})
}

// TestRunEndsByNamingWhatItCouldNotTest: a credential whose attempts all
// ended in errors was not refused, and a run that says nothing of it leaves
// the operator to take it for a wrong one. The end of the run names the
// targets and how to get at what is left.
func TestRunEndsByNamingWhatItCouldNotTest(t *testing.T) {
	report := func(resumeFile string, fill func(u *unanswered)) string {
		var out bytes.Buffer
		logger.SetOutput(&out)
		defer logger.SetOutput(os.Stdout)

		u := newUnanswered()
		fill(u)
		u.report(resumeFile)
		return out.String()
	}

	t.Run("nothing to say", func(t *testing.T) {
		if said := report("", func(*unanswered) {}); said != "" {
			t.Errorf("the run ends with %q, want nothing", said)
		}
	})

	t.Run("by target", func(t *testing.T) {
		said := report("", func(u *unanswered) {
			u.add("10.0.0.5:22", 2, false)
			u.add("10.0.0.5:22", 1, false)
			u.add("10.0.0.9:22", 30, true)
		})
		for _, want := range []string{
			"10.0.0.5:22: 3 credential(s) got no answer and were not tested",
			"10.0.0.9:22: 30 credential(s) got no answer, and the host was given up on with the rest of its list untried",
			"run with --resume FILE to have a later run try only what is left",
		} {
			if !strings.Contains(said, want) {
				t.Errorf("the run ends with %q, want it to hold %q", said, want)
			}
		}
	})

	// Checks are named apart from credentials: no checkpoint holds them,
	// and a later run makes them again in any case.
	t.Run("checks by name", func(t *testing.T) {
		said := report("", func(u *unanswered) {
			u.addCheck("10.0.0.5:22", "no-auth")
			u.addCheck("10.0.0.5:22", "backdoor")
			u.add("10.0.0.9:22", 2, false)
		})
		for _, want := range []string{
			"10.0.0.5:22: no answer to the check(s) no-auth, backdoor: not made, so they say nothing about the target",
			"10.0.0.9:22: 2 credential(s) got no answer and were not tested",
			"run with --resume FILE",
		} {
			if !strings.Contains(said, want) {
				t.Errorf("the run ends with %q, want it to hold %q", said, want)
			}
		}

		said = report("", func(u *unanswered) { u.addCheck("10.0.0.5:22", "no-auth") })
		if strings.Contains(said, "--resume") || strings.Contains(said, "credential(s)") {
			t.Errorf("the run ends with %q, want no word of credentials or of resuming", said)
		}
	})

	t.Run("with a checkpoint", func(t *testing.T) {
		said := report("run.state", func(u *unanswered) { u.add("10.0.0.5:22", 1, false) })
		if want := "the same command with --resume run.state tries them again"; !strings.Contains(said, want) {
			t.Errorf("the run ends with %q, want it to hold %q", said, want)
		}
	})

	t.Run("no more targets by name than fit a screen", func(t *testing.T) {
		said := report("", func(u *unanswered) {
			for i := range unansweredShown + 7 {
				u.add(fmt.Sprintf("10.0.1.%d:22", i), 1, false)
			}
		})
		if got := strings.Count(said, "got no answer and were not tested"); got != unansweredShown {
			t.Errorf("%d targets are named, want %d", got, unansweredShown)
		}
		if want := "and 7 more target(s)"; !strings.Contains(said, want) {
			t.Errorf("the run ends with %q, want it to hold %q", said, want)
		}
	})
}

// TestRunSaysAtItsEndWhatItCouldNotTest: the count is of no use to an
// operator who is not shown it. The end of a run is where it is shown, after
// the totals.
func TestRunSaysAtItsEndWhatItCouldNotTest(t *testing.T) {
	var out bytes.Buffer
	logger.SetOutput(&out)
	defer logger.SetOutput(os.Stdout)

	s := newTestScanner(pipelineOptions())
	s.unanswered.add("10.0.0.5:22", 3, false)
	(&run{scanner: s}).end(context.Background())

	said := out.String()
	done, untested := strings.Index(said, "Done: "), strings.Index(said, "10.0.0.5:22: 3 credential(s) got no answer and were not tested")
	if done < 0 || untested < done {
		t.Errorf("the run ends with %q, want the totals and then what was not tested", said)
	}
}

// TestPipelineGoesOnToTheChecksOfAServiceThatAsksForNoCredential: a module can
// tell that a service wants no credential of anybody, which leaves none to
// find on it. That is an answer, not a host that could not be reached: the
// wordlist is pointless there, but the module's checks are what report a
// service like that.
func TestPipelineGoesOnToTheChecksOfAServiceThatAsksForNoCredential(t *testing.T) {
	open := fmt.Errorf("svc: the server asks for no password: %w", modules.ErrNothingToTest)

	t.Run("with --vulns", func(t *testing.T) {
		sc := newScript()
		sc.errs[probeCall] = open
		sc.accept[call{"no-auth", "", ""}] = true

		opts := pipelineOptions()
		opts.Vulns, opts.Defaults = true, true
		s, results := runPipeline(t, opts, pipelineModule(sc))

		// The probe once: it was answered, so there is no asking again in
		// plaintext. Then the checks, and neither the module's known
		// defaults nor the wordlist.
		assertCalls(t, sc, []call{probeCall, {"no-auth", "", ""}, {"backdoor", "x", "y"}})
		assertFound(t, results, []found{{"no-auth", "", ""}})
		if got := s.unanswered.total(); got != 0 {
			t.Errorf("%d credential(s) counted as untested, want none", got)
		}
	})

	// The checks are all there is to do on such a target, and what they find
	// is why the wordlist did not run. They are made whether asked for or
	// not: a console notice alone leaves the results without the finding.
	t.Run("without", func(t *testing.T) {
		sc := newScript()
		sc.errs[probeCall] = open
		sc.accept[call{"no-auth", "", ""}] = true

		s, results := runPipeline(t, pipelineOptions(), pipelineModule(sc))

		assertCalls(t, sc, []call{probeCall, {"no-auth", "", ""}, {"backdoor", "x", "y"}})
		assertFound(t, results, []found{{"no-auth", "", ""}})
		if got := s.unanswered.total(); got != 0 {
			t.Errorf("%d credential(s) counted as untested, want none", got)
		}
	})

	// A module may only find out with a credential of the list, where the
	// probe's was answered like any other. The rest of the list is as
	// pointless then: it ends there, nothing is tried again or counted as
	// unanswered or against the host, and the checks have their say.
	t.Run("found out in the middle of the list", func(t *testing.T) {
		sc := newScript()
		sc.errs[wordlistCalls[1]] = open

		opts := pipelineOptions()
		opts.Retries = 1
		s, results := runPipeline(t, opts, pipelineModule(sc))

		assertCalls(t, sc, []call{
			probeCall, wordlistCalls[0], wordlistCalls[1],
			{"no-auth", "", ""}, {"no-auth", "guest", ""}, {"no-auth", "anon", "anon"}, {"backdoor", "x", "y"},
		})
		assertFound(t, results, nil)
		if got := s.unanswered.total(); got != 0 {
			t.Errorf("%d credential(s) counted as untested, want none", got)
		}
	})

	// With --vulns the checks were made before the list, and are not made twice.
	t.Run("found out in the middle of the list, after the checks", func(t *testing.T) {
		sc := newScript()
		sc.errs[wordlistCalls[1]] = open

		opts := pipelineOptions()
		opts.Vulns, opts.Defaults = true, true
		_, _ = runPipeline(t, opts, pipelineModule(sc))

		assertCalls(t, sc, []call{
			probeCall,
			{"no-auth", "", ""}, {"no-auth", "guest", ""}, {"no-auth", "anon", "anon"}, {"backdoor", "x", "y"},
			{"module", "admin", "admin"}, {"module", "admin", "1234"},
			wordlistCalls[0], wordlistCalls[1],
		})
	})
}

// TestPipelineTriesAgainACheckThatGotNoAnswer: a check whose attempt ends in
// an error has not been made, and a run that leaves it at that reports
// nothing where the finding may be. It is made once more when the other
// checks are through, and what gets no answer then either is named at the end
// of the run.
func TestPipelineTriesAgainACheckThatGotNoAnswer(t *testing.T) {
	reset := errors.New("connection reset by peer")
	checks := []call{{"no-auth", "", ""}, {"no-auth", "guest", ""}, {"no-auth", "anon", "anon"}, {"backdoor", "x", "y"}}
	defaults := []call{{"module", "admin", "admin"}, {"module", "admin", "1234"}}
	vulns := func() *Options {
		opts := pipelineOptions()
		opts.Vulns = true // and no wordlist
		return opts
	}
	reportOf := func(s *Scanner) string {
		var out bytes.Buffer
		logger.SetOutput(&out)
		defer logger.SetOutput(os.Stdout)
		s.unanswered.report("")
		return out.String()
	}

	t.Run("and makes the finding the first try lost", func(t *testing.T) {
		sc := newScript()
		sc.accept[checks[3]] = true
		sc.errOnce[checks[3]] = reset

		s, results := runPipeline(t, vulns(), pipelineModule(sc))

		// Again once the checks are through, and before anything else.
		assertCalls(t, sc, append(append(append([]call{probeCall}, checks...), checks[3]), defaults...))
		assertFound(t, results, []found{{"backdoor", "x", "y"}})
		if said := reportOf(s); said != "" {
			t.Errorf("the run ends with %q, want nothing", said)
		}
	})

	t.Run("and names the check that got no answer either time", func(t *testing.T) {
		sc := newScript()
		sc.errs[checks[3]] = reset

		s, results := runPipeline(t, vulns(), pipelineModule(sc))

		assertCalls(t, sc, append(append(append([]call{probeCall}, checks...), checks[3]), defaults...))
		assertFound(t, results, nil)
		said := reportOf(s)
		if want := "127.0.0.1:22: no answer to the check(s) backdoor"; !strings.Contains(said, want) {
			t.Errorf("the run ends with %q, want it to hold %q", said, want)
		}
		// Nothing a later run with --resume would do differently.
		if strings.Contains(said, "--resume") || s.unanswered.total() != 0 {
			t.Errorf("the run ends with %q and %d untested credential(s), want no word of credentials", said, s.unanswered.total())
		}
	})

	// One of a check's credentials got no answer and another was accepted:
	// the check has fired, and there is nothing to make again.
	t.Run("but not a check that has fired", func(t *testing.T) {
		sc := newScript()
		sc.errs[checks[0]] = reset
		sc.accept[checks[1]] = true

		s, results := runPipeline(t, vulns(), pipelineModule(sc))

		assertCalls(t, sc, append([]call{probeCall, checks[0], checks[1], checks[3]}, defaults...))
		assertFound(t, results, []found{{"no-auth", "guest", ""}})
		if said := reportOf(s); said != "" {
			t.Errorf("the run ends with %q, want nothing", said)
		}
	})

	// A check that cannot be made on the service has been answered: its
	// module has said why on the console.
	t.Run("nor one the module says cannot be made", func(t *testing.T) {
		sc := newScript()
		sc.errs[checks[3]] = fmt.Errorf("svc: the server takes another kind of logon: %w", modules.ErrNothingToTest)

		s, _ := runPipeline(t, vulns(), pipelineModule(sc))

		assertCalls(t, sc, append(append([]call{probeCall}, checks...), defaults...))
		if said := reportOf(s); said != "" {
			t.Errorf("the run ends with %q, want nothing", said)
		}
	})
}

// TestPipelineTriesAgainWhatGotNoAnswer: an attempt that ends in an error has
// not tested its credential, and leaving it at that can skip the one that is
// valid. Each such credential is tried once more when the rest of the list is
// done, one at a time.
func TestPipelineTriesAgainWhatGotNoAnswer(t *testing.T) {
	alice := call{"module", "alice", "p1"}

	t.Run("and finds the credential the first pass lost", func(t *testing.T) {
		sc := newScript()
		sc.accept[alice] = true
		sc.errOnce[alice] = errors.New("connection reset by peer")

		s, results := runPipeline(t, pipelineOptions(), pipelineModule(sc))

		assertCalls(t, sc, append(append([]call{probeCall}, wordlistCalls...), alice))
		assertFound(t, results, []found{{"svc", "alice", "p1"}})
		// Five pairs were tried; trying one of them again is not a sixth.
		if got := s.Attempts.Load(); got != 5 {
			t.Errorf("attempts = %d, want 5", got)
		}
		if got := s.unanswered.total(); got != 0 {
			t.Errorf("%d credential(s) counted as untested, want none", got)
		}
	})

	t.Run("and counts what got no answer either time", func(t *testing.T) {
		sc := newScript()
		sc.errs[alice] = errors.New("connection reset by peer")

		s, results := runPipeline(t, pipelineOptions(), pipelineModule(sc))

		assertCalls(t, sc, append(append([]call{probeCall}, wordlistCalls...), alice))
		assertFound(t, results, nil)
		if got := s.unanswered.total(); got != 1 {
			t.Errorf("%d credential(s) counted as untested, want 1", got)
		}
	})

	t.Run("a known default of the module included", func(t *testing.T) {
		admin := call{"module", "admin", "admin"}
		sc := newScript()
		sc.accept[admin] = true
		sc.errOnce[admin] = errors.New("connection reset by peer")

		opts := pipelineOptions()
		opts.Vulns = true // and no wordlist
		_, results := runPipeline(t, opts, pipelineModule(sc))

		assertFound(t, results, []found{{"svc", "admin", "admin"}})
		if last := sc.calls[len(sc.calls)-1]; last != admin {
			t.Errorf("the last attempt was %+v, want %+v tried again", last, admin)
		}
	})

	t.Run("but not on a target that was given up on", func(t *testing.T) {
		sc := newScript()
		for _, c := range wordlistCalls {
			sc.errs[c] = errors.New("connection reset by peer")
		}

		opts := pipelineOptions()
		opts.Retries = 2
		s, _ := runPipeline(t, opts, pipelineModule(sc))

		// The probe, and the two attempts it took to give up.
		assertCalls(t, sc, []call{probeCall, wordlistCalls[0], wordlistCalls[1]})
		if got := s.unanswered.total(); got != 2 {
			t.Errorf("%d credential(s) counted as untested, want 2", got)
		}
	})
}

// TestPipelineCountsWhatALockedAccountKeptFromBeingTested: a server that has
// locked an account answers every password for it alike, the right one
// included. Those passwords were not refused. They are counted as untested
// and kept out of the checkpoint, so that a later run tries them; they are
// not tried again in this one, where the answer would be the same, and they
// are not held against the host, which is answering as it should.
func TestPipelineCountsWhatALockedAccountKeptFromBeingTested(t *testing.T) {
	locked := fmt.Errorf("svc: account alice is locked: %w", modules.ErrAccountLocked)

	sc := newScript()
	sc.errs[call{"module", "alice", "p1"}] = locked
	sc.errs[call{"module", "alice", "p2"}] = locked
	sc.accept[call{"module", "bob", "p2"}] = true

	opts := pipelineOptions()
	opts.Retries = 1 // one error that counts would end the target
	state, err := OpenStateStore(tempCheckpoint(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	opts.State = state
	s, results := runPipeline(t, opts, pipelineModule(sc))

	// Every pair once, and none again.
	assertCalls(t, sc, append([]call{probeCall}, wordlistCalls...))
	assertFound(t, results, []found{{"svc", "bob", "p2"}})
	if got := s.Untested(); got != 2 {
		t.Errorf("%d credential(s) counted as untested, want alice's 2", got)
	}
	for _, c := range wordlistCalls {
		want := c.Username != "alice"
		if got := opts.State.Done("127.0.0.1", "svc", c.Username, c.Password); got != want {
			t.Errorf("checkpoint holds %s:%s: %v, want %v", c.Username, c.Password, got, want)
		}
	}

	var out bytes.Buffer
	logger.SetOutput(&out)
	defer logger.SetOutput(os.Stdout)
	s.unanswered.report("")
	for _, want := range []string{
		"127.0.0.1:22: 2 credential(s) were not tested: the server turned the account down before it looked at a password",
		"run with --resume FILE",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the run ends with %q, want it to hold %q", out.String(), want)
		}
	}
	if strings.Contains(out.String(), "got no answer") {
		t.Errorf("the run ends with %q, want no word of attempts without an answer", out.String())
	}
}

// TestPipelineCountsACredentialOnceThatMetALockOnItsSecondTry: the first
// attempt got no answer, and by the second the account was locked. The
// credential is one that was not tested, for the second reason.
func TestPipelineCountsACredentialOnceThatMetALockOnItsSecondTry(t *testing.T) {
	alice := call{"module", "alice", "p1"}
	sc := newScript()
	sc.errOnce[alice] = errors.New("connection reset by peer")
	sc.errs[alice] = fmt.Errorf("svc: account alice is locked: %w", modules.ErrAccountLocked)

	s, _ := runPipeline(t, pipelineOptions(), pipelineModule(sc))

	assertCalls(t, sc, append(append([]call{probeCall}, wordlistCalls...), alice))
	if got := s.Untested(); got != 1 {
		t.Errorf("%d credential(s) counted as untested, want 1", got)
	}

	var out bytes.Buffer
	logger.SetOutput(&out)
	defer logger.SetOutput(os.Stdout)
	s.unanswered.report("")
	if strings.Contains(out.String(), "got no answer") {
		t.Errorf("the run ends with %q, want the credential under the lock alone", out.String())
	}
}

// TestPipelineGoesOnWhenTheAccountOfTheProbeIsLocked: the default credential
// names an account, and the server may have locked it. That is an answer
// from the server, about one account: the target was reached, in the way it
// was asked, and the list is run on it.
func TestPipelineGoesOnWhenTheAccountOfTheProbeIsLocked(t *testing.T) {
	sc := newScript()
	sc.errs[probeCall] = fmt.Errorf("svc: account root is locked: %w", modules.ErrAccountLocked)
	sc.accept[call{"module", "bob", "p1"}] = true

	s, results := runPipeline(t, pipelineOptions(), pipelineModule(sc))

	// The probe once: it was answered, so there is no asking again in
	// plaintext.
	assertCalls(t, sc, append([]call{probeCall}, wordlistCalls...))
	assertFound(t, results, []found{{"svc", "bob", "p1"}})
	if got := s.Untested(); got != 1 {
		t.Errorf("%d credential(s) counted as untested, want the default one", got)
	}
}

func TestPipelineStopOnSuccessEndsTheTargetAtTheFirstHit(t *testing.T) {
	stages := []struct {
		name      string
		hit       call
		wantCalls []call
		wantFound found
	}{
		{
			name: "probe",
			hit:  probeCall,
			// The made-up credential is what tells the hit from a target
			// that accepts everything; it belongs to the probe.
			wantCalls: []call{probeCall, madeUpCall},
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
		{
			name: "wordlist",
			hit:  call{"module", "alice", "p1"},
			wantCalls: []call{
				probeCall,
				{"no-auth", "", ""}, {"no-auth", "guest", ""}, {"no-auth", "anon", "anon"},
				{"backdoor", "x", "y"},
				{"module", "admin", "admin"}, {"module", "admin", "1234"},
				// The rest of the list, bob and the second password, is left.
				{"module", "carol", "c1"}, {"module", "alice", "p1"},
			},
			wantFound: found{"svc", "alice", "p1"},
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
		// What got no answer is tried once more at the end.
		"svc 127.0.0.1:22 alice:p1 -> ERROR",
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

	// The hit, and the made-up credential that is put to the same host to
	// see what the hit is worth.
	got := rec.snapshot()
	if len(got) != 2 || got[0] != (recordedAttempt{Target: "127.0.0.1:22", Username: "root", Password: "root"}) || got[1].Target != "127.0.0.1:22" {
		t.Errorf("attempts = %+v, want the hit and one made-up credential, both on 127.0.0.1:22", got)
	}
	if got := len(s.Results); got != 1 {
		t.Errorf("%d results were reported, want 1", got)
	}
}

// TestPipelineTakesAYesToAMadeUpPrincipalForWhatItIs: modules that are probed
// for reachability only are sent a principal made up on the spot. A service
// that says yes to it, as a catch-all mail server does to any address, has not
// handed over a credential, and would say yes to every name on the list.
func TestPipelineTakesAYesToAMadeUpPrincipalForWhatItIs(t *testing.T) {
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
			if len(attempts) != 1 || attempts[0].Username == "alice" || attempts[0].Username == "root" {
				t.Fatalf("attempts = %+v, want a probe as a made-up principal and nothing after it", attempts)
			}
			assertFound(t, results, []found{{AnyCredentialCheck, "", ""}})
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
