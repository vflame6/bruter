package scanner

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vflame6/bruter/scanner/modules"
	"github.com/vflame6/bruter/utils"
)

// mockHandler returns a ModuleHandler that succeeds for a specific credential pair.
func mockHandler(successUser, successPass string) modules.ModuleHandler {
	return func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *modules.Target, cred *modules.Credential) (bool, error) {
		if cred.Username == successUser && cred.Password == successPass {
			return true, nil
		}
		return false, nil
	}
}

// errorHandler returns an error on every attempt.
func errorHandler() modules.ModuleHandler {
	return func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *modules.Target, cred *modules.Credential) (bool, error) {
		return false, net.UnknownNetworkError("mock error")
	}
}

func newTestTarget(ip string, port int) *modules.Target {
	return &modules.Target{
		IP:             net.ParseIP(ip),
		Port:           port,
		OriginalTarget: ip,
		Encryption:     true,
	}
}

func newTestScanner(opts *Options) *Scanner {
	if opts.Parallel == 0 {
		opts.Parallel = 1
	}
	if opts.Threads == 0 {
		opts.Threads = 1
	}
	return &Scanner{
		Opts:       opts,
		Targets:    make(chan *modules.Target, 10),
		Results:    make(chan *Result, 10),
		Attempts:   &atomic.Int64{},
		Successes:  &atomic.Int64{},
		globalDone: &atomic.Bool{},
		unanswered: newUnanswered(),
	}
}

func TestThreadHandler_ContextCancellation(t *testing.T) {
	var counter atomic.Int64
	// Slow handler so cancellation has time to fire
	handler := func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *modules.Target, cred *modules.Credential) (bool, error) {
		counter.Add(1)
		time.Sleep(2 * time.Millisecond)
		return false, nil
	}

	s := newTestScanner(&Options{Threads: 1})
	target := newTestTarget("127.0.0.1", 22)

	creds := make(chan *modules.Credential, 200)
	for range 200 {
		creds <- &modules.Credential{Username: "user", Password: "pass"}
	}
	close(creds)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go s.ThreadHandler(ctx, &wg, creds, handler, target)
	wg.Wait()

	if counter.Load() >= 200 {
		t.Errorf("expected cancellation to stop early, but processed all %d", counter.Load())
	}
}

// TestSendCredentialsStopsWhenToldTo: the sender closes the channel and
// returns as soon as the target is done with, or the run is cancelled, with
// most of the list still unsent and nobody reading.
func TestSendCredentialsStopsWhenToldTo(t *testing.T) {
	users := make([]string, 100)
	passwords := make([]string, 100)
	for i := range users {
		users[i] = "u"
		passwords[i] = "p"
	}

	for _, by := range []string{"the done channel", "the context"} {
		t.Run(by, func(t *testing.T) {
			creds := make(chan *modules.Credential) // unbuffered to block
			done := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			go func() {
				time.Sleep(10 * time.Millisecond)
				if by == "the context" {
					cancel()
				} else {
					close(done)
				}
			}()

			SendCredentials(ctx, creds, users, passwords, nil, OrderPassword, done)

			if _, ok := <-creds; ok {
				t.Error("expected the credentials channel to be closed")
			}
		})
	}
}

// TestNewScannerRejectsBadCounts gives every case otherwise valid options, so
// the count under test is the only thing that can be refused.
func TestNewScannerRejectsBadCounts(t *testing.T) {
	cases := []struct {
		name     string
		spoil    func(o *Options)
		wantText string
	}{
		{"no concurrent services", func(o *Options) { o.ConcurrentServices = 0 }, "concurrency"},
		{"no concurrent hosts", func(o *Options) { o.Parallel = 0 }, "concurrency"},
		{"negative concurrent hosts", func(o *Options) { o.Parallel = -1 }, "concurrency"},
		{"no threads", func(o *Options) { o.Threads = 0 }, "concurrency"},
		{"negative retries", func(o *Options) { o.Retries = -1 }, "retries"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := &Options{ConcurrentServices: 1, Parallel: 1, Threads: 1, Timeout: time.Second}
			tc.spoil(opts)

			_, err := NewScanner(opts)
			if err == nil {
				t.Fatal("NewScanner accepted the options")
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("error = %q, want one about %s", err, tc.wantText)
			}
		})
	}
}

// TestNewScannerRefusesAnInterfaceItCannotUse: --iface says where the
// attempts are to leave from, a VPN tunnel as a rule. If that interface is
// down or misspelt, carrying on over the default route would send them from
// the one address the operator meant to keep out of it.
func TestNewScannerRefusesAnInterfaceItCannotUse(t *testing.T) {
	_, err := NewScanner(&Options{
		ConcurrentServices: 1, Parallel: 1, Threads: 1, Timeout: time.Second,
		Iface: "bruter-no-such-if0",
	})
	if err == nil {
		t.Fatal("NewScanner went on without the interface it was told to use")
	}
	if !strings.Contains(err.Error(), "bruter-no-such-if0") {
		t.Errorf("error = %q, want it to name the interface", err)
	}
}

// TestProbe_FallbackToPlaintext: a target that gives no answer with
// encryption is asked once more without, and is worked on that way from
// then on.
func TestProbe_FallbackToPlaintext(t *testing.T) {
	callCount := 0
	// First call (encrypted) fails, second call (plaintext) succeeds
	handler := func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *modules.Target, cred *modules.Credential) (bool, error) {
		callCount++
		if target.Encryption {
			return false, net.UnknownNetworkError("tls failed")
		}
		return false, nil // reachable but no default creds match
	}
	module := &modules.Module{
		Handler:         handler,
		DefaultUsername: "root",
		DefaultPassword: "root",
	}

	s := newTestScanner(&Options{Threads: 1})
	target := newTestTarget("127.0.0.1", 22)

	reachable, defaultCreds, _ := s.probe(context.Background(), module, target)

	if !reachable {
		t.Error("expected reachable=true on plaintext fallback")
	}
	if defaultCreds {
		t.Error("expected defaultCreds=false")
	}
	if target.Encryption {
		t.Error("encryption should be false after fallback")
	}
	if callCount != 2 {
		t.Errorf("expected 2 handler calls, got %d", callCount)
	}
}

func TestStop_ClosesOutputFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "bruter_stop_test_*")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}

	s := newTestScanner(&Options{Threads: 1, OutputFile: f})
	s.Stop()

	if s.Opts.OutputFile != nil {
		t.Error("OutputFile should be nil after Stop")
	}

	// Double stop should not panic
	s.Stop()
}
