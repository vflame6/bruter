package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/scanner/modules"
	"github.com/vflame6/bruter/utils"
)

// --- buildSprayRounds ---

func TestBuildSprayRoundsPasswordOrder(t *testing.T) {
	rounds := buildSprayRounds([]string{"alice", "bob"}, []string{"Autumn2026", "Winter2026"}, nil, OrderPassword)

	if len(rounds) != 2 {
		t.Fatalf("got %d rounds, want 2 (one per password): %+v", len(rounds), rounds)
	}
	if rounds[0].Key != "Autumn2026" || rounds[1].Key != "Winter2026" {
		t.Fatalf("round keys = %q, %q; want the passwords in wordlist order", rounds[0].Key, rounds[1].Key)
	}
	for i, round := range rounds {
		if len(round.Creds) != 2 {
			t.Fatalf("round %d holds %d creds, want one per username", i, len(round.Creds))
		}
		for _, cred := range round.Creds {
			if cred.Password != round.Key {
				t.Errorf("round %d (%q) contains password %q: a round must hold one password",
					i, round.Key, cred.Password)
			}
		}
	}
}

func TestBuildSprayRoundsUserOrder(t *testing.T) {
	rounds := buildSprayRounds([]string{"alice", "bob"}, []string{"p1", "p2", "p3"}, nil, OrderUser)

	if len(rounds) != 2 {
		t.Fatalf("got %d rounds, want 2 (one per username)", len(rounds))
	}
	if rounds[0].Key != "alice" || rounds[1].Key != "bob" {
		t.Fatalf("round keys = %q, %q; want usernames", rounds[0].Key, rounds[1].Key)
	}
	for i, round := range rounds {
		if len(round.Creds) != 3 {
			t.Fatalf("round %d holds %d creds, want one per password", i, len(round.Creds))
		}
		for _, cred := range round.Creds {
			if cred.Username != round.Key {
				t.Errorf("round %d (%q) contains username %q", i, round.Key, cred.Username)
			}
		}
	}
}

func TestBuildSprayRoundsDropsDuplicatePairs(t *testing.T) {
	// The combo list already carries alice:p1, so the matrix must not repeat it:
	// a duplicate attempt spends lockout budget and learns nothing.
	combos := []modules.Credential{{Username: "alice", Password: "p1"}}
	rounds := buildSprayRounds([]string{"alice", "bob"}, []string{"p1"}, combos, OrderPassword)

	var total int
	for _, round := range rounds {
		total += len(round.Creds)
	}
	if total != 2 {
		t.Fatalf("got %d attempts, want 2 (alice:p1 once, bob:p1 once)", total)
	}
	if len(rounds) != 1 {
		t.Fatalf("got %d rounds, want 1: combo and matrix share password p1", len(rounds))
	}
}

func TestBuildSprayRoundsEmptyInput(t *testing.T) {
	if rounds := buildSprayRounds(nil, nil, nil, OrderPassword); len(rounds) != 0 {
		t.Fatalf("got %d rounds from empty input, want 0", len(rounds))
	}
}

// --- userBudget ---

func TestUserBudgetEnforcesCap(t *testing.T) {
	b := NewAccountBudget(2)

	for i := 0; i < 2; i++ {
		if !b.reserve("alice") {
			t.Fatalf("attempt %d for alice was refused while under the cap", i+1)
		}
	}
	if b.reserve("alice") {
		t.Error("third attempt for alice was granted despite a cap of 2")
	}
	if !b.reserve("bob") {
		t.Error("bob was refused budget because alice ran out: the cap is per account")
	}
}

func TestUserBudgetUnlimitedWhenZero(t *testing.T) {
	b := NewAccountBudget(0)
	for i := 0; i < 100; i++ {
		if !b.reserve("alice") {
			t.Fatalf("attempt %d refused with the cap disabled", i+1)
		}
	}
}

func TestUserBudgetIgnoresEmptyUsername(t *testing.T) {
	// snmp and vnc carry the secret in the password field; there is no account
	// to lock, so an empty username must never exhaust the budget.
	b := NewAccountBudget(1)
	for i := 0; i < 10; i++ {
		if !b.reserve("") {
			t.Fatalf("attempt %d with an empty username was refused", i+1)
		}
	}
}

func TestUserBudgetRemaining(t *testing.T) {
	b := NewAccountBudget(1)
	users := []string{"alice", "bob", "carol"}

	if got := b.remaining(users); got != 3 {
		t.Fatalf("remaining = %d before any attempt, want 3", got)
	}
	b.reserve("alice")
	if got := b.remaining(users); got != 2 {
		t.Fatalf("remaining = %d after capping alice, want 2", got)
	}
	b.reserve("bob")
	b.reserve("carol")
	if got := b.remaining(users); got != 0 {
		t.Fatalf("remaining = %d after capping everyone, want 0", got)
	}
}

func TestUserBudgetConcurrentReserveRespectsCap(t *testing.T) {
	const cap = 50
	b := NewAccountBudget(cap)

	var granted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if b.reserve("alice") {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()

	if granted.Load() != cap {
		t.Fatalf("granted %d attempts under a cap of %d", granted.Load(), cap)
	}
}

// --- jitter ---

func TestJitterOffsetWithinBounds(t *testing.T) {
	const jitter = 5 * time.Minute
	for i := 0; i < 500; i++ {
		got := jitterOffset(jitter)
		if got < -jitter || got > jitter {
			t.Fatalf("jitterOffset = %s, outside +/-%s", got, jitter)
		}
	}
}

func TestJitterOffsetZero(t *testing.T) {
	if got := jitterOffset(0); got != 0 {
		t.Fatalf("jitterOffset(0) = %s, want 0", got)
	}
}

// --- option validation ---

func TestNewScannerSprayOptionValidation(t *testing.T) {
	base := func() *Options {
		return &Options{ConcurrentServices: 1, Parallel: 1, Threads: 1, Timeout: time.Second}
	}

	t.Run("order defaults to password", func(t *testing.T) {
		opts := base()
		s, err := NewScanner(opts)
		if err != nil {
			t.Fatalf("NewScanner: %v", err)
		}
		if s.Opts.Order != OrderPassword {
			t.Fatalf("Order = %q, want %q", s.Opts.Order, OrderPassword)
		}
	})

	t.Run("rejects unknown order", func(t *testing.T) {
		opts := base()
		opts.Order = "sideways"
		if _, err := NewScanner(opts); err == nil {
			t.Fatal("expected an error for an unknown --order value")
		}
	})

	t.Run("rejects jitter larger than delay", func(t *testing.T) {
		opts := base()
		opts.Delay = time.Minute
		opts.Jitter = 2 * time.Minute
		if _, err := NewScanner(opts); err == nil {
			t.Fatal("expected an error: jitter exceeding delay can only produce a negative wait")
		}
	})

	t.Run("rejects negative max attempts", func(t *testing.T) {
		opts := base()
		opts.MaxAttemptsPerUser = -1
		if _, err := NewScanner(opts); err == nil {
			t.Fatal("expected an error for a negative --max-attempts-per-user")
		}
	})
}

// --- RunSpray ---

// recorder captures every credential a module handler is asked to try.
type recorder struct {
	mu      sync.Mutex
	entries []recordedAttempt
}

type recordedAttempt struct {
	Target   string
	Username string
	Password string
}

func (r *recorder) handler() modules.ModuleHandler {
	return func(_ context.Context, _ *utils.ProxyAwareDialer, _ time.Duration, target *modules.Target, cred *modules.Credential) (bool, error) {
		r.mu.Lock()
		r.entries = append(r.entries, recordedAttempt{
			Target:   target.Addr(),
			Username: cred.Username,
			Password: cred.Password,
		})
		r.mu.Unlock()
		return false, nil
	}
}

func (r *recorder) snapshot() []recordedAttempt {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]recordedAttempt, len(r.entries))
	copy(out, r.entries)
	return out
}

// registerTestModule installs a module in the global registry for the duration
// of a test.
func registerTestModule(t *testing.T, name string, module modules.Module) {
	t.Helper()
	if _, exists := modules.Modules[name]; exists {
		t.Fatalf("module %q already exists; pick a name that cannot collide", name)
	}
	modules.Modules[name] = module
	t.Cleanup(func() { delete(modules.Modules, name) })
}

func newSprayScanner(opts *Options) *Scanner {
	s := newTestScanner(opts)
	// RunSpray drains Results itself, so give it room for the whole run.
	s.Results = make(chan *Result, 256)
	return s
}

func TestRunSprayFinishesEachPasswordBeforeTheNext(t *testing.T) {
	rec := &recorder{}
	registerTestModule(t, "spraytest-order", modules.Module{
		DefaultPort: 9, Handler: rec.handler(),
		DefaultUsername: "svc", DefaultPassword: "svc",
	})

	s := newSprayScanner(&Options{
		Parallel: 2, Threads: 2, Timeout: time.Second,
		Delay:        time.Millisecond,
		Order:        OrderPassword,
		Spray:        true,
		NoStats:      true,
		UsernameList: []string{"alice", "bob", "carol"},
		PasswordList: []string{"p1", "p2", "p3"},
	})

	if err := s.RunSpray(context.Background(), "spraytest-order", "127.0.0.1:9,127.0.0.2:9"); err != nil {
		t.Fatalf("RunSpray: %v", err)
	}

	users := map[string]bool{"alice": true, "bob": true, "carol": true}

	// The guarantee: once a later password appears, no earlier one may come
	// back — across every host, not just within one.
	var order []string
	seen := make(map[string]bool)
	for _, entry := range rec.snapshot() {
		if !users[entry.Username] {
			continue // reachability probe, checked separately
		}
		if !seen[entry.Password] {
			seen[entry.Password] = true
			order = append(order, entry.Password)
			continue
		}
		if entry.Password != order[len(order)-1] {
			t.Fatalf("password %q was retried after the spray moved on to %q; rounds overlapped",
				entry.Password, order[len(order)-1])
		}
	}

	if len(order) != 3 {
		t.Fatalf("observed %d distinct passwords (%v), want 3", len(order), order)
	}
	for i, want := range []string{"p1", "p2", "p3"} {
		if order[i] != want {
			t.Errorf("round %d used password %q, want %q", i+1, order[i], want)
		}
	}
}

func TestRunSprayProbeNeverUsesRealAccounts(t *testing.T) {
	rec := &recorder{}
	registerTestModule(t, "spraytest-probe", modules.Module{
		DefaultPort: 9, Handler: rec.handler(),
		DefaultUsername: "Administrator", DefaultPassword: "Password1",
	})

	s := newSprayScanner(&Options{
		Parallel: 1, Threads: 1, Timeout: time.Second,
		Delay:        time.Millisecond,
		Order:        OrderPassword,
		Spray:        true,
		NoStats:      true,
		UsernameList: []string{"alice"},
		PasswordList: []string{"p1"},
	})

	if err := s.RunSpray(context.Background(), "spraytest-probe", "127.0.0.1:9"); err != nil {
		t.Fatalf("RunSpray: %v", err)
	}

	// The probe must not spend Administrator's lockout budget to learn that a
	// host is up.
	for _, entry := range rec.snapshot() {
		if entry.Username == "Administrator" {
			t.Fatalf("the reachability probe authenticated as %q, which can lock a real account", entry.Username)
		}
	}
}

func TestRunSprayHonoursMaxAttemptsPerUser(t *testing.T) {
	rec := &recorder{}
	registerTestModule(t, "spraytest-budget", modules.Module{
		DefaultPort: 9, Handler: rec.handler(),
		DefaultUsername: "svc", DefaultPassword: "svc",
	})

	s := newSprayScanner(&Options{
		Parallel: 2, Threads: 1, Timeout: time.Second,
		Delay:              time.Millisecond,
		Order:              OrderPassword,
		Spray:              true,
		NoStats:            true,
		MaxAttemptsPerUser: 1,
		UsernameList:       []string{"alice", "bob"},
		PasswordList:       []string{"p1", "p2", "p3", "p4"},
	})

	// Two hosts and four passwords would be 8 attempts per account without a
	// cap. The cap is global, so each account may be tried exactly once in the
	// whole run — including across hosts, because lockout counters are not
	// per-host.
	if err := s.RunSpray(context.Background(), "spraytest-budget", "127.0.0.1:9,127.0.0.2:9"); err != nil {
		t.Fatalf("RunSpray: %v", err)
	}

	perUser := map[string]int{}
	for _, entry := range rec.snapshot() {
		if entry.Username == "alice" || entry.Username == "bob" {
			perUser[entry.Username]++
		}
	}

	for _, user := range []string{"alice", "bob"} {
		if perUser[user] > 1 {
			t.Errorf("%s was tried %d times under --max-attempts-per-user 1", user, perUser[user])
		}
	}
}

func TestRunSprayRejectsUnknownModule(t *testing.T) {
	s := newSprayScanner(&Options{Parallel: 1, Threads: 1, Order: OrderPassword})
	if err := s.RunSpray(context.Background(), "definitely-not-a-module", "127.0.0.1"); err == nil {
		t.Fatal("expected an error for an unknown module")
	}
}

func TestRunSprayRejectsEmptyCredentialSet(t *testing.T) {
	rec := &recorder{}
	registerTestModule(t, "spraytest-nocreds", modules.Module{
		DefaultPort: 9, Handler: rec.handler(),
	})

	s := newSprayScanner(&Options{
		Parallel: 1, Threads: 1, Timeout: time.Second,
		Order:   OrderPassword,
		Spray:   true,
		NoStats: true,
	})

	if err := s.RunSpray(context.Background(), "spraytest-nocreds", "127.0.0.1:9"); err == nil {
		t.Fatal("expected an error when there are no credentials to spray")
	}
}

func TestSprayPauseReturnsOnCancel(t *testing.T) {
	s := newSprayScanner(&Options{Parallel: 1, Threads: 1, Delay: time.Hour})

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	if s.sprayPause(ctx) {
		t.Error("sprayPause reported success after cancellation")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("sprayPause slept %s after cancellation instead of returning", elapsed)
	}
}

func TestSendCredentialsUserOrder(t *testing.T) {
	users := []string{"alice", "bob"}
	passwords := []string{"p1", "p2"}

	creds := make(chan *modules.Credential, 10)
	done := make(chan struct{})
	SendCredentials(context.Background(), creds, users, passwords, nil, OrderUser, done)

	var got []modules.Credential
	for cred := range creds {
		got = append(got, *cred)
	}

	want := []modules.Credential{
		{Username: "alice", Password: "p1"},
		{Username: "alice", Password: "p2"},
		{Username: "bob", Password: "p1"},
		{Username: "bob", Password: "p2"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d creds, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("cred %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// --- account folding (review follow-up) ---

func TestAccountKeyFoldsToOneAccount(t *testing.T) {
	// These are five strings but one Active Directory account with one lockout
	// counter.
	want := accountKey("admin")
	for _, variant := range []string{"admin", "Admin", "ADMIN", `CORP\admin`, `corp\Admin`, "admin@corp.local", "Admin@CORP.LOCAL"} {
		if got := accountKey(variant); got != want {
			t.Errorf("accountKey(%q) = %q, want %q", variant, got, want)
		}
	}

	if accountKey("alice") == accountKey("bob") {
		t.Error("accountKey collapsed two different accounts")
	}
	if got := accountKey(""); got != "" {
		t.Errorf("accountKey(\"\") = %q, want empty", got)
	}
}

func TestBudgetCountsCaseVariantsAsOneAccount(t *testing.T) {
	b := NewAccountBudget(2)

	if !b.reserve("admin") {
		t.Fatal("first attempt for admin refused")
	}
	if !b.reserve("Admin") {
		t.Fatal("second attempt refused while under the cap")
	}
	// The cap is 2 and both variants charged the same account.
	if b.reserve(`CORP\admin`) {
		t.Error("a third attempt was granted; admin, Admin and CORP\\admin are one account")
	}
}

func TestBudgetRefundRestoresAllowance(t *testing.T) {
	b := NewAccountBudget(1)

	if !b.reserve("alice") {
		t.Fatal("first attempt refused")
	}
	if b.reserve("alice") {
		t.Fatal("second attempt granted under a cap of 1")
	}

	b.refund("alice")

	if !b.reserve("alice") {
		t.Error("after a refund the attempt was still refused; a cancelled round would strand the budget")
	}
	if got := b.remaining([]string{"alice"}); got != 0 {
		t.Errorf("remaining = %d after re-reserving, want 0", got)
	}
}

func TestBudgetRefundDoesNotGoNegative(t *testing.T) {
	b := NewAccountBudget(1)
	b.refund("alice")
	b.refund("alice")
	if !b.reserve("alice") {
		t.Fatal("reserve refused after spurious refunds")
	}
	if b.reserve("alice") {
		t.Error("the cap was exceeded, so refund drove the count below zero")
	}
}

func TestBuildSprayRoundsFoldsCaseVariants(t *testing.T) {
	rounds := buildSprayRounds([]string{"admin", "Admin", `CORP\admin`, "bob"}, []string{"p1"}, nil, OrderPassword)

	if len(rounds) != 1 {
		t.Fatalf("got %d rounds, want 1", len(rounds))
	}
	if len(rounds[0].Creds) != 2 {
		t.Fatalf("round holds %d creds (%+v), want 2: the admin variants are one account",
			len(rounds[0].Creds), rounds[0].Creds)
	}
}

func TestRunSprayStillTriesEveryHostInARound(t *testing.T) {
	// Folding accounts together must not be confused with folding hosts: one
	// password against three hosts is three attempts per account, and all
	// three have to happen.
	rec := &recorder{}
	registerTestModule(t, "spraytest-hosts", modules.Module{
		DefaultPort: 9, Handler: rec.handler(),
		DefaultUsername: "svc", DefaultPassword: "svc",
	})

	s := newSprayScanner(&Options{
		Parallel: 3, Threads: 1, Timeout: time.Second,
		Delay:        time.Millisecond,
		Order:        OrderPassword,
		Spray:        true,
		NoStats:      true,
		UsernameList: []string{"alice"},
		PasswordList: []string{"p1"},
	})

	if err := s.RunSpray(context.Background(), "spraytest-hosts", "127.0.0.1:9,127.0.0.2:9,127.0.0.3:9"); err != nil {
		t.Fatalf("RunSpray: %v", err)
	}

	hosts := map[string]bool{}
	for _, entry := range rec.snapshot() {
		if entry.Username == "alice" {
			hosts[entry.Target] = true
		}
	}
	if len(hosts) != 3 {
		t.Errorf("alice was tried on %d hosts (%v), want all 3", len(hosts), hosts)
	}
}

func TestRunSprayCapCountsAcrossHosts(t *testing.T) {
	// The lockout counter is domain-wide, so a cap of 2 over three hosts must
	// stop after two attempts, not allow two per host.
	rec := &recorder{}
	registerTestModule(t, "spraytest-crosshost", modules.Module{
		DefaultPort: 9, Handler: rec.handler(),
		DefaultUsername: "svc", DefaultPassword: "svc",
	})

	s := newSprayScanner(&Options{
		Parallel: 1, Threads: 1, Timeout: time.Second,
		Delay:              time.Millisecond,
		Order:              OrderPassword,
		Spray:              true,
		NoStats:            true,
		MaxAttemptsPerUser: 2,
		UsernameList:       []string{"alice"},
		PasswordList:       []string{"p1", "p2"},
	})

	if err := s.RunSpray(context.Background(), "spraytest-crosshost", "127.0.0.1:9,127.0.0.2:9,127.0.0.3:9"); err != nil {
		t.Fatalf("RunSpray: %v", err)
	}

	var attempts int
	for _, entry := range rec.snapshot() {
		if entry.Username == "alice" {
			attempts++
		}
	}
	if attempts > 2 {
		t.Errorf("alice was tried %d times under a cross-host cap of 2", attempts)
	}
}

func TestRunSprayWithSharedBudgetDoesNotResetPerRun(t *testing.T) {
	// An MCP client calling spray repeatedly must not get a fresh allowance
	// each time.
	rec := &recorder{}
	registerTestModule(t, "spraytest-shared", modules.Module{
		DefaultPort: 9, Handler: rec.handler(),
		DefaultUsername: "svc", DefaultPassword: "svc",
	})

	shared := NewAccountBudget(1)

	for run := 0; run < 3; run++ {
		s := newSprayScanner(&Options{
			Parallel: 1, Threads: 1, Timeout: time.Second,
			Delay:              time.Millisecond,
			Order:              OrderPassword,
			Spray:              true,
			NoStats:            true,
			MaxAttemptsPerUser: 1,
			AccountBudget:      shared,
			UsernameList:       []string{"alice"},
			PasswordList:       []string{"p1"},
		})
		if err := s.RunSpray(context.Background(), "spraytest-shared", "127.0.0.1:9"); err != nil {
			t.Fatalf("run %d: %v", run+1, err)
		}
	}

	var attempts int
	for _, entry := range rec.snapshot() {
		if entry.Username == "alice" {
			attempts++
		}
	}
	if attempts != 1 {
		t.Errorf("alice was tried %d times across 3 runs sharing a cap of 1, want 1", attempts)
	}
}

// TestRunSprayKeepsATargetThatOnlyAnswersInPlaintext: the reachability probe
// tries encryption first, and a service that only speaks plaintext must still
// be sprayed, with the fallback remembered for the rounds that follow.
func TestRunSprayKeepsATargetThatOnlyAnswersInPlaintext(t *testing.T) {
	rec := &recorder{}
	record := rec.handler()
	registerTestModule(t, "spraytest-plaintext", modules.Module{
		DefaultPort: 9,
		Handler: func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *modules.Target, cred *modules.Credential) (bool, error) {
			if target.Encryption {
				return false, errors.New("tls: first record does not look like a TLS handshake")
			}
			return record(ctx, dialer, timeout, target, cred)
		},
	})

	s := newSprayScanner(&Options{
		Parallel: 1, Threads: 1, Timeout: time.Second,
		Delay:        time.Millisecond,
		Order:        OrderPassword,
		Spray:        true,
		NoStats:      true,
		UsernameList: []string{"alice"},
		PasswordList: []string{"p1"},
	})

	if err := s.RunSpray(context.Background(), "spraytest-plaintext", "127.0.0.1:9"); err != nil {
		t.Fatalf("RunSpray: %v", err)
	}

	var tried []string
	for _, attempt := range rec.snapshot() {
		if attempt.Username == "alice" {
			tried = append(tried, attempt.Password)
		}
	}
	if len(tried) != 1 || tried[0] != "p1" {
		t.Errorf("alice was tried with %v, want [p1]: the plaintext-only target was dropped", tried)
	}
}

// wordlistAttempts drops the reachability probe, which logs on as a random
// principal, from what a recorder saw.
func wordlistAttempts(rec *recorder, usernames ...string) []recordedAttempt {
	var out []recordedAttempt
	for _, attempt := range rec.snapshot() {
		if slices.Contains(usernames, attempt.Username) {
			out = append(out, attempt)
		}
	}
	return out
}

// TestRunSprayOfAProtocolWithoutUserNames: a community string or a VNC password
// belongs to no account. Usernames given out of habit must not multiply the
// attempts, and with no account to lock, the per-user limit has nothing to
// count: every password is tried once on every host.
func TestRunSprayOfAProtocolWithoutUserNames(t *testing.T) {
	rec := &recorder{}
	registerTestModule(t, "spraytest-secretonly", modules.Module{
		DefaultPort: 9, Handler: rec.handler(), PasswordOnly: true,
	})

	s := newSprayScanner(&Options{
		Parallel: 2, Threads: 2, Timeout: time.Second,
		Delay: time.Millisecond, Spray: true, NoStats: true,
		MaxAttemptsPerUser: 1,
		UsernameList:       []string{"alice", "bob"},
		PasswordList:       []string{"public", "private", "public"},
	})
	if err := s.RunSpray(context.Background(), "spraytest-secretonly", "127.0.0.1:9,127.0.0.2:9"); err != nil {
		t.Fatalf("RunSpray: %v", err)
	}

	if named := wordlistAttempts(rec, "alice", "bob"); len(named) != 0 {
		t.Errorf("usernames were sent to a module that has none: %+v", named)
	}
	for _, target := range []string{"127.0.0.1:9", "127.0.0.2:9"} {
		if got, want := triedOn(rec, target, ""), []string{"public", "private"}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: passwords tried = %v, want %v", target, got, want)
		}
	}
}

// TestRunSprayChargesOnlyTheAttemptsItMade: an account's budget is taken when
// its attempt is queued. When -f ends a host early, every attempt that was
// queued or already handed to a worker but never sent has to be given back, or
// those accounts would be skipped on the hosts still to come.
func TestRunSprayChargesOnlyTheAttemptsItMade(t *testing.T) {
	rec := &recorder{}
	registerTestModule(t, "spraytest-refund", modules.Module{
		DefaultPort: 9, Handler: accepting(rec, pair("alice", "p1")),
	})

	budget := NewAccountBudget(1)
	users := []string{"alice", "bob", "carol", "dave"}
	s := newSprayScanner(&Options{
		Parallel: 1, Threads: 1, Timeout: time.Second,
		Delay: time.Millisecond, Spray: true, NoStats: true,
		StopOnSuccess:      true,
		MaxAttemptsPerUser: 1, AccountBudget: budget,
		UsernameList: users,
		PasswordList: []string{"p1"},
	})
	if err := s.RunSpray(context.Background(), "spraytest-refund", "127.0.0.1:9"); err != nil {
		t.Fatalf("RunSpray: %v", err)
	}

	want := []recordedAttempt{{Target: "127.0.0.1:9", Username: "alice", Password: "p1"}}
	if got := wordlistAttempts(rec, users...); !reflect.DeepEqual(got, want) {
		t.Fatalf("attempts = %+v, want %+v: alice's logon ends the host", got, want)
	}
	if budget.remaining([]string{"alice"}) != 0 {
		t.Error("alice was tried, but her attempt was not charged")
	}
	for _, user := range users[1:] {
		if budget.remaining([]string{user}) != 1 {
			t.Errorf("%s was never tried but has no budget left", user)
		}
	}
}

// TestRunSprayLeavesOutATargetThatAcceptsAnyCredential: the reachability probe
// of a spray is a made-up principal already. A host that says yes to it would
// say yes to every pair of the campaign.
func TestRunSprayLeavesOutATargetThatAcceptsAnyCredential(t *testing.T) {
	rec := &recorder{}
	record := rec.handler()
	registerTestModule(t, "spraytest-open", modules.Module{
		DefaultPort: 9,
		Handler: func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *modules.Target, cred *modules.Credential) (bool, error) {
			_, _ = record(ctx, dialer, timeout, target, cred)
			return true, nil
		},
	})

	hits := filepath.Join(t.TempDir(), "hits.txt")
	file, err := os.Create(hits)
	if err != nil {
		t.Fatal(err)
	}
	s := newSprayScanner(&Options{
		Parallel: 1, Threads: 1, Timeout: time.Second,
		Delay: time.Millisecond, Spray: true, NoStats: true,
		UsernameList: []string{"alice", "bob"},
		PasswordList: []string{"p1"},
		OutputFile:   file,
	})
	if err := returns(t, func() error { return s.RunSpray(context.Background(), "spraytest-open", "127.0.0.1:9") }); err != nil {
		t.Fatalf("RunSpray: %v", err)
	}

	if tried := wordlistAttempts(rec, "alice", "bob"); len(tried) != 0 {
		t.Errorf("the campaign went on against the host: %+v", tried)
	}
	written, err := os.ReadFile(hits)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(written), "["+AnyCredentialCheck+"] 127.0.0.1:9 [] []\n"; got != want {
		t.Errorf("results written:\n got %q\nwant %q", got, want)
	}
}

// TestRunSprayCountsWhatALockedAccountKeptFromBeingTested: a spray meets
// locked accounts more than any other run. Their passwords are counted as
// untested, once each and as that, and the host stays in the campaign.
func TestRunSprayCountsWhatALockedAccountKeptFromBeingTested(t *testing.T) {
	rec := &recorder{}
	record := rec.handler()
	registerTestModule(t, "spraytest-locked", modules.Module{
		DefaultPort: 9,
		Handler: func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *modules.Target, cred *modules.Credential) (bool, error) {
			_, _ = record(ctx, dialer, timeout, target, cred)
			if cred.Username == "alice" {
				return false, fmt.Errorf("svc: account alice is locked: %w", modules.ErrAccountLocked)
			}
			return false, nil
		},
	})

	s := newSprayScanner(&Options{
		Parallel: 1, Threads: 1, Timeout: time.Second, Retries: 1,
		Delay: time.Millisecond, Spray: true, NoStats: true,
		UsernameList: []string{"alice", "bob"},
		PasswordList: []string{"p1", "p2"},
	})
	if err := returns(t, func() error { return s.RunSpray(context.Background(), "spraytest-locked", "127.0.0.1:9") }); err != nil {
		t.Fatalf("RunSpray: %v", err)
	}

	// Both rounds ran in full: the lock was not held against the host.
	if tried := wordlistAttempts(rec, "alice", "bob"); len(tried) != 4 {
		t.Errorf("%d attempt(s) were made, want all 4: %+v", len(tried), tried)
	}
	if got := s.Untested(); got != 2 {
		t.Errorf("%d credential(s) counted as untested, want alice's 2", got)
	}

	var out bytes.Buffer
	logger.SetOutput(&out)
	defer logger.SetOutput(os.Stdout)
	s.unanswered.report("")
	if said := out.String(); strings.Contains(said, "got no answer") || !strings.Contains(said, "2 credential(s) were not tested: the server turned the account down") {
		t.Errorf("the run ends with %q, want alice's two passwords under the lock alone", said)
	}
}

// TestRunSprayLeavesOutATargetWithNothingToTest: such a target is no use to
// a campaign, and what it is open to is for the module's checks, which a
// spray does not make. The operator is told where they are made.
func TestRunSprayLeavesOutATargetWithNothingToTest(t *testing.T) {
	rec := &recorder{}
	record := rec.handler()
	registerTestModule(t, "spraytest-nothing", modules.Module{
		DefaultPort: 9,
		Handler: func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *modules.Target, cred *modules.Credential) (bool, error) {
			_, _ = record(ctx, dialer, timeout, target, cred)
			return false, fmt.Errorf("svc: the server asks for no password: %w", modules.ErrNothingToTest)
		},
	})

	var out bytes.Buffer
	logger.SetOutput(&out)
	defer logger.SetOutput(os.Stdout)

	s := newSprayScanner(&Options{
		Parallel: 1, Threads: 1, Timeout: time.Second,
		Delay: time.Millisecond, Spray: true, NoStats: true,
		UsernameList: []string{"alice"},
		PasswordList: []string{"p1"},
	})
	if err := returns(t, func() error { return s.RunSpray(context.Background(), "spraytest-nothing", "127.0.0.1:9") }); err != nil {
		t.Fatalf("RunSpray: %v", err)
	}

	if tried := wordlistAttempts(rec, "alice"); len(tried) != 0 {
		t.Errorf("the campaign went on against the host: %+v", tried)
	}
	if want := "127.0.0.1:9 is left out of the spray; a run without --spray makes the module's checks on it"; !strings.Contains(out.String(), want) {
		t.Errorf("the console says %q, want it to hold %q", out.String(), want)
	}
	if got := s.Untested(); got != 0 {
		t.Errorf("%d credential(s) counted as untested, want none", got)
	}
}

// resumedSpray runs one spray of alice against one host with the given
// passwords, on the checkpoint at path, and returns the attempts it made. The
// module is one registered with rec as its handler.
func resumedSpray(t *testing.T, module string, rec *recorder, path string, delay time.Duration, passwords ...string) []recordedAttempt {
	t.Helper()
	before := len(wordlistAttempts(rec, "alice"))

	state, err := OpenStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	s := newSprayScanner(&Options{
		Parallel: 1, Threads: 1, Timeout: time.Second,
		Delay: delay, Spray: true, NoStats: true,
		MaxAttemptsPerUser: 2,
		UsernameList:       []string{"alice"},
		PasswordList:       passwords,
		State:              state,
	})

	done := make(chan error, 1)
	go func() { done <- s.RunSpray(context.Background(), module, "127.0.0.1:9") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunSpray: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the spray did not return")
	}
	return wordlistAttempts(rec, "alice")[before:]
}

// TestRunSprayResumedKeepsItsDistanceFromTheLastRun: rounds are --delay apart
// so that the directory's lockout window can pass in between. A run resumed a
// moment after the last one stopped has to wait out the rest of that delay
// before its first attempt.
func TestRunSprayResumedKeepsItsDistanceFromTheLastRun(t *testing.T) {
	const delay = 400 * time.Millisecond
	path := tempCheckpoint(t)
	rec := &recorder{}
	registerTestModule(t, "spraytest-resume-2", modules.Module{DefaultPort: 9, Handler: rec.handler()})

	resumedSpray(t, "spraytest-resume-2", rec, path, delay, "p1")

	start := time.Now()
	second := resumedSpray(t, "spraytest-resume-2", rec, path, delay, "p1", "p2")
	if len(second) != 1 || second[0].Password != "p2" {
		t.Fatalf("the resumed run tried %+v, want p2 alone", second)
	}
	if waited := time.Since(start); waited < delay/2 {
		t.Errorf("the resumed run made its attempt %s after the last run ended, with rounds meant to be %s apart", waited.Round(time.Millisecond), delay)
	}
}

// TestRunSprayDoesNotPauseAfterARoundThatSentNothing: the pause keeps two
// rounds of attempts apart. A round the checkpoint already covers sends none,
// and waiting after it would add hours to a resumed campaign for nothing.
func TestRunSprayDoesNotPauseAfterARoundThatSentNothing(t *testing.T) {
	const delay = 2 * time.Second
	path := tempCheckpoint(t)

	state, err := OpenStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{"p1", "p2", "p3"} {
		state.Record("127.0.0.1:9", "spraytest-resume-3", "bob", password)
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	// Long ago, so that the wait after a recent run does not come into it.
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}

	rec := &recorder{}
	registerTestModule(t, "spraytest-resume-3", modules.Module{DefaultPort: 9, Handler: rec.handler()})
	state, err = OpenStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	s := newSprayScanner(&Options{
		Parallel: 1, Threads: 1, Timeout: time.Second,
		Delay: delay, Spray: true, NoStats: true,
		UsernameList: []string{"bob"},
		PasswordList: []string{"p1", "p2", "p3", "p4"},
		State:        state,
	})

	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- s.RunSpray(context.Background(), "spraytest-resume-3", "127.0.0.1:9") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunSpray: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the spray did not return")
	}

	if got := wordlistAttempts(rec, "bob"); len(got) != 1 || got[0].Password != "p4" {
		t.Errorf("attempts = %+v, want p4 alone", got)
	}
	if elapsed := time.Since(start); elapsed > delay {
		t.Errorf("the run took %s; it paused after rounds that sent nothing", elapsed.Round(time.Millisecond))
	}
}
