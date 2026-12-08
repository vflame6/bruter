package scanner

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/scanner/modules"
	"github.com/vflame6/bruter/utils"
)

// retryList collects the credentials of one target whose attempt ended in an
// error. Such an attempt has not tested its credential, so each is tried once
// more when the rest of the target's list is done.
type retryList struct {
	mu    sync.Mutex
	creds []modules.Credential
}

func (l *retryList) add(cred modules.Credential) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.creds = append(l.creds, cred)
}

// take returns what was collected and empties the list.
func (l *retryList) take() []modules.Credential {
	l.mu.Lock()
	defer l.mu.Unlock()
	creds := l.creds
	l.creds = nil
	return creds
}

// collecting wraps a handler so that every credential it fails to get an
// answer for lands on the list.
func (l *retryList) collecting(handler modules.ModuleHandler) modules.ModuleHandler {
	return func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *modules.Target, cred *modules.Credential) (bool, error) {
		ok, err := handler(ctx, dialer, timeout, target, cred)
		// Not what met a locked account: the answer would be the same.
		if err != nil && !errors.Is(err, modules.ErrAccountLocked) {
			l.add(*cred)
		}
		return ok, err
	}
}

// unansweredShown is how many targets the end of a run lists by name.
const unansweredShown = 20

// unanswered keeps, per target, what a run never tested because every
// attempt at it ended in an error: a count of credentials, and the names of
// checks. The end of the run says so: a credential skipped in silence may be
// the one that is valid, and a check that was not made says nothing either
// way.
type unanswered struct {
	mu      sync.Mutex
	counts  map[string]int
	givenUp map[string]bool
	locked  map[string]int // credentials put to an account that was locked
	checks  map[string][]string
	known   map[string]bool
	targets []string // in the order they were first noted
}

func newUnanswered() *unanswered {
	return &unanswered{
		counts: make(map[string]int), givenUp: make(map[string]bool), locked: make(map[string]int),
		checks: make(map[string][]string), known: make(map[string]bool),
	}
}

// note puts target on the list of those to report. The caller holds the lock.
func (u *unanswered) note(target string) {
	if u.known[target] {
		return
	}
	u.known[target] = true
	u.targets = append(u.targets, target)
}

// addLocked counts n credentials of target as untested because the account
// they were put to was locked at the time.
func (u *unanswered) addLocked(target string, n int) {
	if u == nil || n <= 0 {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	u.note(target)
	u.locked[target] += n
}

// add counts n credentials of target as untested. givenUp says that the
// target was dropped for its errors, with the rest of its list never tried.
func (u *unanswered) add(target string, n int, givenUp bool) {
	if u == nil || n <= 0 {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	u.note(target)
	u.counts[target] += n
	u.givenUp[target] = u.givenUp[target] || givenUp
}

// addCheck notes a check of target that got no answer.
func (u *unanswered) addCheck(target, check string) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	u.note(target)
	u.checks[target] = append(u.checks[target], check)
}

// total is the number of credentials counted, over all targets.
func (u *unanswered) total() int {
	if u == nil {
		return 0
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	var n int
	for _, count := range u.counts {
		n += count
	}
	for _, count := range u.locked {
		n += count
	}
	return n
}

// report prints what the run left untested and how to get at it. An attempt
// that ended in an error is never written to the checkpoint, so a run resumed
// from one tries exactly these credentials again. Checks are made by every
// run that asks for them.
func (u *unanswered) report(resumeFile string) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	credentials := false
	for i, target := range u.targets {
		if i == unansweredShown {
			logger.Failf("... and %d more target(s) with credentials or checks that got no answer", len(u.targets)-unansweredShown)
			break
		}
		if checks := u.checks[target]; len(checks) > 0 {
			logger.Failf("%s: no answer to the check(s) %s: not made, so they say nothing about the target", target, strings.Join(checks, ", "))
		}
		switch count := u.counts[target]; {
		case count == 0:
		case u.givenUp[target]:
			logger.Failf("%s: %d credential(s) got no answer, and the host was given up on with the rest of its list untried", target, count)
		default:
			logger.Failf("%s: %d credential(s) got no answer and were not tested", target, count)
		}
		if count := u.locked[target]; count > 0 {
			logger.Failf("%s: %d credential(s) were not tested: the server turned the account down before it looked at a password", target, count)
		}
	}
	for _, target := range u.targets {
		credentials = credentials || u.counts[target] > 0 || u.locked[target] > 0
	}
	switch {
	case !credentials:
	case resumeFile != "":
		logger.Infof("the checkpoint does not hold them: the same command with --resume %s tries them again", resumeFile)
	default:
		logger.Infof("run with --resume FILE to have a later run try only what is left")
	}
}

// Untested is the number of credentials the run could not test: every attempt
// with them ended in an error. It is for callers that report on a run
// themselves, as the MCP server does.
func (s *Scanner) Untested() int {
	return s.unanswered.total()
}
