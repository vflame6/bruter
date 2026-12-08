package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/scanner/modules"
	"github.com/vflame6/bruter/utils"
	"github.com/vflame6/bruter/wordlists"
)

// BufferMultiplier defines the multiply value for Golang channel buffers
const BufferMultiplier = 4

type Scanner struct {
	Opts        *Options
	Targets     chan *modules.Target
	Results     chan *Result
	Attempts    *atomic.Int64 // total credential pairs tried
	Successes   *atomic.Int64 // total successful logins found
	TargetCount int64         // total number of targets (set before progress starts)
	globalDone  *atomic.Bool  // set true on first success when GlobalStop=true
	unanswered  *unanswered   // credentials whose attempts all ended in an error
}

// AnyCredentialCheck is the name a target is reported under when it accepts a
// credential that was made up on the spot.
const AnyCredentialCheck = "any-credential"

type Options struct {
	Usernames           string
	Passwords           string
	Defaults            bool                 // --defaults: use built-in wordlists
	Combo               string               // --combo: file with user:pass pairs
	UsernameList        []string             // pre-loaded usernames (populated in Run)
	PasswordList        []string             // pre-loaded passwords (populated in Run)
	ComboList           []modules.Credential // pre-loaded combo pairs (populated in Run)
	Command             string
	Timeout             time.Duration
	ConcurrentServices  int
	Parallel            int
	Threads             int
	Delay               time.Duration
	StopOnSuccess       bool
	Retries             int
	Proxy               string
	ProxyAuthentication string
	ProxyDialer         *utils.ProxyAwareDialer // --proxy
	UserAgent           string                  // --user-agent
	OutputFileName      string
	OutputFile          *os.File
	Verbose             bool   // --verbose: log every attempt with timestamp
	JSON                bool   // --json: output results as JSONL
	Iface               string // --iface: bind outgoing connections to this interface
	GlobalStop          bool   // --stop-on-success-global (-F): stop entire run on first success across all hosts
	NoStats             bool   // --no-stats: disable progress bar
	UserAsPass          bool   // --user-as-pass: try username as password
	Blank               bool   // --blank: try empty password
	Reversed            bool   // --reversed: try reversed username as password
	ServiceFilter       string // --service: filter services in all mode
	Vulns               bool   // --vulns: run auth vulnerability checks and protocol default creds only
	Domain              string // --domain: AD/Kerberos realm, passed to modules via Target.Extra
	Database            string // --database: database to log on to, passed to modules via Target.Extra

	// http-form: where the login form goes and how to read the answer.
	FormPath    string // --form-path
	FormUser    string // --form-user: name of the username field
	FormPass    string // --form-pass: name of the password field
	FormFail    string // --form-fail: text shown for a rejected login
	FormSuccess string // --form-success: text shown for an accepted login
	FormExtra   string // --form-extra: further fields, as a query string

	// Spraying
	Spray              bool          // --spray: lockout-safe campaign, one round per credential group
	Order              string        // --order: OrderPassword (default) or OrderUser
	Jitter             time.Duration // --jitter: random +/- applied to Delay between spray rounds
	MaxAttemptsPerUser int           // --max-attempts-per-user: global cap per username, 0 = unlimited

	// AccountBudget lets a caller that outlives one run keep a single budget
	// across all of them. Nil means RunSpray builds one from
	// MaxAttemptsPerUser for its own use.
	AccountBudget *AccountBudget

	// Checkpointing
	ResumeFile string      // --resume: path of the checkpoint to load and append to
	State      *StateStore // opened from ResumeFile in NewScanner; nil disables checkpointing
}

type Result struct {
	Command        string
	IP             net.IP
	Port           int
	Username       string
	Password       string
	OriginalTarget string    // raw input from Target.OriginalTarget
	Timestamp      time.Time // time of successful authentication
}

// dashboardConfig holds mode-specific info for the configuration dashboard.
type dashboardConfig struct {
	// Solo mode fields
	Module    string // module name (e.g. "ftp")
	Targets   string // target file or host string
	HostCount int    // number of hosts

	// Nmap/stdin mode fields
	Source       string   // scan file path or "stdin"
	ServiceCount int      // number of distinct services
	TargetCount  int      // total service:port targets
	ServiceNames []string // identified service names (sorted)

	// Vuln check info
	VulnCheckCount   int
	DefaultCredCount int
	VulnCheckNames   []string

	// Spray mode fields
	SprayRounds int // number of credential rounds the campaign will run
	SprayCreds  int // attempts per host after folding duplicate accounts
}

// printDashboard prints a configuration dashboard before the scan starts.
// Works for both solo module mode and all/nmap/stdin mode.
func (s *Scanner) printDashboard(cfg dashboardConfig) {
	o := s.Opts
	userCount := len(o.UsernameList)
	passCount := len(o.PasswordList)
	comboCount := len(o.ComboList)
	totalCreds := o.credentialPairs()

	fmt.Println("-------------------------------------------------------")

	// Mode-specific header
	if cfg.Module != "" {
		// Solo module mode
		fmt.Printf(" [+] Module:              %s\n", cfg.Module)
		fmt.Printf(" [+] Targets:             %s (%d host(s))\n", cfg.Targets, cfg.HostCount)
	} else {
		// Nmap/stdin mode
		fmt.Printf(" [+] Source:              %s\n", cfg.Source)
		fmt.Printf(" [+] Services:            %s (%d)\n", strings.Join(cfg.ServiceNames, ", "), cfg.ServiceCount)
		fmt.Printf(" [+] Total targets:       %d\n", cfg.TargetCount)
	}

	// Vuln checks info
	if o.Vulns && cfg.VulnCheckCount > 0 {
		fmt.Printf(" [+] Vuln checks:         %d (%s)\n", cfg.VulnCheckCount, strings.Join(cfg.VulnCheckNames, ", "))
	}
	if o.Vulns && cfg.DefaultCredCount > 0 {
		fmt.Printf(" [+] Default creds:       %d\n", cfg.DefaultCredCount)
	}

	// Credentials (shared)
	switch {
	case o.Usernames != "" && o.Defaults:
		fmt.Printf(" [+] Usernames:           %s + built-in (%d)\n", o.Usernames, userCount)
	case o.Usernames != "":
		fmt.Printf(" [+] Usernames:           %s (%d)\n", o.Usernames, userCount)
	case o.Defaults && userCount > 0:
		fmt.Printf(" [+] Usernames:           built-in (%d)\n", userCount)
	}
	switch {
	case o.Passwords != "" && o.Defaults:
		fmt.Printf(" [+] Passwords:           %s + built-in (%d)\n", o.Passwords, passCount)
	case o.Passwords != "":
		fmt.Printf(" [+] Passwords:           %s (%d)\n", o.Passwords, passCount)
	case o.Defaults && passCount > 0:
		fmt.Printf(" [+] Passwords:           built-in (%d)\n", passCount)
	}
	if o.Combo != "" {
		fmt.Printf(" [+] Combo file:          %s (%d)\n", o.Combo, comboCount)
	}

	// Credential count. In spray mode the campaign's own total is used: it is
	// taken after duplicate accounts have been folded together, so the
	// username-times-password product would overstate it.
	if o.Spray && cfg.SprayCreds > 0 {
		totalCreds = int64(cfg.SprayCreds)
	}
	if cfg.Module != "" {
		fmt.Printf(" [+] Credential pairs:    %d\n", totalCreds)
	} else {
		fmt.Printf(" [+] Credential pairs:    %d (per service)\n", totalCreds)
	}

	// Concurrency (mode-dependent)
	if cfg.Module != "" {
		fmt.Printf(" [+] Concurrent hosts:    %d\n", o.Parallel)
		fmt.Printf(" [+] Threads per host:    %d\n", o.Threads)
	} else {
		fmt.Printf(" [+] Concurrent hosts:    %d\n", o.Parallel)
		fmt.Printf(" [+] Services per host:   %d\n", o.ConcurrentServices)
		fmt.Printf(" [+] Threads per service: %d\n", o.Threads)
	}

	// Common options
	fmt.Printf(" [+] Timeout:             %s\n", o.Timeout)

	if o.Spray {
		held := "password"
		if o.Order == OrderUser {
			held = "username"
		}
		fmt.Printf(" [+] Spray:               %d round(s), one %s per round\n", cfg.SprayRounds, held)
		if o.Jitter > 0 {
			fmt.Printf(" [+] Round delay:         %s +/- %s\n", o.Delay, o.Jitter)
		}
		if o.Jitter == 0 {
			fmt.Printf(" [+] Round delay:         %s\n", o.Delay)
		}
		if o.MaxAttemptsPerUser > 0 {
			fmt.Printf(" [+] Max per account:     %d attempt(s)\n", o.MaxAttemptsPerUser)
		}
		if o.Order == OrderUser {
			fmt.Printf(" [!] --order user empties one account's lockout budget at a time\n")
		}
	}
	if !o.Spray && o.Delay > 0 {
		fmt.Printf(" [+] Delay:               %s\n", o.Delay)
	}
	if o.Proxy != "" {
		fmt.Printf(" [+] Proxy:               %s\n", o.Proxy)
	}
	if o.OutputFileName != "" {
		fmt.Printf(" [+] Output:              %s\n", o.OutputFileName)
	}
	if o.ResumeFile != "" {
		fmt.Printf(" [+] Checkpoint:          %s (%d attempt(s) already done)\n",
			o.ResumeFile, o.State.Loaded())
	}
	if o.JSON {
		fmt.Printf(" [+] Format:              JSONL\n")
	}
	if o.StopOnSuccess {
		fmt.Printf(" [+] Stop on success:     yes\n")
	}
	if o.GlobalStop {
		fmt.Printf(" [+] Global stop:         yes\n")
	}
	if o.Verbose {
		fmt.Printf(" [+] Verbose:             yes\n")
	}
	if o.Iface != "" {
		fmt.Printf(" [+] Interface:           %s\n", o.Iface)
	}
	if o.Domain != "" {
		fmt.Printf(" [+] Realm:               %s\n", strings.ToUpper(o.Domain))
	}
	if o.Database != "" {
		fmt.Printf(" [+] Database:            %s\n", o.Database)
	}
	fmt.Println("-------------------------------------------------------")
}

// reverseString returns the input string reversed.
func reverseString(s string) string {
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

// loadCredentials pre-loads usernames, passwords, and combo lists into Options.
// It loads the same lists in every mode: a --vulns run without --defaults never
// starts the wordlist pass (see ParallelHandler), but the dashboard and the
// reachability probe still read them.
func (s *Scanner) loadCredentials() {
	if s.Opts.Usernames != "" {
		s.Opts.UsernameList = utils.LoadLines(s.Opts.Usernames)
	}
	if s.Opts.Defaults {
		s.Opts.UsernameList = append(s.Opts.UsernameList, wordlists.DefaultUsernames...)
	}

	if s.Opts.Passwords != "" {
		if s.Opts.Command == "sshkey" {
			s.Opts.PasswordList = utils.LoadSSHKeyPaths(s.Opts.Passwords)
		} else {
			s.Opts.PasswordList = utils.LoadLines(s.Opts.Passwords)
		}
	}
	if s.Opts.Defaults {
		if s.Opts.Command == "sshkey" {
			s.Opts.PasswordList = append(s.Opts.PasswordList, wordlists.DefaultSSHKeys...)
		} else {
			s.Opts.PasswordList = append(s.Opts.PasswordList, wordlists.DefaultPasswords...)
		}
	}

	if s.Opts.Combo != "" {
		s.Opts.ComboList = append(s.Opts.ComboList, LoadCombo(s.Opts.Combo)...)
	}

	var extraCreds []modules.Credential
	for _, user := range s.Opts.UsernameList {
		if s.Opts.Blank {
			extraCreds = append(extraCreds, modules.Credential{Username: user, Password: ""})
		}
		if s.Opts.UserAsPass {
			extraCreds = append(extraCreds, modules.Credential{Username: user, Password: user})
		}
		if s.Opts.Reversed {
			extraCreds = append(extraCreds, modules.Credential{Username: user, Password: reverseString(user)})
		}
	}
	if len(extraCreds) > 0 {
		s.Opts.ComboList = append(extraCreds, s.Opts.ComboList...)
	}
}

// LoadCombo reads a --combo wordlist: one user:pass pair per line. Only the
// first colon separates, so a password may contain one, and a line without a
// colon is skipped.
func LoadCombo(path string) []modules.Credential {
	var pairs []modules.Credential
	for _, line := range utils.LoadLines(path) {
		if username, password, ok := strings.Cut(line, ":"); ok {
			pairs = append(pairs, modules.Credential{Username: username, Password: password})
		}
	}
	return pairs
}

// credentialPairs is how many pairs the wordlist pass tries against one target.
func (o *Options) credentialPairs() int64 {
	return int64(len(o.UsernameList))*int64(len(o.PasswordList)) + int64(len(o.ComboList))
}

// collapseCredentials reduces the credential set for a module that reads only
// one half of a credential.
//
// A module that is given only an account ignores the password, and a module
// for a protocol with no user names ignores the username. Left alone, a list
// of N values for the ignored half would repeat every attempt N times and
// report N identical findings. One attempt per value of the half that matters
// is both correct and all the protocol can tell us, so the ignored half
// becomes a single empty string and combo pairs are folded into the list that
// is kept.
func collapseCredentials(opts *Options, module *modules.Module) {
	switch {
	case module.UsernameOnly:
		// Clipped so that appending copies the list once instead of writing
		// into an array other copies of these options still share.
		users := slices.Clip(opts.UsernameList)
		for _, cred := range opts.ComboList {
			users = append(users, cred.Username)
		}
		opts.UsernameList = distinct(users)
		opts.PasswordList = []string{""}
		opts.ComboList = nil

	case module.PasswordOnly:
		passwords := slices.Clip(opts.PasswordList)
		for _, cred := range opts.ComboList {
			passwords = append(passwords, cred.Password)
		}
		opts.UsernameList = []string{""}
		opts.PasswordList = distinct(passwords)
		opts.ComboList = nil
	}
}

// distinct returns the values in first-seen order with repeats dropped.
func distinct(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if _, dup := seen[value]; dup {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

// sshKeyList is the -p value read the way the sshkey module needs it: as key
// files rather than passwords. All mode loads credentials once for every
// module, and loadCredentials has by then read -p as a password wordlist.
func (s *Scanner) sshKeyList() []string {
	var keys []string
	if s.Opts.Passwords != "" {
		keys = utils.LoadSSHKeyPaths(s.Opts.Passwords)
	}
	if s.Opts.Defaults {
		keys = append(keys, wordlists.DefaultSSHKeys...)
	}
	return keys
}

// NewScanner function creates new scanner object based on options
func NewScanner(options *Options) (*Scanner, error) {
	var outputFile *os.File
	var err error

	// validate options
	if options.ConcurrentServices <= 0 || options.Parallel <= 0 || options.Threads <= 0 {
		return nil, errors.New("invalid numbers for concurrency")
	}
	if options.Retries < 0 {
		return nil, errors.New("invalid number for retries")
	}

	// spraying options
	switch options.Order {
	case "":
		options.Order = OrderPassword
	case OrderPassword, OrderUser:
	default:
		return nil, fmt.Errorf("invalid --order %q, want %q or %q", options.Order, OrderPassword, OrderUser)
	}
	if options.Jitter < 0 {
		return nil, errors.New("--jitter cannot be negative")
	}
	if options.Jitter > options.Delay {
		return nil, errors.New("--jitter cannot exceed --delay")
	}
	if options.MaxAttemptsPerUser < 0 {
		return nil, errors.New("--max-attempts-per-user cannot be negative")
	}

	// resolve interface binding IP (nil = OS default)
	var localAddr net.IP
	if options.Iface != "" {
		// No falling back to the default route: --iface says where the
		// attempts are to leave from, and anywhere else is where the operator
		// did not want them seen coming from.
		ip, err := utils.GetInterfaceIPv4(options.Iface)
		if err != nil {
			return nil, fmt.Errorf("--iface %s cannot be used: %w", options.Iface, err)
		}
		localAddr = ip
	}

	// custom dialer to handle connections, proxy settings and http clients
	dialer, err := utils.NewProxyAwareDialer(options.Proxy, options.ProxyAuthentication, options.Timeout, options.UserAgent, localAddr)
	if err != nil {
		return nil, err
	}
	options.ProxyDialer = dialer

	// if an --output option is used, create a file
	if options.OutputFileName != "" {
		if _, err := os.Stat(options.OutputFileName); err == nil {
			return nil, fmt.Errorf("output file %q already exists. Use a different filename to avoid data loss", options.OutputFileName)
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("cannot check output file %q: %w", options.OutputFileName, err)
		}
		var err error
		outputFile, err = os.Create(options.OutputFileName)
		if err != nil {
			return nil, err
		}
		options.OutputFile = outputFile
	}

	// --resume: load the checkpoint before anything is attempted
	if options.ResumeFile != "" {
		state, stateErr := OpenStateStore(options.ResumeFile)
		if stateErr != nil {
			return nil, stateErr
		}
		options.State = state
		if loaded := state.Loaded(); loaded > 0 {
			logger.Infof("resuming from %s: %d attempt(s) already recorded, they will be skipped",
				options.ResumeFile, loaded)
		} else {
			logger.Infof("checkpointing to %s", options.ResumeFile)
		}
	}

	parallelTargets := make(chan *modules.Target, options.Parallel*BufferMultiplier)
	results := make(chan *Result, options.Parallel*BufferMultiplier)

	s := Scanner{
		Opts:       options,
		Targets:    parallelTargets,
		Results:    results,
		Attempts:   &atomic.Int64{},
		Successes:  &atomic.Int64{},
		globalDone: &atomic.Bool{},
		unanswered: newUnanswered(),
	}

	return &s, nil
}

func (s *Scanner) Stop() {
	if s.Opts.OutputFile != nil {
		_ = s.Opts.OutputFile.Close()
		s.Opts.OutputFile = nil // prevent double-close
	}
	// Not cleared afterwards: workers hold this same Options pointer, and
	// StateStore.Close is already idempotent, so nilling it would only add a
	// field for them to race on.
	if err := s.Opts.State.Close(); err != nil {
		logger.Debugf("closing checkpoint %s: %v", s.Opts.ResumeFile, err)
	}
}

// run is the part of a scan every mode shares: the live progress line and the
// goroutine that prints and records results.
type run struct {
	scanner  *Scanner
	progress *Progress
	results  sync.WaitGroup
}

// begin starts collecting results and, unless output is quiet or --no-stats is
// set, the progress line. perTarget is the number of attempts expected against
// each target; Scanner.TargetCount has to be set first.
func (s *Scanner) begin(perTarget int64) *run {
	r := &run{scanner: s}

	if !logger.IsQuiet() && !s.Opts.NoStats {
		r.progress = NewProgress(s, perTarget, s.TargetCount)
		logger.SetProgressClearer(r.progress.Clear)
		r.progress.Start()
	}

	r.results.Add(1)
	go GetResults(s.Results, s.Opts.OutputFile, &r.results, s.Successes, s.Opts.JSON)
	return r
}

// end waits for every result to be written, clears the progress line, closes
// the output file and checkpoint, and prints the totals. Nothing may send a
// result once it is called.
func (r *run) end(ctx context.Context) {
	s := r.scanner

	close(s.Results)
	r.results.Wait()

	if r.progress != nil {
		r.progress.Stop()
		logger.SetProgressClearer(nil)
	}

	s.Stop()

	logger.Infof("Done: %d credential pairs tried, %d successful logins found",
		s.Attempts.Load(), s.Successes.Load())
	s.unanswered.report(s.Opts.ResumeFile)
	if ctx.Err() != nil {
		logger.Infof("Interrupted")
	}
}

// Run method is used to handle parallel execution for a single module.
func (s *Scanner) Run(ctx context.Context, command, targets string) error {
	var count int
	var err error

	// check if command is valid
	c, ok := modules.Modules[command]
	if !ok {
		return errors.New("invalid command")
	}
	s.Opts.Command = command

	// check if delay is set
	if s.Opts.Delay > 0 {
		s.Opts.Threads = 1
	}

	// count targets: file (lines), comma-separated, or single host
	switch {
	case utils.IsFileExists(targets):
		count, err = utils.CountLinesInFile(targets)
		if err != nil {
			return err
		}
	case strings.Contains(targets, ","):
		count = len(strings.Split(targets, ","))
	default:
		count = 1
	}

	// pre-load credentials into memory once
	s.loadCredentials()
	collapseCredentials(s.Opts, &c)

	// set target count for progress tracking
	s.TargetCount = int64(count)

	// print startup configuration dashboard
	if !logger.IsQuiet() {
		cfg := dashboardConfig{
			Module:    command,
			Targets:   targets,
			HostCount: count,
		}
		if s.Opts.Vulns {
			cfg.VulnCheckCount = len(c.VulnChecks)
			cfg.DefaultCredCount = len(c.DefaultCreds)
			for _, vc := range c.VulnChecks {
				cfg.VulnCheckNames = append(cfg.VulnCheckNames, vc.Name)
			}
		}
		s.printDashboard(cfg)
	}

	// show which module is executed
	logger.Debugf("executing %s module", command)
	if count < s.Opts.Parallel {
		logger.Debugf("number of targets less than number of parallel targets, decreasing parallelism")
		s.Opts.Parallel = count
	}

	reporting := s.begin(s.Opts.credentialPairs())

	// send targets to targets channel
	go SendTargets(ctx, s.Targets, c.DefaultPort, targets)

	// run parallel threads
	var parallelWg sync.WaitGroup
	for i := 0; i < s.Opts.Parallel; i++ {
		parallelWg.Add(1)
		go s.ParallelHandler(ctx, &parallelWg, &c)
	}
	parallelWg.Wait()

	reporting.end(ctx)
	return nil
}

// ParallelHandler takes targets off the queue and sends each through the
// stages in order: the reachability probe, then (with --vulns) the module's
// vulnerability checks and known defaults, then the wordlist.
func (s *Scanner) ParallelHandler(ctx context.Context, wg *sync.WaitGroup, module *modules.Module) {
	defer wg.Done()

	for {
		// Exit on cancellation or global stop
		select {
		case <-ctx.Done():
			return
		default:
		}
		if s.Opts.GlobalStop && s.globalDone.Load() {
			return
		}

		target, ok := <-s.Targets
		if !ok {
			break
		}

		s.runTarget(ctx, module, target)
	}
}

// runTarget sends one target through the stages.
func (s *Scanner) runTarget(ctx context.Context, module *modules.Module, target *modules.Target) {
	s.annotateTarget(target)

	// probe target: check reachability, TLS fallback, and default credentials
	reachable, defaultCredsWork, anyCredential := s.probe(ctx, module, target)
	if !reachable {
		return
	}

	// A target that accepts whatever it is sent would have every credential
	// tried on it reported as valid. That it checks none is the finding, and
	// it is reported as such. There is nothing for a wordlist to find on it,
	// and the module's checks, which have handlers of their own, still have
	// their say where they were asked for.
	if anyCredential {
		s.reportAnyCredential(target)
		if s.Opts.Vulns {
			s.runVulnChecks(ctx, module, target)
		}
		return
	}

	// So with a target that asks for no credential in the first place, which
	// the module has said on the console. A notice is no result, though, and
	// what kind of open service this is, is for the module's checks to
	// report. They are all there is to do here, so they are made whether
	// --vulns asked for them or not.
	if nothingToTest(target) {
		s.runVulnChecks(ctx, module, target)
		return
	}

	if defaultCredsWork {
		s.report(target, s.Opts.Command, modules.Credential{Username: module.DefaultUsername, Password: module.DefaultPassword})
		if s.Opts.StopOnSuccess || s.Opts.GlobalStop {
			return
		}
	}

	// The credentials whose attempt ends in an error, to be tried once more.
	later := &retryList{}

	// run vuln checks and default creds when --vulns or --defaults is set
	if s.Opts.Vulns && s.runVulnStage(ctx, module, target, later) {
		return
	}

	// the wordlist, unless --vulns is set without --defaults
	if !s.Opts.Vulns || s.Opts.Defaults {
		// wait for delay before start
		if s.Opts.Delay > 0 {
			time.Sleep(s.Opts.Delay)
		}

		// send credentials to threads
		credentials := make(chan *modules.Credential, s.Opts.Threads*BufferMultiplier)
		done := make(chan struct{})
		go SendCredentials(ctx, credentials, s.Opts.UsernameList, s.Opts.PasswordList, s.Opts.ComboList, s.Opts.Order, done)

		// run threads
		handler := later.collecting(module.Handler)
		var threadWg sync.WaitGroup
		for i := 0; i < s.Opts.Threads; i++ {
			threadWg.Add(1)
			go s.ThreadHandler(ctx, &threadWg, credentials, handler, target)
		}
		threadWg.Wait()
		close(done) // signal SendCredentials to stop if still running
	}

	if nothingToTest(target) {
		// A credential of the list brought out what the probe's did not, and
		// the list ended there. The checks, unless they have been made.
		if !s.Opts.Vulns {
			s.runVulnChecks(ctx, module, target)
		}
		return
	}

	s.tryAgain(ctx, module, target, later)
}

// tryAgain is the second pass over a target: every credential whose attempt
// ended in an error is put to it once more. It comes after the rest of the
// list and goes one at a time, because what fails an attempt is most often a
// server that was asked too much at once. What gets no answer this time
// either is counted, for the end of the run to report.
func (s *Scanner) tryAgain(ctx context.Context, module *modules.Module, target *modules.Target, later *retryList) {
	creds := later.take()
	if len(creds) == 0 {
		return
	}

	var left int
	givenUp := false
	for i := range creds {
		if ctx.Err() != nil || (s.Opts.GlobalStop && s.globalDone.Load()) || (s.Opts.StopOnSuccess && targetSucceeded(target)) {
			// The run or the target is over: what is left was not needed.
			return
		}
		if s.Opts.Retries > 0 && targetRetries(target) >= s.Opts.Retries {
			left += len(creds) - i
			givenUp = true
			break
		}
		if s.Opts.State.Done(target.OriginalTarget, s.Opts.Command, creds[i].Username, creds[i].Password) {
			continue
		}
		// What meets a locked account this time is counted as that, where
		// the attempt is read.
		if err := s.attempt(ctx, module.Handler, target, &creds[i], false); err != nil && !errors.Is(err, modules.ErrAccountLocked) {
			left++
		}
	}
	s.unanswered.add(target.Addr(), left, givenUp)
}

// reportAnyCredential reports a target that accepted a credential made up for
// the check, and says on the console what that means for the run.
func (s *Scanner) reportAnyCredential(target *modules.Target) {
	logger.Failf("%s accepted a credential that was made up for the check: it does not tell one from another, so nothing more is tried on it", target.Addr())
	s.report(target, AnyCredentialCheck, modules.Credential{})
}

// annotateTarget attaches run options that modules need but cannot reach
// through the handler signature. Modules read them with Target.GetExtra.
func (s *Scanner) annotateTarget(target *modules.Target) {
	extras := []struct{ key, value string }{
		{modules.TargetDomainKey, s.Opts.Domain},
		{modules.TargetDatabaseKey, s.Opts.Database},
		{modules.FormPathKey, s.Opts.FormPath},
		{modules.FormUserKey, s.Opts.FormUser},
		{modules.FormPassKey, s.Opts.FormPass},
		{modules.FormFailKey, s.Opts.FormFail},
		{modules.FormSuccessKey, s.Opts.FormSuccess},
		{modules.FormExtraKey, s.Opts.FormExtra},
	}
	for _, extra := range extras {
		// An option left empty stays unset, so the module's default applies.
		if extra.value != "" {
			target.SetExtra(extra.key, extra.value)
		}
	}
}

// probe checks if a target is reachable and what its first answer is worth.
// It returns whether the target answered, whether the module's default
// credentials work on it, and whether it accepts any credential at all.
func (s *Scanner) probe(ctx context.Context, module *modules.Module, target *modules.Target) (reachable, defaultCredsWork, anyCredential bool) {
	// Modules that are given no password answer "this account exists" or
	// "this account is trusted", so a default-credential probe against them
	// would be reported as a recovered password that was never checked.
	// Modules that opt out do so because the attempt would spend a real
	// account's lockout budget. Both only need reachability, and a principal
	// that does not exist cannot be locked out.
	report := module.ProbesDefaultCreds()

	cred := &modules.Credential{
		Username: module.DefaultUsername,
		Password: module.DefaultPassword,
	}
	if !report {
		cred = s.anonymousProbeCredential()
		logger.Debugf("probing %s for reachability only, without default credentials", target.Addr())
	} else {
		logger.Debugf("trying default credentials on %s:%d", target.IP, target.Port)
	}

	valid, err := s.answers(ctx, module, target, cred)
	if errors.Is(err, modules.ErrNothingToTest) {
		// Reached, and no credential to find on it: runTarget takes it from
		// the mark on the target.
		logger.Debugf("%s answered, with nothing to test: %v", target.Addr(), err)
		target.SetExtra(nothingToTestKey, "yes")
		return true, false, false
	}
	if errors.Is(err, modules.ErrAccountLocked) {
		// Reached, and the account of the probe is locked: an answer about
		// that account, which leaves its credential untested and the target
		// as good as any.
		logger.Debugf("%s answered; the account of the probe is locked: %v", target.Addr(), err)
		if report {
			s.unanswered.addLocked(target.Addr(), 1)
		}
		return true, false, false
	}
	if err != nil {
		logger.Debugf("failed to connect to %s:%d: %v", target.IP, target.Port, err)
		return false, false, false
	}
	if !valid {
		return true, false, false
	}

	// A yes is worth something only from a target that can say no. Where the
	// probe was a made-up principal, the yes was to that. Where it was the
	// default credentials, a made-up one is put to the target as well: an
	// attempt more, and only on a target that has just said yes.
	if !report || s.acceptsMadeUpCredential(ctx, module, target) {
		return true, false, true
	}

	markSucceeded(target)
	return true, true, false
}

// nothingToTestKey marks a target whose probe was answered with
// modules.ErrNothingToTest.
const nothingToTestKey = "nothing_to_test"

// nothingToTest reports whether the probe found the target to have no
// credential to find.
func nothingToTest(target *modules.Target) bool {
	_, marked := target.GetExtra(nothingToTestKey)
	return marked
}

// acceptsMadeUpCredential puts a credential to the target that cannot be
// valid anywhere, and reports whether the target accepted it. No answer is
// not a yes.
func (s *Scanner) acceptsMadeUpCredential(ctx context.Context, module *modules.Module, target *modules.Target) bool {
	cred := s.anonymousProbeCredential()
	logger.Debugf("%s accepted the default credentials; trying a made-up one to see what that is worth", target.Addr())

	valid, err := module.Handler(ctx, s.Opts.ProxyDialer, s.Opts.Timeout, target, cred)
	if err != nil {
		logger.Debugf("the made-up credential got no answer from %s: %v", target.Addr(), err)
		return false
	}
	return valid
}

// answers runs the module against the target with encryption and, if the
// service does not answer that way, once more in plaintext, leaving
// target.Encryption at whichever worked. valid is the handler's verdict on
// cred; err is non-nil only when the service answered neither way.
func (s *Scanner) answers(ctx context.Context, module *modules.Module, target *modules.Target, cred *modules.Credential) (valid bool, err error) {
	// target.Encryption defaults to true
	valid, err = module.Handler(ctx, s.Opts.ProxyDialer, s.Opts.Timeout, target, cred)
	if err == nil || errors.Is(err, modules.ErrNothingToTest) || errors.Is(err, modules.ErrAccountLocked) {
		// Answered, this way.
		return valid, err
	}

	logger.Debugf("%s did not answer with encryption (%v), trying plaintext", target.Addr(), err)
	target.Encryption = false
	return module.Handler(ctx, s.Opts.ProxyDialer, s.Opts.Timeout, target, cred)
}

// anonymousProbeCredential returns a credential for a principal that should
// not exist anywhere, qualified with the realm when one is known so that
// modules which require one can still answer.
func (s *Scanner) anonymousProbeCredential() *modules.Credential {
	username := randomPrincipal()
	if realm := s.probeRealm(); realm != "" {
		username += "@" + realm
	}
	return &modules.Credential{Username: username, Password: randomPrincipal()}
}

// probeRealm finds a realm to qualify the probe principal with: --domain if
// given, otherwise one carried by a username in the wordlist.
func (s *Scanner) probeRealm() string {
	if s.Opts.Domain != "" {
		return s.Opts.Domain
	}
	for _, user := range s.Opts.UsernameList {
		if i := strings.LastIndex(user, "@"); i > 0 && i < len(user)-1 {
			return user[i+1:]
		}
		if i := strings.Index(user, `\`); i > 0 && i < len(user)-1 {
			return user[:i]
		}
	}
	return ""
}

// runVulnStage is the --vulns part of a target: every vulnerability check the
// module defines (e.g. ssh-hole, anonymous login), then its known default
// credentials. It returns true when the target is finished and the wordlist
// must not run.
func (s *Scanner) runVulnStage(ctx context.Context, module *modules.Module, target *modules.Target, later *retryList) bool {
	if s.runVulnChecks(ctx, module, target) {
		return true
	}
	finished, _ := s.tryList(ctx, target, "default cred", s.Opts.Command, module.Handler, module.DefaultCreds, false, later)
	return finished
}

// runVulnChecks runs every vulnerability check the module defines. It returns
// true when the target is finished.
//
// A check whose attempt ends in an error has not been made, and may be the
// one with the finding. Each such check is made once more when the others are
// through. What gets no answer then either is kept for the end of the run to
// name.
func (s *Scanner) runVulnChecks(ctx context.Context, module *modules.Module, target *modules.Target) bool {
	type unmade struct {
		check modules.VulnCheck
		creds []modules.Credential
	}
	var again []unmade

	for _, check := range module.VulnChecks {
		// A check has its own handler, is reported under its own name, and is
		// answered by its first hit.
		unanswered := &retryList{}
		finished, hit := s.tryList(ctx, target, "vuln check "+check.Name, check.Name, check.Handler, check.Creds, true, unanswered)
		if finished {
			return true
		}
		if creds := unanswered.take(); len(creds) > 0 && !hit {
			again = append(again, unmade{check, creds})
		}
	}

	for _, check := range again {
		unanswered := &retryList{}
		finished, hit := s.tryList(ctx, target, "vuln check "+check.check.Name+", again", check.check.Name, check.check.Handler, check.creds, true, unanswered)
		if finished {
			return true
		}
		if len(unanswered.take()) > 0 && !hit {
			s.unanswered.addCheck(target.Addr(), check.check.Name)
		}
	}
	return false
}

// tryList runs a fixed list of credentials through one handler, reporting hits
// under command. With firstHitEnds the rest of the list is skipped after a
// hit. finished says that the run must not go on to anything else for this
// target: it was cancelled, or a stop-on-success flag has been satisfied. hit
// says that a credential of the list was accepted.
//
// A credential whose attempt ends in an error goes on later, to be tried
// again. Not one the module says cannot be put to the service at all: that
// is an answer, and the module has given its reason on the console. And not
// one that met a locked account, which is counted as untested there and
// then.
func (s *Scanner) tryList(ctx context.Context, target *modules.Target, what, command string, handler modules.ModuleHandler, creds []modules.Credential, firstHitEnds bool, later *retryList) (finished, hit bool) {
	for i := range creds {
		if ctx.Err() != nil {
			return true, hit
		}
		if s.Opts.GlobalStop && s.globalDone.Load() {
			return true, hit
		}
		if s.Opts.StopOnSuccess && targetSucceeded(target) {
			return true, hit
		}

		cred := creds[i]
		logger.Debugf("%s: trying %s:%s on %s:%d", what, cred.Username, cred.Password, target.IP, target.Port)
		s.Attempts.Add(1)

		ok, err := handler(ctx, s.Opts.ProxyDialer, s.Opts.Timeout, target, &cred)
		s.logAttempt(command, target, &cred, ok, err)
		switch {
		case err == nil:
		case errors.Is(err, modules.ErrAccountLocked):
			// Not tested, and not to be tried again while the lock lasts.
			logger.Debugf("%s: %s:%s not tested on %s: %v", what, cred.Username, cred.Password, target.Addr(), err)
			s.unanswered.addLocked(target.Addr(), 1)
		case errors.Is(err, modules.ErrNothingToTest):
			logger.Debugf("%s: %s:%s cannot be put to %s: %v", what, cred.Username, cred.Password, target.Addr(), err)
		default:
			logger.Debugf("%s: no answer for %s:%s on %s: %v", what, cred.Username, cred.Password, target.Addr(), err)
			later.add(cred)
		}
		if !ok {
			continue
		}

		hit = true
		s.report(target, command, cred)
		if s.Opts.StopOnSuccess || s.Opts.GlobalStop {
			return true, hit
		}
		if firstHitEnds {
			break
		}
	}
	return false, hit
}

// report marks the target solved, queues the hit for output, and trips the
// run-wide stop when -F is set. command is the name the hit is reported under:
// the module's, or that of the vulnerability check that fired.
func (s *Scanner) report(target *modules.Target, command string, cred modules.Credential) {
	markSucceeded(target)

	s.Results <- &Result{
		Command:        command,
		IP:             target.IP,
		Port:           target.Port,
		Username:       cred.Username,
		Password:       cred.Password,
		OriginalTarget: target.OriginalTarget,
		Timestamp:      time.Now(),
	}
	if s.Opts.GlobalStop {
		s.globalDone.Store(true)
	}
}

// logAttempt writes the --verbose line for one attempt and its outcome.
func (s *Scanner) logAttempt(command string, target *modules.Target, cred *modules.Credential, valid bool, err error) {
	if !s.Opts.Verbose {
		return
	}
	status := "FAIL"
	if err != nil {
		status = "ERROR"
	}
	if valid {
		status = "SUCCESS"
	}
	logger.Verbosef("%s %s %s:%s -> %s", command, target.Addr(), cred.Username, cred.Password, status)
}

func (s *Scanner) ThreadHandler(ctx context.Context, wg *sync.WaitGroup, credentials <-chan *modules.Credential, handler modules.ModuleHandler, target *modules.Target) {
	defer wg.Done()

	for {
		// Exit on cancellation
		select {
		case <-ctx.Done():
			return
		default:
		}

		credential, ok := <-credentials
		if !ok {
			break
		}
		// shutdown all threads if global stop triggered
		if s.Opts.GlobalStop && s.globalDone.Load() {
			return
		}
		// shutdown all threads if --stop-on-success is used and password is found
		if s.Opts.StopOnSuccess && targetSucceeded(target) {
			break
		}
		// shutdown all threads if number of max retries exceeded
		if s.Opts.Retries > 0 && targetRetries(target) >= s.Opts.Retries {
			break
		}
		// and if a module has found the target to have no credential to find
		if nothingToTest(target) {
			break
		}

		// --resume: this pair was already evaluated against this service in an
		// earlier run, so there is nothing to learn from repeating it.
		if s.Opts.State.Done(target.OriginalTarget, s.Opts.Command, credential.Username, credential.Password) {
			logger.Debugf("skipping %s:%s on %s, already in the checkpoint", credential.Username, credential.Password, target.Addr())
			continue
		}

		_ = s.attempt(ctx, handler, target, credential, true)
	}
}

// attempt puts one credential to the target and acts on the answer: the
// verbose line, the checkpoint, the count of errors, the report of a hit and
// the delay. It returns the handler's error. counted is false for a
// credential that is tried again: the pair has been counted once.
func (s *Scanner) attempt(ctx context.Context, handler modules.ModuleHandler, target *modules.Target, credential *modules.Credential, counted bool) error {
	logger.Debugf("trying %s:%s on %s:%d", credential.Username, credential.Password, target.IP, target.Port)
	if counted {
		s.Attempts.Add(1)
	}
	isSuccess, err := handler(ctx, s.Opts.ProxyDialer, s.Opts.Timeout, target, credential)
	s.logAttempt(s.Opts.Command, target, credential, isSuccess, err)

	switch {
	case errors.Is(err, modules.ErrNothingToTest):
		// Not an attempt without an answer: the answer is that the target has
		// no credential to find, which the probe's credential did not bring
		// out. Nothing was tested, and nothing is held against the target.
		logger.Debugf("%s has nothing to test: %v", target.Addr(), err)
		target.SetExtra(nothingToTestKey, "yes")
		return nil

	case errors.Is(err, modules.ErrAccountLocked):
		// Answered, with the answer every password for the account gets
		// while it is locked. The pair is not tested and not settled, so it
		// is counted as such and stays out of the checkpoint. The host has
		// done nothing wrong, and it is not counted against it.
		logger.Debugf("%s:%s not tested on %s: %v", credential.Username, credential.Password, target.Addr(), err)
		s.unanswered.addLocked(target.Addr(), 1)

	case err != nil:
		logger.Debugf("no answer for %s:%s on %s: %v", credential.Username, credential.Password, target.Addr(), err)
		if s.Opts.Retries > 0 {
			target.Mutex.Lock()
			target.Retries++
			if target.Retries == s.Opts.Retries {
				logger.Failf("exceeded number of max retries on %s:%d, probably banned by the target", target.IP, target.Port)
			}
			target.Mutex.Unlock()
		}

	default:
		// The service answered, so this pair is settled either way and a
		// resumed run can skip it. Errored attempts are deliberately not
		// recorded: the credential was never actually tested.
		s.Opts.State.Record(target.OriginalTarget, s.Opts.Command, credential.Username, credential.Password)
	}

	if isSuccess {
		s.report(target, s.Opts.Command, *credential)
	}

	// In spray mode --delay is the pause between rounds, applied once by
	// sprayPause; sleeping it per attempt as well would stretch a round
	// out by hours.
	if s.Opts.Delay > 0 && !s.Opts.Spray {
		time.Sleep(s.Opts.Delay)
	}
	return err
}

// markSucceeded records that valid credentials were found for the target.
func markSucceeded(target *modules.Target) {
	target.Mutex.Lock()
	defer target.Mutex.Unlock()
	target.Success = true
}

// targetRetries reads Target.Retries under its mutex.
func targetRetries(target *modules.Target) int {
	target.Mutex.Lock()
	defer target.Mutex.Unlock()
	return target.Retries
}
