package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"

	"github.com/alecthomas/kingpin/v2"
	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/mcpserver"
	"github.com/vflame6/bruter/scanner"
	"github.com/vflame6/bruter/scanner/modules"
	"github.com/vflame6/bruter/utils"
)

// AUTHOR of the program
const AUTHOR = "Maksim Radaev (@vflame6)"

// VERSION should be linked to actual tag
var VERSION = "dev"

// BANNER format string. It is used in PrintBanner function with VERSION
const BANNER = "\n    __               __           \n   / /_  _______  __/ /____  _____\n  / __ \\/ ___/ / / / __/ _ \\/ ___/\n / /_/ / /  / /_/ / /_/  __/ /    \n/_.___/_/   \\__,_/\\__/\\___/_/      %s\n                                  \nMade by %s\n\n"

// program commands, flags and arguments
var (
	app = kingpin.New("bruter", "bruter is a network services bruteforce tool.")

	// targets
	targetFlag = app.Flag("target", "Target host or file with targets. Format host or host:port, one per line").Short('t').String()

	// scan input (nmap, nessus, nexpose — auto-detected)
	nmapFlag = app.Flag("input-file", "Scan output file (nmap GNMAP/XML, Nessus .nessus, Nexpose XML — auto-detected). Use with 'all' command.").Short('n').String()

	// wordlist flags
	usernameFlag   = app.Flag("username", "Username or file with usernames").Short('u').String()
	passwordFlag   = app.Flag("password", "Password or file with passwords").Short('p').String()
	comboFlag      = app.Flag("combo", "Combo wordlist file with user:pass pairs, one per line").String()
	defaultsFlag   = app.Flag("defaults", "Use built-in default username and password wordlists (user-specified -u/-p take priority)").Default("false").Bool()
	vulnsFlag      = app.Flag("vulns", "Run auth vulnerability checks and protocol default credentials only (no wordlist brute-force)").Default("false").Bool()
	userAsPassFlag = app.Flag("user-as-pass", "Try username as password for each user").Default("false").Bool()
	blankFlag      = app.Flag("blank", "Try blank/empty password for each user").Default("false").Bool()
	reversedFlag   = app.Flag("reversed", "Try reversed username as password for each user").Default("false").Bool()

	// optimization flags
	concurrentServicesFlag = app.Flag("concurrent-services", "Number of services to scan on host in parallel ('all' only)").Short('N').Default("4").Int()
	parallelFlag           = app.Flag("concurrent-hosts", "Number of hosts in parallel").Short('C').Default("32").Int()
	threadsFlag            = app.Flag("concurrent-threads", "Number of parallel threads per service").Short('c').Default("5").Int()
	noStatsFlag            = app.Flag("no-stats", "Disable progress bar for better performance").Default("false").Bool()
	delayFlag              = app.Flag("delay", "Delay between each attempt. Will always use single thread if set").Short('d').Default("0s").Duration()
	timeoutFlag            = app.Flag("timeout", "Connection timeout in seconds").Default("10s").Duration()
	stopOnSuccessFlag      = app.Flag("stop-on-success", "Stop bruteforcing current host when first valid credentials found (-f per host, -F global)").Short('f').Default("false").Bool()
	globalStopFlag         = app.Flag("stop-on-success-global", "Stop the entire run on first successful login across all hosts").Short('F').Default("false").Bool()
	retryFlag              = app.Flag("max-retries", "Number of connection errors to stop bruteforce the host. Specify 0 to disable this behavior").Default("30").Int()

	// spraying flags
	sprayFlag              = app.Flag("spray", "Lockout-safe spraying: try one credential group against every user and host, then sleep --delay before the next").Default("false").Bool()
	orderFlag              = app.Flag("order", "Credential ordering: 'password' tries one password across all users (default), 'user' tries all passwords for one user").Short('O').Default("password").Enum("password", "user")
	jitterFlag             = app.Flag("jitter", "Random variation of up to this much, either way, applied to --delay between spray rounds").Default("0s").Duration()
	maxAttemptsPerUserFlag = app.Flag("max-attempts-per-user", "Cap authentication attempts per username across the whole campaign, attempts in a --resume checkpoint included; aborts once every account reaches it. 0 to disable").Default("0").Int()

	// module option flags
	domainFlag   = app.Flag("domain", "Active Directory or Kerberos realm for modules that need one (kerberos, kerberos-enum). Usernames written as user@REALM override it").Default("").String()
	databaseFlag = app.Flag("database", "Database to log on to: a service name or SID for oracle, which needs one (XEPDB1, ORCL); a path or alias for firebird; a database other than postgres for postgres").Default("").String()

	// mcp flag
	mcpScopeFlag = app.Flag("mcp-scope", "File listing the hosts and CIDR blocks an MCP client may test, one per line. Without it the server exposes read-only tools only").Default("").String()

	// checkpoint flag
	resumeFlag = app.Flag("resume", "Checkpoint file for attempted credentials. Reused on the next run to skip what was already tried").Default("").String()

	// connection flags
	proxyFlag     = app.Flag("proxy", "SOCKS-proxy address to use for connection in format IP:PORT").Default("").String()
	proxyAuthFlag = app.Flag("proxy-auth", "Proxy username and password in format username:password").Default("").String()
	ifaceFlag     = app.Flag("iface", "Network interface to bind outgoing connections to (e.g. eth0)").Short('I').Default("").String()

	// http flags
	userAgentFlag = app.Flag("user-agent", "User-Agent for HTTP connections").Default("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36").String()

	// http-form flags
	formPathFlag    = app.Flag("form-path", "http-form: path the login form is posted to").Default(modules.DefaultFormPath).String()
	formUserFlag    = app.Flag("form-user", "http-form: name of the form field holding the username").Default(modules.DefaultFormUser).String()
	formPassFlag    = app.Flag("form-pass", "http-form: name of the form field holding the password").Default(modules.DefaultFormPass).String()
	formFailFlag    = app.Flag("form-fail", "http-form: text the response contains when a login is rejected").Default("").String()
	formSuccessFlag = app.Flag("form-success", "http-form: text the response contains when a login is accepted; takes priority over --form-fail").Default("").String()
	formExtraFlag   = app.Flag("form-extra", "http-form: further form fields to send, as a query string (e.g. 'csrf=abc&submit=Login')").Default("").String()

	// service filter
	serviceFilterFlag = app.Flag("service", "Filter services in 'all' mode (comma-separated, e.g. ftp,ssh,smb)").Short('s').Default("").String()
	// Detected by name in ParseArgs, because it has to work without a command.
	_ = app.Flag("list-services", "List all supported services and exit").Short('L').Default("false").Bool()

	// output options
	quietFlag   = app.Flag("quiet", "Enable quiet mode, print results only").Short('q').Default("false").Bool()
	debugFlag   = app.Flag("debug", "Enable debug mode, print all logs").Short('D').Default("false").Bool()
	verboseFlag = app.Flag("verbose", "Enable verbose mode, log every attempt with timestamp").Short('v').Default("false").Bool()
	jsonFlag    = app.Flag("json", "Output results as JSONL (one JSON object per line)").Short('j').Default("false").Bool()
	outputFlag  = app.Flag("output", "Filename to write output in raw format").Short('o').Default("").String()
)

// CustomUsageTemplate is a template for kingpin's help menu
const CustomUsageTemplate = `{{define "FormatCommand" -}}
{{if .FlagSummary}} {{.FlagSummary}}{{end -}}
{{range .Args}}{{if not .Hidden}} {{if not .Required}}[{{end}}{{if .PlaceHolder}}{{.PlaceHolder}}{{else}}<{{.Name}}>{{end}}{{if .Value|IsCumulative}}...{{end}}{{if not .Required}}]{{end}}{{end}}{{end -}}
{{end -}}

{{define "FormatCommandList" -}}
{{range . -}}
{{if not .Hidden -}}
{{if ne .Name "help"}}{{.Name}} {{end -}}
{{end -}}
{{template "FormatCommandList" .Commands -}}
{{end -}}
{{end -}}

{{define "FormatUsage" -}}
{{template "FormatCommand" .}}{{if .Commands}} <command> [<args> ...]{{end}}
{{if .Help}}
{{.Help|Wrap 0 -}}
{{end -}}

{{end -}}

{{if .Context.SelectedCommand -}}
usage: {{.App.Name}} {{.Context.SelectedCommand}}{{template "FormatUsage" .Context.SelectedCommand}}
{{else -}}
usage: {{.App.Name}}{{template "FormatUsage" .App}}
{{end -}}
{{if .Context.Flags -}}
Flags:
{{.Context.Flags|FlagsToTwoColumns|FormatTwoColumns}}
{{end -}}
{{if .Context.Args -}}
Args:
{{.Context.Args|ArgsToTwoColumns|FormatTwoColumns}}
{{end -}}
{{if .Context.SelectedCommand -}}
{{if .Context.SelectedCommand.Commands -}}
Commands: {{template "FormatCommandList" .Context.SelectedCommand.Commands}}
{{end -}}
{{else if .App.Commands -}}
Commands: {{template "FormatCommandList" .App.Commands}}
{{end -}}
`

// registerCommands gives every module in the registry a command of the same
// name, next to the two commands that are not modules. Kingpin lists commands
// in the order they are registered, so they go in sorted.
func registerCommands() {
	help := map[string]string{
		"all": "Auto-detect modules from scan file (requires -n)",
		"mcp": "Run as a Model Context Protocol server on stdio for use by an AI agent (see --mcp-scope)",
	}
	for name, module := range modules.Modules {
		if _, taken := help[name]; taken {
			panic(fmt.Sprintf("module %q has the name of a built-in command", name))
		}
		help[name] = module.Help
	}

	names := make([]string, 0, len(help))
	for name := range help {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		app.Command(name, help[name])
	}
}

func init() {
	registerCommands()

	if VERSION == "dev" {
		if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
			VERSION = info.Main.Version
		}
	}
}

// PrintBanner is a function to print program banner
func PrintBanner() {
	fmt.Printf(BANNER, VERSION, AUTHOR)
}

// ParseArgs is a function to parse program arguments
func ParseArgs() string {
	// Parse into context first
	ctx, err := app.ParseContext(os.Args[1:])
	if err != nil {
		app.FatalUsage(err.Error())
	}

	if ctx.SelectedCommand == nil {
		switch commandlessFlag(ctx) {
		case "list-services":
			printServices(os.Stdout)
		case "":
			// Nothing to act on: show usage
			app.Usage(os.Args[1:])
		default:
			// Let kingpin handle --version, --help and --completion-script-*
			if _, err := app.Parse(os.Args[1:]); err != nil {
				app.FatalUsage(err.Error())
			}
		}
		os.Exit(0)
	}

	// Now do the full parse which validates required flags
	return kingpin.MustParse(app.Parse(os.Args[1:]))
}

// commandlessFlag names the first flag on the command line that means
// something without a command: --version, --help, --list-services or a
// completion script. It returns "" when there is none.
func commandlessFlag(ctx *kingpin.ParseContext) string {
	for _, elem := range ctx.Elements {
		if flag, ok := elem.Clause.(*kingpin.FlagClause); ok {
			switch name := flag.Model().Name; name {
			case "version", "help", "completion-script-zsh", "completion-script-bash", "list-services":
				return name
			}
		}
	}
	return ""
}

// everyUsernameCarriesRealm reports whether each supplied username already
// names its own realm, as "user@REALM" or "REALM\user". It is used to decide
// whether --domain is required, so an empty list counts as "no".
func everyUsernameCarriesRealm(usernameArg, comboArg string) bool {
	var names []string
	if usernameArg != "" {
		names = append(names, utils.LoadLines(usernameArg)...)
	}
	if comboArg != "" {
		for _, cred := range scanner.LoadCombo(comboArg) {
			names = append(names, cred.Username)
		}
	}
	if len(names) == 0 {
		return false
	}

	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		at := strings.LastIndex(name, "@")
		slash := strings.Index(name, `\`)
		if (at <= 0 || at == len(name)-1) && (slash <= 0 || slash == len(name)-1) {
			return false
		}
	}
	return true
}

// missingDatabase explains what the oracle module still needs before it can
// run, or returns "". An Oracle listener serves several databases and lets
// nobody log on without naming one, so without --database every attempt would
// fail alike before it was made.
func missingDatabase(command, database string) string {
	if command == "oracle" && database == "" {
		return "the oracle module needs the database to log on to: pass --database with its service name or SID (XEPDB1, ORCL, ...)"
	}
	return ""
}

// credentialInputs is what the command line supplied towards a credential set.
type credentialInputs struct {
	username, password, combo string
	defaults, vulns           bool
	mutation                  bool // any of --user-as-pass, --blank, --reversed
}

// missingCredentials explains what a module still needs before it can run, or
// returns "" when the inputs are enough. "all" is not a module and gets the
// zero Module, which takes the general rule.
func missingCredentials(command string, module modules.Module, in credentialInputs) string {
	switch {
	case module.UsernameOnly:
		// The password is ignored, so requiring -p would only make people
		// invent one. --vulns alone will do where the module has a check or a
		// known account to try with it.
		checks := in.vulns && len(module.VulnChecks)+len(module.DefaultCreds) > 0
		if in.username == "" && in.combo == "" && !in.defaults && !checks {
			return fmt.Sprintf("%s takes no password and needs --username or --defaults", command)
		}
	case module.PasswordOnly:
		// Likewise for -u where the protocol has no user names. A username
		// list still counts when a mutation flag turns it into passwords.
		derived := in.mutation && in.username != ""
		if in.password == "" && in.combo == "" && !in.defaults && !in.vulns && !derived {
			return fmt.Sprintf("%s has no usernames and needs --password, --defaults or --vulns", command)
		}
	default:
		if in.combo == "" && !in.defaults && !in.vulns && !in.mutation && (in.username == "" || in.password == "") {
			return "provide --username and --password, --combo, --defaults, --vulns, or credential flags (--user-as-pass/--blank/--reversed), try --help"
		}
	}

	// Credential mutations are derived from usernames.
	if in.mutation && in.username == "" && !in.defaults {
		return "--user-as-pass/--blank/--reversed require --username or --defaults, try --help"
	}
	return ""
}

// mcpStartupNotice is the line the operator sees when the MCP server starts:
// which hosts a client may test, or that it may test none.
func mcpStartupNotice(scope *mcpserver.Scope) string {
	if scope == nil {
		return "bruter mcp: started without --mcp-scope: credential testing tools are disabled, only read-only tools are exposed"
	}
	return "bruter mcp: clients may test " + strings.Join(scope.Entries(), ", ")
}

// runMCPServer serves the Model Context Protocol on stdio.
//
// The protocol has sole use of stdout, so the real streams are captured first
// and os.Stdout is then pointed at stderr: the scanner's dashboard and any
// other direct printing would otherwise be injected into the JSON-RPC stream
// and break the session.
func runMCPServer() error {
	stdin, stdout := os.Stdin, os.Stdout
	os.Stdout = os.Stderr

	if err := logger.Init(true, *debugFlag); err != nil {
		return fmt.Errorf("initialize logger: %w", err)
	}
	logger.SetOutput(os.Stderr)

	var scope *mcpserver.Scope
	if *mcpScopeFlag != "" {
		loaded, err := mcpserver.LoadScope(*mcpScopeFlag)
		if err != nil {
			return err
		}
		scope = loaded
	}
	// Straight to stderr: the logger is quiet in this mode, and the operator
	// has to see what the client was, or was not, authorized to test.
	fmt.Fprintln(os.Stderr, mcpStartupNotice(scope))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	if err := mcpserver.Serve(ctx, VERSION, scope, stdin, stdout); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

// printServices lists all supported modules with their default ports.
func printServices(w io.Writer) {
	names := modules.Names()

	_, _ = fmt.Fprintf(w, "%-20s %s\n", "SERVICE", "DEFAULT PORT")
	_, _ = fmt.Fprintf(w, "%-20s %s\n", "-------", "------------")
	for _, name := range names {
		_, _ = fmt.Fprintf(w, "%-20s %d\n", name, modules.Modules[name].DefaultPort)
	}
	_, _ = fmt.Fprintf(w, "\n%d services available\n", len(names))
}

// scannerOptions is the parsed command line as the scanner takes it.
func scannerOptions() scanner.Options {
	return scanner.Options{
		Usernames: *usernameFlag,
		Passwords: *passwordFlag,
		Defaults:  *defaultsFlag,
		// --defaults is the built-in wordlists on top of what --vulns runs.
		Vulns:      *vulnsFlag || *defaultsFlag,
		UserAsPass: *userAsPassFlag,
		Blank:      *blankFlag,
		Reversed:   *reversedFlag,

		Combo:               *comboFlag,
		ConcurrentServices:  *concurrentServicesFlag,
		Parallel:            *parallelFlag,
		Threads:             *threadsFlag,
		Timeout:             *timeoutFlag,
		Delay:               *delayFlag,
		StopOnSuccess:       *stopOnSuccessFlag,
		GlobalStop:          *globalStopFlag,
		Retries:             *retryFlag,
		Proxy:               *proxyFlag,
		ProxyAuthentication: *proxyAuthFlag,
		UserAgent:           *userAgentFlag,
		OutputFileName:      *outputFlag,
		Verbose:             *verboseFlag,
		JSON:                *jsonFlag,
		Iface:               *ifaceFlag,
		NoStats:             *noStatsFlag,
		ServiceFilter:       *serviceFilterFlag,

		Spray:              *sprayFlag,
		Order:              *orderFlag,
		Jitter:             *jitterFlag,
		MaxAttemptsPerUser: *maxAttemptsPerUserFlag,

		Domain:     *domainFlag,
		Database:   *databaseFlag,
		ResumeFile: *resumeFlag,

		FormPath:    *formPathFlag,
		FormUser:    *formUserFlag,
		FormPass:    *formPassFlag,
		FormFail:    *formFailFlag,
		FormSuccess: *formSuccessFlag,
		FormExtra:   *formExtraFlag,
	}
}

func main() {
	// kingpin settings
	app.Version(VERSION)
	app.Author(AUTHOR)
	app.HelpFlag.Short('h')
	app.UsageTemplate(CustomUsageTemplate)

	// parse program arguments
	command := ParseArgs()

	// MCP mode owns stdio, so it has to be handled before anything can print.
	if command == "mcp" {
		if err := runMCPServer(); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Detect stdin pipe — but only use it when no explicit target/nmap flag is given.
	// This prevents stdin from hijacking the run when CLI args are provided
	// (e.g. when invoked from automation tools that pipe stdin).
	stdinMode := utils.HasStdin()

	// all command requires -n flag or stdin
	nmapMode := command == "all"
	if nmapMode && *nmapFlag == "" && !stdinMode {
		fmt.Fprintln(os.Stderr, "error: 'all' command requires --input-file/-n scan file or piped stdin, try --help")
		os.Exit(1)
	}

	// -s only valid with "all" command
	if *serviceFilterFlag != "" && !nmapMode {
		fmt.Fprintln(os.Stderr, "error: --service/-s can only be used with 'all' command, try --help")
		os.Exit(1)
	}

	// If explicit --target is provided, CLI wins over stdin
	if *targetFlag != "" {
		stdinMode = false
	}

	// In "all" mode, --nmap flag wins over stdin
	if nmapMode && *nmapFlag != "" {
		stdinMode = false
	}

	// Validate: in normal mode, --target is required (unless stdin)
	if !nmapMode && !stdinMode && *targetFlag == "" {
		fmt.Fprintln(os.Stderr, "error: required flag --target not provided, try --help")
		os.Exit(1)
	}

	// Validate: the credential flags have to cover what the module reads.
	hasCredMutation := *userAsPassFlag || *blankFlag || *reversedFlag
	if complaint := missingCredentials(command, modules.Modules[command], credentialInputs{
		username: *usernameFlag, password: *passwordFlag, combo: *comboFlag,
		defaults: *defaultsFlag, vulns: *vulnsFlag, mutation: hasCredMutation,
	}); complaint != "" {
		fmt.Fprintln(os.Stderr, "error: "+complaint)
		os.Exit(1)
	}

	// Kerberos needs a realm. Without one every attempt would fail identically
	// and trip --max-retries, which reads like the KDC banned us. Usernames
	// that already carry their own realm are fine, which is why this checks
	// the wordlist rather than just the flag.
	needsDomain := command == "kerberos" || command == "kerberos-enum"
	if needsDomain && *domainFlag == "" && !nmapMode && !stdinMode {
		if *defaultsFlag || !everyUsernameCarriesRealm(*usernameFlag, *comboFlag) {
			fmt.Fprintln(os.Stderr, "error: the kerberos modules need a realm: pass --domain corp.local, or write every username as user@REALM")
			os.Exit(1)
		}
	}

	// Piped and scan-file input name their own services, and the oracle
	// module says what it lacks itself when one of them leads to it.
	if complaint := missingDatabase(command, *databaseFlag); complaint != "" && !nmapMode && !stdinMode {
		fmt.Fprintln(os.Stderr, "error: "+complaint)
		os.Exit(1)
	}

	// Validate spraying options
	if *sprayFlag && (nmapMode || stdinMode) {
		fmt.Fprintln(os.Stderr, "error: --spray needs a single module command (e.g. 'bruter smb --spray'), not 'all' or piped input")
		os.Exit(1)
	}
	if *sprayFlag && *vulnsFlag {
		fmt.Fprintln(os.Stderr, "error: --spray cannot be combined with --vulns; the vulnerability pass authenticates outside the spray schedule, which defeats the per-account limits. Run it separately")
		os.Exit(1)
	}
	if *sprayFlag && *delayFlag == 0 {
		fmt.Fprintln(os.Stderr, "error: --spray requires --delay to set the pause between rounds (e.g. -d 30m)")
		os.Exit(1)
	}
	if *jitterFlag > 0 && *delayFlag == 0 {
		fmt.Fprintln(os.Stderr, "error: --jitter has nothing to vary without --delay")
		os.Exit(1)
	}
	if *maxAttemptsPerUserFlag > 0 && !*sprayFlag {
		fmt.Fprintln(os.Stderr, "error: --max-attempts-per-user only applies to --spray runs")
		os.Exit(1)
	}

	// instantiate logger
	if err := logger.Init(*quietFlag, *debugFlag); err != nil {
		fmt.Printf("Failed to initialize logger: %v\n", err)
		os.Exit(1)
	}
	if *verboseFlag {
		logger.SetVerbose(true)
	}

	// print program banner
	if !*quietFlag {
		PrintBanner()
	}

	options := scannerOptions()
	// try to create scanner
	s, err := scanner.NewScanner(&options)
	if err != nil {
		logger.Fatal(err)
	}

	// set up context with signal-based cancellation (Ctrl+C / SIGTERM)
	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		logger.Infof("Received %s. Stopping the work...", sig)
		cancel()
	}()
	defer cancel()

	switch {
	case stdinMode:
		// stdin mode: read targets from pipe and auto-route to modules
		err = s.RunStdin(ctx, os.Stdin)
		if err != nil {
			logger.Fatal(err)
		}
	case nmapMode:
		// nmap mode: parse nmap output and run matching modules
		err = s.RunNmap(ctx, *nmapFlag)
		if err != nil {
			logger.Fatal(err)
		}
	case *sprayFlag:
		// spray mode: every target resolved up front, one credential round at a time
		err = s.RunSpray(ctx, command, *targetFlag)
		if err != nil {
			logger.Fatal(err)
		}

		if !*quietFlag {
			logger.Infof("finished spraying %s module", command)
		}
	default:
		// normal mode: run selected module against targets
		err = s.Run(ctx, command, *targetFlag)
		if err != nil {
			logger.Fatal(err)
		}

		// show which module is done its execution
		if !*quietFlag {
			logger.Infof("finished execution of %s module", command)
		}
	}
}
