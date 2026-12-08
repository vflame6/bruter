package scanner

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/parser"
	"github.com/vflame6/bruter/scanner/modules"
	"github.com/vflame6/bruter/utils"
)

// credentialLists is a credential set: the username x password matrix and the
// explicit pairs.
type credentialLists struct {
	users     []string
	passwords []string
	combos    []modules.Credential
}

// allModeCredentials is the loaded credential set in each shape a module can
// need it in. The lists are shared by every target and must not be modified.
type allModeCredentials struct {
	plain        credentialLists
	sshKeys      []string // -p read as key files, for sshkey
	enumeration  credentialLists
	passwordOnly credentialLists
}

// collapsedFor returns the credential set as a module of the given kind uses
// it. opts is taken by value: the caller's lists are left alone.
func collapsedFor(opts Options, kind modules.Module) credentialLists {
	collapseCredentials(&opts, &kind)
	return credentialLists{opts.UsernameList, opts.PasswordList, opts.ComboList}
}

func (c allModeCredentials) forModule(command string, module *modules.Module) credentialLists {
	switch {
	case module.EnumOnly:
		return c.enumeration
	case module.PasswordOnly:
		return c.passwordOnly
	case command == "sshkey":
		return credentialLists{c.plain.users, c.sshKeys, c.plain.combos}
	default:
		return c.plain
	}
}

// hostService pairs a resolved scanner target with its module name.
type hostService struct {
	command string
	target  *modules.Target
}

// RunNmap parses a scan output file and runs bruter against every service it
// lists. Hosts are processed in parallel (-C), with up to -N services per host
// running concurrently, each using -c threads.
func (s *Scanner) RunNmap(ctx context.Context, scanFile string) error {
	// For the ways out that come before the scan starts; Stop is idempotent.
	defer s.Stop()

	targets, err := parser.ParseFile(scanFile, parser.FormatUnknown)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		logger.Infof("no supported services found in %s", scanFile)
		return nil
	}

	return s.runAllMode(ctx, scanFile, targets)
}

// runAllMode is the shared implementation for scan-file and stdin auto-detect
// mode. It loads credentials, prints the dashboard, groups targets by host,
// processes them with the host-first concurrency model, and reports the totals.
func (s *Scanner) runAllMode(ctx context.Context, source string, targets []parser.Target) error {
	// Apply service filter if specified
	if s.Opts.ServiceFilter != "" {
		allowed := make(map[string]bool)
		for _, svc := range strings.Split(s.Opts.ServiceFilter, ",") {
			svc = strings.TrimSpace(svc)
			if svc != "" {
				allowed[svc] = true
			}
		}
		var filtered []parser.Target
		for _, t := range targets {
			if allowed[t.Service] {
				filtered = append(filtered, t)
			}
		}
		if len(filtered) == 0 {
			logger.Infof("no targets match service filter: %s", s.Opts.ServiceFilter)
			return nil
		}
		targets = filtered
	}

	// Count services
	serviceCounts := make(map[string]int)
	for _, t := range targets {
		serviceCounts[t.Service]++
	}

	// Collect sorted service names for dashboard
	serviceNames := make([]string, 0, len(serviceCounts))
	for svc := range serviceCounts {
		serviceNames = append(serviceNames, svc)
	}
	sort.Strings(serviceNames)

	// Pre-load credentials
	s.loadCredentials()

	// Set target count for progress tracking
	s.TargetCount = int64(len(targets))

	// As in single-module mode, a delay between attempts only means something
	// when one attempt runs at a time.
	if s.Opts.Delay > 0 {
		s.Opts.Threads = 1
	}

	// One -u and one -p serve every module in the scan, and each kind of module
	// reads them differently. The shapes are worked out here, once, so that a
	// large wordlist is not copied again for every target.
	credentials := allModeCredentials{
		plain:        credentialLists{s.Opts.UsernameList, s.Opts.PasswordList, s.Opts.ComboList},
		sshKeys:      s.sshKeyList(),
		enumeration:  collapsedFor(*s.Opts, modules.Module{EnumOnly: true}),
		passwordOnly: collapsedFor(*s.Opts, modules.Module{PasswordOnly: true}),
	}

	// Print dashboard
	if !logger.IsQuiet() {
		s.printDashboard(dashboardConfig{
			Source:       source,
			ServiceCount: len(serviceCounts),
			TargetCount:  len(targets),
			ServiceNames: serviceNames,
		})
	}

	// Nothing above can produce a result, so reporting starts here: an early
	// return must not leave anyone waiting on it.
	reporting := s.begin(s.Opts.credentialPairs())

	logger.Debugf("found %d targets across %d services in %s", len(targets), len(serviceCounts), source)
	for svc, count := range serviceCounts {
		logger.Debugf("  %s: %d target(s)", svc, count)
	}

	// Group targets by host, preserving all services per host
	hostGroups := s.groupByHost(targets)
	logger.Debugf("scanning %d unique hosts", len(hostGroups))

	// Process hosts in parallel
	s.runHostGroups(ctx, hostGroups, credentials)

	reporting.end(ctx)
	return nil
}

// runHostGroups processes host groups in parallel, bounded by -C (concurrent hosts).
// Each host runs up to -N services concurrently via processHost.
func (s *Scanner) runHostGroups(ctx context.Context, hostGroups [][]hostService, credentials allModeCredentials) {
	parallel := s.Opts.Parallel
	if len(hostGroups) < parallel {
		parallel = len(hostGroups)
	}

	hostCh := make(chan []hostService, parallel*BufferMultiplier)
	go func() {
		defer close(hostCh)
		for _, services := range hostGroups {
			select {
			case hostCh <- services:
			case <-ctx.Done():
				return
			}
		}
	}()

	var hostWg sync.WaitGroup
	for i := 0; i < parallel; i++ {
		hostWg.Add(1)
		go func() {
			defer hostWg.Done()
			for services := range hostCh {
				if ctx.Err() != nil {
					return
				}
				if s.Opts.GlobalStop && s.globalDone.Load() {
					return
				}
				s.processHost(ctx, services, credentials)
			}
		}()
	}

	hostWg.Wait()
}

// processHost runs up to ConcurrentServices modules in parallel for a single host.
func (s *Scanner) processHost(ctx context.Context, services []hostService, credentials allModeCredentials) {
	sem := make(chan struct{}, s.Opts.ConcurrentServices)
	var svcWg sync.WaitGroup

	for _, svc := range services {
		if ctx.Err() != nil {
			break
		}
		if s.Opts.GlobalStop && s.globalDone.Load() {
			break
		}

		mod, ok := modules.Modules[svc.command]
		if !ok {
			logger.Debugf("skipping unknown module %s", svc.command)
			continue
		}

		lists := credentials.forModule(svc.command, &mod)

		sem <- struct{}{}
		svcWg.Add(1)

		go func(command string, mod modules.Module, target *modules.Target) {
			defer svcWg.Done()
			defer func() { <-sem }()

			logger.Debugf("executing %s on %s:%d", command, target.IP, target.Port)

			// Create per-service scanner to avoid shared state
			svcScanner := *s
			svcOpts := *s.Opts
			svcOpts.Command = command
			svcOpts.UsernameList, svcOpts.PasswordList, svcOpts.ComboList = lists.users, lists.passwords, lists.combos
			svcScanner.Opts = &svcOpts

			// Feed single target
			targetCh := make(chan *modules.Target, 1)
			targetCh <- target
			close(targetCh)
			svcScanner.Targets = targetCh

			var wg sync.WaitGroup
			wg.Add(1)
			go svcScanner.ParallelHandler(ctx, &wg, &mod)
			wg.Wait()
		}(svc.command, mod, svc.target)
	}

	svcWg.Wait()
}

// groupByHost groups parsed targets by host IP/hostname, resolving DNS,
// and returns a slice of host groups (each group = all services on that host).
// It deduplicates same-module targets per host (keeps higher port) and
// expands SSH to include its embedded-key and sshhole checks when --defaults
// is set.
func (s *Scanner) groupByHost(targets []parser.Target) [][]hostService {
	type hostKey string
	hostMap := make(map[hostKey][]hostService)
	var hostOrder []hostKey

	for _, t := range targets {
		ip := net.ParseIP(t.Host)
		if ip == nil {
			resolved, err := utils.LookupAddr(t.Host)
			if err != nil {
				logger.Debugf("can't resolve %s: %v", t.Host, err)
				continue
			}
			ip = resolved
		}

		key := hostKey(ip.String())
		if _, exists := hostMap[key]; !exists {
			hostOrder = append(hostOrder, key)
		}

		svc := hostService{
			command: t.Service,
			target: &modules.Target{
				IP:             ip,
				Port:           t.Port,
				OriginalTarget: net.JoinHostPort(t.Host, strconv.Itoa(t.Port)),
				Encryption:     true,
			},
		}

		// Deduplicate: if same module already exists for this host, keep the
		// higher port (e.g. 445 over 139 for SMB, 993 over 143 for IMAP).
		replaced := false
		for i, existing := range hostMap[key] {
			if existing.command == svc.command {
				if svc.target.Port > existing.target.Port {
					hostMap[key][i] = svc
				}
				replaced = true
				break
			}
		}
		if !replaced {
			hostMap[key] = append(hostMap[key], svc)
		}
	}

	// When --defaults is set, also run the embedded-key check for SSH targets.
	// ssh-hole is now handled via VulnChecks on the ssh module.
	if s.Opts.Defaults {
		for key, services := range hostMap {
			for _, svc := range services {
				if svc.command == "ssh" {
					hasCheck := false
					for _, existing := range hostMap[key] {
						if existing.command == "sshkey" {
							hasCheck = true
							break
						}
					}
					if !hasCheck {
						hostMap[key] = append(hostMap[key], hostService{
							command: "sshkey",
							target: &modules.Target{
								IP:             svc.target.IP,
								Port:           svc.target.Port,
								OriginalTarget: svc.target.OriginalTarget,
								Encryption:     true,
							},
						})
					}
					break
				}
			}
		}
	}

	result := make([][]hostService, 0, len(hostOrder))
	for _, key := range hostOrder {
		result = append(result, hostMap[key])
	}
	return result
}
