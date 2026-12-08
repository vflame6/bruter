package logger

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"testing"
)

// stamp matches the timestamp debug mode puts in front of a line.
var stamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} `)

// normalized replaces a leading timestamp with "<ts> " so the rest of the line
// can be compared exactly.
func normalized(s string) string {
	return stamp.ReplaceAllString(s, "<ts> ")
}

// The three modes a logger can be built in. Quiet and debug together is
// rejected by New.
var modes = []struct {
	name         string
	quiet, debug bool
}{
	{"quiet", true, false},
	{"normal", false, false},
	{"debug", false, true},
}

// capture returns a logger in the given mode that writes to a buffer.
func capture(t *testing.T, quiet, debug bool) (*Logger, *bytes.Buffer) {
	t.Helper()
	l, err := New(quiet, debug)
	if err != nil {
		t.Fatalf("New(%v, %v): %v", quiet, debug, err)
	}
	buf := &bytes.Buffer{}
	l.SetOutput(buf)
	return l, buf
}

func TestNewRejectsQuietAndDebugTogether(t *testing.T) {
	if _, err := New(true, true); err == nil {
		t.Error("New(true, true) returned no error")
	}
	if err := Init(true, true); err == nil {
		t.Error("Init(true, true) returned no error")
	}
}

func TestIsQuietReportsTheMode(t *testing.T) {
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			l, _ := capture(t, mode.quiet, mode.debug)
			if got := l.IsQuiet(); got != mode.quiet {
				t.Errorf("IsQuiet() = %v, want %v", got, mode.quiet)
			}
		})
	}
}

// TestLineFormatPerLevelAndMode pins the exact line each level writes in each
// mode. An empty string means the level prints nothing in that mode.
func TestLineFormatPerLevelAndMode(t *testing.T) {
	levels := []struct {
		name string
		emit func(l *Logger)
		want map[string]string
	}{
		{
			name: "Infof",
			emit: func(l *Logger) { l.Infof("found %d hosts", 3) },
			want: map[string]string{
				"quiet":  "",
				"normal": "[*] found 3 hosts\n",
				"debug":  "<ts> [*] found 3 hosts\n",
			},
		},
		{
			name: "Debugf",
			emit: func(l *Logger) { l.Debugf("dialing %s", "192.0.2.1") },
			want: map[string]string{
				"quiet":  "",
				"normal": "",
				"debug":  "<ts> [DEBUG] dialing 192.0.2.1\n",
			},
		},
		{
			name: "Success",
			emit: func(l *Logger) { l.Success("port ", 22) },
			want: map[string]string{
				"quiet":  "port 22\n",
				"normal": "[+] port 22\n",
				"debug":  "<ts> [+] port 22\n",
			},
		},
		{
			name: "Successf",
			emit: func(l *Logger) { l.Successf("%s:%s", "root", "toor") },
			want: map[string]string{
				"quiet":  "root:toor\n",
				"normal": "[+] root:toor\n",
				"debug":  "<ts> [+] root:toor\n",
			},
		},
		{
			name: "Failf",
			emit: func(l *Logger) { l.Failf("gave up on %s", "host") },
			want: map[string]string{
				"quiet":  "gave up on host\n",
				"normal": "[-] gave up on host\n",
				"debug":  "<ts> [-] gave up on host\n",
			},
		},
	}

	for _, level := range levels {
		for _, mode := range modes {
			t.Run(level.name+"/"+mode.name, func(t *testing.T) {
				l, buf := capture(t, mode.quiet, mode.debug)
				level.emit(l)
				if got := normalized(buf.String()); got != level.want[mode.name] {
					t.Errorf("wrote %q, want %q", got, level.want[mode.name])
				}
			})
		}
	}
}

// TestVerbosefFollowsItsOwnSwitch: verbose output is governed by SetVerbose
// alone, so it prints in quiet mode too, and only debug mode adds a timestamp.
func TestVerbosefFollowsItsOwnSwitch(t *testing.T) {
	want := map[string]string{
		"quiet":  "[VERBOSE] ssh root:toor -> FAIL\n",
		"normal": "[VERBOSE] ssh root:toor -> FAIL\n",
		"debug":  "<ts> [VERBOSE] ssh root:toor -> FAIL\n",
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			l, buf := capture(t, mode.quiet, mode.debug)

			l.Verbosef("%s %s -> %s", "ssh", "root:toor", "FAIL")
			if buf.Len() > 0 {
				t.Fatalf("wrote %q before verbose was enabled", buf.String())
			}

			l.SetVerbose(true)
			l.Verbosef("%s %s -> %s", "ssh", "root:toor", "FAIL")
			if got := normalized(buf.String()); got != want[mode.name] {
				t.Errorf("wrote %q, want %q", got, want[mode.name])
			}

			buf.Reset()
			l.SetVerbose(false)
			l.Verbosef("%s %s -> %s", "ssh", "root:toor", "FAIL")
			if buf.Len() > 0 {
				t.Errorf("wrote %q after verbose was disabled", buf.String())
			}
		})
	}
}

// TestProgressClearerRunsBeforeEachPrintedLine: the clearer erases the live
// status line, so it has to run before the text is written, and it must not
// run for output that is suppressed (that would make the status line flicker
// for nothing).
func TestProgressClearerRunsBeforeEachPrintedLine(t *testing.T) {
	l, buf := capture(t, false, false) // normal mode: Debugf prints nothing
	l.SetProgressClearer(func() { buf.WriteString("<clear>") })

	l.Infof("one")
	l.Success("two")
	l.Successf("three")
	l.Failf("four")
	l.Debugf("suppressed in normal mode")
	l.Verbosef("suppressed while verbose is off")

	want := "<clear>[*] one\n<clear>[+] two\n<clear>[+] three\n<clear>[-] four\n"
	if got := buf.String(); got != want {
		t.Errorf("wrote %q, want %q", got, want)
	}

	// Removing the clearer must leave logging working.
	buf.Reset()
	l.SetProgressClearer(nil)
	l.Infof("five")
	if got := buf.String(); got != "[*] five\n" {
		t.Errorf("wrote %q after the clearer was removed, want %q", got, "[*] five\n")
	}
}

// TestPackageFunctionsUseTheLoggerInitInstalled covers the package-level
// functions, which is what the rest of the program calls.
func TestPackageFunctionsUseTheLoggerInitInstalled(t *testing.T) {
	previous := defaultLogger
	t.Cleanup(func() { defaultLogger = previous })

	if err := Init(false, true); err != nil {
		t.Fatalf("Init: %v", err)
	}
	buf := &bytes.Buffer{}
	SetOutput(buf)
	SetVerbose(true)
	cleared := 0
	SetProgressClearer(func() { cleared++ })

	calls := []struct {
		name string
		emit func()
		want string
	}{
		{"Infof", func() { Infof("a %d", 1) }, "<ts> [*] a 1\n"},
		{"Debugf", func() { Debugf("b %d", 2) }, "<ts> [DEBUG] b 2\n"},
		{"Success", func() { Success("c ", 3) }, "<ts> [+] c 3\n"},
		{"Successf", func() { Successf("d %d", 4) }, "<ts> [+] d 4\n"},
		{"Failf", func() { Failf("e %d", 5) }, "<ts> [-] e 5\n"},
		{"Verbosef", func() { Verbosef("f %d", 6) }, "<ts> [VERBOSE] f 6\n"},
	}
	for _, call := range calls {
		buf.Reset()
		call.emit()
		if got := normalized(buf.String()); got != call.want {
			t.Errorf("%s wrote %q, want %q", call.name, got, call.want)
		}
	}
	if cleared != len(calls) {
		t.Errorf("the progress clearer ran %d time(s) for %d lines", cleared, len(calls))
	}
	if IsQuiet() {
		t.Error("IsQuiet() = true after Init(false, true)")
	}

	if err := Init(true, false); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !IsQuiet() {
		t.Error("IsQuiet() = false after Init(true, false)")
	}
}

// Fatal ends the process, so it is exercised in a child: the test binary
// re-runs itself with fatalModeEnv set, and TestMain turns that run into a
// single Fatal call.
const fatalModeEnv = "BRUTER_LOGGER_FATAL_MODE"

func TestMain(m *testing.M) {
	if mode := os.Getenv(fatalModeEnv); mode != "" {
		if err := Init(mode == "quiet", mode == "debug"); err != nil {
			panic(err)
		}
		Fatal("cannot open ", "wordlist")
		os.Exit(0) // unreachable when Fatal behaves
	}
	os.Exit(m.Run())
}

func TestFatalWritesTheLineAndExitsNonZero(t *testing.T) {
	want := map[string]string{
		"quiet":  "cannot open wordlist\n",
		"normal": "[FATAL] cannot open wordlist\n",
		"debug":  "<ts> [FATAL] cannot open wordlist\n",
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), fatalModeEnv+"="+mode.name)
			out, err := cmd.Output()

			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Fatalf("exit = %v, want status 1 (stdout %q)", err, out)
			}
			if got := normalized(string(out)); got != want[mode.name] {
				t.Errorf("wrote %q, want %q", got, want[mode.name])
			}
		})
	}
}
