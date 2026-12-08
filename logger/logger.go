// Package logger is the program's console output.
//
// A logger runs in one of three modes. Normal mode prefixes each line with its
// level. Debug mode additionally timestamps every line and enables Debugf.
// Quiet mode prints results only: informational output is dropped and result
// lines lose their prefix, so the output can be piped straight into another
// tool.
package logger

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Level prefixes.
const (
	prefixFatal   = "[FATAL]"
	prefixInfo    = "[*]"
	prefixDebug   = "[DEBUG]"
	prefixSuccess = "[+]"
	prefixFail    = "[-]"
	prefixVerbose = "[VERBOSE]"
)

// ProgressClearer is called before each log line to clear any active
// progress/status line from the terminal. Set via SetProgressClearer.
type ProgressClearer func()

// Logger represents a configurable logger instance.
type Logger struct {
	quiet         bool
	debug         bool
	verbose       bool
	output        io.Writer
	mu            sync.Mutex
	clearProgress ProgressClearer
}

// defaultLogger is what the package-level functions write through. It starts
// in normal mode and is replaced by Init.
var defaultLogger = &Logger{output: os.Stdout}

// New creates a new Logger instance with the specified configuration.
// Returns an error if both quiet and debug are true.
func New(quiet, debug bool) (*Logger, error) {
	if quiet && debug {
		return nil, fmt.Errorf("logger: cannot enable both QUIET and DEBUG modes simultaneously")
	}

	return &Logger{
		quiet:  quiet,
		debug:  debug,
		output: os.Stdout,
	}, nil
}

// Init initializes the default global logger with the specified configuration.
// Returns an error if both quiet and debug are true.
func Init(quiet, debug bool) error {
	logger, err := New(quiet, debug)
	if err != nil {
		return err
	}
	defaultLogger = logger
	return nil
}

// SetOutput sets the output destination for the logger.
func (l *Logger) SetOutput(w io.Writer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.output = w
}

// SetProgressClearer registers a function that clears the progress bar
// before each log line is printed. This prevents log output from
// colliding with the progress status line on the terminal.
func (l *Logger) SetProgressClearer(fn ProgressClearer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clearProgress = fn
}

// SetVerbose enables or disables verbose mode on the logger instance.
func (l *Logger) SetVerbose(v bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.verbose = v
}

// IsQuiet returns whether the logger is in quiet mode.
func (l *Logger) IsQuiet() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.quiet
}

// write prints one line. The progress line is cleared first so the two never
// share a terminal row, and debug mode timestamps the line. An empty prefix
// prints the bare message. Must be called with l.mu held.
func (l *Logger) write(prefix, msg string) {
	if l.clearProgress != nil {
		l.clearProgress()
	}

	switch {
	case prefix == "":
		_, _ = fmt.Fprintln(l.output, msg)
	case l.debug:
		_, _ = fmt.Fprintf(l.output, "%s %s %s\n", time.Now().Format("2006-01-02 15:04:05"), prefix, msg)
	default:
		_, _ = fmt.Fprintf(l.output, "%s %s\n", prefix, msg)
	}
}

// result prints a line that is part of the program's results, which quiet mode
// keeps but strips of its prefix.
func (l *Logger) result(prefix, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.quiet {
		prefix = ""
	}
	l.write(prefix, msg)
}

// Fatal logs a fatal message and exits the program with status 1.
func (l *Logger) Fatal(v ...any) {
	l.result(prefixFatal, fmt.Sprint(v...))
	os.Exit(1)
}

// Infof logs a formatted informational message. Suppressed in quiet mode.
func (l *Logger) Infof(format string, v ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.quiet {
		return
	}
	l.write(prefixInfo, fmt.Sprintf(format, v...))
}

// Debugf logs a formatted debug message. Printed in debug mode only.
func (l *Logger) Debugf(format string, v ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if !l.debug {
		return
	}
	l.write(prefixDebug, fmt.Sprintf(format, v...))
}

// Success logs a success message. Quiet mode prints it without the prefix.
func (l *Logger) Success(v ...any) {
	l.result(prefixSuccess, fmt.Sprint(v...))
}

// Successf logs a formatted success message.
func (l *Logger) Successf(format string, v ...any) {
	l.result(prefixSuccess, fmt.Sprintf(format, v...))
}

// Failf logs a formatted failure message. Quiet mode prints it without the
// prefix.
func (l *Logger) Failf(format string, v ...any) {
	l.result(prefixFail, fmt.Sprintf(format, v...))
}

// Verbosef logs a formatted verbose message. It follows SetVerbose alone, so
// it prints in quiet mode too.
func (l *Logger) Verbosef(format string, v ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if !l.verbose {
		return
	}
	l.write(prefixVerbose, fmt.Sprintf(format, v...))
}

// The functions below do the same through the default logger.

// SetOutput sets the output destination for the default logger.
func SetOutput(w io.Writer) { defaultLogger.SetOutput(w) }

// SetProgressClearer registers a progress clearer on the default logger.
func SetProgressClearer(fn ProgressClearer) { defaultLogger.SetProgressClearer(fn) }

// SetVerbose enables or disables verbose mode on the default logger.
func SetVerbose(v bool) { defaultLogger.SetVerbose(v) }

// IsQuiet returns whether the default logger is in quiet mode.
func IsQuiet() bool { return defaultLogger.IsQuiet() }

// Fatal logs a fatal message using the default logger and exits.
func Fatal(v ...any) { defaultLogger.Fatal(v...) }

// Infof logs a formatted informational message using the default logger.
func Infof(format string, v ...any) { defaultLogger.Infof(format, v...) }

// Debugf logs a formatted debug message using the default logger.
func Debugf(format string, v ...any) { defaultLogger.Debugf(format, v...) }

// Success logs a success message using the default logger.
func Success(v ...any) { defaultLogger.Success(v...) }

// Successf logs a formatted success message using the default logger.
func Successf(format string, v ...any) { defaultLogger.Successf(format, v...) }

// Failf logs a formatted failure message using the default logger.
func Failf(format string, v ...any) { defaultLogger.Failf(format, v...) }

// Verbosef logs a formatted verbose message using the default logger.
func Verbosef(format string, v ...any) { defaultLogger.Verbosef(format, v...) }
