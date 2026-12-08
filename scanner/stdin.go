package scanner

import (
	"context"
	"fmt"
	"io"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/parser"
)

// RunStdin reads targets from an io.Reader (stdin), groups them by host,
// and runs matching modules — same host-first architecture as RunNmap.
func (s *Scanner) RunStdin(ctx context.Context, r io.Reader) error {
	// For the ways out that come before the scan starts; Stop is idempotent.
	defer s.Stop()

	targets, err := parser.ParseStdin(r)
	if err != nil {
		return fmt.Errorf("parsing stdin: %w", err)
	}
	if len(targets) == 0 {
		logger.Infof("no supported targets found on stdin")
		return nil
	}

	return s.runAllMode(ctx, "stdin", targets)
}
