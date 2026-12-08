package modules

import (
	"crypto/rand"
	"fmt"
	"sync"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// warned holds the keys warnOnce has printed for.
var warned sync.Map

// warnOnce prints a line the operator has to see, once per key for the whole
// run. It is for a module that cannot do its work on a target or at all: the
// handler's error alone reaches the console only in debug mode, and a run
// that found nothing would read as "nothing to find".
func warnOnce(key, format string, args ...any) {
	if _, seen := warned.LoadOrStore(key, struct{}{}); !seen {
		logger.Failf(format, args...)
	}
}

// needsDirectDialing is the check of a module whose client library opens its
// connections itself and takes no dialer. With --proxy or --iface set such a
// module could only go around them, so it declines, and says so once.
func needsDirectDialing(module string, dialer *utils.ProxyAwareDialer) error {
	if dialer.Direct() {
		return nil
	}
	err := fmt.Errorf("%s: the client library connects on its own, so the module cannot be used with --proxy or --iface", module)
	warnOnce("indirect/"+module, "%v", err)
	return err
}

// randomName returns a name of n characters, a letter and then letters or
// digits, that no server is likely to know: for a nickname of the module's
// own, or for a user to compare a real one with.
func randomName(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

	name := make([]byte, n)
	_, _ = rand.Read(name)
	name[0] = alphabet[int(name[0])%26]
	for i := 1; i < len(name); i++ {
		name[i] = alphabet[int(name[i])%len(alphabet)]
	}
	return string(name)
}
