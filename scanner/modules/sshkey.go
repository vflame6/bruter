package modules

import (
	"bytes"
	"context"
	"os"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
	"golang.org/x/crypto/ssh"
)

// SSHKeyHandler is an implementation of ModuleHandler for SSH public key authentication.
//
// credential.Username = SSH username
// credential.Password = path to a PEM private key file, OR raw PEM content starting with "-----"
func SSHKeyHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// Load private key — either raw PEM or a file path.
	// Key loading/parsing errors are credential failures (not network errors),
	// so return (false, nil) to avoid marking the target as unreachable.
	pemData := []byte(credential.Password)
	if !bytes.HasPrefix(pemData, []byte("-----")) {
		var err error
		pemData, err = os.ReadFile(credential.Password)
		if err != nil {
			return false, nil // bad key path — credential failure, not connectivity
		}
	}

	signer, err := ssh.ParsePrivateKey(pemData)
	if err != nil {
		// Try with empty passphrase (encrypted key with no passphrase set).
		signer, err = ssh.ParsePrivateKeyWithPassphrase(pemData, nil)
		if err != nil {
			return false, nil // unparseable key — credential failure, not connectivity
		}
	}

	return sshLogon(ctx, dialer, timeout, target, credential.Username, ssh.PublicKeys(signer), "key is accepted", sshKeyRefused)
}

// sshKeyRefused reports whether a failed handshake is the server turning the
// key down: the client library's "no supported methods remain", or a server's
// own "permission denied". Any other failed handshake is an error to this
// module, which is where it parts from the password module.
func sshKeyRefused(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "permission denied") || strings.Contains(msg, "no supported")
}
