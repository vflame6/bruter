package modules

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// vaultBodyLimit bounds how much of a response is read. Vault's answers to
// these requests are a few hundred bytes; the limit only matters when the
// server is something else.
const vaultBodyLimit = 64 * 1024

// What is kept on a target between logons.
const (
	// vaultUserpassKey marks a server whose userpass method has answered a
	// logon on its merits, so is known to be there.
	vaultUserpassKey = "vault_userpass"
	// vaultLockedKey, with a user name after it, marks a user that Vault has
	// locked out.
	vaultLockedKey = "vault_locked/"
)

// VaultHandler is an implementation of ModuleHandler for HashiCorp Vault
// service: a logon to the userpass method, where it is mounted by default.
//
// Vault locks a user out for a time after a number of wrong passwords, five
// and fifteen minutes unless it is set otherwise. While that lasts it
// answers every logon for the user with "permission denied", the right
// password included: such a password has not been tested, and the user is
// asked about no more in the run.
func VaultHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	if _, locked := target.GetExtra(vaultLockedKey + credential.Username); locked {
		return false, vaultLocked(credential.Username)
	}

	status, body, err := vaultLogin(ctx, dialer, target, credential.Username, credential.Password)
	if err != nil {
		return false, err
	}

	switch {
	case status == http.StatusOK && strings.Contains(body, "client_token"),
		// The password was right; the user's policies are what Vault objects to.
		strings.Contains(body, "auth methods cannot create root tokens"):
		target.SetExtra(vaultUserpassKey, "yes")
		return true, nil

	case status == http.StatusBadRequest && utils.ContainsAny(body, "invalid username or password", "missing password"):
		target.SetExtra(vaultUserpassKey, "yes")
		return false, nil

	case status == http.StatusForbidden && strings.Contains(body, "permission denied"):
		return false, vaultDenied(ctx, dialer, target, credential.Username)

	case status == http.StatusNotFound && strings.Contains(body, "no handler for route"):
		// Said only to a request that carries a token, as one does that came
		// through a proxy which adds its own.
		return false, vaultNoUserpass(target)
	}

	// A sealed server, one that limits the rate of requests, or no Vault.
	return false, fmt.Errorf("vault: unexpected answer to the logon (status %d); the server may be sealed, or not a Vault server", status)
}

// vaultDenied is the error of a logon that was answered "permission denied".
// Vault says so to a user it has locked out, and to a logon for a method
// that is not enabled. A logon for a user nobody has set up tells the two
// apart: Vault keeps no lock for a user it does not have, and answers that
// one on its merits where the method is there.
func vaultDenied(ctx context.Context, dialer *utils.ProxyAwareDialer, target *Target, username string) error {
	addr := target.Addr()

	if _, enabled := target.GetExtra(vaultUserpassKey); !enabled {
		status, body, err := vaultLogin(ctx, dialer, target, randomName(12), randomName(12))
		switch {
		case err != nil:
			return err
		case status == http.StatusBadRequest && strings.Contains(body, "invalid username or password"):
			target.SetExtra(vaultUserpassKey, "yes")
		case status == http.StatusForbidden:
			return vaultNoUserpass(target)
		default:
			return fmt.Errorf("vault: unexpected answer to the logon (status %d); the server may be sealed, or not a Vault server", status)
		}
	}

	target.SetExtra(vaultLockedKey+username, "yes")
	warnOnce("vault-locked/"+addr+"/"+username, "vault %s: user %s is locked out for wrong passwords (after five of them and for fifteen minutes, unless the server is set otherwise); it gets this answer whatever the password, and its passwords are not tested while that lasts", addr, username)
	return vaultLocked(username)
}

// vaultNoUserpass is the error of a logon on a server that has no userpass
// method to log on to. The console is told once.
func vaultNoUserpass(target *Target) error {
	err := fmt.Errorf("vault: the userpass method is not enabled on the server (%w)", ErrNothingToTest)
	warnOnce("vault-userpass/"+target.Addr(), "%v: there is no logon to test on %s", err, target.Addr())
	return err
}

func vaultLocked(username string) error {
	return fmt.Errorf("vault: user %s is locked out (%w)", username, ErrAccountLocked)
}

// vaultLogin puts one logon to the userpass method and returns the status
// and body of the answer.
func vaultLogin(ctx context.Context, dialer *utils.ProxyAwareDialer, target *Target, username, password string) (int, string, error) {
	payload, err := json.Marshal(map[string]string{"password": password})
	if err != nil {
		return 0, "", err
	}

	req, err := newTargetRequest(ctx, target, http.MethodPost, "/v1/auth/userpass/login/"+url.PathEscape(username), bytes.NewBuffer(payload))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := targetClient(dialer, nil).Do(req)
	if err != nil {
		// connection error
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, vaultBodyLimit))
	if err != nil {
		return 0, "", err
	}
	return resp.StatusCode, string(body), nil
}

// VaultNoAuthHandler checks if the Vault API answers a request without a
// token as if it had one. Vault itself never does. A Vault proxy or agent
// that is set to add its own token to what it passes on does, for whoever
// reaches its listener.
//
// It asks the token for its own particulars, which is a question only a
// token's holder gets an answer to. The health endpoint would not do: every
// Vault answers that one for anybody.
func VaultNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	req, err := newTargetRequest(ctx, target, http.MethodGet, "/v1/auth/token/lookup-self", nil)
	if err != nil {
		return false, err
	}

	resp, err := targetClient(dialer, nil).Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, vaultBodyLimit))
	if err != nil {
		return false, err
	}

	switch {
	case resp.StatusCode == http.StatusOK:
		var answer struct {
			Data map[string]any `json:"data"`
		}
		return json.Unmarshal(body, &answer) == nil && len(answer.Data) > 0, nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		// Sealed, in standby, or turning requests away: nobody is answered,
		// token or not.
		return false, fmt.Errorf("vault: the server did not take the request (status %d)", resp.StatusCode)
	}
	return false, nil
}
