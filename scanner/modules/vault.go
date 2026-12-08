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

// VaultHandler is an implementation of ModuleHandler for HashiCorp Vault service
func VaultHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	reqJson, err := json.Marshal(map[string]string{
		"password": credential.Password,
	})
	if err != nil {
		return false, err
	}
	reqData := bytes.NewBuffer(reqJson)

	req, err := newTargetRequest(ctx, target, http.MethodPost, "/v1/auth/userpass/login/"+url.PathEscape(credential.Username), reqData)
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := targetClient(dialer, nil).Do(req)
	if err != nil {
		// connection error
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, vaultBodyLimit))
	if err != nil {
		return false, err
	}
	bodyString := string(body)

	// successful authentication
	if (resp.StatusCode == 200 && strings.Contains(bodyString, "client_token")) ||
		strings.Contains(bodyString, "auth methods cannot create root tokens") {
		return true, nil
	}
	// authentication error
	if strings.Contains(bodyString, "invalid username or password") ||
		strings.Contains(bodyString, "permission denied") {
		return false, nil
	}

	// any other response
	return false, fmt.Errorf("invalid server response, maybe the target is not a vault server: %v", err)
}

// VaultNoAuthHandler checks if Vault API is accessible without a token.
func VaultNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	req, err := newTargetRequest(ctx, target, http.MethodGet, "/v1/sys/health", nil)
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
	bodyStr := string(body)

	if resp.StatusCode == 200 && strings.Contains(bodyStr, "initialized") {
		return true, nil
	}

	return false, nil
}
