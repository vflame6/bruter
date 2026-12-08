package modules

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/vflame6/bruter/utils"
)

// newTargetRequest builds an HTTP request for a path on the target: https when
// the target's encryption flag is set, http otherwise.
//
// The connection goes to the resolved address, so a target that was given by
// name is named again in the Host header, where name-based virtual hosts look
// for it. As in a browser, the header carries the port unless it is the
// scheme's default.
func newTargetRequest(ctx context.Context, target *Target, method, path string, body io.Reader) (*http.Request, error) {
	scheme, defaultPort := "http", 80
	if target.Encryption {
		scheme, defaultPort = "https", 443
	}

	req, err := http.NewRequestWithContext(ctx, method, scheme+"://"+target.Addr()+path, body)
	if err != nil {
		return nil, err
	}

	name := target.OriginalTarget
	if host, _, err := net.SplitHostPort(name); err == nil {
		name = host
	}
	if name != "" && net.ParseIP(name) == nil {
		req.Host = name
		if target.Port != defaultPort {
			req.Host = net.JoinHostPort(name, strconv.Itoa(target.Port))
		}
	}
	return req, nil
}

// httpProbe is an HTTP request whose status code alone says whether it was let
// in. It serves the modules that sit behind HTTP Basic authentication.
type httpProbe struct {
	method      string
	path        string
	body        string // sent, with contentType, when non-empty
	contentType string
	accepted    []int // status codes that mean access was granted
}

// try sends the probe to the target.
//
// With a credential it authenticates with HTTP Basic. A status it does not
// recognize is then an error rather than a wrong password: it says nothing
// about the credential, and counting it as a miss would let a misbehaving
// server silently burn through the wordlist.
//
// With a nil credential it asks whether the endpoint is open to anyone, and any
// status that is not an accepted one simply means it is not.
func (p httpProbe) try(ctx context.Context, dialer *utils.ProxyAwareDialer, target *Target, credential *Credential) (bool, error) {
	var body io.Reader
	if p.body != "" {
		body = strings.NewReader(p.body)
	}

	req, err := newTargetRequest(ctx, target, p.method, p.path, body)
	if err != nil {
		return false, err
	}
	if p.contentType != "" {
		req.Header.Set("Content-Type", p.contentType)
	}
	if credential != nil {
		req.SetBasicAuth(credential.Username, credential.Password)
	}

	resp, err := dialer.HTTPClient.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	switch {
	case slices.Contains(p.accepted, resp.StatusCode):
		return true, nil
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return false, nil
	case credential == nil:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP status: %d", resp.StatusCode)
	}
}
