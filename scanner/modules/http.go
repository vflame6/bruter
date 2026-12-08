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

// maxRedirects is how many redirects one attempt follows before giving up.
const maxRedirects = 5

// targetClient returns the HTTP client for one attempt. It is the dialer's
// client with a redirect policy of its own.
//
// A redirect is followed only while it stays on the server under test: same
// scheme, and either the address the request went to or the name it was sent
// under. It is then sent to that same address, under the same name and with
// the same credential, the way a browser carries on within a site.
//
// Any other redirect names a different service. Following it would either lose
// the credential on the way, so that every password looks wrong, or deliver it
// to a host nobody asked to test. It ends the attempt with an error that says
// where the redirect pointed.
//
// jar, if not nil, carries cookies from one request of the attempt to the next.
func targetClient(dialer *utils.ProxyAwareDialer, jar http.CookieJar) *http.Client {
	shared := dialer.HTTPClient
	return &http.Client{
		Transport: shared.Transport,
		Timeout:   shared.Timeout,
		Jar:       jar,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			first := via[0]
			if len(via) > maxRedirects {
				return fmt.Errorf("gave up after %d redirects", maxRedirects)
			}

			onTarget := next.URL.Scheme == first.URL.Scheme &&
				(sameAuthority(next.URL.Host, first.URL.Host, next.URL.Scheme) || sameAuthority(next.URL.Host, first.Host, next.URL.Scheme))
			if !onTarget {
				return fmt.Errorf("redirected to %s, which is another host or scheme; test that address instead", next.URL)
			}

			next.URL.Host = first.URL.Host
			next.Host = first.Host
			if authorization := first.Header.Get("Authorization"); authorization != "" {
				next.Header.Set("Authorization", authorization)
			}
			return nil
		},
	}
}

// sameAuthority reports whether two host[:port] values name the same endpoint
// under a scheme, a missing port meaning the scheme's default.
func sameAuthority(a, b, scheme string) bool {
	split := func(authority string) (host, port string) {
		host = authority
		if h, p, err := net.SplitHostPort(authority); err == nil {
			host, port = h, p
		}
		if port == "" {
			port = "80"
			if scheme == "https" {
				port = "443"
			}
		}
		return strings.ToLower(strings.Trim(host, "[]")), port
	}
	hostA, portA := split(a)
	hostB, portB := split(b)
	return hostA == hostB && portA == portB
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

	resp, err := targetClient(dialer, nil).Do(req)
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
	case resp.StatusCode == http.StatusUnauthorized && credential != nil:
		// The verdict on a Basic credential only where Basic is what the
		// server asks for. One that asks for another kind of logon has not
		// looked at the credential and answers the right one the same.
		if schemes := challengesWithoutBasic(resp.Header.Values("WWW-Authenticate")); len(schemes) > 0 {
			err := fmt.Errorf("%s: the server asks for %s credentials, and this module sends Basic ones only (%w)", target.Addr(), strings.Join(schemes, ", "), ErrNothingToTest)
			warnOnce("http-scheme/"+target.Addr(), "%v", err)
			return false, err
		}
		return false, nil
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return false, nil
	case credential == nil:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected HTTP status: %d", resp.StatusCode)
	}
}

// challengesWithoutBasic returns the authentication schemes a 401 asks for,
// one for each WWW-Authenticate header, if Basic is not among them. It
// returns nothing for a server that asks for Basic, with or without others,
// and for one that names no scheme at all.
func challengesWithoutBasic(challenges []string) []string {
	var schemes []string
	for _, challenge := range challenges {
		scheme, _, _ := strings.Cut(strings.TrimSpace(challenge), " ")
		if strings.EqualFold(scheme, "Basic") {
			return nil
		}
		if scheme != "" {
			schemes = append(schemes, scheme)
		}
	}
	return schemes
}
