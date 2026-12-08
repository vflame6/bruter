package modules

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// What a proxy has shown itself to want from a client that sends no
// credential, kept on the target under httpProxyWantsKey.
const (
	httpProxyWantsKey     = "http_proxy_wants"
	httpProxyWantsBasic   = "basic"
	httpProxyWantsNothing = "nothing"
	httpProxyWantsOther   = "other"
)

// errHTTPProxyOpen is the error of every attempt on a proxy that asks a
// client without a credential for none.
var errHTTPProxyOpen = fmt.Errorf("http-proxy: the proxy asks for no credential, so there is none to find (%w)", ErrNothingToTest)

// HTTPProxyHandler is an implementation of ModuleHandler for HTTP proxy authentication.
// Sends one GET for an outside URL with the credentials in a
// Proxy-Authorization: Basic header, and reads the proxy's verdict from the
// status code of the answer: 407 means they were refused.
//
// Any other status is only worth something from a proxy that answers 407 to
// a client without a credential, so that is asked first, once per target. A
// proxy that forwards for anybody, or turns everybody away by rule, says the
// same to whatever credential it is sent.
func HTTPProxyHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	if err := httpProxyWantsBasicCredential(ctx, dialer, timeout, target); err != nil {
		return false, err
	}

	// Build Basic auth header.
	auth := base64.StdEncoding.EncodeToString(
		[]byte(fmt.Sprintf("%s:%s", credential.Username, credential.Password)),
	)

	response, err := proxyGET(ctx, dialer, timeout, target, "Basic "+auth)
	if err != nil {
		return false, err
	}

	switch response.StatusCode {
	case http.StatusProxyAuthRequired:
		// Proxy authentication required — wrong credentials.
		return false, nil
	case http.StatusBadRequest, http.StatusRequestTimeout, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusNotImplemented:
		// The proxy's own trouble with the request, not its word on the
		// credential.
		return false, fmt.Errorf("unexpected proxy response: %d", response.StatusCode)
	default:
		// The proxy went past the credential: it forwarded the request, or
		// refused the destination (403), or could not reach it (502, 503,
		// 504), none of which it does for a client it has not let in.
		return true, nil
	}
}

// HTTPProxyNoAuthHandler checks if an HTTP proxy forwards requests without authentication.
func HTTPProxyNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	response, err := proxyGET(ctx, dialer, timeout, target, "")
	if err != nil {
		return false, err
	}
	// The request was forwarded: the origin's answer, or its redirect.
	return response.StatusCode >= 200 && response.StatusCode < 400, nil
}

// httpProxyWantsBasicCredential finds out, once per target, what the proxy
// says to a request without a credential, and returns an error unless that
// is 407 with Basic among what it asks for.
func httpProxyWantsBasicCredential(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target) error {
	wants, known := target.GetExtra(httpProxyWantsKey)
	if !known {
		response, err := proxyGET(ctx, dialer, timeout, target, "")
		if err != nil {
			return err
		}
		wants = httpProxyWants(response)
		target.SetExtra(httpProxyWantsKey, wants)
	}

	switch wants {
	case httpProxyWantsBasic:
		return nil
	case httpProxyWantsNothing:
		warnOnce("http-proxy-open/"+target.Addr(), "http-proxy %s: the proxy answers a client without a credential the same as one with, so there is none to find", target.Addr())
		return errHTTPProxyOpen
	default:
		schemes := strings.TrimPrefix(wants, httpProxyWantsOther+":")
		err := fmt.Errorf("http-proxy: the proxy asks for %s credentials, and this module sends Basic ones only (%w)", schemes, ErrNothingToTest)
		warnOnce("http-proxy-scheme/"+target.Addr(), "%v (%s)", err, target.Addr())
		return err
	}
}

// httpProxyWants reads what a proxy wants of a client from its answer to a
// request without a credential.
func httpProxyWants(response *http.Response) string {
	if response.StatusCode != http.StatusProxyAuthRequired {
		return httpProxyWantsNothing
	}

	// One Proxy-Authenticate line for each scheme on offer; the scheme is
	// its first word. A proxy that names none is taken to want Basic.
	var schemes []string
	for _, challenge := range response.Header.Values("Proxy-Authenticate") {
		scheme, _, _ := strings.Cut(strings.TrimSpace(challenge), " ")
		if strings.EqualFold(scheme, "Basic") {
			return httpProxyWantsBasic
		}
		schemes = append(schemes, scheme)
	}
	if len(schemes) == 0 {
		return httpProxyWantsBasic
	}
	return httpProxyWantsOther + ":" + strings.Join(schemes, ", ")
}

// proxyGET asks the proxy at target to fetch http://www.example.com/ and
// returns the status line and headers of what comes back; the body is not
// read. A non-empty proxyAuthorization is sent as the Proxy-Authorization
// header. An answer that is not HTTP is an error.
func proxyGET(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, proxyAuthorization string) (*http.Response, error) {
	conn, err := dialer.DialAutoContext(ctx, "tcp", target.Addr(), target.Encryption)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	request := "GET http://www.example.com/ HTTP/1.0\r\n" +
		"Host: www.example.com\r\n"
	if proxyAuthorization != "" {
		request += "Proxy-Authorization: " + proxyAuthorization + "\r\n"
	}
	request += "User-Agent: " + dialer.UserAgent + "\r\n" +
		"\r\n"

	if _, err = conn.Write([]byte(request)); err != nil {
		return nil, err
	}

	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return nil, err
	}
	_ = response.Body.Close()
	return response, nil
}
