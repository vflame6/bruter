package modules

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// HTTPProxyHandler is an implementation of ModuleHandler for HTTP proxy authentication.
// Sends one GET for an outside URL with the credentials in a
// Proxy-Authorization: Basic header, and reads the proxy's verdict from the
// status code of the answer: 407 means they were refused.
func HTTPProxyHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// Build Basic auth header.
	auth := base64.StdEncoding.EncodeToString(
		[]byte(fmt.Sprintf("%s:%s", credential.Username, credential.Password)),
	)

	statusLine, err := proxyGET(ctx, dialer, timeout, target, "Basic "+auth)
	if err != nil {
		return false, err
	}

	// Parse HTTP status code.
	code, ok := proxyStatusCode(statusLine)
	if !ok {
		return false, fmt.Errorf("malformed HTTP response: %q", statusLine)
	}

	switch code {
	case "407":
		// Proxy authentication required — wrong credentials.
		return false, nil
	case "200", "301", "302", "303", "307", "308":
		// Proxy accepted our credentials and forwarded the request.
		return true, nil
	case "403":
		// Forbidden — valid creds but access denied, still counts as auth success.
		return true, nil
	default:
		// Other codes (502, 503, etc.) — treat as connection issue.
		return false, fmt.Errorf("unexpected proxy response: %s", code)
	}
}

// HTTPProxyNoAuthHandler checks if an HTTP proxy forwards requests without authentication.
func HTTPProxyNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	statusLine, err := proxyGET(ctx, dialer, timeout, target, "")
	if err != nil {
		return false, err
	}

	code, ok := proxyStatusCode(statusLine)
	if !ok {
		return false, nil
	}

	switch code {
	case "200", "301", "302", "303", "307", "308":
		return true, nil
	case "407":
		return false, nil
	default:
		return false, nil
	}
}

// proxyGET asks the proxy at target to fetch http://www.example.com/ and
// returns the status line of what comes back. A non-empty proxyAuthorization
// is sent as the Proxy-Authorization header.
func proxyGET(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, proxyAuthorization string) (string, error) {
	conn, err := dialer.DialAutoContext(ctx, "tcp", target.Addr(), target.Encryption)
	if err != nil {
		return "", err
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
		return "", err
	}

	statusLine, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", err
	}
	return statusLine, nil
}

// proxyStatusCode returns the status code of a status line: whatever stands
// between its first two spaces. It reports false for a line without a space,
// which is not a status line at all.
func proxyStatusCode(statusLine string) (string, bool) {
	_, rest, found := strings.Cut(strings.TrimSpace(statusLine), " ")
	code, _, _ := strings.Cut(rest, " ")
	return code, found
}
