package modules

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// rtspPaths lists common RTSP stream paths to try during path discovery.
// Many servers reject DESCRIBE on "/" with 400; real streams live under these paths.
var rtspPaths = []string{"/", "/stream", "/live", "/cam", "/Streaming/Channels/101", "/h264Preview_01_main", "/1"}

// rtspConn is a connection to an RTSP server together with what the requests
// sent on it share: the address they name and a running sequence number.
type rtspConn struct {
	net.Conn
	reader   *bufio.Reader
	addr     string
	cseq     int
	answered int // responses read so far
	unread   int // bytes of the last response's body still on the wire
}

// dialRTSP connects to the target for one exchange. The deadline covers
// everything sent and read on the connection. RTSP is spoken in plaintext
// whatever target.Encryption says: the module has no TLS mode.
func dialRTSP(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target) (*rtspConn, error) {
	addr := target.Addr()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))
	return &rtspConn{Conn: conn, reader: bufio.NewReader(conn), addr: addr, cseq: 1}, nil
}

// url returns the URL of a stream path on the server.
func (c *rtspConn) url(path string) string {
	return "rtsp://" + c.addr + path
}

// describe sends a DESCRIBE for a stream path and reads the status code and
// the headers of the response. A non-empty authorization is sent as the
// Authorization header.
func (c *rtspConn) describe(path, authorization string) (int, map[string]string, error) {
	request := fmt.Sprintf("DESCRIBE %s RTSP/1.0\r\nCSeq: %d\r\n", c.url(path), c.cseq)
	if authorization != "" {
		request += "Authorization: " + authorization + "\r\n"
	}
	request += "Accept: application/sdp\r\n\r\n"
	c.cseq++

	if _, err := io.WriteString(c, request); err != nil {
		return 0, nil, err
	}

	// The body of the previous answer, if it had one, comes before this one.
	if _, err := c.reader.Discard(c.unread); err != nil {
		return 0, nil, err
	}
	code, headers, err := readRTSPResponse(c.reader)
	if err != nil {
		return 0, nil, err
	}
	c.answered++
	c.unread, _ = strconv.Atoi(headers["content-length"])
	c.unread = max(c.unread, 0)
	return code, headers, nil
}

// rtspPathWalk asks for stream paths without a credential, one after the
// other, over as few connections as the server allows.
type rtspPathWalk struct {
	ctx     context.Context
	dialer  *utils.ProxyAwareDialer
	timeout time.Duration
	target  *Target
	conn    *rtspConn
}

// describe returns the status the server answers a DESCRIBE for the path
// with. A server may end the connection after any answer, as MediaMTX does
// after turning down a path it finds malformed; the path is then asked for
// once more on a new connection.
func (w *rtspPathWalk) describe(path string) (int, error) {
	for {
		fresh := w.conn == nil
		if fresh {
			conn, err := dialRTSP(w.ctx, w.dialer, w.timeout, w.target)
			if err != nil {
				return 0, err
			}
			w.conn = conn
		}

		code, _, err := w.conn.describe(path, "")
		if err == nil {
			return code, nil
		}
		// Only a connection that has answered before can have been closed
		// between two requests. One that says nothing is not asked twice.
		if fresh || w.conn.answered == 0 || errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, err
		}
		w.close()
	}
}

func (w *rtspPathWalk) close() {
	if w.conn != nil {
		_ = w.conn.Close()
		w.conn = nil
	}
}

// errRTSPOpen is what a credential attempt comes to on a server whose streams
// need no credential.
var errRTSPOpen = fmt.Errorf("rtsp: every stream path that answers is served without a credential, so there is none to find (%w)", ErrNothingToTest)

// discoverRTSPPath probes the target for a stream path to try credentials on:
// the first one that answers 401 to a client without any. A path that
// answers 200 is no use for that, since it would answer 200 to every
// credential as well; a server with paths of that kind only has nothing to
// test. What is found is kept on the target (rtsp_path, or rtsp_open).
func discoverRTSPPath(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target) (string, error) {
	// Check cache first
	if path, ok := target.GetExtra("rtsp_path"); ok {
		return path, nil
	}
	if _, open := target.GetExtra("rtsp_open"); open {
		return "", errRTSPOpen
	}

	walk := &rtspPathWalk{ctx: ctx, dialer: dialer, timeout: timeout, target: target}
	defer walk.close()

	open := false
	for _, path := range rtspPaths {
		code, err := walk.describe(path)
		if err != nil {
			return "", err
		}
		switch code {
		case 401:
			target.SetExtra("rtsp_path", path)
			return path, nil
		case 200:
			open = true
		}
		// Any other answer (400, 404, 451, 453 as a rule): not this path.
	}

	if open {
		target.SetExtra("rtsp_open", "yes")
		warnOnce("rtsp-open/"+target.Addr(), "%s serves its RTSP streams without a credential: there is none to test", target.Addr())
		return "", errRTSPOpen
	}
	return "", fmt.Errorf("no valid RTSP stream path found on %s", target.Addr())
}

// RTSPHandler is an implementation of ModuleHandler for RTSP authentication.
// Uses a cached stream path (discovered once per target) to avoid redundant path probing.
// Tries Basic auth first, then falls back to Digest if a challenge is offered.
//
// The path is one the server would not describe without a credential. Sent
// one, it accepts it by describing the stream, or by saying that there is
// none at the path: it looks only on behalf of a client it has let in.
func RTSPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	path, err := discoverRTSPPath(ctx, dialer, timeout, target)
	if err != nil {
		return false, err
	}

	conn, err := dialRTSP(ctx, dialer, timeout, target)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	// Try Basic auth
	basicCreds := base64.StdEncoding.EncodeToString(
		[]byte(credential.Username + ":" + credential.Password),
	)
	code, headers, err := conn.describe(path, "Basic "+basicCreds)
	if err != nil {
		return false, err
	}

	switch code {
	case 200, 404:
		return true, nil
	case 401:
		// Check for Digest challenge in WWW-Authenticate header
		wwwAuth := headers["www-authenticate"]
		if !strings.HasPrefix(strings.ToLower(wwwAuth), "digest") {
			return false, nil // Basic rejected, no Digest offered
		}
		// Try Digest auth
		challenge := parseDigestChallenge(wwwAuth)
		if challenge.realm == "" || challenge.nonce == "" {
			return false, nil // Can't answer the challenge — treat as auth failure
		}
		authHeader, err := challenge.authorization(credential.Username, credential.Password, "DESCRIBE", conn.url(path))
		if err != nil {
			warnOnce("rtsp-digest/"+target.Addr(), "rtsp %s: %v", target.Addr(), err)
			return false, err
		}
		code2, _, err := conn.describe(path, authHeader)
		if err != nil {
			return false, err
		}
		switch code2 {
		case 200, 404:
			return true, nil
		case 401, 403:
			return false, nil
		default:
			return false, fmt.Errorf("unexpected RTSP status %d", code2)
		}
	case 403:
		return false, nil
	default:
		return false, fmt.Errorf("unexpected RTSP status %d", code)
	}
}

// RTSPNoAuthHandler checks if an RTSP stream is accessible without authentication.
func RTSPNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	walk := &rtspPathWalk{ctx: ctx, dialer: dialer, timeout: timeout, target: target}
	defer walk.close()

	for _, path := range rtspPaths {
		code, err := walk.describe(path)
		if err != nil {
			return false, err
		}

		if code == 200 {
			return true, nil
		}
		if code == 401 || code == 403 {
			return false, nil
		}
	}

	return false, nil
}

// readRTSPResponse reads an RTSP response status line and headers. The line
// has to name the protocol (RFC 2326, 7.1): the same status from an HTTP
// server says nothing about a stream.
func readRTSPResponse(reader *bufio.Reader) (int, map[string]string, error) {
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		return 0, nil, err
	}
	fields := strings.Fields(statusLine)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "RTSP/") {
		return 0, nil, fmt.Errorf("invalid RTSP response: %q", statusLine)
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, nil, fmt.Errorf("non-numeric status %q: %w", fields[1], err)
	}

	headers := make(map[string]string)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		if idx := strings.IndexByte(line, ':'); idx > 0 {
			key := strings.ToLower(strings.TrimSpace(line[:idx]))
			val := strings.TrimSpace(line[idx+1:])
			headers[key] = val
		}
	}
	return code, headers, nil
}
