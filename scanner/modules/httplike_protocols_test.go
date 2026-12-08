package modules

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Wire-level tests for the handlers that speak a text protocol of start lines
// and headers by hand: SIP, RTSP and the HTTP proxy check. Each runs the real
// handler against a scripted server on loopback and checks every request it
// sent, byte for byte, and what it made of each kind of reply.
//
// A case marked "pinned as-is" records what the handler does today so that it
// cannot change unnoticed. It does not say that the behaviour is right.

// silence, as a scripted reply, leaves the request unanswered and the
// connection open, the way a host does that accepts a connection and then
// says nothing.
const silence = "\x00silence"

// textServer is a scripted server for protocols whose requests end at a blank
// line. Each connection is answered from the next script in turn, one reply
// per request. A script that has run out hangs up, but only the sending side:
// whatever the client still sends after that is on record too.
type textServer struct {
	target *Target

	mu       sync.Mutex
	scripts  [][]string
	requests [][]string // what each connection sent, in the order they were accepted
	open     int        // connections still being served
}

// startTextServer starts a textServer that plays one script per connection.
func startTextServer(t *testing.T, scripts ...[]string) *textServer {
	t.Helper()
	server := &textServer{scripts: scripts}
	server.target = startServer(t, server.serve)
	return server
}

// startTLSTextServer is startTextServer for a target the scanner believes
// speaks TLS. Only what arrives inside the TLS session counts as a request.
func startTLSTextServer(t *testing.T, scripts ...[]string) *textServer {
	t.Helper()
	config := &tls.Config{Certificates: []tls.Certificate{newFakeNLA(t).certificate}}
	server := &textServer{scripts: scripts}
	server.target = encrypted(startServer(t, func(raw net.Conn) {
		server.serve(tls.Server(raw, config))
	}))
	return server
}

func (s *textServer) serve(conn net.Conn) {
	s.mu.Lock()
	connection := len(s.requests)
	s.requests = append(s.requests, nil)
	s.open++
	var replies []string
	if connection < len(s.scripts) {
		replies = s.scripts[connection]
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.open--
		s.mu.Unlock()
	}()

	if secure, ok := conn.(*tls.Conn); ok {
		if err := secure.Handshake(); err != nil {
			s.record(connection, "TLS handshake failed: "+err.Error())
			return
		}
	}

	reader := bufio.NewReader(conn)
	for i := 0; ; i++ {
		if i == len(replies) {
			// The client now reads an end of stream, while a request it
			// should not have sent would still arrive here and be recorded.
			_ = conn.(interface{ CloseWrite() error }).CloseWrite()
		}
		request, err := readRequestHead(reader)
		if request != "" {
			s.record(connection, request)
		}
		if err != nil {
			return
		}
		if i >= len(replies) {
			continue
		}
		if replies[i] == silence {
			_, _ = io.Copy(io.Discard, reader)
			return
		}
		_, _ = conn.Write([]byte(replies[i]))
	}
}

func (s *textServer) record(connection int, request string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests[connection] = append(s.requests[connection], request)
}

// seen returns what each connection sent, once the expected number of
// connections has been made and the server is done with all of them. It
// stops waiting after a while, so that a missing connection fails the
// comparison that follows and does not hang the test.
func (s *textServer) seen(connections int) [][]string {
	deadline := time.Now().Add(3 * time.Second)
	for {
		requests, settled := s.snapshot(connections)
		if settled || time.Now().After(deadline) {
			return requests
		}
		time.Sleep(time.Millisecond)
	}
}

func (s *textServer) snapshot(connections int) ([][]string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	requests := make([][]string, len(s.requests))
	for i := range s.requests {
		requests[i] = slices.Clone(s.requests[i])
	}
	return requests, len(requests) >= connections && s.open == 0
}

// expect fails the test unless the server was sent exactly these requests:
// one list per connection, in the order the connections were made.
func (s *textServer) expect(t *testing.T, want ...[]string) {
	t.Helper()
	got := s.seen(len(want))
	if len(got) != len(want) {
		t.Errorf("the server saw %d connection(s), want %d: %q", len(got), len(want), got)
		return
	}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Errorf("connection %d carried\n%s\nwant\n%s", i+1, quoteRequests(got[i]), quoteRequests(want[i]))
		}
	}
}

// quoteRequests lists requests one to a line, with their line ends made
// visible.
func quoteRequests(requests []string) string {
	lines := make([]string, len(requests))
	for i, request := range requests {
		lines[i] = "  " + strconv.Quote(request)
	}
	if len(lines) == 0 {
		return "  nothing"
	}
	return strings.Join(lines, "\n")
}

// readRequestHead reads one request, up to and including the blank line that
// ends its headers.
func readRequestHead(reader *bufio.Reader) (string, error) {
	var request strings.Builder
	for {
		line, err := reader.ReadString('\n')
		request.WriteString(line)
		if err != nil || line == "\r\n" {
			return request.String(), err
		}
	}
}

// messageHead is the head of a message: its lines, each ended by CRLF, and
// the blank line that closes it.
func messageHead(lines ...string) string {
	return strings.Join(lines, "\r\n") + "\r\n\r\n"
}

// headerLine returns the first line of a request that starts with the given
// header name, without its line end.
func headerLine(request, name string) string {
	for line := range strings.SplitSeq(request, "\r\n") {
		if strings.HasPrefix(line, name+":") {
			return line
		}
	}
	return ""
}

// checkOutcome compares what a handler returned with the verdict and the
// error text expected of it. An empty wantErr stands for no error.
func checkOutcome(t *testing.T, ok bool, err error, want bool, wantErr string) {
	t.Helper()
	if ok == want && (err == nil) == (wantErr == "") && (err == nil || err.Error() == wantErr) {
		return
	}
	if wantErr == "" {
		wantErr = "<nil>"
	}
	t.Errorf("handler returned (%v, %v), want (%v, %s)", ok, err, want, wantErr)
}

// expectTimeout runs a handler against a server that never answers and checks
// that the handler's own timeout, and nothing longer, ends the attempt.
func expectTimeout(t *testing.T, handler ModuleHandler, target *Target) {
	t.Helper()
	const timeout = 50 * time.Millisecond

	start := time.Now()
	ok, err := handler(context.Background(), testDialer(t), timeout, target, &Credential{Username: "alice", Password: "secret"})
	elapsed := time.Since(start)

	if ok || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("handler returned (%v, %v), want a timeout", ok, err)
	}
	if elapsed < timeout || elapsed > time.Second {
		t.Errorf("the attempt took %s under a timeout of %s", elapsed.Round(time.Millisecond), timeout)
	}
}

// hexMD5 is the hash Digest authentication is built from. The responses the
// tests expect come from it, not from the code under test.
func hexMD5(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// digestResponse is the request-digest of RFC 2617, 3.2.2.1: with a client
// nonce the qop=auth form, without one the older form of RFC 2069.
func digestResponse(username, realm, password, method, uri, nonce, nc, cnonce string) string {
	ha1 := hexMD5(username + ":" + realm + ":" + password)
	ha2 := hexMD5(method + ":" + uri)
	if cnonce == "" {
		return hexMD5(ha1 + ":" + nonce + ":" + ha2)
	}
	return hexMD5(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":auth:" + ha2)
}

// TestDigestReferenceReproducesTheExampleInRFC2617 keeps the tests' own
// arithmetic honest: section 3.5 of the RFC works one response out in full.
func TestDigestReferenceReproducesTheExampleInRFC2617(t *testing.T) {
	got := digestResponse("Mufasa", "testrealm@host.com", "Circle Of Life", "GET", "/dir/index.html",
		"dcd98b7102dd2f0e8b11d0f600bfb0c093", "00000001", "0a4f113b")
	if want := "6629fae49393a05397450978507c4ef1"; got != want {
		t.Errorf("response = %s, want %s", got, want)
	}
}

// asteriskChallenge is the header an Asterisk registrar challenges with.
const asteriskChallenge = `WWW-Authenticate: Digest algorithm=MD5, realm="asterisk", nonce="abc123"`

func TestSIPHandlerRegistersAndAnswersTheDigestChallenge(t *testing.T) {
	server := startTextServer(t, []string{
		messageHead("SIP/2.0 401 Unauthorized", asteriskChallenge, "Content-Length: 0"),
		messageHead("SIP/2.0 200 OK", "Content-Length: 0"),
	})
	// The requests name the registrar by its address, however the target was
	// given.
	server.target.OriginalTarget = "pbx.example"

	ok, err := attempt(t, SIPHandler, server.target, "alice", "secret")
	checkOutcome(t, ok, err, true, "")

	got := server.seen(1)
	if len(got) != 1 || len(got[0]) != 2 {
		t.Fatalf("the registrar saw %q, want one connection carrying two REGISTERs", got)
	}
	// The Call-ID is drawn at random; the second REGISTER has to repeat it.
	callID := regexp.MustCompile(`\r\nCall-ID: ([0-9]+)@127\.0\.0\.1\r\n`).FindStringSubmatch(got[0][0])
	if callID == nil {
		t.Fatalf("no Call-ID of the form <digits>@127.0.0.1 in %q", got[0][0])
	}

	opening := "REGISTER sip:127.0.0.1 SIP/2.0\r\n" +
		"Via: SIP/2.0/TCP 127.0.0.1\r\n" +
		"From: <sip:alice@127.0.0.1>\r\n" +
		"To: <sip:alice@127.0.0.1>\r\n" +
		"Call-ID: " + callID[1] + "@127.0.0.1\r\n"
	// The response is MD5(MD5("alice:asterisk:secret"):abc123:MD5("REGISTER:sip:127.0.0.1")),
	// the form of RFC 2617, 3.2.2.1 without qop, worked out outside this
	// program.
	//
	// Pinned as-is: the requests lack what RFC 3261, 8.1.1 makes mandatory
	// (a Max-Forwards header, a tag on From, a branch on Via), and Via names
	// the registrar's address where the client's own belongs (18.1.1).
	server.expect(t, []string{
		opening +
			"CSeq: 1 REGISTER\r\n" +
			"Content-Length: 0\r\n\r\n",
		opening +
			"CSeq: 2 REGISTER\r\n" +
			`Authorization: Digest username="alice", realm="asterisk", nonce="abc123", uri="sip:127.0.0.1", response="92d2053e7340f89f803390fc0dfaa127"` + "\r\n" +
			"Content-Length: 0\r\n\r\n",
	})
}

func TestSIPHandlerReadsTheRegistrarsVerdict(t *testing.T) {
	challenge := messageHead("SIP/2.0 401 Unauthorized", asteriskChallenge, "Content-Length: 0")
	accepted := messageHead("SIP/2.0 200 OK", "Content-Length: 0")
	trying := messageHead("SIP/2.0 100 Trying", "Content-Length: 0")
	unavailable := messageHead("SIP/2.0 503 Service Unavailable", "Content-Length: 0")
	notSIP := messageHead("HTTP/1.1 400 Bad Request", "Connection: close")
	const noChallenge = "no WWW-Authenticate challenge received"
	unexpected := func(status string) string { return "sip: unexpected answer to REGISTER: SIP/2.0 " + status }

	cases := []struct {
		name      string
		replies   []string // one per REGISTER; the server hangs up after the last
		want      bool
		wantErr   string
		registers int // REGISTERs the exchange takes
	}{
		// The first REGISTER carries no credential.
		// A registrar that takes the registration without asking for a
		// credential would take it with any: there is none to find.
		{"no authentication asked for", []string{accepted}, false, "sip: the registrar asks for no credential, so there is none to find", 1},
		{"forbidden before any challenge", []string{messageHead("SIP/2.0 403 Forbidden", "Content-Length: 0")}, false, "", 1},
		{"no such user", []string{messageHead("SIP/2.0 404 Not Found", "Content-Length: 0")}, false, "", 1},
		{"refused without a challenge", []string{messageHead("SIP/2.0 401 Unauthorized", "Content-Length: 0")}, false, noChallenge, 1},
		{"challenged for Basic", []string{messageHead("SIP/2.0 401 Unauthorized", `WWW-Authenticate: Basic realm="asterisk"`)}, false, noChallenge, 1},
		{"challenged as by a proxy", []string{messageHead("SIP/2.0 407 Proxy Authentication Required", `Proxy-Authenticate: Digest realm="asterisk", nonce="abc123"`)}, false, unexpected("407 Proxy Authentication Required"), 1},
		{"server error", []string{unavailable}, false, unexpected("503 Service Unavailable"), 1},
		{"another protocol", []string{notSIP}, false, `sip: not a SIP response: "HTTP/1.1 400 Bad Request"`, 1},
		{"another service's banner", []string{"SSH-2.0-OpenSSH_9.6\r\n"}, false, `sip: not a SIP response: "SSH-2.0-OpenSSH_9.6"`, 1},
		{"hung up on", nil, false, "EOF", 1},
		// 200, 403 and 404 settle the attempt at the status line; a challenge
		// counts only once its headers have ended.
		{"no authentication asked for, cut off after the status line", []string{"SIP/2.0 200 OK\r\n"}, false, "sip: the registrar asks for no credential, so there is none to find", 1},
		{"forbidden and cut off after the status line", []string{"SIP/2.0 403 Forbidden\r\n"}, false, "", 1},
		{"no such user and cut off after the status line", []string{"SIP/2.0 404 Not Found\r\n"}, false, "", 1},
		{"cut off inside the challenge", []string{"SIP/2.0 401 Unauthorized\r\n" + asteriskChallenge + "\r\n"}, false, "EOF", 1},
		// A client waits through provisional responses for the final one
		// (RFC 3261, 17.1.2.2).
		{"provisional response before the challenge", []string{trying + challenge, accepted}, true, "", 2},
		{"provisional response with a body before the challenge", []string{messageHead("SIP/2.0 100 Trying", "Content-Length: 4") + "wait" + challenge, accepted}, true, "", 2},

		// The second REGISTER answers the challenge.
		{"credential accepted", []string{challenge, accepted}, true, "", 2},
		{"credential refused with a new challenge", []string{challenge, challenge}, false, "", 2},
		{"credential refused as forbidden", []string{challenge, messageHead("SIP/2.0 403 Forbidden", "Content-Length: 0")}, false, "", 2},
		{"hung up on after the credential", []string{challenge}, false, "EOF", 2},
		// 200, 401 and 403 settle the attempt at the status line; any other
		// answer has to arrive whole to be read as a refusal.
		{"credential accepted and cut off after the status line", []string{challenge, "SIP/2.0 200 OK\r\n"}, true, "", 2},
		{"credential refused and cut off after the status line", []string{challenge, "SIP/2.0 401 Unauthorized\r\n"}, false, "", 2},
		{"credential forbidden and cut off after the status line", []string{challenge, "SIP/2.0 403 Forbidden\r\n"}, false, "", 2},
		{"server error cut off inside its headers", []string{challenge, "SIP/2.0 503 Service Unavailable\r\nRetry-After: 5\r\n"}, false, unexpected("503 Service Unavailable"), 2},
		{"no such user after the credential", []string{challenge, messageHead("SIP/2.0 404 Not Found", "Content-Length: 0")}, false, "", 2},
		// An answer that is neither says nothing about the credential.
		{"server error after the credential", []string{challenge, unavailable}, false, unexpected("503 Service Unavailable"), 2},
		{"another protocol after the credential", []string{challenge, notSIP}, false, `sip: not a SIP response: "HTTP/1.1 400 Bad Request"`, 2},
		{"provisional response before the verdict", []string{challenge, trying + accepted}, true, "", 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := startTextServer(t, tc.replies)

			ok, err := attempt(t, SIPHandler, server.target, "alice", "secret")
			checkOutcome(t, ok, err, tc.want, tc.wantErr)

			got := server.seen(1)
			if len(got) != 1 || len(got[0]) != tc.registers {
				t.Fatalf("the registrar saw %q, want one connection carrying %d REGISTER(s)", got, tc.registers)
			}
			for i, register := range got[0] {
				if want := "CSeq: " + strconv.Itoa(i+1) + " REGISTER"; headerLine(register, "CSeq") != want {
					t.Errorf("REGISTER %d has %q, want %q", i+1, headerLine(register, "CSeq"), want)
				}
			}
		})
	}
}

// TestSIPHandlerTakesRealmAndNonceFromTheChallenge: realm and nonce are found
// by name among the parameters of the Digest challenge, however it is laid
// out.
func TestSIPHandlerTakesRealmAndNonceFromTheChallenge(t *testing.T) {
	const noChallenge = "no WWW-Authenticate challenge received"

	cases := []struct {
		name      string
		challenge []string // the challenge lines of the 401
		realm     string   // what the answer has to be computed from
		nonce     string
		wantErr   string // set when the challenge goes unanswered
	}{
		{"as Asterisk sends it", []string{asteriskChallenge}, "asterisk", "abc123", ""},
		{"no space after the commas", []string{`WWW-Authenticate: Digest realm="asterisk",nonce="abc123"`}, "asterisk", "abc123", ""},
		{"names in another case", []string{`www-authenticate: DIGEST Realm="asterisk", NONCE="abc123"`}, "asterisk", "abc123", ""},
		{"a comma inside the realm", []string{`WWW-Authenticate: Digest realm="Example, Inc.", nonce="abc123"`}, "Example, Inc.", "abc123", ""},
		{"values without quotes", []string{`WWW-Authenticate: Digest realm=asterisk, nonce=abc123`}, "asterisk", "abc123", ""},
		{"no realm", []string{`WWW-Authenticate: Digest nonce="abc123"`}, "", "abc123", ""},
		{"the last of two challenges", []string{
			`WWW-Authenticate: Digest realm="first", nonce="one"`,
			`WWW-Authenticate: Digest realm="second", nonce="two"`,
		}, "second", "two", ""},
		// RFC 3261 (7.3.1 and the grammar in 25.1) allows spaces around the
		// colon and the equals signs.
		{"spaces around the equals signs", []string{`WWW-Authenticate: Digest realm = "asterisk", nonce = "abc123"`}, "asterisk", "abc123", ""},
		{"a space before the colon", []string{`WWW-Authenticate : Digest realm="asterisk", nonce="abc123"`}, "asterisk", "abc123", ""},
		{"basic offered after digest", []string{asteriskChallenge, `WWW-Authenticate: Basic realm="other"`}, "asterisk", "abc123", ""},
		// Letters that change length when their case is folded: the header is
		// searched by name, and what is found has to be cut out of the text
		// as it was sent.
		{"a value that grows in lower case", []string{`WWW-Authenticate: Digest algorithm="ȺȺȺȺȺȺȺȺȺȺȺȺ", realm="a", nonce="b"`}, "a", "b", ""},
		{"a challenge that cannot be answered", []string{`WWW-Authenticate: Digest realm="asterisk"`}, "", "", noChallenge},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines := append(append([]string{"SIP/2.0 401 Unauthorized"}, tc.challenge...), "Content-Length: 0")
			server := startTextServer(t, []string{messageHead(lines...), messageHead("SIP/2.0 200 OK", "Content-Length: 0")})

			ok, err := attempt(t, SIPHandler, server.target, "alice", "secret")
			checkOutcome(t, ok, err, tc.wantErr == "", tc.wantErr)

			registers := 2
			if tc.wantErr != "" {
				registers = 1
			}
			got := server.seen(1)
			if len(got) != 1 || len(got[0]) != registers {
				t.Fatalf("the registrar saw %q, want one connection carrying %d REGISTER(s)", got, registers)
			}
			if tc.wantErr != "" {
				return
			}

			want := `Authorization: Digest username="alice", realm="` + tc.realm + `", nonce="` + tc.nonce + `", uri="sip:127.0.0.1", response="` +
				digestResponse("alice", tc.realm, "secret", "REGISTER", "sip:127.0.0.1", tc.nonce, "", "") + `"`
			if authorization := headerLine(got[0][1], "Authorization"); authorization != want {
				t.Errorf("the challenge was answered with\n  %s\nwant\n  %s", authorization, want)
			}
		})
	}
}

// TestSIPHandlerAnswersWithQopWhenTheRegistrarOffersIt: a client that is
// offered qop has to answer with it (RFC 3261, 22.4), and returns the opaque
// value unchanged (RFC 2617, 3.2.2). This is the challenge Asterisk sends.
func TestSIPHandlerAnswersWithQopWhenTheRegistrarOffersIt(t *testing.T) {
	server := startTextServer(t, []string{
		messageHead("SIP/2.0 401 Unauthorized",
			`WWW-Authenticate: Digest realm="asterisk",nonce="1796675721/e820b6a3",opaque="0a8fe1fb0498bdb0",algorithm=MD5,qop="auth"`,
			"Content-Length: 0"),
		messageHead("SIP/2.0 200 OK", "Content-Length: 0"),
	})

	ok, err := attempt(t, SIPHandler, server.target, "alice", "secret")
	checkOutcome(t, ok, err, true, "")

	got := server.seen(1)
	if len(got) != 1 || len(got[0]) != 2 {
		t.Fatalf("the registrar saw %q, want one connection carrying two REGISTERs", got)
	}
	authorization := headerLine(got[0][1], "Authorization")

	// The client nonce is drawn at random, so the response is checked against
	// the one that came with it.
	form := regexp.MustCompile(`^Authorization: Digest username="alice", realm="asterisk", nonce="1796675721/e820b6a3", uri="sip:127\.0\.0\.1", ` +
		`response="([0-9a-f]{32})", qop=auth, nc=00000001, cnonce="([0-9a-f]{8})", opaque="0a8fe1fb0498bdb0"$`)
	parts := form.FindStringSubmatch(authorization)
	if parts == nil {
		t.Fatalf("the challenge was answered with\n  %s\nwant the form\n  %s", authorization, form)
	}
	if want := digestResponse("alice", "asterisk", "secret", "REGISTER", "sip:127.0.0.1", "1796675721/e820b6a3", "00000001", parts[2]); parts[1] != want {
		t.Errorf("response = %s, want %s for client nonce %s", parts[1], want, parts[2])
	}
}

func TestSIPHandlerUsesTLSForAnEncryptedTarget(t *testing.T) {
	server := startTLSTextServer(t, []string{
		messageHead("SIP/2.0 401 Unauthorized", asteriskChallenge, "Content-Length: 0"),
		messageHead("SIP/2.0 200 OK", "Content-Length: 0"),
	})

	ok, err := attempt(t, SIPHandler, server.target, "alice", "secret")
	checkOutcome(t, ok, err, true, "")

	got := server.seen(1)
	if len(got) != 1 || len(got[0]) != 2 {
		t.Fatalf("inside TLS the registrar saw %q, want one connection carrying two REGISTERs", got)
	}
	// Pinned as-is: Via names TCP as the transport on a TLS connection too,
	// where RFC 3261 (8.1.1.7, and the grammar in 25.1) has "TLS".
	for i, register := range got[0] {
		if want := "Via: SIP/2.0/TCP 127.0.0.1"; headerLine(register, "Via") != want {
			t.Errorf("REGISTER %d has %q, want %q", i+1, headerLine(register, "Via"), want)
		}
	}
}

func TestSIPHandlerGivesUpOnASilentRegistrar(t *testing.T) {
	expectTimeout(t, SIPHandler, startTextServer(t, []string{silence}).target)
}

// rtspStreamPaths are the stream paths the RTSP handlers ask for, in order.
var rtspStreamPaths = []string{"/", "/stream", "/live", "/cam", "/Streaming/Channels/101", "/h264Preview_01_main", "/1"}

// cameraChallenge is a Digest challenge the way an IP camera sends one.
const cameraChallenge = `WWW-Authenticate: Digest realm="IP Camera", nonce="abc123"`

// rtspReply is the head of an RTSP response.
func rtspReply(status string, headers ...string) string {
	return messageHead(append([]string{"RTSP/1.0 " + status}, headers...)...)
}

// describeRequest is the DESCRIBE the RTSP handlers send for a stream path.
// An authorization, when there is one, goes between CSeq and Accept.
func describeRequest(addr, path string, cseq int, authorization string) string {
	request := "DESCRIBE rtsp://" + addr + path + " RTSP/1.0\r\n" +
		"CSeq: " + strconv.Itoa(cseq) + "\r\n"
	if authorization != "" {
		request += "Authorization: " + authorization + "\r\n"
	}
	return request + "Accept: application/sdp\r\n\r\n"
}

// probeRequests are the first n requests of a walk down the stream paths: a
// DESCRIBE for each, without a credential, numbered from one.
func probeRequests(addr string, n int) []string {
	requests := make([]string, n)
	for i := range n {
		requests[i] = describeRequest(addr, rtspStreamPaths[i], i+1, "")
	}
	return requests
}

func TestRTSPHandlerProbesForAStreamThenTriesBasicAndDigest(t *testing.T) {
	server := startTextServer(t,
		// The first connection looks for a stream path, without a credential.
		[]string{
			rtspReply("404 Not Found", "CSeq: 1"),
			rtspReply("404 Not Found", "CSeq: 2"),
			rtspReply("401 Unauthorized", "CSeq: 3", cameraChallenge),
		},
		// The second one tries the credential on the path that answered.
		[]string{
			rtspReply("401 Unauthorized", "CSeq: 1", cameraChallenge),
			rtspReply("200 OK", "CSeq: 2", "Content-Type: application/sdp", "Content-Length: 0"),
		},
	)
	addr := server.target.Addr()
	// The requests name the server by its address, however the target was
	// given.
	server.target.OriginalTarget = "camera.example"

	ok, err := attempt(t, RTSPHandler, server.target, "alice", "secret")
	checkOutcome(t, ok, err, true, "")

	url := "rtsp://" + addr + "/live"
	response := digestResponse("alice", "IP Camera", "secret", "DESCRIBE", url, "abc123", "", "")
	server.expect(t,
		[]string{
			"DESCRIBE rtsp://" + addr + "/ RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n",
			"DESCRIBE rtsp://" + addr + "/stream RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\n\r\n",
			"DESCRIBE rtsp://" + addr + "/live RTSP/1.0\r\nCSeq: 3\r\nAccept: application/sdp\r\n\r\n",
		},
		[]string{
			"DESCRIBE " + url + " RTSP/1.0\r\n" +
				"CSeq: 1\r\n" +
				"Authorization: Basic YWxpY2U6c2VjcmV0\r\n" +
				"Accept: application/sdp\r\n\r\n",
			"DESCRIBE " + url + " RTSP/1.0\r\n" +
				"CSeq: 2\r\n" +
				`Authorization: Digest username="alice", realm="IP Camera", nonce="abc123", uri="` + url + `", response="` + response + `"` + "\r\n" +
				"Accept: application/sdp\r\n\r\n",
		},
	)
	if path, _ := server.target.GetExtra("rtsp_path"); path != "/live" {
		t.Errorf("stream path kept on the target = %q, want %q", path, "/live")
	}
}

func TestRTSPHandlerRemembersTheStreamPathOnTheTarget(t *testing.T) {
	t.Run("a path found once is not looked for again", func(t *testing.T) {
		server := startTextServer(t,
			[]string{rtspReply("404 Not Found"), rtspReply("401 Unauthorized")},
			[]string{rtspReply("403 Forbidden")},
			[]string{rtspReply("200 OK")},
		)
		addr := server.target.Addr()

		ok, err := attempt(t, RTSPHandler, server.target, "alice", "secret")
		checkOutcome(t, ok, err, false, "")
		if path, _ := server.target.GetExtra("rtsp_path"); path != "/stream" {
			t.Errorf("stream path kept on the target = %q, want %q", path, "/stream")
		}

		ok, err = attempt(t, RTSPHandler, server.target, "bob", "hunter2")
		checkOutcome(t, ok, err, true, "")

		server.expect(t,
			probeRequests(addr, 2),
			[]string{describeRequest(addr, "/stream", 1, "Basic YWxpY2U6c2VjcmV0")},
			[]string{describeRequest(addr, "/stream", 1, "Basic Ym9iOmh1bnRlcjI=")},
		)
	})

	t.Run("a path already on the target is used as it is", func(t *testing.T) {
		server := startTextServer(t, []string{rtspReply("200 OK")})
		server.target.SetExtra("rtsp_path", "/custom/feed")

		ok, err := attempt(t, RTSPHandler, server.target, "alice", "secret")
		checkOutcome(t, ok, err, true, "")

		server.expect(t, []string{describeRequest(server.target.Addr(), "/custom/feed", 1, "Basic YWxpY2U6c2VjcmV0")})
	})
}

func TestRTSPHandlerSettlesOnTheFirstPathThatAsksForACredential(t *testing.T) {
	notFound := rtspReply("404 Not Found")
	challenge := rtspReply("401 Unauthorized", cameraChallenge)

	cases := []struct {
		name     string
		replies  []string // to the probes, in order; the server hangs up after the last
		asked    int      // paths the handler asks for
		wantPath string   // "" when no path is settled on
		wantErr  string
	}{
		{"asks for a credential", []string{challenge}, 1, "/", ""},
		{"400 moves on to the next path", []string{rtspReply("400 Bad Request"), challenge}, 2, "/stream", ""},
		{"404 moves on to the next path", []string{notFound, challenge}, 2, "/stream", ""},
		{"451 moves on to the next path", []string{rtspReply("451 Parameter Not Understood"), challenge}, 2, "/stream", ""},
		{"453 moves on to the next path", []string{rtspReply("453 Not Enough Bandwidth"), challenge}, 2, "/stream", ""},
		// No status ends the walk early: the ones the handler has no name
		// for move on like the four above.
		{"403 moves on to the next path", []string{rtspReply("403 Forbidden"), challenge}, 2, "/stream", ""},
		{"500 moves on to the next path", []string{rtspReply("500 Internal Server Error"), challenge}, 2, "/stream", ""},
		{"the last path on the list", []string{notFound, notFound, notFound, notFound, notFound, notFound, challenge}, 7, "/1", ""},
		{"no path answers", []string{notFound, notFound, notFound, notFound, notFound, notFound, notFound}, 7, "", "no valid RTSP stream path found on {addr}"},
		{"another service's banner", []string{"SSH-2.0-OpenSSH_9.6\r\n"}, 1, "", `invalid RTSP response: "SSH-2.0-OpenSSH_9.6\r\n"`},
		{"another service's greeting", []string{"220 ProFTPD Server ready\r\n"}, 1, "", `invalid RTSP response: "220 ProFTPD Server ready\r\n"`},
		{"a status that is not a number", []string{"RTSP/1.0 OK\r\n"}, 1, "", `non-numeric status "OK": strconv.Atoi: parsing "OK": invalid syntax`},
		{"hung up on", nil, 1, "", "EOF"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := startTextServer(t, tc.replies, []string{rtspReply("200 OK")})
			addr := server.target.Addr()

			ok, err := attempt(t, RTSPHandler, server.target, "alice", "secret")
			checkOutcome(t, ok, err, tc.wantPath != "", strings.ReplaceAll(tc.wantErr, "{addr}", addr))

			path, kept := server.target.GetExtra("rtsp_path")
			if path != tc.wantPath || kept != (tc.wantPath != "") {
				t.Errorf("stream path kept on the target = %q (set: %v), want %q", path, kept, tc.wantPath)
			}

			// Without a path there is nothing to try the credential on.
			want := [][]string{probeRequests(addr, tc.asked)}
			if tc.wantPath != "" {
				want = append(want, []string{describeRequest(addr, tc.wantPath, 1, "Basic YWxpY2U6c2VjcmV0")})
			}
			server.expect(t, want...)
		})
	}
}

func TestRTSPHandlerReadsTheServersVerdict(t *testing.T) {
	challenge := rtspReply("401 Unauthorized", cameraChallenge)

	cases := []struct {
		name     string
		replies  []string // to the Basic attempt, then to the Digest one; the server hangs up after the last
		want     bool
		wantErr  string
		requests int
	}{
		{"basic accepted", []string{rtspReply("200 OK")}, true, "", 1},
		{"basic refused, no challenge", []string{rtspReply("401 Unauthorized")}, false, "", 1},
		{"basic refused, basic asked for again", []string{rtspReply("401 Unauthorized", `WWW-Authenticate: Basic realm="IP Camera"`)}, false, "", 1},
		// Of several challenges only the last is looked at.
		{"basic refused, digest offered before basic", []string{rtspReply("401 Unauthorized", cameraChallenge, `WWW-Authenticate: Basic realm="IP Camera"`)}, false, "", 1},
		{"forbidden", []string{rtspReply("403 Forbidden")}, false, "", 1},
		// The path is one the server wanted a credential for. Looking the
		// stream up and not finding it is what a server does once it has let
		// the client in: MediaMTX answers a right password this way on a path
		// nobody publishes to.
		{"basic accepted, no stream at the path", []string{rtspReply("404 Not Found")}, true, "", 1},
		{"server error", []string{rtspReply("500 Internal Server Error")}, false, "unexpected RTSP status 500", 1},
		{"another service's banner", []string{"SSH-2.0-OpenSSH_9.6\r\n"}, false, `invalid RTSP response: "SSH-2.0-OpenSSH_9.6\r\n"`, 1},
		{"another service's greeting", []string{"220 ProFTPD Server ready\r\n"}, false, `invalid RTSP response: "220 ProFTPD Server ready\r\n"`, 1},
		{"a status that is not a number", []string{"RTSP/1.0 OK\r\n"}, false, `non-numeric status "OK": strconv.Atoi: parsing "OK": invalid syntax`, 1},
		{"hung up on", nil, false, "EOF", 1},
		// A challenge that cannot be answered counts as a refusal.
		{"digest challenge without a nonce", []string{rtspReply("401 Unauthorized", `WWW-Authenticate: Digest realm="IP Camera"`)}, false, "", 1},
		{"digest challenge without a realm", []string{rtspReply("401 Unauthorized", `WWW-Authenticate: Digest nonce="abc123"`)}, false, "", 1},
		{"digest accepted", []string{challenge, rtspReply("200 OK")}, true, "", 2},
		{"digest refused with a new challenge", []string{challenge, challenge}, false, "", 2},
		{"digest refused as forbidden", []string{challenge, rtspReply("403 Forbidden")}, false, "", 2},
		{"digest accepted, no stream at the path", []string{challenge, rtspReply("404 Not Found")}, true, "", 2},
		{"digest answered with a server error", []string{challenge, rtspReply("500 Internal Server Error")}, false, "unexpected RTSP status 500", 2},
		{"hung up on after the challenge", []string{challenge}, false, "EOF", 2},
		// A response counts from its status line on, with whatever headers
		// made it across before the connection ended.
		{"accepted and cut off after the status line", []string{"RTSP/1.0 200 OK\r\n"}, true, "", 1},
		{"challenged and cut off before the blank line", []string{"RTSP/1.0 401 Unauthorized\r\n" + cameraChallenge + "\r\n"}, false, "EOF", 2},
		// A response starts with "RTSP/1.0" (RFC 2326, 7.1). Another
		// protocol's 200 is not an accepted credential.
		{"an HTTP server answering 200", []string{messageHead("HTTP/1.1 200 OK", "Content-Length: 0")}, false, `invalid RTSP response: "HTTP/1.1 200 OK\r\n"`, 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := startTextServer(t, tc.replies)
			server.target.SetExtra("rtsp_path", "/live")
			addr := server.target.Addr()

			ok, err := attempt(t, RTSPHandler, server.target, "alice", "secret")
			checkOutcome(t, ok, err, tc.want, tc.wantErr)

			url := "rtsp://" + addr + "/live"
			want := []string{describeRequest(addr, "/live", 1, "Basic YWxpY2U6c2VjcmV0")}
			if tc.requests == 2 {
				want = append(want, describeRequest(addr, "/live", 2,
					`Digest username="alice", realm="IP Camera", nonce="abc123", uri="`+url+`", response="`+
						digestResponse("alice", "IP Camera", "secret", "DESCRIBE", url, "abc123", "", "")+`"`))
			}
			server.expect(t, want)
		})
	}
}

func TestRTSPHandlerAnswersADigestChallenge(t *testing.T) {
	cases := []struct {
		name      string
		challenge []string // the challenge lines of the 401
		realm     string   // what the answer has to be computed from
		nonce     string
		qop       bool   // the answer is of the qop=auth form
		opaque    string // the opaque value the answer has to return
	}{
		{"realm and nonce", []string{cameraChallenge}, "IP Camera", "abc123", false, ""},
		{"names in another case", []string{`www-authenticate: DIGEST Realm="IP Camera", NONCE="abc123"`}, "IP Camera", "abc123", false, ""},
		{"no space after the commas", []string{`WWW-Authenticate: Digest realm="IP Camera",nonce="abc123"`}, "IP Camera", "abc123", false, ""},
		{"spaces around the equals signs", []string{`WWW-Authenticate: Digest realm = "IP Camera", nonce = "abc123"`}, "IP Camera", "abc123", false, ""},
		{"values without quotes", []string{`WWW-Authenticate: Digest realm=camera, nonce=abc123`}, "camera", "abc123", false, ""},
		{"basic offered before digest", []string{`WWW-Authenticate: Basic realm="IP Camera"`, cameraChallenge}, "IP Camera", "abc123", false, ""},
		{"the last of two challenges", []string{
			`WWW-Authenticate: Digest realm="first", nonce="one"`,
			`WWW-Authenticate: Digest realm="second", nonce="two"`,
		}, "second", "two", false, ""},
		{"opaque is returned", []string{cameraChallenge + `, opaque="5ccc069c"`}, "IP Camera", "abc123", false, "5ccc069c"},
		{"qop", []string{cameraChallenge + `, qop="auth"`}, "IP Camera", "abc123", true, ""},
		{"qop with a choice", []string{cameraChallenge + `, qop="auth,auth-int"`}, "IP Camera", "abc123", true, ""},
		{"qop and opaque", []string{cameraChallenge + `, opaque="5ccc069c", qop="auth"`}, "IP Camera", "abc123", true, "5ccc069c"},
		// Pinned as-is: a server that offers auth-int alone is answered with
		// qop=auth, which it did not offer (RFC 2617, 3.2.2).
		{"qop of auth-int alone", []string{cameraChallenge + `, qop="auth-int"`}, "IP Camera", "abc123", true, ""},
		// The realm is a quoted-string (RFC 2617, 1.2), and those may hold
		// commas and escaped quotes.
		{"a comma inside the realm", []string{`WWW-Authenticate: Digest realm="Lobby, east", nonce="abc123"`}, "Lobby, east", "abc123", false, ""},
		{"an equals sign inside the nonce", []string{`WWW-Authenticate: Digest realm="IP Camera", nonce="YWJjMTIz=="`}, "IP Camera", "YWJjMTIz==", false, ""},
		// Pinned as-is: the answer is MD5 whatever algorithm the challenge
		// names, and does not say so (RFC 7616, 3.4).
		{"another algorithm asked for", []string{cameraChallenge + `, algorithm=SHA-256`}, "IP Camera", "abc123", false, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := startTextServer(t, []string{
				rtspReply("401 Unauthorized", tc.challenge...),
				rtspReply("200 OK"),
			})
			server.target.SetExtra("rtsp_path", "/live")
			url := "rtsp://" + server.target.Addr() + "/live"

			ok, err := attempt(t, RTSPHandler, server.target, "alice", "secret")
			checkOutcome(t, ok, err, true, "")

			got := server.seen(1)
			if len(got) != 1 || len(got[0]) != 2 {
				t.Fatalf("the server saw %q, want one connection carrying two requests", got)
			}
			authorization := headerLine(got[0][1], "Authorization")

			start := `Authorization: Digest username="alice", realm="` + tc.realm + `", nonce="` + tc.nonce + `", uri="` + url + `", response="`
			end := ""
			if tc.opaque != "" {
				end = `, opaque="` + tc.opaque + `"`
			}

			if !tc.qop {
				want := start + digestResponse("alice", tc.realm, "secret", "DESCRIBE", url, tc.nonce, "", "") + `"` + end
				if authorization != want {
					t.Errorf("the challenge was answered with\n  %s\nwant\n  %s", authorization, want)
				}
				return
			}

			// The client nonce is drawn at random, so the response is checked
			// against the one that came with it.
			form := regexp.MustCompile(`^` + regexp.QuoteMeta(start) + `([0-9a-f]{32})", qop=auth, nc=00000001, cnonce="([0-9a-f]{8})"` + regexp.QuoteMeta(end) + `$`)
			parts := form.FindStringSubmatch(authorization)
			if parts == nil {
				t.Fatalf("the challenge was answered with\n  %s\nwant the form\n  %s", authorization, form)
			}
			if want := digestResponse("alice", tc.realm, "secret", "DESCRIBE", url, tc.nonce, "00000001", parts[2]); parts[1] != want {
				t.Errorf("response = %s, want %s for client nonce %s", parts[1], want, parts[2])
			}
		})
	}
}

func TestRTSPNoAuthHandlerAsksForEachKnownPathWithoutACredential(t *testing.T) {
	notFound := rtspReply("404 Not Found")

	cases := []struct {
		name    string
		replies []string // to the probes, in order; the server hangs up after the last
		want    bool
		wantErr string
		asked   int // paths the handler asks for
	}{
		{"the first path is open", []string{rtspReply("200 OK", "Content-Type: application/sdp")}, true, "", 1},
		{"a later path is open", []string{notFound, notFound, rtspReply("200 OK")}, true, "", 3},
		{"a credential is required", []string{rtspReply("401 Unauthorized", cameraChallenge)}, false, "", 1},
		{"forbidden", []string{rtspReply("403 Forbidden")}, false, "", 1},
		{"a later path requires a credential", []string{notFound, rtspReply("401 Unauthorized")}, false, "", 2},
		{"no path answers", []string{notFound, notFound, notFound, notFound, notFound, notFound, notFound}, false, "", 7},
		{"every other status moves on to the next path", []string{
			rtspReply("400 Bad Request"),
			rtspReply("451 Parameter Not Understood"),
			rtspReply("453 Not Enough Bandwidth"),
			rtspReply("500 Internal Server Error"),
			rtspReply("302 Moved Temporarily"),
			notFound,
			rtspReply("200 OK"),
		}, true, "", 7},
		{"another service's banner", []string{"SSH-2.0-OpenSSH_9.6\r\n"}, false, `invalid RTSP response: "SSH-2.0-OpenSSH_9.6\r\n"`, 1},
		{"hung up on", nil, false, "EOF", 1},
		// Like the same case for RTSPHandler: another protocol's 200 is not
		// an open stream.
		{"an HTTP server answering 200", []string{messageHead("HTTP/1.1 200 OK", "Content-Length: 0")}, false, `invalid RTSP response: "HTTP/1.1 200 OK\r\n"`, 1},
		// A message has Content-Length bytes of body (RFC 2326, 4.4), which
		// are not the answer to the next request.
		{"the body of an answer is skipped", []string{rtspReply("404 Not Found", "Content-Length: 11") + "not found\r\n", rtspReply("200 OK")}, true, "", 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := startTextServer(t, tc.replies)

			ok, err := attempt(t, RTSPNoAuthHandler, server.target, "", "")
			checkOutcome(t, ok, err, tc.want, tc.wantErr)

			server.expect(t, probeRequests(server.target.Addr(), tc.asked))
			if path, kept := server.target.GetExtra("rtsp_path"); kept {
				t.Errorf("the check left the stream path %q on the target; only RTSPHandler keeps one", path)
			}
		})
	}

	// The check walks the list from the top whatever RTSPHandler has found.
	t.Run("a path kept on the target is not used", func(t *testing.T) {
		server := startTextServer(t, []string{rtspReply("200 OK")})
		server.target.SetExtra("rtsp_path", "/custom/feed")

		ok, err := attempt(t, RTSPNoAuthHandler, server.target, "", "")
		checkOutcome(t, ok, err, true, "")

		server.expect(t, probeRequests(server.target.Addr(), 1))
		if path, _ := server.target.GetExtra("rtsp_path"); path != "/custom/feed" {
			t.Errorf("stream path kept on the target = %q, want it left at %q", path, "/custom/feed")
		}
	})
}

// TestRTSPHandlerDoesNotTakeAnOpenStreamForACredential: a stream that is
// described to a client without a credential is described to one with any.
// Every pair of a wordlist would come back as valid, so a credential is only
// tried on a path that asks for one.
func TestRTSPHandlerDoesNotTakeAnOpenStreamForACredential(t *testing.T) {
	open := rtspReply("200 OK", "Content-Type: application/sdp", "Content-Length: 0")
	const wantErr = "rtsp: every stream path that answers is served without a credential, so there is none to find; --vulns reports a server like this"

	t.Run("every path is open", func(t *testing.T) {
		server := startTextServer(t, []string{open, open, open, open, open, open, open})
		addr := server.target.Addr()

		ok, err := attempt(t, RTSPHandler, server.target, "alice", "secret")
		checkOutcome(t, ok, err, false, wantErr)
		// Known from then on: the paths are not walked again.
		ok, err = attempt(t, RTSPHandler, server.target, "bob", "hunter2")
		checkOutcome(t, ok, err, false, wantErr)

		server.expect(t, probeRequests(addr, 7))
	})

	t.Run("an open path, and a later one that asks for a credential", func(t *testing.T) {
		server := startTextServer(t,
			[]string{open, rtspReply("401 Unauthorized", cameraChallenge)},
			[]string{rtspReply("200 OK")},
		)
		addr := server.target.Addr()

		ok, err := attempt(t, RTSPHandler, server.target, "alice", "secret")
		checkOutcome(t, ok, err, true, "")

		server.expect(t, probeRequests(addr, 2), []string{describeRequest(addr, "/stream", 1, "Basic YWxpY2U6c2VjcmV0")})
		if path, _ := server.target.GetExtra("rtsp_path"); path != "/stream" {
			t.Errorf("stream path kept on the target = %q, want %q", path, "/stream")
		}
	})
}

// TestRTSPHandlersGoOnWhenTheServerHangsUpAfterAnAnswer: a server may end the
// connection after any answer. MediaMTX does after the 400 it gives the first
// path on the list, and the path that works comes later. The next path is then
// asked for again on a new connection.
func TestRTSPHandlersGoOnWhenTheServerHangsUpAfterAnAnswer(t *testing.T) {
	badRequest := rtspReply("400 Bad Request")
	wantsCredential := rtspReply("401 Unauthorized", `WWW-Authenticate: Basic realm="ipcam"`)

	t.Run("credentials", func(t *testing.T) {
		server := startTextServer(t, []string{badRequest}, []string{wantsCredential}, []string{rtspReply("200 OK")})
		addr := server.target.Addr()

		ok, err := attempt(t, RTSPHandler, server.target, "alice", "secret")
		checkOutcome(t, ok, err, true, "")

		server.expect(t,
			// The second request was on its way before the hang-up showed.
			probeRequests(addr, 2),
			[]string{describeRequest(addr, "/stream", 1, "")},
			[]string{describeRequest(addr, "/stream", 1, "Basic YWxpY2U6c2VjcmV0")},
		)
	})

	t.Run("no-auth check", func(t *testing.T) {
		server := startTextServer(t, []string{badRequest}, []string{rtspReply("200 OK")})
		addr := server.target.Addr()

		ok, err := attempt(t, RTSPNoAuthHandler, server.target, "", "")
		checkOutcome(t, ok, err, true, "")

		server.expect(t, probeRequests(addr, 2), []string{describeRequest(addr, "/stream", 1, "")})
	})

	// One new connection per path, and no more: a server that keeps hanging
	// up without a word is not walked through over and over.
	t.Run("the new connection is hung up on as well", func(t *testing.T) {
		server := startTextServer(t, []string{badRequest}, nil)
		addr := server.target.Addr()

		ok, err := attempt(t, RTSPHandler, server.target, "alice", "secret")
		checkOutcome(t, ok, err, false, "EOF")

		server.expect(t, probeRequests(addr, 2), []string{describeRequest(addr, "/stream", 1, "")})
	})
}

// TestRTSPHandlersSpeakPlaintextToATargetMarkedEncrypted: the scanner tries
// every target with encryption first, and the RTSP handlers have no TLS mode.
func TestRTSPHandlersSpeakPlaintextToATargetMarkedEncrypted(t *testing.T) {
	t.Run("credentials", func(t *testing.T) {
		server := startTextServer(t, []string{rtspReply("401 Unauthorized")}, []string{rtspReply("200 OK")})
		addr := server.target.Addr()

		ok, err := attempt(t, RTSPHandler, encrypted(server.target), "alice", "secret")
		checkOutcome(t, ok, err, true, "")
		server.expect(t, probeRequests(addr, 1), []string{describeRequest(addr, "/", 1, "Basic YWxpY2U6c2VjcmV0")})
	})

	t.Run("no-auth check", func(t *testing.T) {
		server := startTextServer(t, []string{rtspReply("200 OK")})

		ok, err := attempt(t, RTSPNoAuthHandler, encrypted(server.target), "", "")
		checkOutcome(t, ok, err, true, "")
		server.expect(t, probeRequests(server.target.Addr(), 1))
	})
}

func TestRTSPHandlersGiveUpOnASilentServer(t *testing.T) {
	t.Run("while looking for a stream path", func(t *testing.T) {
		expectTimeout(t, RTSPHandler, startTextServer(t, []string{silence}).target)
	})

	t.Run("while trying a credential", func(t *testing.T) {
		server := startTextServer(t, []string{silence})
		server.target.SetExtra("rtsp_path", "/live")
		expectTimeout(t, RTSPHandler, server.target)
	})

	t.Run("in the no-auth check", func(t *testing.T) {
		expectTimeout(t, RTSPNoAuthHandler, startTextServer(t, []string{silence}).target)
	})
}

// The one request each HTTP proxy handler sends. Only the handler that
// submits a credential has a Proxy-Authorization line.
const (
	proxyRequestWithCredential = "GET http://www.example.com/ HTTP/1.0\r\n" +
		"Host: www.example.com\r\n" +
		"Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n" +
		"User-Agent: bruter-test\r\n" +
		"\r\n"
	proxyRequestWithoutCredential = "GET http://www.example.com/ HTTP/1.0\r\n" +
		"Host: www.example.com\r\n" +
		"User-Agent: bruter-test\r\n" +
		"\r\n"
)

// proxyHandlers are the two HTTP proxy handlers with the request each sends.
var proxyHandlers = []struct {
	name    string
	handler ModuleHandler
	request string
}{
	{"credentials", HTTPProxyHandler, proxyRequestWithCredential},
	{"no-auth check", HTTPProxyNoAuthHandler, proxyRequestWithoutCredential},
}

// TestHTTPProxyHandlersSendOneGETAndReadTheStatusLine sets the two handlers
// side by side, because they read the same answers differently: what the
// handler with a credential reports as an error, the no-auth check reads as
// "not open".
func TestHTTPProxyHandlersSendOneGETAndReadTheStatusLine(t *testing.T) {
	// outcome is what a handler returns: its verdict and its error's text.
	type outcome struct {
		ok  bool
		err string
	}
	accepted, refused := outcome{ok: true}, outcome{}
	failed := func(text string) outcome { return outcome{err: text} }

	cases := []struct {
		name  string
		reply string     // "" hangs up without an answer
		want  [2]outcome // from HTTPProxyHandler, then from HTTPProxyNoAuthHandler
	}{
		{name: "request forwarded", reply: messageHead("HTTP/1.1 200 OK", "Content-Type: text/html"), want: [2]outcome{accepted, accepted}},
		{name: "forwarded, origin answers 301", reply: messageHead("HTTP/1.1 301 Moved Permanently"), want: [2]outcome{accepted, accepted}},
		{name: "forwarded, origin answers 302", reply: messageHead("HTTP/1.1 302 Found"), want: [2]outcome{accepted, accepted}},
		{name: "forwarded, origin answers 303", reply: messageHead("HTTP/1.1 303 See Other"), want: [2]outcome{accepted, accepted}},
		{name: "forwarded, origin answers 307", reply: messageHead("HTTP/1.1 307 Temporary Redirect"), want: [2]outcome{accepted, accepted}},
		{name: "forwarded, origin answers 308", reply: messageHead("HTTP/1.1 308 Permanent Redirect"), want: [2]outcome{accepted, accepted}},
		{name: "status without a reason", reply: "HTTP/1.1 200\r\n\r\n", want: [2]outcome{accepted, accepted}},
		{name: "credential required", reply: messageHead("HTTP/1.1 407 Proxy Authentication Required", `Proxy-Authenticate: Basic realm="proxy"`), want: [2]outcome{refused, refused}},
		// Pinned as-is: with a credential, 403 reads as "the credential is
		// valid, the destination is denied". A proxy that denies a client by
		// rule answers 403 whatever credential it is sent, so every
		// credential tried against it is reported as valid.
		{name: "forbidden", reply: messageHead("HTTP/1.1 403 Forbidden"), want: [2]outcome{accepted, refused}},
		{name: "origin-style 401", reply: messageHead("HTTP/1.1 401 Unauthorized"), want: [2]outcome{failed("unexpected proxy response: 401"), refused}},
		{name: "not found", reply: messageHead("HTTP/1.1 404 Not Found"), want: [2]outcome{failed("unexpected proxy response: 404"), refused}},
		{name: "bad gateway", reply: messageHead("HTTP/1.1 502 Bad Gateway"), want: [2]outcome{failed("unexpected proxy response: 502"), refused}},
		// The status is whatever stands between the first two spaces.
		{name: "two spaces before the status", reply: "HTTP/1.1  200 OK\r\n\r\n", want: [2]outcome{failed("unexpected proxy response: "), refused}},
		{name: "another service's greeting", reply: "220 mail.example ESMTP\r\n", want: [2]outcome{failed("unexpected proxy response: mail.example"), refused}},
		{name: "another service's banner", reply: "SSH-2.0-OpenSSH_9.6\r\n", want: [2]outcome{failed(`malformed HTTP response: "SSH-2.0-OpenSSH_9.6\r\n"`), refused}},
		// Pinned as-is: the status line is not checked for the protocol it
		// names, so another protocol's 200 reads as a proxy that forwards.
		{name: "another protocol answering 200", reply: messageHead("RTSP/1.0 200 OK", "CSeq: 1"), want: [2]outcome{accepted, accepted}},
		{name: "hung up on", reply: "", want: [2]outcome{failed("EOF"), failed("EOF")}},
		{name: "cut off inside the status line", reply: "HTTP/1.1 200 OK", want: [2]outcome{failed("EOF"), failed("EOF")}},
	}

	for _, tc := range cases {
		for i, proxy := range proxyHandlers {
			t.Run(tc.name+"/"+proxy.name, func(t *testing.T) {
				var script []string
				if tc.reply != "" {
					script = []string{tc.reply}
				}
				server := startTextServer(t, script)

				ok, err := attempt(t, proxy.handler, server.target, "alice", "secret")
				checkOutcome(t, ok, err, tc.want[i].ok, tc.want[i].err)
				server.expect(t, []string{proxy.request})
			})
		}
	}
}

// TestHTTPProxyHandlerSendsAnEmptyCredentialAsACredential: it is the handler,
// not the credential, that decides whether a Proxy-Authorization line goes
// out. "Og==" is a lone colon in Base64.
func TestHTTPProxyHandlerSendsAnEmptyCredentialAsACredential(t *testing.T) {
	server := startTextServer(t, []string{messageHead("HTTP/1.1 407 Proxy Authentication Required")})

	ok, err := attempt(t, HTTPProxyHandler, server.target, "", "")
	checkOutcome(t, ok, err, false, "")

	server.expect(t, []string{
		"GET http://www.example.com/ HTTP/1.0\r\n" +
			"Host: www.example.com\r\n" +
			"Proxy-Authorization: Basic Og==\r\n" +
			"User-Agent: bruter-test\r\n" +
			"\r\n",
	})
}

func TestHTTPProxyHandlersUseTLSForAnEncryptedTarget(t *testing.T) {
	for _, proxy := range proxyHandlers {
		t.Run(proxy.name, func(t *testing.T) {
			server := startTLSTextServer(t, []string{messageHead("HTTP/1.1 200 OK")})

			ok, err := attempt(t, proxy.handler, server.target, "alice", "secret")
			checkOutcome(t, ok, err, true, "")
			server.expect(t, []string{proxy.request})
		})
	}
}

func TestHTTPProxyHandlersGiveUpOnASilentProxy(t *testing.T) {
	for _, proxy := range proxyHandlers {
		t.Run(proxy.name, func(t *testing.T) {
			expectTimeout(t, proxy.handler, startTextServer(t, []string{silence}).target)
		})
	}
}
