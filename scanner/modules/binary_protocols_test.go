package modules

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vflame6/bruter/utils"
)

// Characterization tests for the VNC, RPCAP, SOCKS5, Cassandra and Neo4j
// handlers. Each handler has a twin that checks for a server without
// authentication, and the two share most of their exchange. These tests pin
// what every handler puts on the wire and what it makes of each kind of reply,
// so that the shared part can be moved without changing either.
//
// Where the behaviour looks wrong it is pinned all the same, and the case is
// marked "Pinned as-is".

// turn is one move of a scripted server: it sends say, if there is anything to
// say, and then waits for hear bytes from the client.
type turn struct {
	say  string
	hear int
}

// staysSilent ends a script with the connection left open and nothing more
// said. A script without it ends with the server hanging up.
var staysSilent = turn{hear: -1}

// conversation is what a scripted server took in from its client.
type conversation struct {
	t     *testing.T
	ended chan struct{}
	once  sync.Once

	mu    sync.Mutex
	heard []byte
}

func (c *conversation) record(b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.heard = append(c.heard, b...)
}

// sent waits for the client to hang up and returns every byte it sent, in
// order. A handler that returns with its connection still open fails here.
func (c *conversation) sent() string {
	c.t.Helper()
	select {
	case <-c.ended:
	case <-time.After(3 * time.Second):
		c.t.Fatal("the handler returned and left its connection open")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return string(c.heard)
}

// scripted starts a server that plays its turns to a client. It goes on
// listening after the last one, so nothing the client sends goes unseen.
func scripted(t *testing.T, turns ...turn) (*Target, *conversation) {
	t.Helper()
	talk := &conversation{t: t, ended: make(chan struct{})}

	target := startServer(t, func(conn net.Conn) {
		defer talk.once.Do(func() { close(talk.ended) })

		hangUp := true
		for _, step := range turns {
			if step == staysSilent {
				hangUp = false
				break
			}
			if step.say != "" {
				if _, err := conn.Write([]byte(step.say)); err != nil {
					return
				}
			}
			heard := make([]byte, step.hear)
			n, err := io.ReadFull(conn, heard)
			talk.record(heard[:n])
			if err != nil {
				return
			}
		}
		if hangUp {
			// Only the sending side: what the client still has to say is
			// part of the record.
			_ = conn.(*net.TCPConn).CloseWrite()
		}
		rest, _ := io.ReadAll(conn)
		talk.record(rest)
	})
	return target, talk
}

// verdict is what a handler is expected to return. errorHas is a fragment of
// the error's text; "" stands for no error.
type verdict struct {
	ok       bool
	errorHas string
}

func (want verdict) check(t *testing.T, ok bool, err error) {
	t.Helper()
	if ok != want.ok {
		t.Errorf("verdict = %v, want %v (error: %v)", ok, want.ok, err)
	}
	switch {
	case want.errorHas == "" && err != nil:
		t.Errorf("unexpected error: %v", err)
	case want.errorHas != "" && (err == nil || !strings.Contains(err.Error(), want.errorHas)):
		t.Errorf("error = %v, want one containing %q", err, want.errorHas)
	}
}

// vncChallenge is the 16 bytes a scripted VNC server asks to have encrypted.
const vncChallenge = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"

// The responses to vncChallenge, worked out with OpenSSL and LibreSSL rather
// than with the code under test: DES in ECB mode, keyed with the first eight
// bytes of the password, each byte with its bits in reverse order.
const (
	vncResponseSecret   = "\xee\x22\x53\x9f\x33\xa5\x98\x3e\xc1\x2f\x9c\x2e\xdb\xc9\x95\xdd" // key ce a6 c6 4e a6 2e 00 00
	vncResponseEmpty    = "\x49\x1e\x89\x0d\xe9\xac\xe9\x32\x83\x8a\x49\x79\x2f\x22\x13\xf3" // key 00 00 00 00 00 00 00 00
	vncResponseAutumn20 = "\x42\x93\x35\x09\xfa\x80\x39\xd0\x75\x3b\x4c\x15\xf1\xd6\x73\x16" // key 82 ae 2e ae b6 76 4c 0c
)

// rfbReason is the text an RFB server gives for a failure, behind its length.
func rfbReason(text string) string {
	return string(binary.BigEndian.AppendUint32(nil, uint32(len(text)))) + text
}

func TestVNCHandlerAnswersTheChallengeWithThePassword(t *testing.T) {
	cases := []struct {
		name     string
		password string
		response string
	}{
		{"password", "secret", vncResponseSecret},
		{"empty password", "", vncResponseEmpty},
		// A VNC password is eight characters at most; the rest never reaches
		// the server.
		{"only the first eight characters count", "Autumn2026!", vncResponseAutumn20},
		{"exactly eight characters", "Autumn20", vncResponseAutumn20},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, talk := scripted(t,
				turn{say: "RFB 003.008\n", hear: 12},
				turn{say: "\x01\x02", hear: 1}, // one security type on offer: VNC authentication
				turn{say: vncChallenge, hear: 16},
				turn{say: "\x00\x00\x00\x00"}, // SecurityResult: OK
			)

			ok, err := attempt(t, VNCHandler, target, "", tc.password)
			verdict{ok: true}.check(t, ok, err)
			if want := "RFB 003.008\n" + "\x02" + tc.response; talk.sent() != want {
				t.Errorf("bytes on the wire = %q, want %q", talk.sent(), want)
			}
		})
	}
}

// Both handlers open the same way: the server names its protocol version and
// the client answers with the one it will speak. What the client expects next
// depends on that version, and shows in what it misses when the server hangs
// up: a single security type decided by the server up to RFB 3.3, a list to
// choose from as of 3.7.
func TestVNCHandlersAnswerTheServersProtocolVersion(t *testing.T) {
	const (
		oneTypeNext = "vnc: read security type:"
		aListNext   = "vnc: read num security types:"
	)
	cases := []struct {
		name       string
		banner     string
		wantAnswer string
		wantErr    string
	}{
		{"RFB 3.8", "RFB 003.008\n", "RFB 003.008\n", aListNext},
		{"RFB 3.3", "RFB 003.003\n", "RFB 003.003\n", oneTypeNext},
		{"a version between 3.3 and 3.7 is echoed", "RFB 003.005\n", "RFB 003.005\n", oneTypeNext},
		{"RFB 3.889, as Apple's screen sharing calls itself", "RFB 003.889\n", "RFB 003.008\n", aListNext},
		{"a version above 3.8", "RFB 004.001\n", "RFB 003.008\n", aListNext},
		// Pinned as-is: a client should never ask for a higher version than
		// the server offered, and 3.8 is higher than 3.7.
		{"RFB 3.7 is answered with 3.8", "RFB 003.007\n", "RFB 003.008\n", aListNext},
		// Pinned as-is: a major version below 3 is echoed like an old one,
		// and then a list is expected like from a new one.
		{"a major version below 3", "RFB 002.002\n", "RFB 002.002\n", aListNext},
		{"another service on the port", "SSH-2.0-OpenSSH_9.6\r\n", "", "vnc: invalid server version"},
		{"a banner cut short", "RFB 003", "", "vnc: read server version"},
		{"hung up on at once", "", "", "vnc: read server version"},
	}

	handlers := map[string]ModuleHandler{"password": VNCHandler, "no-auth check": VNCNoAuthHandler}
	for name, handler := range handlers {
		for _, tc := range cases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				// A server that sends less than a banner hangs up without
				// waiting for the answer to one.
				hear := 12
				if len(tc.banner) < 12 {
					hear = 0
				}
				target, talk := scripted(t, turn{say: tc.banner, hear: hear})

				ok, err := attempt(t, handler, target, "", "secret")
				verdict{errorHas: tc.wantErr}.check(t, ok, err)
				if talk.sent() != tc.wantAnswer {
					t.Errorf("bytes on the wire = %q, want %q", talk.sent(), tc.wantAnswer)
				}
			})
		}
	}
}

func TestVNCHandlerNegotiatesVNCAuthenticationAndReadsTheResult(t *testing.T) {
	const (
		accepted = "\x00\x00\x00\x00"
		refused  = "\x00\x00\x00\x01"
		lockout  = "Too many authentication failures"
	)
	rfb38 := turn{say: "RFB 003.008\n", hear: 12}
	rfb33 := turn{say: "RFB 003.003\n", hear: 12}
	challenge := turn{say: vncChallenge, hear: 16}

	cases := []struct {
		name     string
		turns    []turn
		want     verdict
		wantSent string
	}{
		// From RFB 3.7 on the server lists its security types and the client
		// names the one it picks.
		{
			"password refused",
			[]turn{rfb38, {say: "\x01\x02", hear: 1}, challenge, {say: refused + rfbReason("Authentication failed")}},
			verdict{}, "RFB 003.008\n\x02" + vncResponseSecret,
		},
		{
			"VNC authentication among other security types",
			[]turn{rfb38, {say: "\x03\x12\x02\x10", hear: 1}, challenge, {say: accepted}},
			verdict{ok: true}, "RFB 003.008\n\x02" + vncResponseSecret,
		},
		{
			// Pinned as-is: result 2 says the server has stopped listening to
			// this client, not that the password is wrong.
			"too many attempts, as a result",
			[]turn{rfb38, {say: "\x01\x02", hear: 1}, challenge, {say: "\x00\x00\x00\x02"}},
			verdict{}, "RFB 003.008\n\x02" + vncResponseSecret,
		},
		{
			"hung up on instead of a result",
			[]turn{rfb38, {say: "\x01\x02", hear: 1}, challenge},
			verdict{errorHas: "vnc: read auth result"}, "RFB 003.008\n\x02" + vncResponseSecret,
		},
		{
			"hung up on instead of a challenge",
			[]turn{rfb38, {say: "\x01\x02", hear: 1}},
			verdict{errorHas: "vnc: read challenge"}, "RFB 003.008\n\x02",
		},
		{
			"no VNC authentication on offer",
			[]turn{rfb38, {say: "\x02\x01\x12"}},
			verdict{errorHas: "vnc: server does not support VNC authentication"}, "RFB 003.008\n",
		},
		{
			"security types cut short",
			[]turn{rfb38, {say: "\x02\x02"}},
			verdict{errorHas: "vnc: read security types"}, "RFB 003.008\n",
		},
		{
			// No security types at all is a refusal, and the reason follows.
			"connection refused",
			[]turn{rfb38, {say: "\x00" + rfbReason(lockout)}},
			verdict{errorHas: "vnc: server refused: " + lockout}, "RFB 003.008\n",
		},
		{
			"connection refused, hung up on before the reason",
			[]turn{rfb38, {say: "\x00"}},
			verdict{errorHas: "vnc: connection failed (could not read reason)"}, "RFB 003.008\n",
		},

		// Up to RFB 3.3 the server decides on one security type, sent as a
		// 32-bit number, and the client has nothing to pick.
		{
			"RFB 3.3, password accepted",
			[]turn{rfb33, {say: "\x00\x00\x00\x02" + vncChallenge, hear: 16}, {say: accepted}},
			verdict{ok: true}, "RFB 003.003\n" + vncResponseSecret,
		},
		{
			"RFB 3.3, password refused",
			[]turn{rfb33, {say: "\x00\x00\x00\x02" + vncChallenge, hear: 16}, {say: refused}},
			verdict{}, "RFB 003.003\n" + vncResponseSecret,
		},
		{
			"RFB 3.3, the server asks for no password",
			[]turn{rfb33, {say: "\x00\x00\x00\x01"}},
			verdict{errorHas: "vnc: server requires security type 1, not VNC auth"}, "RFB 003.003\n",
		},
		{
			"RFB 3.3, a security type that is VNC authentication only in its last byte",
			[]turn{rfb33, {say: "\x00\x00\x01\x02"}},
			verdict{errorHas: "vnc: server requires security type 258, not VNC auth"}, "RFB 003.003\n",
		},
		{
			"RFB 3.3, connection refused",
			[]turn{rfb33, {say: "\x00\x00\x00\x00" + rfbReason(lockout)}},
			verdict{errorHas: "vnc: server refused: " + lockout}, "RFB 003.003\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, talk := scripted(t, tc.turns...)

			ok, err := attempt(t, VNCHandler, target, "", "secret")
			tc.want.check(t, ok, err)
			if talk.sent() != tc.wantSent {
				t.Errorf("bytes on the wire = %q, want %q", talk.sent(), tc.wantSent)
			}
		})
	}
}

func TestVNCNoAuthHandlerLooksForSecurityTypeNone(t *testing.T) {
	rfb38 := turn{say: "RFB 003.008\n", hear: 12}
	rfb33 := turn{say: "RFB 003.003\n", hear: 12}

	cases := []struct {
		name     string
		turns    []turn
		want     verdict
		wantSent string
	}{
		{
			"None is the only security type",
			[]turn{rfb38, {say: "\x01\x01", hear: 1}},
			verdict{ok: true}, "RFB 003.008\n\x01",
		},
		{
			"None among other security types",
			[]turn{rfb38, {say: "\x03\x12\x02\x01", hear: 1}},
			verdict{ok: true}, "RFB 003.008\n\x01",
		},
		{
			"a password is required",
			[]turn{rfb38, {say: "\x02\x02\x12"}},
			verdict{}, "RFB 003.008\n",
		},
		{
			"security types cut short",
			[]turn{rfb38, {say: "\x02\x01"}},
			verdict{errorHas: "vnc: read security types"}, "RFB 003.008\n",
		},
		{
			// Pinned as-is: the server turned the client away before saying
			// what it offers, so whether it would ask for a password is not
			// known. The password handler reports this as an error.
			"connection refused",
			[]turn{rfb38, {say: "\x00" + rfbReason("Too many authentication failures")}},
			verdict{}, "RFB 003.008\n",
		},
		{
			"RFB 3.3, the server asks for no password",
			[]turn{rfb33, {say: "\x00\x00\x00\x01"}},
			verdict{ok: true}, "RFB 003.003\n",
		},
		{
			"RFB 3.3, the server asks for a password",
			[]turn{rfb33, {say: "\x00\x00\x00\x02"}},
			verdict{}, "RFB 003.003\n",
		},
		{
			"RFB 3.3, a security type that is None only in its last byte",
			[]turn{rfb33, {say: "\x00\x00\x01\x01"}},
			verdict{}, "RFB 003.003\n",
		},
		{
			// Pinned as-is, like the refusal above.
			"RFB 3.3, connection refused",
			[]turn{rfb33, {say: "\x00\x00\x00\x00" + rfbReason("Too many authentication failures")}},
			verdict{}, "RFB 003.003\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, talk := scripted(t, tc.turns...)

			ok, err := attempt(t, VNCNoAuthHandler, target, "", "")
			tc.want.check(t, ok, err)
			if talk.sent() != tc.wantSent {
				t.Errorf("bytes on the wire = %q, want %q", talk.sent(), tc.wantSent)
			}
		})
	}
}

// TestVNCNoAuthHandlerDoesNotWaitForTheReasonOfARefusal: the check has its
// answer once the server offers nothing. A server that then says no more must
// not hold it until the timeout.
func TestVNCNoAuthHandlerDoesNotWaitForTheReasonOfARefusal(t *testing.T) {
	cases := []struct {
		name            string
		banner, refusal string
	}{
		{"RFB 3.8", "RFB 003.008\n", "\x00"},
		{"RFB 3.3", "RFB 003.003\n", "\x00\x00\x00\x00"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, _ := scripted(t, turn{say: tc.banner, hear: 12}, turn{say: tc.refusal}, staysSilent)

			start := time.Now()
			ok, err := attempt(t, VNCNoAuthHandler, target, "", "")
			verdict{}.check(t, ok, err)
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Errorf("the verdict took %s, want it as soon as the server refused", elapsed.Round(time.Millisecond))
			}
		})
	}
}

// RPCAP messages as they go over the wire. Each starts with the same eight
// bytes: the protocol version, the message type, a 16-bit value and the 32-bit
// length of the payload. An authentication request (type 8) carries the
// authentication type, two unused bytes, the 16-bit lengths of user name and
// password, and then the two.
const (
	// Password authentication (type 1) for "alice" and "secret": 19 bytes
	// of payload.
	rpcapPasswordRequest = "\x00\x08\x00\x00\x00\x00\x00\x13" + "\x00\x01\x00\x00\x00\x05\x00\x06" + "alice" + "secret"
	// Null authentication (type 0): no user name and no password.
	rpcapNullRequest = "\x00\x08\x00\x00\x00\x00\x00\x08" + "\x00\x00\x00\x00\x00\x00\x00\x00"

	// An authentication reply: the request's type with the reply bit set.
	rpcapAccepted = "\x00\x88\x00\x00\x00\x00\x00\x00"
)

// rpcapError is an RPCAP error message (type 1): the error code travels as
// the header's value and the text as the payload.
func rpcapError(code uint16, text string) string {
	msg := binary.BigEndian.AppendUint16([]byte{0x00, 0x01}, code)
	msg = binary.BigEndian.AppendUint32(msg, uint32(len(text)))
	return string(msg) + text
}

func TestRPCAPHandlersSendAnAuthenticationRequestAndReadTheReplyType(t *testing.T) {
	handlers := []struct {
		name    string
		handler ModuleHandler
		request string
		refusal string
	}{
		{"password", RPCAPHandler, rpcapPasswordRequest, rpcapError(3, "Authentication failed")},
		// The check sends no credentials, whatever it is handed.
		{"no-auth check", RPCAPNoAuthHandler, rpcapNullRequest, rpcapError(3, "Authentication failed; NULL authentication not permitted.")},
	}

	for _, h := range handlers {
		replies := []struct {
			name  string
			reply string // "" for a server that hangs up
			want  verdict
		}{
			{"accepted", rpcapAccepted, verdict{ok: true}},
			{"refused", h.refusal, verdict{}},
			{"hung up on", "", verdict{errorHas: "EOF"}},
			// Pinned as-is: anything that is not an authentication reply
			// counts as a refusal, although another service has not judged
			// the logon.
			{"another service on the port", "SSH-2.0-OpenSSH_9.6\r\n", verdict{}},
			// Pinned as-is: the reply is taken from a single read, and when
			// that brings one byte the handler returns false without an error.
			{"a single byte of reply", "\x00", verdict{}},
		}

		for _, tc := range replies {
			t.Run(h.name+"/"+tc.name, func(t *testing.T) {
				target, talk := scripted(t, turn{hear: len(h.request)}, turn{say: tc.reply})

				ok, err := attempt(t, h.handler, target, "alice", "secret")
				tc.want.check(t, ok, err)
				if talk.sent() != h.request {
					t.Errorf("request on the wire = %q, want %q", talk.sent(), h.request)
				}
			})
		}
	}
}

// TestRPCAPHandlerWritesOnlyTheLowByteOfEachLength is pinned as-is, and looks
// like a bug: the protocol gives each length 16 bits, but the handler fills in
// the low byte alone. A user name of 256 bytes is announced as empty and a
// password of 300 as 44 bytes long, so the server is asked about an account
// other than the one under test.
func TestRPCAPHandlerWritesOnlyTheLowByteOfEachLength(t *testing.T) {
	user := strings.Repeat("u", 256)
	pass := strings.Repeat("p", 300)
	// 8 + 256 + 300 bytes of payload, which the header does state in full.
	request := "\x00\x08\x00\x00\x00\x00\x02\x34" + "\x00\x01\x00\x00" + "\x00\x00" + "\x00\x2c" + user + pass

	target, talk := scripted(t, turn{hear: len(request)}, turn{say: rpcapAccepted})

	ok, err := attempt(t, RPCAPHandler, target, user, pass)
	verdict{ok: true}.check(t, ok, err)
	if sent := talk.sent(); sent != request {
		t.Errorf("the request on the wire starts % x, want % x", sent[:min(16, len(sent))], request[:16])
	}
}

// TestRPCAPHandlersSpeakInsideTLSToAnEncryptedTarget: rpcapd can serve TLS,
// and then the same exchange takes place inside it.
func TestRPCAPHandlersSpeakInsideTLSToAnEncryptedTarget(t *testing.T) {
	certificate := newFakeNLA(t).certificate
	handlers := []struct {
		name    string
		handler ModuleHandler
		request string
	}{
		{"password", RPCAPHandler, rpcapPasswordRequest},
		{"no-auth check", RPCAPNoAuthHandler, rpcapNullRequest},
	}

	for _, h := range handlers {
		t.Run(h.name, func(t *testing.T) {
			var got capture
			target := encrypted(startServer(t, func(raw net.Conn) {
				conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate}})
				request := make([]byte, len(h.request))
				if _, err := io.ReadFull(conn, request); err != nil {
					return
				}
				got.set(request)
				_, _ = conn.Write([]byte(rpcapAccepted))
			}))

			ok, err := attempt(t, h.handler, target, "alice", "secret")
			verdict{ok: true}.check(t, ok, err)
			if string(got.get()) != h.request {
				t.Errorf("request inside TLS = %q, want %q", got.get(), h.request)
			}
		})
	}
}

// TestSOCKS5HandlerFacingRepliesThatAreNotSOCKS5OrStopShort adds to the SOCKS5
// tests in wire_test.go, which cover what a SOCKS5 server answers.
func TestSOCKS5HandlerFacingRepliesThatAreNotSOCKS5OrStopShort(t *testing.T) {
	const (
		offer = "\x05\x01\x02"            // version 5, one method: username/password
		logon = "\x01\x05alice\x06secret" // RFC 1929
	)
	cases := []struct {
		name     string
		turns    []turn
		want     verdict
		wantSent string
	}{
		{
			"another service on the port",
			[]turn{{hear: 3}, {say: "HTTP/1.1 400 Bad Request\r\n\r\n"}},
			verdict{errorHas: "server chose unexpected method 0x54"}, offer,
		},
		{
			"half a method reply",
			[]turn{{hear: 3}, {say: "\x05"}},
			verdict{errorHas: "EOF"}, offer,
		},
		{
			"hung up on after the logon",
			[]turn{{hear: 3}, {say: "\x05\x02", hear: len(logon)}},
			verdict{errorHas: "EOF"}, offer + logon,
		},
		{
			// Pinned as-is: only the method byte of the reply is looked at.
			// Whatever answers with 02 in second place is sent the logon,
			// SOCKS5 or not.
			"a reply of another protocol version that names method 2",
			[]turn{{hear: 3}, {say: "\x04\x02", hear: len(logon)}, {say: "\x01\x00"}},
			verdict{ok: true}, offer + logon,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, talk := scripted(t, tc.turns...)

			ok, err := attempt(t, SOCKS5Handler, target, "alice", "secret")
			tc.want.check(t, ok, err)
			if talk.sent() != tc.wantSent {
				t.Errorf("bytes on the wire = %q, want %q", talk.sent(), tc.wantSent)
			}
		})
	}
}

func TestSOCKS5NoAuthHandlerTakesOnlyVersion5Method0ForAnOpenProxy(t *testing.T) {
	cases := []struct {
		name  string
		reply string
		want  verdict
	}{
		{"a method that was not offered", "\x05\x02", verdict{}},
		{"method 0 from another protocol version", "\x04\x00", verdict{}},
		{"half a reply", "\x05", verdict{errorHas: "EOF"}},
		// Pinned as-is: another service has not said that it wants
		// authentication, yet its answer is read as that and not as an error.
		{"another service on the port", "HTTP/1.1 400 Bad Request\r\n\r\n", verdict{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, talk := scripted(t, turn{hear: 3}, turn{say: tc.reply})

			ok, err := attempt(t, SOCKS5NoAuthHandler, target, "alice", "secret")
			tc.want.check(t, ok, err)
			if want := "\x05\x01\x00"; talk.sent() != want {
				t.Errorf("bytes on the wire = %q, want %q", talk.sent(), want)
			}
		})
	}
}

// wireHandlers are the handlers that speak their protocol by hand, each with
// the first thing it sends to a server that says nothing.
var wireHandlers = []struct {
	name    string
	handler ModuleHandler
	opening string
}{
	{"vnc", VNCHandler, ""},
	{"vnc no-auth", VNCNoAuthHandler, ""},
	{"rpcap", RPCAPHandler, rpcapPasswordRequest},
	{"rpcap no-auth", RPCAPNoAuthHandler, rpcapNullRequest},
	{"socks5", SOCKS5Handler, "\x05\x01\x02"},
	{"socks5 no-auth", SOCKS5NoAuthHandler, "\x05\x01\x00"},
}

// TestWireHandlersGiveUpOnASilentServerWhenTheirTimeoutIsOver: the timeout a
// handler is given bounds its whole exchange, or one host that accepts
// connections and says nothing would hold a worker for good.
func TestWireHandlersGiveUpOnASilentServerWhenTheirTimeoutIsOver(t *testing.T) {
	const timeout = 50 * time.Millisecond

	for _, h := range wireHandlers {
		t.Run(h.name, func(t *testing.T) {
			target, talk := scripted(t, staysSilent)

			start := time.Now()
			ok, err := h.handler(context.Background(), testDialer(t), timeout, target, &Credential{Username: "alice", Password: "secret"})
			elapsed := time.Since(start)

			var timedOut net.Error
			if ok || !errors.As(err, &timedOut) || !timedOut.Timeout() {
				t.Errorf("handler returned (%v, %v), want a timeout error", ok, err)
			}
			if elapsed < timeout || elapsed > time.Second {
				t.Errorf("handler gave up after %s, want it to wait out its %s timeout and no longer", elapsed.Round(time.Millisecond), timeout)
			}
			if talk.sent() != h.opening {
				t.Errorf("bytes on the wire = %q, want %q", talk.sent(), h.opening)
			}
		})
	}
}

// TestWireHandlersDoNotConnectOnceTheRunIsCancelled: the context a handler is
// given is the run's, and a cancelled run must not open new connections.
func TestWireHandlersDoNotConnectOnceTheRunIsCancelled(t *testing.T) {
	for _, h := range wireHandlers {
		t.Run(h.name, func(t *testing.T) {
			var connections atomic.Int32
			target := startServer(t, func(conn net.Conn) { connections.Add(1) })

			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			ok, err := h.handler(ctx, testDialer(t), 2*time.Second, target, &Credential{Username: "alice", Password: "secret"})
			if ok || !errors.Is(err, context.Canceled) {
				t.Errorf("handler returned (%v, %v), want the context's cancellation as the error", ok, err)
			}
			if n := connections.Load(); n != 0 {
				t.Errorf("%d connection(s) reached the server after the run was cancelled", n)
			}
		})
	}
}

// TestVNCAndSOCKS5HandlersSpeakInTheClearToATargetMarkedEncrypted: the scanner
// first tries every target with encryption. Neither protocol starts with TLS,
// so these handlers have to open the same way whatever the target says.
func TestVNCAndSOCKS5HandlersSpeakInTheClearToATargetMarkedEncrypted(t *testing.T) {
	cases := []struct {
		name     string
		handler  ModuleHandler
		script   turn
		wantSent string
	}{
		{"vnc", VNCHandler, turn{say: "RFB 003.008\n", hear: 12}, "RFB 003.008\n"},
		{"vnc no-auth", VNCNoAuthHandler, turn{say: "RFB 003.008\n", hear: 12}, "RFB 003.008\n"},
		{"socks5", SOCKS5Handler, turn{hear: 3}, "\x05\x01\x02"},
		{"socks5 no-auth", SOCKS5NoAuthHandler, turn{hear: 3}, "\x05\x01\x00"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, talk := scripted(t, tc.script)

			// The server hangs up after the opening, so the verdict is an
			// error; what matters here is how the handler opened.
			_, _ = attempt(t, tc.handler, encrypted(target), "alice", "secret")
			if talk.sent() != tc.wantSent {
				t.Errorf("bytes on the wire = %q, want %q", talk.sent(), tc.wantSent)
			}
		})
	}
}

// fakeCassandra speaks as much of the CQL native protocol, version 4, as gocql
// needs to open a session: the STARTUP exchange, with password authentication
// or without, and the statements the driver then runs on its own account.
type fakeCassandra struct {
	// authenticator is the class the server asks clients to authenticate
	// against; "" lets everybody in, as Cassandra does out of the box.
	authenticator  string
	user, password string // the one valid logon
	// quietAfterStartup completes the STARTUP exchange and answers nothing
	// that follows.
	quietAfterStartup bool

	open atomic.Int32 // connections not yet closed

	mu          sync.Mutex
	connections int
	logons      []string // the token of every AUTH_RESPONSE, in order of arrival
	statements  []string // the text of every QUERY and PREPARE
}

const cqlPasswordAuthenticator = "org.apache.cassandra.auth.PasswordAuthenticator"

// CQL frame opcodes.
const (
	cqlError        = 0x00
	cqlStartup      = 0x01
	cqlReady        = 0x02
	cqlAuthenticate = 0x03
	cqlOptions      = 0x05
	cqlSupported    = 0x06
	cqlQuery        = 0x07
	cqlResult       = 0x08
	cqlPrepare      = 0x09
	cqlExecute      = 0x0a
	cqlRegister     = 0x0b
	cqlAuthResponse = 0x0f
	cqlAuthSuccess  = 0x10
)

// cqlString is the protocol's [string]: a 16-bit length and the text.
func cqlString(s string) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...)
}

// The metadata of a result with two columns of system.local: key, a varchar,
// and rpc_address, an inet.
var cqlLocalColumns = slices.Concat(
	[]byte{0, 0, 0, 1}, // flags: one table for all columns
	[]byte{0, 0, 0, 2}, // column count
	cqlString("system"), cqlString("local"),
	cqlString("key"), []byte{0x00, 0x0d},
	cqlString("rpc_address"), []byte{0x00, 0x10},
)

// The one row of system.local: the node's key and the address it serves on.
var cqlLocalRow = slices.Concat(
	[]byte{0, 0, 0, 1}, // row count
	[]byte{0, 0, 0, 5}, []byte("local"),
	[]byte{0, 0, 0, 4}, []byte{127, 0, 0, 1},
)

func (f *fakeCassandra) serve(conn net.Conn) {
	f.open.Add(1)
	defer f.open.Add(-1)
	f.mu.Lock()
	f.connections++
	f.mu.Unlock()

	started := false
	for {
		// version, flags, stream (2), opcode, body length (4)
		header := make([]byte, 9)
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(header[5:]))
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		reply := func(opcode byte, parts ...[]byte) {
			body := slices.Concat(parts...)
			frame := []byte{0x84, 0, header[2], header[3], opcode}
			frame = binary.BigEndian.AppendUint32(frame, uint32(len(body)))
			_, _ = conn.Write(append(frame, body...))
		}

		switch opcode := header[4]; {
		case opcode == cqlOptions:
			reply(cqlSupported, []byte{0, 0}) // no options to choose from
		case opcode == cqlStartup && f.authenticator != "":
			reply(cqlAuthenticate, cqlString(f.authenticator))
		case opcode == cqlStartup:
			reply(cqlReady)
			started = true
		case opcode == cqlAuthResponse:
			token := string(body[4:]) // behind its 32-bit length
			f.mu.Lock()
			f.logons = append(f.logons, token)
			f.mu.Unlock()
			if token != "\x00"+f.user+"\x00"+f.password {
				// Error 0x0100, bad credentials, in the words of Cassandra 4.
				user, _, _ := strings.Cut(token[1:], "\x00")
				reply(cqlError, []byte{0, 0, 1, 0}, cqlString("Provided username "+user+" and/or password are incorrect"))
				return
			}
			reply(cqlAuthSuccess, []byte{0xff, 0xff, 0xff, 0xff}) // no final token
			started = true
		case !started || f.quietAfterStartup:
			// Nothing to say.
		case opcode == cqlPrepare:
			f.noteStatement(body)
			// A statement id, no bind markers, and the columns of its result.
			reply(cqlResult, []byte{0, 0, 0, 4}, []byte{0, 1, 0x01}, make([]byte, 12), cqlLocalColumns)
		case opcode == cqlQuery:
			f.noteStatement(body)
			fallthrough
		case opcode == cqlExecute:
			// Rows: what gocql asks system.local for.
			reply(cqlResult, []byte{0, 0, 0, 2}, cqlLocalColumns, cqlLocalRow)
		case opcode == cqlRegister:
			reply(cqlReady)
		}
	}
}

// noteStatement records the statement a QUERY or PREPARE frame starts with,
// behind its 32-bit length.
func (f *fakeCassandra) noteStatement(body []byte) {
	size := binary.BigEndian.Uint32(body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statements = append(f.statements, string(body[4:4+size]))
}

func (f *fakeCassandra) seen() (connections int, logons []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connections, slices.Clone(f.logons)
}

// strangers are the ways a port can turn out not to hold the service a handler
// came for, each as a target.
func strangers(t *testing.T) map[string]*Target {
	t.Helper()
	return map[string]*Target{
		"another service on the port": startServer(t, says("SSH-2.0-OpenSSH_9.6\r\n")),
		"hung up on":                  startServer(t, func(net.Conn) {}),
		"nothing listening":           closedPort(t),
	}
}

// attemptBriefly runs a handler once with half a second for all of it. A port
// nobody listens on can take that long: Windows tries such a connection again
// before it reports it refused.
func attemptBriefly(t *testing.T, handler ModuleHandler, target *Target) (bool, error) {
	t.Helper()
	const patience = 500 * time.Millisecond

	dialer, err := utils.NewProxyAwareDialer("", "", patience, "bruter-test", nil)
	if err != nil {
		t.Fatalf("NewProxyAwareDialer: %v", err)
	}
	return handler(context.Background(), dialer, patience, target, &Credential{Username: "alice", Password: "secret"})
}

func TestCassandraHandlerLogsOnAndReadsTheServersAnswer(t *testing.T) {
	const valid, wrong = "\x00alice\x00secret", "\x00alice\x00wrong"

	cases := []struct {
		name            string
		authenticator   string
		password        string
		want            verdict
		wantConnections int
		wantLogons      []string
	}{
		// gocql opens three connections for one session: to find the protocol
		// version, for control and for queries. It logs on over each.
		{"valid credential", cqlPasswordAuthenticator, "secret", verdict{ok: true}, 3, []string{valid, valid, valid}},
		{"wrong password", cqlPasswordAuthenticator, "wrong", verdict{}, 1, []string{wrong}},
		// Pinned as-is: the server asked for no logon, so the credential was
		// never judged, and yet it is reported as valid.
		{"a server without authentication", "", "wrong", verdict{ok: true}, 3, nil},
		// Pinned as-is: gocql does not answer an authenticator it has not
		// heard of, and its complaint about one reads as a refused password.
		{"an authenticator the driver does not know", "com.example.auth.KerberosAuthenticator", "secret", verdict{}, 1, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := &fakeCassandra{authenticator: tc.authenticator, user: "alice", password: "secret"}
			target := startServer(t, server.serve)

			ok, err := attempt(t, CassandraHandler, target, "alice", tc.password)
			tc.want.check(t, ok, err)

			connections, logons := server.seen()
			if connections != tc.wantConnections {
				t.Errorf("the server saw %d connection(s), want %d", connections, tc.wantConnections)
			}
			if !slices.Equal(logons, tc.wantLogons) {
				t.Errorf("logons on the wire = %q, want %q", logons, tc.wantLogons)
			}
		})
	}
}

func TestCassandraNoAuthHandlerOpensASessionWithoutLoggingOn(t *testing.T) {
	cases := []struct {
		name            string
		authenticator   string
		want            verdict
		wantConnections int
	}{
		{"no authentication", "", verdict{ok: true}, 3},
		{"authentication required", cqlPasswordAuthenticator, verdict{}, 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := &fakeCassandra{authenticator: tc.authenticator, user: "alice", password: "secret"}
			target := startServer(t, server.serve)

			// Handed the one logon the server would accept, the check still
			// has to leave it unused.
			ok, err := attempt(t, CassandraNoAuthHandler, target, "alice", "secret")
			tc.want.check(t, ok, err)

			connections, logons := server.seen()
			if connections != tc.wantConnections {
				t.Errorf("the server saw %d connection(s), want %d", connections, tc.wantConnections)
			}
			if len(logons) != 0 {
				t.Errorf("logons on the wire = %q, want none", logons)
			}
		})
	}
}

// waitClosed gives the connections a fake server has open a moment to end,
// and fails the test for any that stay.
func waitClosed(t *testing.T, open *atomic.Int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := open.Load(); n != 0 {
		t.Errorf("%d connection(s) still open after the handler returned", n)
	}
}

// TestCassandraHandlersOpenASessionAndNothingMore: a session is opened to see
// whether the server lets it be, and then closed. The driver is kept from
// looking up the other nodes of the cluster, which are not the target.
func TestCassandraHandlersOpenASessionAndNothingMore(t *testing.T) {
	handlers := map[string]ModuleHandler{"password": CassandraHandler, "no-auth check": CassandraNoAuthHandler}

	for name, handler := range handlers {
		t.Run(name, func(t *testing.T) {
			server := &fakeCassandra{}
			target := startServer(t, server.serve)

			ok, err := attempt(t, handler, target, "alice", "secret")
			verdict{ok: true}.check(t, ok, err)
			waitClosed(t, &server.open)

			server.mu.Lock()
			defer server.mu.Unlock()
			for _, statement := range server.statements {
				if strings.Contains(statement, "peers") {
					t.Errorf("the server was asked for its peers: %s", statement)
				}
			}
		})
	}
}

func TestCassandraHandlersFacingSomethingThatIsNotCassandra(t *testing.T) {
	for name, target := range strangers(t) {
		t.Run(name, func(t *testing.T) {
			ok, err := attemptBriefly(t, CassandraHandler, target)
			verdict{errorHas: "gocql: unable to create session"}.check(t, ok, err)

			// Pinned as-is: the check takes every failure to mean that
			// authentication is required, and reports no error even when
			// nothing answered at all.
			ok, err = attemptBriefly(t, CassandraNoAuthHandler, target)
			verdict{}.check(t, ok, err)
		})
	}
}

// TestCassandraHandlersSpeakInsideTLSToAnEncryptedTarget: with client
// encryption on, Cassandra expects TLS from the first byte. Its certificate is
// usually self-signed, as the one here is.
func TestCassandraHandlersSpeakInsideTLSToAnEncryptedTarget(t *testing.T) {
	certificate := newFakeNLA(t).certificate
	cases := []struct {
		name          string
		handler       ModuleHandler
		authenticator string
	}{
		{"password", CassandraHandler, cqlPasswordAuthenticator},
		{"no-auth check", CassandraNoAuthHandler, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := &fakeCassandra{authenticator: tc.authenticator, user: "alice", password: "secret"}
			target := encrypted(startServer(t, func(raw net.Conn) {
				server.serve(tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate}}))
			}))

			ok, err := attempt(t, tc.handler, target, "alice", "secret")
			verdict{ok: true}.check(t, ok, err)
		})
	}
}

// TestCassandraHandlersConnectThroughTheScannersDialer: left to itself gocql
// dials on its own, past --proxy and --iface. The proxy here is one nobody
// listens on, so a connection that reaches the server did not go through it.
func TestCassandraHandlersConnectThroughTheScannersDialer(t *testing.T) {
	cases := []struct {
		name    string
		handler ModuleHandler
		want    verdict
	}{
		{"password", CassandraHandler, verdict{errorHas: "socks connect"}},
		{"no-auth check", CassandraNoAuthHandler, verdict{}}, // Pinned as-is: it reports no error at all.
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := &fakeCassandra{}
			target := startServer(t, server.serve)
			dialer, err := utils.NewProxyAwareDialer(closedPort(t).Addr(), "", 500*time.Millisecond, "bruter-test", nil)
			if err != nil {
				t.Fatal(err)
			}

			ok, err := tc.handler(context.Background(), dialer, 2*time.Second, target, &Credential{Username: "alice", Password: "secret"})
			tc.want.check(t, ok, err)
			if connections, _ := server.seen(); connections != 0 {
				t.Errorf("%d connection(s) reached the server without going through the proxy", connections)
			}
		})
	}
}

// TestCassandraHandlersGiveUpWhenTheirTimeoutIsOver: the timeout bounds the
// STARTUP exchange and, separately, every request after it.
func TestCassandraHandlersGiveUpWhenTheirTimeoutIsOver(t *testing.T) {
	const timeout = 50 * time.Millisecond

	servers := map[string]func(net.Conn){
		"a server that says nothing":               func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) },
		"a server that goes quiet after the logon": (&fakeCassandra{quietAfterStartup: true}).serve,
	}
	handlers := []struct {
		name    string
		handler ModuleHandler
		want    verdict
	}{
		{"password", CassandraHandler, verdict{errorHas: "within timeout"}},
		{"no-auth check", CassandraNoAuthHandler, verdict{}}, // Pinned as-is: it reports no error at all.
	}

	for name, serve := range servers {
		for _, h := range handlers {
			t.Run(name+"/"+h.name, func(t *testing.T) {
				target := startServer(t, serve)

				start := time.Now()
				ok, err := h.handler(context.Background(), testDialer(t), timeout, target, &Credential{Username: "alice", Password: "secret"})
				elapsed := time.Since(start)

				h.want.check(t, ok, err)
				if elapsed < timeout || elapsed > time.Second {
					t.Errorf("handler gave up after %s, want it to wait out its %s timeout and no longer", elapsed.Round(time.Millisecond), timeout)
				}
			})
		}
	}
}

// TestCassandraHandlersGiveUpOnATLSHandshakeThatNeverComes: the client library
// puts no limit on its TLS handshake, and the scanner's first probe of every
// target is with TLS. A server that accepts the connection and then says
// nothing must be given up on when the handler's timeout is over.
func TestCassandraHandlersGiveUpOnATLSHandshakeThatNeverComes(t *testing.T) {
	handlers := map[string]ModuleHandler{"password": CassandraHandler, "no-auth check": CassandraNoAuthHandler}

	for name, handler := range handlers {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			target := encrypted(startServer(t, func(net.Conn) { <-release }))
			// After the server, so that it runs first: the server's cleanup
			// waits for its handlers.
			t.Cleanup(func() { close(release) })

			done := make(chan bool, 1)
			go func() {
				ok, _ := handler(context.Background(), testDialer(t), 100*time.Millisecond, target, &Credential{Username: "alice", Password: "secret"})
				done <- ok
			}()

			select {
			case ok := <-done:
				if ok {
					t.Error("handler reported a logon on a server that never answered")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("handler is still waiting for the TLS handshake, long after its timeout of 100ms")
			}
		})
	}
}

// fakeNeo4j speaks Bolt 5.4 as far as a logon goes: the version handshake,
// HELLO, and LOGON with its verdict.
type fakeNeo4j struct {
	// user and password are the one valid logon. A server with no user has
	// authentication disabled and lets everybody in.
	user, password string
	// failureCode, when set, is the status every logon is refused with.
	failureCode, failureText string

	open atomic.Int32 // connections not yet closed

	mu          sync.Mutex
	connections int
	logons      []map[string]string // the token of every LOGON, in order of arrival
}

// boltString is a PackStream string of up to 255 bytes.
func boltString(s string) []byte {
	if len(s) < 16 {
		return append([]byte{0x80 | byte(len(s))}, s...)
	}
	return append([]byte{0xd0, byte(len(s))}, s...)
}

// boltStrings decodes a PackStream map whose keys and values are all strings,
// which is what a LOGON message carries.
func boltStrings(b []byte) map[string]string {
	next := func() string {
		size := 0
		switch {
		case len(b) > 0 && b[0]&0xf0 == 0x80:
			size, b = int(b[0]&0x0f), b[1:]
		case len(b) > 1 && b[0] == 0xd0:
			size, b = int(b[1]), b[2:]
		}
		size = min(size, len(b))
		s := string(b[:size])
		b = b[size:]
		return s
	}

	if len(b) == 0 || b[0]&0xf0 != 0xa0 {
		return nil
	}
	entries := int(b[0] & 0x0f)
	b = b[1:]
	decoded := make(map[string]string, entries)
	for range entries {
		key := next()
		decoded[key] = next()
	}
	return decoded
}

// readBoltMessage puts one message together from its chunks. Each chunk has a
// 16-bit length in front, and an empty one ends the message.
func readBoltMessage(conn net.Conn) ([]byte, error) {
	var message []byte
	for {
		size := make([]byte, 2)
		if _, err := io.ReadFull(conn, size); err != nil {
			return nil, err
		}
		if size[0] == 0 && size[1] == 0 {
			return message, nil
		}
		chunk := make([]byte, binary.BigEndian.Uint16(size))
		if _, err := io.ReadFull(conn, chunk); err != nil {
			return nil, err
		}
		message = append(message, chunk...)
	}
}

// writeBoltMessage sends a message of one field, a map with the given number
// of entries: tag 0x70 is SUCCESS, 0x7f FAILURE.
func writeBoltMessage(conn net.Conn, tag byte, entries byte, keysAndValues ...string) {
	message := []byte{0xb1, tag, 0xa0 | entries}
	for _, s := range keysAndValues {
		message = append(message, boltString(s)...)
	}
	chunk := binary.BigEndian.AppendUint16(nil, uint16(len(message)))
	_, _ = conn.Write(slices.Concat(chunk, message, []byte{0, 0}))
}

func (f *fakeNeo4j) serve(conn net.Conn) {
	f.open.Add(1)
	defer f.open.Add(-1)
	f.mu.Lock()
	f.connections++
	f.mu.Unlock()

	// The client opens with a magic number and four version proposals. The
	// answer picks Bolt 5.4.
	handshake := make([]byte, 20)
	if _, err := io.ReadFull(conn, handshake); err != nil || string(handshake[:4]) != "\x60\x60\xb0\x17" {
		return
	}
	_, _ = conn.Write([]byte{0, 0, 4, 5})

	hello, err := readBoltMessage(conn)
	if err != nil || len(hello) < 2 || hello[1] != 0x01 {
		return
	}
	writeBoltMessage(conn, 0x70, 2, "server", "Neo4j/5.13.0", "connection_id", "bolt-1")

	logon, err := readBoltMessage(conn)
	if err != nil || len(logon) < 2 || logon[1] != 0x6a {
		return
	}
	token := boltStrings(logon[2:])
	f.mu.Lock()
	f.logons = append(f.logons, token)
	f.mu.Unlock()

	code, text := f.failureCode, f.failureText
	valid := token["scheme"] == "basic" && token["principal"] == f.user && token["credentials"] == f.password
	if code == "" && f.user != "" && !valid {
		code, text = "Neo.ClientError.Security.Unauthorized", "The client is unauthorized due to authentication failure."
	}
	if code != "" {
		writeBoltMessage(conn, 0x7f, 2, "code", code, "message", text)
		return
	}
	writeBoltMessage(conn, 0x70, 0)

	// The client says GOODBYE and hangs up.
	_, _ = io.Copy(io.Discard, conn)
}

func (f *fakeNeo4j) seen() (connections int, logons []map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connections, slices.Clone(f.logons)
}

// checkLogons compares the LOGON tokens a fakeNeo4j received with the one
// token expected, sent once over one connection.
func checkLogons(t *testing.T, server *fakeNeo4j, want map[string]string) {
	t.Helper()
	connections, logons := server.seen()
	if connections != 1 {
		t.Errorf("the server saw %d connection(s), want 1", connections)
	}
	if len(logons) != 1 || !maps.Equal(logons[0], want) {
		t.Errorf("logons on the wire = %q, want just %q", logons, want)
	}
}

func TestNeo4jHandlerLogsOnOverBoltAndReadsTheServersVerdict(t *testing.T) {
	cases := []struct {
		name     string
		server   *fakeNeo4j
		password string
		want     verdict
	}{
		{"valid credential", &fakeNeo4j{user: "alice", password: "secret"}, "secret", verdict{ok: true}},
		{"wrong password", &fakeNeo4j{user: "alice", password: "secret"}, "wrong", verdict{}},
		// Pinned as-is: with authentication disabled the server judges no
		// credential, and yet this one is reported as valid.
		{"a server with authentication disabled", &fakeNeo4j{}, "wrong", verdict{ok: true}},
		// Pinned as-is: after a few failed logons in a row Neo4j answers every
		// further one like this for some seconds, the right password included.
		// It is read as that password being wrong.
		{
			"logons locked after too many failures",
			&fakeNeo4j{failureCode: "Neo.ClientError.Security.AuthenticationRateLimit", failureText: "The client has provided incorrect authentication details too many times in a row."},
			"secret", verdict{},
		},
		{
			"a failure that is not about the logon",
			&fakeNeo4j{failureCode: "Neo.TransientError.General.DatabaseUnavailable", failureText: "The database is not currently available to serve your request."},
			"secret", verdict{errorHas: "Neo.TransientError.General.DatabaseUnavailable"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := startServer(t, tc.server.serve)

			ok, err := attempt(t, Neo4jHandler, target, "alice", tc.password)
			tc.want.check(t, ok, err)
			checkLogons(t, tc.server, map[string]string{"scheme": "basic", "principal": "alice", "credentials": tc.password})
		})
	}
}

func TestNeo4jNoAuthHandlerLogsOnWithoutACredential(t *testing.T) {
	cases := []struct {
		name   string
		server *fakeNeo4j
		want   verdict
	}{
		{"authentication disabled", &fakeNeo4j{}, verdict{ok: true}},
		{"authentication required", &fakeNeo4j{user: "alice", password: "secret"}, verdict{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := startServer(t, tc.server.serve)

			// Handed the one logon the server would accept, the check still
			// has to leave it unused.
			ok, err := attempt(t, Neo4jNoAuthHandler, target, "alice", "secret")
			tc.want.check(t, ok, err)
			checkLogons(t, tc.server, map[string]string{"scheme": "none"})
		})
	}
}

func TestNeo4jHandlersCloseTheirConnection(t *testing.T) {
	handlers := map[string]ModuleHandler{"password": Neo4jHandler, "no-auth check": Neo4jNoAuthHandler}

	for name, handler := range handlers {
		t.Run(name, func(t *testing.T) {
			server := &fakeNeo4j{}
			target := startServer(t, server.serve)

			ok, err := attempt(t, handler, target, "alice", "secret")
			verdict{ok: true}.check(t, ok, err)
			waitClosed(t, &server.open)
		})
	}
}

func TestNeo4jHandlersFacingSomethingThatIsNotNeo4j(t *testing.T) {
	for name, target := range strangers(t) {
		t.Run(name, func(t *testing.T) {
			if ok, err := attemptBriefly(t, Neo4jHandler, target); ok || err == nil {
				t.Errorf("handler returned (%v, %v), want an error", ok, err)
			}

			// Pinned as-is: the check takes every failure to mean that
			// authentication is required, and reports no error even when
			// nothing answered at all.
			ok, err := attemptBriefly(t, Neo4jNoAuthHandler, target)
			verdict{}.check(t, ok, err)
		})
	}
}

// TestNeo4jHandlersReportATargetTheDriverTurnsDownAsAnError: the driver is
// handed the target as a URL and refuses one it cannot parse before anything
// is sent. That is an error to both handlers, the only one the no-auth check
// reports, and not a refusal, whatever its wording.
func TestNeo4jHandlersReportATargetTheDriverTurnsDownAsAnError(t *testing.T) {
	target := &Target{IP: net.IPv4(127, 0, 0, 1), Port: -1}

	for name, handler := range map[string]ModuleHandler{"password": Neo4jHandler, "no-auth check": Neo4jNoAuthHandler} {
		t.Run(name, func(t *testing.T) {
			ok, err := attempt(t, handler, target, "alice", "secret")
			verdict{errorHas: "invalid port"}.check(t, ok, err)
		})
	}
}

// neo4jHandlers are the two handlers with what each makes of an attempt that
// came to nothing.
var neo4jHandlers = []struct {
	name    string
	handler ModuleHandler
	failure verdict
}{
	{"password", Neo4jHandler, verdict{errorHas: "ConnectivityError"}},
	{"no-auth check", Neo4jNoAuthHandler, verdict{}}, // Pinned as-is: it reports no error at all.
}

func TestNeo4jHandlersGiveUpOnASilentServerWhenTheirTimeoutIsOver(t *testing.T) {
	const timeout = 50 * time.Millisecond

	for _, h := range neo4jHandlers {
		t.Run(h.name, func(t *testing.T) {
			target, _ := scripted(t, staysSilent)

			start := time.Now()
			ok, err := h.handler(context.Background(), testDialer(t), timeout, target, &Credential{Username: "alice", Password: "secret"})
			elapsed := time.Since(start)

			h.failure.check(t, ok, err)
			if elapsed < timeout || elapsed > time.Second {
				t.Errorf("handler gave up after %s, want it to wait out its %s timeout and no longer", elapsed.Round(time.Millisecond), timeout)
			}
		})
	}
}

func TestNeo4jHandlersDoNotConnectOnceTheRunIsCancelled(t *testing.T) {
	for _, h := range neo4jHandlers {
		t.Run(h.name, func(t *testing.T) {
			server := &fakeNeo4j{}
			target := startServer(t, server.serve)

			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			ok, err := h.handler(ctx, testDialer(t), 2*time.Second, target, &Credential{Username: "alice", Password: "secret"})
			h.failure.check(t, ok, err)
			if connections, _ := server.seen(); connections != 0 {
				t.Errorf("%d connection(s) reached the server after the run was cancelled", connections)
			}
		})
	}
}

// TestNeo4jHandlersOpenWithTLSToAnEncryptedTarget looks at the TLS handshake
// the handlers start, which carries the scanner's TLS settings: they allow
// versions down to TLS 1.0, and the driver's own do not.
//
// What follows the handshake is pinned as-is, and looks like a bug. The
// scanner's settings also say not to verify certificates, but the "bolt+s"
// scheme makes the driver verify them regardless. A server with a self-signed
// certificate, like this one, is never sent a logon.
func TestNeo4jHandlersOpenWithTLSToAnEncryptedTarget(t *testing.T) {
	certificate := newFakeNLA(t).certificate

	for _, h := range neo4jHandlers {
		t.Run(h.name, func(t *testing.T) {
			// With authentication disabled, both handlers are let in.
			server := &fakeNeo4j{}
			offered := make(chan []uint16, 4)
			target := encrypted(startServer(t, func(raw net.Conn) {
				conn := tls.Server(raw, &tls.Config{
					Certificates: []tls.Certificate{certificate},
					GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
						offered <- hello.SupportedVersions
						return nil, nil
					},
				})
				if conn.Handshake() == nil {
					server.serve(conn)
				}
			}))

			ok, err := attempt(t, h.handler, target, "alice", "secret")

			select {
			case versions := <-offered:
				if !slices.Contains(versions, tls.VersionTLS10) {
					t.Errorf("TLS versions offered = %x, want TLS 1.0 among them", versions)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the server saw no TLS handshake")
			}
			// The certificate is self-signed, as on most servers the scanner
			// meets: the logon has to go through all the same.
			if _, logons := server.seen(); !ok || err != nil || len(logons) != 1 {
				t.Errorf("handler returned (%v, %v) with %d logon(s) sent, want it let in after one logon inside TLS", ok, err, len(logons))
			}
		})
	}
}
