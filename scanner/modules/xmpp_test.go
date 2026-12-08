package modules

import (
	"bufio"
	"encoding/base64"
	"net"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vflame6/bruter/utils"
)

// fakeXMPP plays an XMPP server through the opening of a client stream
// (RFC 6120): the stream header, the SASL mechanisms on offer, a PLAIN logon
// for its one account, and resource binding.
type fakeXMPP struct {
	mechanisms []string // offered, in this order
	// lingers, when set, is a server that leaves the stream open after the
	// client has said goodbye, until the channel is closed.
	lingers chan struct{}

	connections atomic.Int32

	mu    sync.Mutex
	auths []string // "MECHANISM payload" of every <auth/> received, one list entry per connection
}

func (f *fakeXMPP) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.auths...)
}

var (
	xmppAuth = regexp.MustCompile(`<auth [^>]*mechanism='([^']+)'[^>]*>([^<]*)</auth>`)
	xmppIQ   = regexp.MustCompile(`<iq [^>]*id='([^']+)'`)
)

// readUntil reads from the client up to the given marker and returns
// everything read.
func readUntil(reader *bufio.Reader, marker string) (string, bool) {
	var seen strings.Builder
	for !strings.Contains(seen.String(), marker) {
		b, err := reader.ReadByte()
		if err != nil {
			return seen.String(), false
		}
		seen.WriteByte(b)
	}
	return seen.String(), true
}

func (f *fakeXMPP) serve(conn net.Conn) {
	f.connections.Add(1)
	const streamHeader = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' " +
		"xmlns:stream='http://etherx.jabber.org/streams' id='1' from='127.0.0.1' version='1.0'>"
	reader := bufio.NewReader(conn)
	say := func(text string) { _, _ = conn.Write([]byte(text)) }

	if _, ok := readUntil(reader, "version='1.0'>"); !ok {
		return
	}
	offer := "<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>"
	for _, mechanism := range f.mechanisms {
		offer += "<mechanism>" + mechanism + "</mechanism>"
	}
	say(streamHeader + offer + "</mechanisms></stream:features>")

	// A client that finds nothing it can use among the mechanisms says no
	// more, and the library leaves such a connection open.
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	request, ok := readUntil(reader, "</auth>")
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	auth := xmppAuth.FindStringSubmatch(request)
	if !ok || auth == nil {
		return
	}
	f.mu.Lock()
	f.auths = append(f.auths, auth[1]+" "+auth[2])
	f.mu.Unlock()

	// alice / Autumn2026!, as PLAIN carries it: authzid, authcid and password
	// with NULs between them.
	valid := base64.StdEncoding.EncodeToString([]byte("\x00alice\x00Autumn2026!"))
	if auth[1] != "PLAIN" || auth[2] != valid {
		say("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><not-authorized/></failure>")
		return
	}
	say("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")

	// The client opens the stream again and binds a resource.
	if _, ok := readUntil(reader, "version='1.0'>"); !ok {
		return
	}
	say(streamHeader + "<stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></stream:features>")
	request, ok = readUntil(reader, "</iq>")
	iq := xmppIQ.FindStringSubmatch(request)
	if !ok || iq == nil {
		return
	}
	say("<iq type='result' id='" + iq[1] + "'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@127.0.0.1/bruter</jid></bind></iq>")
	_, _ = readUntil(reader, "</stream:stream>")
	if f.lingers != nil {
		<-f.lingers
	}
}

func plainLogon(user, password string) string {
	return "PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00"+user+"\x00"+password))
}

// TestXMPPHandlerLogsOnWithPLAIN: the module offers the password itself where
// the server takes it. The library's SCRAM is turned down by servers that
// check its channel-binding flag, the right password included, so it is only
// the fallback.
func TestXMPPHandlerLogsOnWithPLAIN(t *testing.T) {
	cases := []struct {
		name     string
		password string
		want     bool
	}{
		{"valid credentials", "Autumn2026!", true},
		{"wrong password", "Winter2026!", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := &fakeXMPP{mechanisms: []string{"SCRAM-SHA-1", "PLAIN"}}
			target := startServer(t, server.serve)

			ok, err := attempt(t, XMPPHandler, target, "alice", tc.password)
			if err != nil {
				t.Fatalf("handler returned an error: %v", err)
			}
			if ok != tc.want {
				t.Errorf("handler returned %v, want %v", ok, tc.want)
			}
			if got, want := server.seen(), []string{plainLogon("alice", tc.password)}; !equalStrings(got, want) {
				t.Errorf("the server was sent %q, want %q", got, want)
			}
		})
	}
}

// TestXMPPHandlerFallsBackWhenPLAINIsNotOffered: a server that takes no plain
// passwords is asked again, with whatever the library makes of its offer.
func TestXMPPHandlerFallsBackWhenPLAINIsNotOffered(t *testing.T) {
	server := &fakeXMPP{mechanisms: []string{"SCRAM-SHA-1"}}
	target := startServer(t, server.serve)

	// The fake cannot check a SCRAM exchange and refuses it.
	ok, err := attempt(t, XMPPHandler, target, "alice", "Autumn2026!")
	if ok || err != nil {
		t.Fatalf("handler returned (%v, %v), want a refusal", ok, err)
	}
	got := server.seen()
	if len(got) != 1 || !strings.HasPrefix(got[0], "SCRAM-SHA-1 ") {
		t.Errorf("the server was sent %q, want one SCRAM-SHA-1 logon", got)
	}

	// The connection that asked for PLAIN in vain is one the library does not
	// close. It is made once per target: what the server offers is remembered.
	before := server.connections.Load()
	_, _ = attempt(t, XMPPHandler, target, "alice", "Winter2026!")
	if made := server.connections.Load() - before; made != 1 {
		t.Errorf("the second attempt made %d connection(s), want 1", made)
	}
}

// TestXMPPHandlerDoesNotGoAroundTheProxy: the library opens its connection
// itself, so with --proxy or --iface the module declines.
func TestXMPPHandlerDoesNotGoAroundTheProxy(t *testing.T) {
	server := &fakeXMPP{mechanisms: []string{"PLAIN"}}
	target := startServer(t, server.serve)

	proxied, err := utils.NewProxyAwareDialer("127.0.0.1:1", "", time.Second, "bruter-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := XMPPHandler(t.Context(), proxied, time.Second, target, &Credential{Username: "alice", Password: "Autumn2026!"})
	if ok || err == nil || !strings.Contains(err.Error(), "--proxy") {
		t.Errorf("handler returned (%v, %v), want it to decline because of --proxy", ok, err)
	}
	if got := server.seen(); len(got) != 0 {
		t.Errorf("the server was reached around the proxy: %q", got)
	}
}

// TestXMPPHandlerGivesUpOnASilentServer: the library has a timeout for the
// connect only, so the handler keeps its own for the rest.
func TestXMPPHandlerGivesUpOnASilentServer(t *testing.T) {
	withinTimeout(t, XMPPHandler, &Credential{Username: "alice", Password: "Autumn2026!"})
}

// TestXMPPHandlerDoesNotWaitForTheServerToSayGoodbye: the logon is settled
// when the server has accepted it. A server that is slow to end the stream
// afterwards must not turn an accepted password into a timeout.
func TestXMPPHandlerDoesNotWaitForTheServerToSayGoodbye(t *testing.T) {
	server := &fakeXMPP{mechanisms: []string{"PLAIN"}, lingers: make(chan struct{})}
	target := startServer(t, server.serve)
	// After the server, so that it runs first: the server's cleanup waits for
	// its handlers.
	t.Cleanup(func() { close(server.lingers) })

	type outcome struct {
		ok  bool
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		ok, err := XMPPHandler(t.Context(), testDialer(t), 300*time.Millisecond, target, &Credential{Username: "alice", Password: "Autumn2026!"})
		done <- outcome{ok, err}
	}()

	select {
	case got := <-done:
		if !got.ok || got.err != nil {
			t.Errorf("handler returned (%v, %v), want (true, nil)", got.ok, got.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handler is still waiting for the server to end the stream")
	}
}

// TestXMPPHandlerDeclinesWhenTheEnvironmentNamesAProxy: the library sends its
// connection through HTTP_PROXY when that is set, which is a path the
// operator did not choose on the command line.
func TestXMPPHandlerDeclinesWhenTheEnvironmentNamesAProxy(t *testing.T) {
	for _, name := range []string{"HTTP_PROXY", "http_proxy"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "http://127.0.0.1:1")
			server := &fakeXMPP{mechanisms: []string{"PLAIN"}}
			target := startServer(t, server.serve)

			ok, err := XMPPHandler(t.Context(), testDialer(t), time.Second, target, &Credential{Username: "alice", Password: "Autumn2026!"})
			if ok || err == nil || !strings.Contains(err.Error(), "HTTP_PROXY") {
				t.Errorf("handler returned (%v, %v), want it to decline because of HTTP_PROXY", ok, err)
			}
			if got := server.seen(); len(got) != 0 {
				t.Errorf("the server was reached: %q", got)
			}
		})
	}
}

func equalStrings(a, b []string) bool {
	return strings.Join(a, "\x00") == strings.Join(b, "\x00") && len(a) == len(b)
}
