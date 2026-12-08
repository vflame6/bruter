package modules

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vflame6/bruter/utils"
)

// Wire-level tests for the handlers that speak a protocol by hand. Each one
// runs the real handler against a scripted server on loopback and checks both
// directions: what the handler put on the wire, and what it made of the reply.

// startServer accepts loopback connections for the duration of a test and
// hands each one to handle. It returns a plaintext target for the listener.
func startServer(t *testing.T, handle func(conn net.Conn)) *Target {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				handle(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		wg.Wait()
	})

	addr := listener.Addr().(*net.TCPAddr)
	return &Target{IP: addr.IP, Port: addr.Port, OriginalTarget: addr.String()}
}

// closedPort is a loopback port that nothing listens on.
func closedPort(t *testing.T) *Target {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().(*net.TCPAddr)
	_ = listener.Close()
	return &Target{IP: addr.IP, Port: addr.Port, OriginalTarget: addr.String()}
}

// attempt runs a handler once against a target with a short timeout.
func attempt(t *testing.T, handler ModuleHandler, target *Target, username, password string) (bool, error) {
	t.Helper()
	return handler(context.Background(), testDialer(t), 2*time.Second, target, &Credential{Username: username, Password: password})
}

// capture is what a scripted server read from the handler.
type capture struct {
	mu   sync.Mutex
	data []byte
}

func (c *capture) set(b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data = append([]byte(nil), b...)
}

func (c *capture) get() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.data
}

// --- the BSD r-services ---
//
// The replies below are what the netkit servers of a current Linux
// distribution send, recorded from in.rexecd, in.rshd and in.rlogind.

// rservScript is one scripted r-service: it reads a request of the expected
// length, records it, and then plays its reply.
type rservScript struct {
	request string // what the client is expected to send
	reply   func(conn net.Conn)
}

func (s rservScript) serve(t *testing.T, got *capture) *Target {
	return startServer(t, func(conn net.Conn) {
		request := make([]byte, len(s.request))
		if _, err := io.ReadFull(conn, request); err != nil {
			return
		}
		got.set(request)
		if s.reply != nil {
			s.reply(conn)
		}
	})
}

// says answers with fixed bytes and then closes.
func says(reply string) func(net.Conn) {
	return func(conn net.Conn) { _, _ = conn.Write([]byte(reply)) }
}

// saysAndWaits answers in the given pieces, a moment apart, and then keeps the
// connection open the way a login session waiting for input does.
func saysAndWaits(pieces ...string) func(net.Conn) {
	return func(conn net.Conn) {
		for _, piece := range pieces {
			_, _ = conn.Write([]byte(piece))
			time.Sleep(20 * time.Millisecond)
		}
		_, _ = io.Copy(io.Discard, conn)
	}
}

// dialed connects to a scripted server the plain way. The functions under
// test take a connection, because the handlers themselves insist on a
// reserved source port, which not every machine running the tests can bind.
func dialed(t *testing.T, target *Target) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", target.Addr())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	return conn
}

type rservCase struct {
	name    string
	reply   func(net.Conn)
	want    bool
	wantErr string // a fragment of the error; "" for none
}

func runRservCases(t *testing.T, request string, exchange func(conn net.Conn) (bool, error), cases []rservCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got capture
			target := rservScript{request: request, reply: tc.reply}.serve(t, &got)

			ok, err := exchange(dialed(t, target))
			if ok != tc.want {
				t.Errorf("verdict = %v, want %v (error: %v)", ok, tc.want, err)
			}
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("error = %v, want one containing %q", err, tc.wantErr)
			}
			if !bytes.Equal(got.get(), []byte(request)) {
				t.Errorf("request on the wire = %q, want %q", got.get(), request)
			}
		})
	}
}

// rexec: an empty port for the stderr stream, then user, password and
// command, each ended by a NUL.
func TestRexecLogonSendsTheAccountAndReadsTheVerdict(t *testing.T) {
	exchange := func(conn net.Conn) (bool, error) { return rexecLogon(conn, "alice", "secret") }

	runRservCases(t, "\x00alice\x00secret\x00id\x00", exchange, []rservCase{
		{name: "accepted", reply: says("\x00uid=1000(alice) gid=1000(alice)\n"), want: true},
		{name: "refused in words", reply: says("\x01Login incorrect.\n")},
		{name: "wrong password in words", reply: says("\x01Password incorrect.\n")},
		// Other systems word it their own way; AIX does so like this.
		{name: "refused in the words of AIX", reply: says("\x01rexecd: 0826-604 The login is not correct.\n")},
		// A server built with PAM turns a logon down by hanging up.
		{name: "refused by hanging up", reply: nil},
		// The server has 15 characters of room for each; a longer value
		// cannot be an account's.
		{name: "a user name the server has no room for", reply: says("\x01username too long\n")},
		{name: "a password the server has no room for", reply: says("\x01password too long\n")},
		// Not about the account: this server will not serve the client at all.
		{name: "client turned away", reply: says("\x01Where are you?\n"), wantErr: "Where are you?"},
		{name: "another service on the port", reply: says("SSH-2.0-OpenSSH_9.6\r\n"), wantErr: "rexec"},
		// Its words are those of a refusal, but it is not rexec speaking.
		{name: "another service refusing a logon", reply: says("530 Login incorrect.\r\n"), wantErr: "530 Login incorrect."},
	})
}

func TestRexecHandlerGoesThroughTheLogon(t *testing.T) {
	var got capture
	target := rservScript{request: "\x00alice\x00secret\x00id\x00", reply: says("\x00uid=1000(alice)\n")}.serve(t, &got)

	ok, err := attempt(t, RexecHandler, target, "alice", "secret")
	if !ok || err != nil {
		t.Errorf("handler returned (%v, %v), want (true, nil)", ok, err)
	}
}

// rsh: a port for stderr, the user on the client, the user on the server and a
// command. No password: the server decides from its trust files.
func TestRshTrustSendsTheUserTwiceAndReadsTheVerdict(t *testing.T) {
	exchange := func(conn net.Conn) (bool, error) { return rshTrusted(conn, "alice") }

	runRservCases(t, "0\x00alice\x00alice\x00id\x00", exchange, []rservCase{
		{name: "trusted", reply: says("\x00uid=1000(alice) gid=1000(alice)\n"), want: true},
		{name: "not trusted", reply: says("\x01Permission denied.\n")},
		{name: "no such user", reply: says("\x01Login incorrect.\n")},
		{name: "not trusted, in the words of AIX", reply: says("\x01rshd: 0826-813 Permission is denied.\n")},
		{name: "a user name the server has no room for", reply: says("\x01remuser too long\n")},
		// What rshd does to a connection from an ordinary source port.
		{name: "hung up on", reply: nil, wantErr: "source port"},
		{name: "client turned away", reply: says("\x01Where are you?\n"), wantErr: "Where are you?"},
		{name: "another service on the port", reply: says("SSH-2.0-OpenSSH_9.6\r\n"), wantErr: "rsh"},
		{name: "another service refusing a logon", reply: says("530 Login incorrect.\r\n"), wantErr: "530 Login incorrect."},
	})
}

// rlogin: the same two user names and a terminal type. The server answers
// with a zero byte whoever asks; what follows is a shell for a trusted user
// and a password prompt for everyone else.
func TestRloginTrustTellsAShellFromAPasswordPrompt(t *testing.T) {
	// The connection's own deadline is two seconds away. A verdict has to come
	// well before that: once a session has gone quiet there is nothing more to
	// wait for, and waiting out the timeout would cost that long per finding.
	exchange := func(conn net.Conn) (bool, error) {
		start := time.Now()
		trusted, err := rloginTrusted(conn, "alice", 150*time.Millisecond, time.Now().Add(2*time.Second))
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Errorf("the verdict took %s, want it soon after the session went quiet", elapsed.Round(time.Millisecond))
		}
		return trusted, err
	}

	runRservCases(t, "\x00alice\x00alice\x00vt100/9600\x00", exchange, []rservCase{
		{name: "trusted", reply: saysAndWaits("\x00Welcome to Ubuntu 22.04.5 LTS\r\n", "\r\nLast login: Mon Dec  7\r\n", "$ "), want: true},
		{name: "trusted, the account's shell exits at once", reply: says("\x00This account is currently not available.\r\n"), want: true},
		{name: "not trusted", reply: saysAndWaits("\x00Password: ")},
		{name: "not trusted, the prompt comes late", reply: saysAndWaits("\x00", "\r\n", "Password: ")},
		// What counts is what the session is left waiting for, not every
		// word that went by.
		{name: "trusted, after a notice that mentions the password", reply: saysAndWaits("\x00Warning: your password will expire in 5 days\r\n", "Last login: Mon Dec  7\r\n", "$ "), want: true},
		{name: "not trusted, asked to log in again", reply: saysAndWaits("\x00Login incorrect\r\n", "login: ")},
		{name: "not trusted, asked for a passcode", reply: saysAndWaits("\x00Enter PASSCODE: ")},
		// The server's own trouble, which some send behind the zero byte.
		{name: "the server cannot open a session", reply: says("\x00rlogind: Out of ptys.\r\n"), wantErr: "Out of ptys"},
		{name: "a user name the server has no room for", reply: says("\x01rlogind: remuser too long.\r\n")},
		// What rlogind does to a connection from an ordinary source port.
		{name: "client turned away", reply: says("\x01rlogind: Permission denied.\r\n"), wantErr: "Permission denied"},
		{name: "accepted and then nothing", reply: says("\x00"), wantErr: "rlogin"},
		{name: "hung up on", reply: nil, wantErr: "rlogin"},
		{name: "another service on the port", reply: says("SSH-2.0-OpenSSH_9.6\r\n"), wantErr: "rlogin"},
	})
}

// TestRServiceRepliesAreReadWithinBounds: what follows a status byte is the
// server's to choose, in length and in pace.
// countingConn counts the bytes read from a connection.
type countingConn struct {
	net.Conn
	read atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

func TestRServiceRepliesAreReadWithinBounds(t *testing.T) {
	t.Run("an error line that never ends", func(t *testing.T) {
		const endless = 32 << 20
		written := make(chan struct{})
		target := startServer(t, func(conn net.Conn) {
			defer close(written)
			_, _ = conn.Write([]byte("\x01"))
			_, _ = conn.Write(bytes.Repeat([]byte("A"), endless))
		})

		// What the handler takes off the connection is counted on its own
		// side. How much the server got rid of says nothing of that: on
		// Windows a write of this size is taken whole from a server whose
		// client has read a few kilobytes and gone.
		conn := &countingConn{Conn: dialed(t, target)}
		_, err := rshTrusted(conn, "alice")
		// As the handler does: with the answer in hand it hangs up.
		_ = conn.Close()

		if err != nil && len(err.Error()) > 1024 {
			t.Errorf("the error carries %d bytes of the server's reply", len(err.Error()))
		}
		if got := conn.read.Load(); got > 64<<10 {
			t.Errorf("the handler read %d bytes of a line that had no end, want a buffer's worth at most", got)
		}
		select {
		case <-written:
		case <-time.After(3 * time.Second):
			t.Error("the server is still writing: the connection was not closed")
		}
	})

	t.Run("an rlogin session that trickles on", func(t *testing.T) {
		target := startServer(t, func(conn net.Conn) {
			_, _ = conn.Write([]byte("\x00"))
			for {
				if _, err := conn.Write([]byte(".")); err != nil {
					return
				}
				time.Sleep(40 * time.Millisecond)
			}
		})

		conn := dialed(t, target)
		start := time.Now()
		_, _ = rloginTrusted(conn, "alice", 150*time.Millisecond, start.Add(400*time.Millisecond))
		if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
			t.Errorf("the attempt ran for %s past a deadline of 400ms", elapsed.Round(time.Millisecond))
		}
	})
}

// rloginHost is an rlogin server that trusts the users named and asks
// everyone else for a password, or, with nobody named, opens a session for
// whoever asks.
func rloginHost(t *testing.T, asked *[]string, trusted ...string) *Target {
	var mu sync.Mutex
	return startServer(t, func(conn net.Conn) {
		request := make([]byte, 64)
		n, _ := conn.Read(request)
		fields := strings.Split(string(request[:n]), "\x00")
		if len(fields) < 3 {
			return
		}
		mu.Lock()
		*asked = append(*asked, fields[2])
		mu.Unlock()

		if len(trusted) == 0 || slices.Contains(trusted, fields[2]) {
			_, _ = conn.Write([]byte("\x00Last login: Mon Dec  7\r\n$ "))
		} else {
			_, _ = conn.Write([]byte("\x00Password: "))
		}
		_, _ = io.Copy(io.Discard, conn)
	})
}

// TestRloginCheckMakesSureTheServerCanBeRead: the verdict comes from what the
// server prints, which the module can only read on a server that asks an
// untrusted user for a password. So the first user found trusted on a target
// is checked against a name made up on the spot.
func TestRloginCheckMakesSureTheServerCanBeRead(t *testing.T) {
	check := func(target *Target, username string) (bool, error) {
		return rloginCheck(target, username, 2*time.Second, 100*time.Millisecond, func() (net.Conn, error) {
			return net.Dial("tcp", target.Addr())
		})
	}

	t.Run("a server that trusts alice", func(t *testing.T) {
		var asked []string
		target := rloginHost(t, &asked, "alice")

		for range 2 {
			if ok, err := check(target, "alice"); !ok || err != nil {
				t.Fatalf("alice: (%v, %v), want (true, nil)", ok, err)
			}
		}
		if ok, err := check(target, "bob"); ok || err != nil {
			t.Errorf("bob: (%v, %v), want (false, nil)", ok, err)
		}
		// alice, one made-up name to compare with, then alice and bob alone.
		if len(asked) != 4 || asked[0] != "alice" || asked[1] == "alice" || asked[2] != "alice" || asked[3] != "bob" {
			t.Errorf("the server was asked about %q, want alice, a made-up name, alice, bob", asked)
		}
	})

	t.Run("a server that opens a session for anybody", func(t *testing.T) {
		var asked []string
		target := rloginHost(t, &asked)

		for range 2 {
			ok, err := check(target, "alice")
			if ok || err == nil || !strings.Contains(err.Error(), "cannot be told") {
				t.Fatalf("alice: (%v, %v), want an error saying that trust cannot be told on this server", ok, err)
			}
		}
		if len(asked) != 2 {
			t.Errorf("the server was asked %d time(s), want twice: once it is known, it is not asked again", len(asked))
		}
	})
}

// TestRshAndRloginConnectFromAReservedPort: the servers do not even answer a
// client on an ordinary source port, so that is where the handlers have to
// come from. Where this machine cannot bind one, they must say so.
func TestRshAndRloginConnectFromAReservedPort(t *testing.T) {
	handlers := map[string]ModuleHandler{"rsh": RshHandler, "rlogin": RloginHandler}

	for name, handler := range handlers {
		t.Run(name, func(t *testing.T) {
			var sourcePort atomic.Int64
			target := startServer(t, func(conn net.Conn) {
				sourcePort.Store(int64(conn.RemoteAddr().(*net.TCPAddr).Port))
				_, _ = conn.Write([]byte("\x01Permission denied.\n"))
			})

			_, err := attempt(t, handler, target, "alice", "")
			if errors.Is(err, utils.ErrReservedPortRefused) {
				t.Skip("this system keeps ports below 1024 for root; the handler reported it")
			}
			if port := sourcePort.Load(); port < 512 || port > 1023 {
				t.Errorf("the server was contacted from source port %d, want one from 512 to 1023 (handler error: %v)", port, err)
			}
		})
	}
}

// socks5Server scripts one SOCKS5 server. method is the server's answer to the
// method offer; a zero status accepts the username/password that follows.
func socks5Server(t *testing.T, got *capture, method []byte, authStatus byte) *Target {
	t.Helper()
	return startServer(t, func(conn net.Conn) {
		offer := make([]byte, 3)
		if _, err := io.ReadFull(conn, offer); err != nil {
			return
		}
		if len(method) == 0 {
			return // hang up without choosing a method
		}
		_, _ = conn.Write(method)
		if method[1] != 0x02 {
			got.set(offer)
			return
		}

		// RFC 1929: VER, ULEN, UNAME, PLEN, PASSWD.
		head := make([]byte, 2)
		if _, err := io.ReadFull(conn, head); err != nil {
			return
		}
		user := make([]byte, int(head[1])+1)
		if _, err := io.ReadFull(conn, user); err != nil {
			return
		}
		pass := make([]byte, user[len(user)-1])
		if _, err := io.ReadFull(conn, pass); err != nil {
			return
		}
		got.set(append(append(append(offer, head...), user...), pass...))
		_, _ = conn.Write([]byte{0x01, authStatus})
	})
}

func TestSOCKS5HandlerNegotiatesUsernamePassword(t *testing.T) {
	// 05 01 02 offers username/password; 01 05 "alice" 06 "secret" follows.
	wire := "\x05\x01\x02\x01\x05alice\x06secret"

	cases := []struct {
		name       string
		method     []byte
		authStatus byte
		want       bool
		wantErr    bool
		wantWire   string
	}{
		{"credentials accepted", []byte{0x05, 0x02}, 0x00, true, false, wire},
		{"credentials refused", []byte{0x05, 0x02}, 0x01, false, false, wire},
		// The proxy takes no user name and password at all, so none was
		// refused: an open proxy, or one that wants another kind of logon.
		{"no acceptable method", []byte{0x05, 0xFF}, 0, false, true, "\x05\x01\x02"},
		{"unexpected method", []byte{0x05, 0x00}, 0, false, true, "\x05\x01\x02"},
		{"server hangs up", nil, 0, false, true, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got capture
			target := socks5Server(t, &got, tc.method, tc.authStatus)

			ok, err := attempt(t, SOCKS5Handler, target, "alice", "secret")
			if ok != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("handler returned (%v, %v), want (%v, error: %v)", ok, err, tc.want, tc.wantErr)
			}
			if string(got.get()) != tc.wantWire {
				t.Errorf("bytes on the wire = %q, want %q", got.get(), tc.wantWire)
			}
		})
	}
}

func TestSOCKS5NoAuthHandlerOffersOnlyNoAuthentication(t *testing.T) {
	cases := []struct {
		name    string
		method  []byte
		want    bool
		wantErr bool
	}{
		{"open proxy", []byte{0x05, 0x00}, true, false},
		{"authentication required", []byte{0x05, 0xFF}, false, false},
		{"server hangs up", nil, false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got capture
			target := startServer(t, func(conn net.Conn) {
				offer := make([]byte, 3)
				if _, err := io.ReadFull(conn, offer); err != nil {
					return
				}
				got.set(offer)
				_, _ = conn.Write(tc.method)
			})

			ok, err := attempt(t, SOCKS5NoAuthHandler, target, "", "")
			if ok != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("handler returned (%v, %v), want (%v, error: %v)", ok, err, tc.want, tc.wantErr)
			}
			if want := []byte{0x05, 0x01, 0x00}; !bytes.Equal(got.get(), want) {
				t.Errorf("method offer = % x, want % x", got.get(), want)
			}
		})
	}
}

func TestMemcachedHandlerSendsSASLPlainAndReadsTheStatus(t *testing.T) {
	// Binary protocol request: magic 0x80, opcode 0x21 (SASL auth), key
	// "PLAIN", value "\x00alice\x00secret".
	body := "PLAIN" + "\x00alice\x00secret"
	wantRequest := make([]byte, 24, 24+len(body))
	wantRequest[0], wantRequest[1] = 0x80, 0x21
	binary.BigEndian.PutUint16(wantRequest[2:4], 5)
	binary.BigEndian.PutUint32(wantRequest[8:12], uint32(len(body)))
	wantRequest = append(wantRequest, body...)

	response := func(magic byte, status uint16) []byte {
		header := make([]byte, 24)
		header[0], header[1] = magic, 0x21
		binary.BigEndian.PutUint16(header[6:8], status)
		return header
	}

	cases := []struct {
		name    string
		reply   []byte
		want    bool
		wantErr string // a fragment of the error, "" for none
	}{
		{"authenticated", response(0x81, 0x0000), true, ""},
		{"auth error", response(0x81, 0x0020), false, ""},
		{"auth error, older servers", response(0x81, 0x0008), false, ""},
		// A server started without -S does not know the command: it asks
		// nobody for a credential, which is no refusal of this one.
		{"SASL switched off", response(0x81, 0x0081), false, "memcached: the server has SASL switched off and asks for no credential (nothing to test)"},
		// Neither do the rest say anything about the credential: a server
		// that is out of memory or busy, a mechanism with a further step.
		{"out of memory", response(0x81, 0x0082), false, "memcached: unexpected status 0x0082"},
		{"busy", response(0x81, 0x0085), false, "memcached: unexpected status 0x0085"},
		{"a further step asked for", response(0x81, 0x0021), false, "memcached: unexpected status 0x0021"},
		{"not a memcached response", response(0x00, 0x0000), false, "memcached: not a reply in the binary protocol"},
		{"reply cut short", response(0x81, 0x0000)[:10], false, "EOF"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got capture
			target := startServer(t, func(conn net.Conn) {
				request := make([]byte, len(wantRequest))
				if _, err := io.ReadFull(conn, request); err != nil {
					return
				}
				got.set(request)
				_, _ = conn.Write(tc.reply)
			})

			ok, err := attempt(t, MemcachedHandler, target, "alice", "secret")
			if ok != tc.want {
				t.Errorf("verdict = %v, want %v (error: %v)", ok, tc.want, err)
			}
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("error = %v, want one containing %q", err, tc.wantErr)
			}
			if !bytes.Equal(got.get(), wantRequest) {
				t.Errorf("request on the wire = % x, want % x", got.get(), wantRequest)
			}
		})
	}
}

// TestMemcachedNoAuthHandlerAsksWithoutALogon: the check sends a command that
// needs a logon where SASL is on. It asks in the binary protocol, which is
// all a server with SASL on speaks: that one answers at once, with a
// refusal, where a line of the text protocol would leave the check waiting.
// A server that keeps quiet may be one set up for the text protocol alone,
// which is asked next.
func TestMemcachedNoAuthHandlerAsksWithoutALogon(t *testing.T) {
	noop := make([]byte, 24)
	noop[0], noop[1] = 0x80, 0x0a
	binaryReply := func(status uint16) string {
		header := make([]byte, 24)
		header[0], header[1] = 0x81, 0x0a
		binary.BigEndian.PutUint16(header[6:8], status)
		return string(header)
	}
	const quiet = "\x00quiet" // the server reads and says nothing

	cases := []struct {
		name    string
		replies []string // one for each connection, in order
		want    bool
		wantErr string
		sent    []string
	}{
		{"open", []string{binaryReply(0x0000)}, true, "", []string{string(noop)}},
		{"SASL on", []string{binaryReply(0x0020)}, false, "", []string{string(noop)}},
		{"SASL on, an early server", []string{binaryReply(0x0008)}, false, "", []string{string(noop)}},
		{"busy", []string{binaryReply(0x0085)}, false, "memcached: unexpected status 0x0085", []string{string(noop)}},
		{"open, text protocol only", []string{quiet, "VERSION 1.6.46\r\n"}, true, "", []string{string(noop), "version\r\n"}},
		{"another service", []string{"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n", "HTTP/1.1 400 Bad Request\r\n\r\n"}, false, "", []string{string(noop), "version\r\n"}},
		{"no answer either way", []string{quiet, quiet}, false, "timeout", []string{string(noop), "version\r\n"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu   sync.Mutex
				sent []string
			)
			target := startServer(t, func(conn net.Conn) {
				mu.Lock()
				nth := len(sent)
				sent = append(sent, "")
				mu.Unlock()

				// What the handler opens with: a binary header, or a line.
				request := make([]byte, 24)
				n, _ := io.ReadAtLeast(conn, request, len("version\r\n"))
				if n > 0 && request[0] == 0x80 {
					m, _ := io.ReadFull(conn, request[n:])
					n += m
				}
				mu.Lock()
				sent[nth] = string(request[:n])
				mu.Unlock()

				if nth >= len(tc.replies) || tc.replies[nth] == quiet {
					_, _ = io.Copy(io.Discard, conn)
					return
				}
				_, _ = io.WriteString(conn, tc.replies[nth])
			})

			ok, err := MemcachedNoAuthHandler(context.Background(), testDialer(t), 300*time.Millisecond, target, &Credential{})
			if ok != tc.want {
				t.Errorf("verdict = %v, want %v (error: %v)", ok, tc.want, err)
			}
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("error = %v, want one containing %q", err, tc.wantErr)
			}

			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(sent, tc.sent) {
				t.Errorf("the server was sent %q, want %q", sent, tc.sent)
			}
		})
	}
}

// TestMemcachedHandlerSaysOnceThatSASLIsOff: the error alone shows in debug
// mode only, and a run that found nothing would read as "nothing to find" on
// a cache that is open to whoever connects.
func TestMemcachedHandlerSaysOnceThatSASLIsOff(t *testing.T) {
	warned.Clear()
	log := captureLog(t)
	reply := make([]byte, 24)
	reply[0], reply[1], reply[7] = 0x81, 0x21, 0x81
	target := startServer(t, func(conn net.Conn) {
		_, _ = io.CopyN(io.Discard, conn, 24)
		_, _ = conn.Write(reply)
	})

	for range 2 {
		_, err := attempt(t, MemcachedHandler, target, "alice", "secret")
		if !errors.Is(err, ErrNothingToTest) {
			t.Errorf("the error does not say that there is nothing to test: %v", err)
		}
	}
	if got := strings.Count(log.String(), "the server has SASL switched off and asks for no credential"); got != 1 {
		t.Errorf("the console says so %d time(s), want once: %q", got, log)
	}
}

// TestSOCKS5HandlerDoesNotSendWhatTheProtocolCannotCarry: RFC 1929 gives the
// username and the password one length byte each. A longer value cannot be a
// valid credential, and sending it with a wrapped length would test some other
// one.
func TestSOCKS5HandlerDoesNotSendWhatTheProtocolCannotCarry(t *testing.T) {
	long := strings.Repeat("x", 256)

	for name, cred := range map[string][2]string{
		"long username": {long, "secret"},
		"long password": {"alice", long},
	} {
		t.Run(name, func(t *testing.T) {
			var connections atomic.Int32
			target := startServer(t, func(conn net.Conn) {
				connections.Add(1)
				_, _ = io.Copy(io.Discard, conn)
			})

			ok, err := attempt(t, SOCKS5Handler, target, cred[0], cred[1])
			if ok || err != nil {
				t.Errorf("handler returned (%v, %v), want (false, nil)", ok, err)
			}
			if n := connections.Load(); n != 0 {
				t.Errorf("%d connection(s) were opened for a credential the protocol cannot carry", n)
			}
		})
	}

	// 255 bytes is the most each field holds, and has to go out intact.
	var got capture
	target := socks5Server(t, &got, []byte{0x05, 0x02}, 0x00)
	longest := strings.Repeat("y", 255)
	if ok, err := attempt(t, SOCKS5Handler, target, longest, "secret"); !ok || err != nil {
		t.Fatalf("handler returned (%v, %v) for a 255-byte username, want (true, nil)", ok, err)
	}
	if want := "\x05\x01\x02\x01\xff" + longest + "\x06secret"; string(got.get()) != want {
		t.Errorf("a 255-byte username did not reach the server intact (%d bytes on the wire, want %d)", len(got.get()), len(want))
	}
}

// TestCobaltStrikeHandlerTakesNoAnswerInTimeForNoVerdict: a team server that
// hangs up has refused the password, but one that says nothing until the
// attempt's time is up has not judged it.
func TestCobaltStrikeHandlerTakesNoAnswerInTimeForNoVerdict(t *testing.T) {
	certificate := newFakeNLA(t).certificate
	release := make(chan struct{})
	target := encrypted(startServer(t, func(raw net.Conn) {
		conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate}})
		if _, err := io.ReadFull(conn, make([]byte, 261)); err == nil {
			<-release
		}
	}))
	t.Cleanup(func() { close(release) })

	ok, err := CobaltStrikeHandler(context.Background(), testDialer(t), 200*time.Millisecond, target, &Credential{Password: "teamserver"})
	if ok || err == nil {
		t.Errorf("handler returned (%v, %v), want an error", ok, err)
	}
}

func TestCobaltStrikeHandlerSendsTheTeamPassword(t *testing.T) {
	certificate := newFakeNLA(t).certificate
	accept := []byte{0x00, 0x00, 0xca, 0xfe}

	teamServer := func(got *capture, reply []byte, connections *atomic.Int32) *Target {
		return encrypted(startServer(t, func(raw net.Conn) {
			connections.Add(1)
			conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate}})
			packet := make([]byte, 261)
			if _, err := io.ReadFull(conn, packet); err != nil {
				return
			}
			got.set(packet)
			_, _ = conn.Write(reply)
		}))
	}

	// Magic 0000BEEF, one length byte, the password padded to 256 bytes.
	packetFor := func(password string) []byte {
		packet := make([]byte, 261)
		copy(packet, []byte{0x00, 0x00, 0xbe, 0xef, byte(len(password))})
		copy(packet[5:], password)
		return packet
	}

	cases := []struct {
		name     string
		password string
		reply    []byte
		want     bool
		wantErr  bool
		sent     bool
	}{
		{"accepted", "teamserver", accept, true, false, true},
		{"refused", "teamserver", []byte{0, 0, 0, 0}, false, false, true},
		// A team server may hang up on a wrong password without a word.
		{"refused by hanging up", "teamserver", nil, false, false, true},
		{"longest password the length byte holds", strings.Repeat("p", 255), accept, true, false, true},
		// One byte more and the length would wrap to zero: not a password the
		// protocol can express, so nothing is sent.
		{"password too long for the length byte", strings.Repeat("p", 256), accept, false, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got capture
			var connections atomic.Int32
			target := teamServer(&got, tc.reply, &connections)

			ok, err := attempt(t, CobaltStrikeHandler, target, "", tc.password)
			if ok != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("handler returned (%v, %v), want (%v, error: %v)", ok, err, tc.want, tc.wantErr)
			}
			switch {
			case tc.sent && !bytes.Equal(got.get(), packetFor(tc.password)):
				t.Errorf("packet on the wire does not carry the password as given (length byte %d)", got.get()[4:5])
			case !tc.sent && connections.Load() != 0:
				t.Errorf("%d connection(s) were opened for a password the protocol cannot carry", connections.Load())
			}
		})
	}
}

// ts3Server scripts a TeamSpeak 3 ServerQuery interface: the two greeting
// lines, then one reply to the login command, which it records.
func ts3Server(t *testing.T, got *capture, greeting, reply string) *Target {
	return startServer(t, func(conn net.Conn) {
		_, _ = conn.Write([]byte(greeting))
		line := make([]byte, 256)
		n, _ := conn.Read(line)
		got.set(line[:n])
		_, _ = conn.Write([]byte(reply))
	})
}

// TestTeamSpeakHandlerEscapesTheCredential: a ServerQuery command is a line of
// words, with a space between them and a pipe between lists. A name or
// password that holds either, or a slash or backslash, goes out escaped; sent
// as it is, the server reads another command than the one meant, and the right
// password for such an account is never the one it is asked about.
func TestTeamSpeakHandlerEscapesTheCredential(t *testing.T) {
	const greeting = "TS3\n\rWelcome to the TeamSpeak 3 ServerQuery interface, type \"help\" for a list of commands.\n\r"

	var got capture
	target := ts3Server(t, &got, greeting, "error id=0 msg=ok\n\r")

	ok, err := attempt(t, TeamSpeakHandler, target, "query admin", `Autumn 2026/x|y\z`+"\t!")
	if !ok || err != nil {
		t.Errorf("handler returned (%v, %v), want (true, nil)", ok, err)
	}
	if want := `login query\sadmin Autumn\s2026\/x\py\\z\t!` + "\n"; string(got.get()) != want {
		t.Errorf("the server was sent %q, want %q", got.get(), want)
	}
}

// TestTeamSpeakHandlerReadsTheErrorIDOfTheLogin: every ServerQuery command is
// answered with an error line, and its id says what happened. Only one id is a
// verdict on the password; a server that has banned the client answers every
// login alike, the right one included.
func TestTeamSpeakHandlerReadsTheErrorIDOfTheLogin(t *testing.T) {
	const greeting = "TS3\n\rWelcome to the TeamSpeak 3 ServerQuery interface, type \"help\" for a list of commands.\n\r"

	cases := []struct {
		name     string
		greeting string
		reply    string
		want     bool
		wantErr  string // a fragment of the error; "" for none
	}{
		{"accepted", greeting, "error id=0 msg=ok\n\r", true, ""},
		{"wrong password", greeting, `error id=520 msg=invalid\sloginname\sor\spassword` + "\n\r", false, ""},
		{"banned after too many wrong passwords", greeting,
			`error id=3329 msg=connection\sfailed,\syou\sare\sbanned extra_msg=you\smay\sretry\sin\s590\sseconds` + "\n\r",
			false, "you are banned"},
		{"flooding", greeting, `error id=524 msg=client\sis\sflooding extra_msg=please\swait\s3\sseconds` + "\n\r", false, "client is flooding"},
		{"banned before the login", "TS3\n\r" + `error id=3329 msg=connection\sfailed,\syou\sare\sbanned` + "\n\r", "", false, "you are banned"},
		{"another service", "220 mail.example.org ESMTP Postfix\r\n", "", false, "not a TS3 server"},
		{"hung up on after the login", greeting, "", false, "unexpected TS3 response"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got capture
			target := ts3Server(t, &got, tc.greeting, tc.reply)

			ok, err := attempt(t, TeamSpeakHandler, target, "serveradmin", "secret")
			if ok != tc.want {
				t.Errorf("handler returned %v, want %v (error: %v)", ok, tc.want, err)
			}
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("error = %v, want one containing %q", err, tc.wantErr)
			}
			if tc.reply != "" && string(got.get()) != "login serveradmin secret\n" {
				t.Errorf("the server was sent %q, want the login command", got.get())
			}
		})
	}
}
