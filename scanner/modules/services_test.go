package modules

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	"google.golang.org/grpc"
)

// Tests for the modules that drive a client library. A scripted server on
// loopback stands in for the service, speaking just enough of its protocol to
// see what the library put on the wire and how the handler read the outcome.

// encrypted marks a target as one the scanner believes speaks TLS.
func encrypted(target *Target) *Target {
	target.Encryption = true
	return target
}

// --- PostgreSQL ---

// fakePostgres accepts one account and asks for its password in cleartext
// (protocol 3.0). It notes how each connection opened.
type fakePostgres struct {
	t              *testing.T
	user, password string
	certificate    tls.Certificate
	// quietAfterLogon accepts the logon and then never answers anything else.
	quietAfterLogon bool

	mu         sync.Mutex
	openings   []string // "plain", "ssl request", or what else arrived first
	lastUser   string
	lastSecret string
}

var postgresSSLRequest = []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}

func (f *fakePostgres) note(opening string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.openings = append(f.openings, opening)
}

func pgMessage(kind byte, body []byte) []byte {
	msg := []byte{kind}
	msg = binary.BigEndian.AppendUint32(msg, uint32(4+len(body)))
	return append(msg, body...)
}

func (f *fakePostgres) serve(raw net.Conn) {
	conn := raw
	header := make([]byte, 8)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}

	switch {
	case bytes.Equal(header, postgresSSLRequest):
		f.note("ssl request")
		if _, err := conn.Write([]byte("S")); err != nil {
			return
		}
		secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{f.certificate}})
		if err := secure.Handshake(); err != nil {
			f.note("tls handshake failed: " + err.Error())
			return
		}
		conn = secure
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
	case header[0] == 0x16:
		// A TLS ClientHello with no SSLRequest before it: not PostgreSQL.
		f.note("tls client hello")
		return
	default:
		f.note("plain")
	}

	// StartupMessage: length, protocol 3.0, then name/value pairs.
	if binary.BigEndian.Uint32(header[4:]) != 0x00030000 {
		f.note(fmt.Sprintf("unexpected startup % x", header))
		return
	}
	params := make([]byte, binary.BigEndian.Uint32(header)-8)
	if _, err := io.ReadFull(conn, params); err != nil {
		return
	}
	fields := strings.Split(string(params), "\x00")
	user := ""
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i] == "user" {
			user = fields[i+1]
		}
	}

	// AuthenticationCleartextPassword, then the client's PasswordMessage.
	_, _ = conn.Write(pgMessage('R', []byte{0, 0, 0, 3}))
	kind := make([]byte, 5)
	if _, err := io.ReadFull(conn, kind); err != nil || kind[0] != 'p' {
		return
	}
	secret := make([]byte, binary.BigEndian.Uint32(kind[1:])-4)
	if _, err := io.ReadFull(conn, secret); err != nil {
		return
	}
	password := strings.TrimSuffix(string(secret), "\x00")

	f.mu.Lock()
	f.lastUser, f.lastSecret = user, password
	f.mu.Unlock()

	if user != f.user || password != f.password {
		failure := "SFATAL\x00C28P01\x00Mpassword authentication failed for user \"" + user + "\"\x00\x00"
		_, _ = conn.Write(pgMessage('E', []byte(failure)))
		return
	}
	_, _ = conn.Write(pgMessage('R', []byte{0, 0, 0, 0})) // AuthenticationOk
	_, _ = conn.Write(pgMessage('Z', []byte{'I'}))        // ReadyForQuery

	if f.quietAfterLogon {
		_, _ = io.Copy(io.Discard, conn)
		return
	}

	// Answer queries until the client says goodbye.
	for {
		if _, err := io.ReadFull(conn, kind); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(kind[1:])-4)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		switch kind[0] {
		case 'Q':
			_, _ = conn.Write(pgMessage('I', nil))
			_, _ = conn.Write(pgMessage('Z', []byte{'I'}))
		case 'X':
			return
		}
	}
}

func TestPostgresHandlerNegotiatesTLSTheWayPostgresDoes(t *testing.T) {
	cases := []struct {
		name        string
		encrypted   bool
		password    string // the account's password, and what the client submits unless wrong is set
		wrong       bool
		want        bool
		wantOpening string
	}{
		{"plaintext, valid", false, "Autumn2026!", false, true, "plain"},
		{"plaintext, wrong password", false, "Autumn2026!", true, false, "plain"},
		// PostgreSQL upgrades to TLS inside its own protocol: the client asks
		// first, in plaintext, and only then starts the handshake.
		{"tls, valid", true, "Autumn2026!", false, true, "ssl request"},
		{"tls, wrong password", true, "Autumn2026!", true, false, "ssl request"},
		// The password travels inside a connection string, where spaces,
		// quotes and backslashes need escaping to survive.
		{"password with spaces and quotes", false, `it's a "long" pass\word = x`, false, true, "plain"},
		{"empty password", false, "", false, true, "plain"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolatePostgresClient(t)
			server := &fakePostgres{t: t, user: "alice", password: tc.password, certificate: newFakeNLA(t).certificate}
			target := startServer(t, server.serve)
			target.Encryption = tc.encrypted

			submitted := tc.password
			if tc.wrong {
				submitted = "not-" + tc.password
			}
			ok, err := attempt(t, PostgresHandler, target, "alice", submitted)
			if ok != tc.want || err != nil {
				t.Errorf("handler returned (%v, %v), want (%v, nil)", ok, err, tc.want)
			}

			server.mu.Lock()
			defer server.mu.Unlock()
			if len(server.openings) != 1 || server.openings[0] != tc.wantOpening {
				t.Errorf("connection openings = %q, want [%q]", server.openings, tc.wantOpening)
			}
			if server.lastUser != "alice" || server.lastSecret != submitted {
				t.Errorf("server was given %q / %q, want %q / %q", server.lastUser, server.lastSecret, "alice", submitted)
			}
		})
	}
}

// isolatePostgresClient points lib/pq's environment lookups at files that hold
// a tell-tale password, the way an operator's own ~/.pgpass would.
func isolatePostgresClient(t *testing.T) {
	t.Helper()
	passfile := filepath.Join(t.TempDir(), "pgpass")
	if err := os.WriteFile(passfile, []byte("*:*:*:*:the-operators-own-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PGPASSFILE", passfile)
}

// TestPostgresHandlerNeverSendsTheOperatorsStoredPassword: lib/pq fills in an
// empty password from the password file of whoever runs it. The credential
// under test must reach the server as given, and nothing of the operator's.
func TestPostgresHandlerNeverSendsTheOperatorsStoredPassword(t *testing.T) {
	isolatePostgresClient(t)

	server := &fakePostgres{t: t, user: "alice", password: ""}
	target := startServer(t, server.serve)

	if ok, err := attempt(t, PostgresHandler, target, "alice", ""); !ok || err != nil {
		t.Errorf("handler returned (%v, %v) for the account's real, empty password, want (true, nil)", ok, err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.lastSecret != "" {
		t.Errorf("the server was sent %q; the empty password under test was replaced", server.lastSecret)
	}
}

// TestPostgresHandlerDoesNotWaitOnAServerThatAcceptsAndGoesQuiet: the verdict is
// in once the server accepts the logon; nothing after that may hold the attempt.
func TestPostgresHandlerDoesNotWaitOnAServerThatAcceptsAndGoesQuiet(t *testing.T) {
	isolatePostgresClient(t)

	server := &fakePostgres{t: t, user: "alice", password: "Autumn2026!", quietAfterLogon: true}
	target := startServer(t, server.serve)

	type outcome struct {
		ok  bool
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		ok, err := PostgresHandler(context.Background(), testDialer(t), time.Second, target, &Credential{Username: "alice", Password: "Autumn2026!"})
		done <- outcome{ok, err}
	}()

	select {
	case got := <-done:
		if !got.ok || got.err != nil {
			t.Errorf("handler returned (%v, %v), want (true, nil): the server accepted the logon", got.ok, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler is still waiting, long after its 1s timeout, on a server that accepted the logon")
	}
}

func TestPostgresHandlerClosesItsConnection(t *testing.T) {
	isolatePostgresClient(t)
	var open atomic.Int32
	server := &fakePostgres{t: t, user: "alice", password: "Autumn2026!"}
	target := startServer(t, func(conn net.Conn) {
		open.Add(1)
		defer open.Add(-1)
		server.serve(conn)
	})

	if ok, err := attempt(t, PostgresHandler, target, "alice", "Autumn2026!"); !ok || err != nil {
		t.Fatalf("handler returned (%v, %v), want (true, nil)", ok, err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := open.Load(); n != 0 {
		t.Errorf("%d connection(s) still open after the handler returned", n)
	}
}

// --- Redis ---

// readRESPCommand reads one command a Redis client sent as an array of bulk
// strings.
func readRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("not a RESP array: %q", line)
	}
	count, err := strconv.Atoi(strings.TrimSpace(line[1:]))
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, count)
	for range count {
		if line, err = r.ReadString('\n'); err != nil {
			return nil, err
		}
		size, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		if err != nil {
			return nil, err
		}
		arg := make([]byte, size+2)
		if _, err := io.ReadFull(r, arg); err != nil {
			return nil, err
		}
		args = append(args, string(arg[:size]))
	}
	return args, nil
}

// fakeRedis is a server with one ACL user that speaks the pre-RESP3 handshake:
// it turns HELLO down, so the client falls back to AUTH.
func fakeRedis(password string, closed chan<- bool) func(net.Conn) {
	return func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			args, err := readRESPCommand(reader)
			if err != nil {
				// EOF means the client closed; a timeout means it kept the
				// connection open after it was done.
				closed <- err == io.EOF
				return
			}
			switch strings.ToUpper(args[0]) {
			case "HELLO":
				_, _ = conn.Write([]byte("-ERR unknown command 'HELLO'\r\n"))
			case "AUTH":
				if args[len(args)-1] == password {
					_, _ = conn.Write([]byte("+OK\r\n"))
				} else {
					_, _ = conn.Write([]byte("-WRONGPASS invalid username-password pair or user is disabled.\r\n"))
				}
			case "PING":
				_, _ = conn.Write([]byte("+PONG\r\n"))
			default:
				_, _ = conn.Write([]byte("+OK\r\n"))
			}
		}
	}
}

func TestRedisHandlerAuthenticatesAndClosesItsConnection(t *testing.T) {
	cases := []struct {
		name     string
		password string
		want     bool
	}{
		{"valid password", "Autumn2026!", true},
		{"wrong password", "Winter2026!", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			closed := make(chan bool, 4)
			target := startServer(t, fakeRedis("Autumn2026!", closed))

			ok, err := attempt(t, RedisHandler, target, "default", tc.password)
			if ok != tc.want || err != nil {
				t.Errorf("handler returned (%v, %v), want (%v, nil)", ok, err, tc.want)
			}

			select {
			case byClient := <-closed:
				if !byClient {
					t.Error("the handler returned with its connection still open")
				}
			case <-time.After(3 * time.Second):
				t.Error("the server never saw the connection end")
			}
		})
	}
}

// TestRedisHandlerUsesTLSWhenTheTargetIsEncrypted looks at how the connection
// opens: with a TLS handshake record, or with a plaintext command.
func TestRedisHandlerUsesTLSWhenTheTargetIsEncrypted(t *testing.T) {
	for _, useTLS := range []bool{true, false} {
		first := make(chan []byte, 4)
		target := startServer(t, func(conn net.Conn) {
			opening := make([]byte, 2)
			n, _ := io.ReadFull(conn, opening)
			first <- opening[:n]
		})
		target.Encryption = useTLS

		_, _ = attempt(t, RedisHandler, target, "default", "x")

		select {
		case got := <-first:
			isTLS := len(got) == 2 && got[0] == 0x16 && got[1] == 0x03
			if isTLS != useTLS {
				t.Errorf("encrypted target: %v, but the connection opened with % x (%q)", useTLS, got, got)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("the server saw no connection")
		}
	}
}

// --- LDAP ---

// fakeLDAP answers every simple bind with the given result code (RFC 4511
// 4.2.2): 0 is success, 49 is invalidCredentials.
func fakeLDAP(resultCode byte) func(net.Conn) {
	return fakeLDAPCounting(resultCode, new(atomic.Int32))
}

// fakeLDAPCounting also counts the bind requests it received.
func fakeLDAPCounting(resultCode byte, binds *atomic.Int32) func(net.Conn) {
	return func(conn net.Conn) {
		for {
			// LDAPMessage ::= SEQUENCE { messageID INTEGER, protocolOp ... }
			header := make([]byte, 2)
			if _, err := io.ReadFull(conn, header); err != nil || header[0] != 0x30 {
				return
			}
			length := int(header[1])
			if header[1]&0x80 != 0 {
				octets := make([]byte, header[1]&0x7f)
				if _, err := io.ReadFull(conn, octets); err != nil {
					return
				}
				length = 0
				for _, b := range octets {
					length = length<<8 | int(b)
				}
			}
			body := make([]byte, length)
			if _, err := io.ReadFull(conn, body); err != nil || len(body) < 4 || body[0] != 0x02 || body[1] != 1 {
				return
			}
			if body[3] != 0x60 { // anything but a BindRequest, e.g. the unbind on close
				return
			}
			binds.Add(1)
			// BindResponse [APPLICATION 1] { resultCode, matchedDN "", diagnosticMessage "" }
			_, _ = conn.Write([]byte{0x30, 0x0c, 0x02, 0x01, body[2], 0x61, 0x07, 0x0a, 0x01, resultCode, 0x04, 0x00, 0x04, 0x00})
		}
	}
}

func TestLDAPHandlerReadsTheBindResult(t *testing.T) {
	if ok, err := attempt(t, LDAPHandler, startServer(t, fakeLDAP(0)), "cn=admin,dc=example,dc=org", "secret"); !ok || err != nil {
		t.Errorf("accepted bind: handler returned (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := attempt(t, LDAPHandler, startServer(t, fakeLDAP(49)), "cn=admin,dc=example,dc=org", "wrong"); ok || err != nil {
		t.Errorf("invalid credentials: handler returned (%v, %v), want (false, nil)", ok, err)
	}
}

// TestLDAPHandlerTreatsEmptyPasswordsTheWayLDAPDoes: with no DN and no password
// a simple bind is the anonymous bind, a real question to put to a server. With
// a DN and no password it is an "unauthenticated bind" (RFC 4513, 5.1.2), which
// servers either refuse outright or accept as anonymous whatever the DN, so its
// outcome says nothing about that account and it must not be reported as one.
func TestLDAPHandlerTreatsEmptyPasswordsTheWayLDAPDoes(t *testing.T) {
	var binds atomic.Int32
	target := startServer(t, fakeLDAPCounting(0, &binds)) // accepts every bind

	if ok, err := attempt(t, LDAPHandler, target, "", ""); !ok || err != nil {
		t.Errorf("anonymous bind on a server that allows it: handler returned (%v, %v), want (true, nil)", ok, err)
	}
	if got := binds.Load(); got != 1 {
		t.Errorf("anonymous bind: the server saw %d bind request(s), want 1", got)
	}

	if ok, err := attempt(t, LDAPHandler, target, "cn=admin,dc=example,dc=org", ""); ok || err != nil {
		t.Errorf("DN with an empty password: handler returned (%v, %v), want (false, nil)", ok, err)
	}
	if got := binds.Load(); got != 1 {
		t.Errorf("DN with an empty password: %d bind request(s) reached the server, want none beyond the first", got)
	}
}

// TestLDAPHandlerLeavesNoGoroutineBehind: a run makes one attempt after another
// under a context that is only cancelled when the whole run ends, so anything
// an attempt leaves waiting on that context piles up for the length of the run.
func TestLDAPHandlerLeavesNoGoroutineBehind(t *testing.T) {
	target := startServer(t, fakeLDAP(49))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dialer := testDialer(t)

	const attempts = 40
	before := runtime.NumGoroutine()
	for range attempts {
		if _, err := LDAPHandler(ctx, dialer, 2*time.Second, target, &Credential{Username: "cn=admin", Password: "wrong"}); err != nil {
			t.Fatalf("handler: %v", err)
		}
	}

	// Give the server side of each connection a moment to wind down.
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before+attempts/4 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before+attempts/4 {
		t.Errorf("%d goroutines before %d attempts, %d after: each attempt leaves one behind", before, attempts, after)
	}
}

// --- AMQP ---

// TestAMQPHandlerSpeaksAMQPDirectlyInsideTLS: an AMQPS server expects the
// protocol header as the first thing inside the TLS session.
func TestAMQPHandlerSpeaksAMQPDirectlyInsideTLS(t *testing.T) {
	certificate := newFakeNLA(t).certificate
	first := make(chan []byte, 1)

	target := encrypted(startServer(t, func(raw net.Conn) {
		conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate}})
		if err := conn.Handshake(); err != nil {
			first <- []byte("tls handshake failed: " + err.Error())
			return
		}
		header := make([]byte, 8)
		n, _ := io.ReadFull(conn, header)
		first <- header[:n]
	}))

	// The server hangs up after the header, so the handler reports an error;
	// what matters here is what it sent.
	_, _ = attempt(t, AMQPHandler, target, "guest", "guest")

	select {
	case got := <-first:
		if want := []byte("AMQP\x00\x00\x09\x01"); !bytes.Equal(got, want) {
			t.Errorf("first bytes inside TLS = %q, want the AMQP 0-9-1 protocol header %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server saw no connection")
	}
}

// amqpMethod frames one AMQP 0-9-1 method on channel 0.
func amqpMethod(class, method uint16, arguments []byte) []byte {
	payload := binary.BigEndian.AppendUint16(nil, class)
	payload = binary.BigEndian.AppendUint16(payload, method)
	payload = append(payload, arguments...)

	frame := []byte{1, 0, 0} // method frame, channel 0
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(payload)))
	frame = append(frame, payload...)
	return append(frame, 0xce)
}

func amqpLongString(s string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(s))), s...)
}

// readAMQPMethod returns the class and method of the next method frame.
func readAMQPMethod(conn net.Conn) (class, method uint16, err error) {
	for {
		header := make([]byte, 7)
		if _, err = io.ReadFull(conn, header); err != nil {
			return 0, 0, err
		}
		body := make([]byte, binary.BigEndian.Uint32(header[3:])+1)
		if _, err = io.ReadFull(conn, body); err != nil {
			return 0, 0, err
		}
		if header[0] == 1 { // anything else is a heartbeat
			return binary.BigEndian.Uint16(body), binary.BigEndian.Uint16(body[2:]), nil
		}
	}
}

// fakeAMQP plays a broker through the connection handshake (AMQP 0-9-1,
// section 2.2.4): start, start-ok, tune, tune-ok, open, open-ok. behaviour
// picks where it departs from a broker that accepts the logon.
func fakeAMQP(t *testing.T, behaviour string) *Target {
	t.Helper()
	release := make(chan struct{})
	target := startServer(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

		header := make([]byte, 8)
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		start := []byte{0, 9, 0, 0, 0, 0} // version 0-9, empty server properties
		mechanisms := "PLAIN AMQPLAIN"
		if behaviour == "offers no way to log on that the client has" {
			mechanisms = "EXTERNAL"
		}
		start = append(start, amqpLongString(mechanisms)...)
		start = append(start, amqpLongString("en_US")...)
		_, _ = conn.Write(amqpMethod(10, 10, start))
		if class, method, err := readAMQPMethod(conn); err != nil || class != 10 || method != 11 { // start-ok: the logon
			return
		}

		// connection.close with a reply code and text, then the client's close-ok.
		closeWith := func(code uint16, text string) {
			refusal := append(binary.BigEndian.AppendUint16(nil, code), byte(len(text)))
			refusal = append(append(refusal, text...), 0, 0, 0, 0)
			_, _ = conn.Write(amqpMethod(10, 50, refusal))
			_, _, _ = readAMQPMethod(conn)
		}

		switch behaviour {
		case "refuses the logon":
			// As RabbitMQ answers a bad password.
			closeWith(403, "ACCESS_REFUSED - Login was refused using authentication mechanism PLAIN.")
			return
		case "is shutting down":
			closeWith(320, "CONNECTION_FORCED - broker forced connection closure with reason 'shutdown'")
			return
		case "refuses the logon the way Qpid does":
			// Apache Qpid Broker-J answers a bad password with the same code
			// RabbitMQ keeps for the virtual host.
			closeWith(530, "Authentication failed")
			return
		case "answers the logon with a 530 of another kind":
			closeWith(530, "NOT_ALLOWED - connection refused by policy")
			return
		case "goes quiet after the logon":
			<-release
			return
		}

		_, _ = conn.Write(amqpMethod(10, 30, []byte{0, 0, 0, 2, 0, 0, 0, 60})) // tune
		if class, method, err := readAMQPMethod(conn); err != nil || class != 10 || method != 31 {
			return
		}
		if class, method, err := readAMQPMethod(conn); err != nil || class != 10 || method != 40 { // open
			return
		}
		if behaviour == "accepts the logon but not the virtual host" {
			// As RabbitMQ answers an account with no permissions on "/".
			closeWith(530, "NOT_ALLOWED - access to vhost '/' refused for user 'guest'")
			return
		}
		_, _ = conn.Write(amqpMethod(10, 41, []byte{0})) // open-ok: logged on

		if behaviour == "never answers close" {
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		if class, method, err := readAMQPMethod(conn); err == nil && class == 10 && method == 50 {
			_, _ = conn.Write(amqpMethod(10, 51, nil)) // close-ok
		}
	})
	// After the server, so that it runs first: the server's cleanup waits for
	// its handlers.
	t.Cleanup(func() { close(release) })
	return target
}

func TestAMQPHandlerReadsTheBrokersVerdict(t *testing.T) {
	cases := []struct {
		behaviour string
		want      bool
		wantErr   bool
	}{
		{"accepts", true, false},
		{"refuses the logon", false, false},
		// The broker turns to the virtual host only once the password has
		// passed, so being refused there still proves the password.
		{"accepts the logon but not the virtual host", true, false},
		// Any other reason to close the connection says nothing about the
		// password, either way.
		{"is shutting down", false, true},
		// The code alone does not say that the password passed: it has to be
		// the virtual host that was refused.
		{"refuses the logon the way Qpid does", false, false},
		{"answers the logon with a 530 of another kind", false, true},
		// The client library's own refusal to start, not a broker's verdict.
		{"offers no way to log on that the client has", false, true},
		// A broker that says nothing has not judged the password.
		{"goes quiet after the logon", false, true},
		// The logon is settled at open-ok; a broker that then ignores the
		// client's goodbye must not hold up the result.
		{"never answers close", true, false},
	}

	for _, tc := range cases {
		t.Run(tc.behaviour, func(t *testing.T) {
			target := fakeAMQP(t, tc.behaviour)

			type outcome struct {
				ok  bool
				err error
			}
			done := make(chan outcome, 1)
			go func() {
				ok, err := AMQPHandler(context.Background(), testDialer(t), 500*time.Millisecond, target, &Credential{Username: "guest", Password: "guest"})
				done <- outcome{ok, err}
			}()

			select {
			case got := <-done:
				if got.ok != tc.want || (got.err != nil) != tc.wantErr {
					t.Errorf("handler returned (%v, %v), want (%v, error: %v)", got.ok, got.err, tc.want, tc.wantErr)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("handler is still waiting, long after its 500ms timeout")
			}
		})
	}
}

// TestAMQPHandlerGivesUpOnASilentServer: the timeout has to bound the protocol
// handshake too, or one host that accepts connections and says nothing stalls
// a worker for good.
func TestAMQPHandlerGivesUpOnASilentServer(t *testing.T) {
	release := make(chan struct{})
	target := startServer(t, func(conn net.Conn) { <-release })
	// Registered after the server so that it runs first: the server's own
	// cleanup waits for this handler to return.
	t.Cleanup(func() { close(release) })

	done := make(chan error, 1)
	go func() {
		_, err := AMQPHandler(context.Background(), testDialer(t), 300*time.Millisecond, target, &Credential{Username: "guest", Password: "guest"})
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Error("handler reported no error for a server that never answered")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler is still waiting on a silent server, long after its 300ms timeout")
	}
}

// --- ClickHouse ---

// TestClickHouseHandlerUsesTLSWhenTheTargetIsEncrypted looks at the first bytes
// the handler sends: a TLS handshake record when the target is marked
// encrypted, the native protocol's hello when it is not. The client library
// leaves TLS to whoever supplies the dial function.
func TestClickHouseHandlerUsesTLSWhenTheTargetIsEncrypted(t *testing.T) {
	for _, useTLS := range []bool{true, false} {
		t.Run(fmt.Sprintf("tls=%v", useTLS), func(t *testing.T) {
			first := make(chan []byte, 8)
			target := startServer(t, func(conn net.Conn) {
				opening := make([]byte, 3)
				n, _ := io.ReadFull(conn, opening)
				first <- opening[:n]
			})
			target.Encryption = useTLS

			_, _ = ClickHouseHandler(context.Background(), testDialer(t), 500*time.Millisecond, target, &Credential{Username: "default", Password: "x"})

			select {
			case got := <-first:
				isTLS := len(got) == 3 && got[0] == 0x16 && got[1] == 0x03
				if isTLS != useTLS {
					t.Errorf("connection opened with % x (%q); TLS handshake: %v, want %v", got, got, isTLS, useTLS)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the handler never connected")
			}
		})
	}
}

// --- etcd ---

// TestEtcdHandlersUseTLSWhenTheTargetIsEncrypted looks at the first bytes each
// handler sends: a TLS handshake record when the target is marked encrypted,
// the plaintext HTTP/2 preface when it is not.
func TestEtcdHandlersUseTLSWhenTheTargetIsEncrypted(t *testing.T) {
	handlers := map[string]ModuleHandler{"credentials": EtcdHandler, "no-auth check": EtcdNoAuthHandler}

	for name, handler := range handlers {
		for _, useTLS := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/tls=%v", name, useTLS), func(t *testing.T) {
				first := make(chan []byte, 8)
				target := startServer(t, func(conn net.Conn) {
					opening := make([]byte, 3)
					n, _ := io.ReadFull(conn, opening)
					first <- opening[:n]
				})
				target.Encryption = useTLS

				_, _ = handler(context.Background(), testDialer(t), 500*time.Millisecond, target, &Credential{Username: "root", Password: "x"})

				select {
				case got := <-first:
					isTLS := len(got) == 3 && got[0] == 0x16 && got[1] == 0x03
					if isTLS != useTLS {
						t.Errorf("connection opened with % x (%q); TLS handshake: %v, want %v", got, got, isTLS, useTLS)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("the server saw no connection")
				}
			})
		}
	}
}

// TestEtcdHandlerReportsAnUnreachableServerAsAnError: only an answer from etcd
// can say a password is wrong. Calling a dead endpoint a wrong password would
// also keep the scanner from retrying it without TLS.
func TestEtcdHandlerReportsAnUnreachableServerAsAnError(t *testing.T) {
	// A listener that is closed again: nothing answers on its port.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().(*net.TCPAddr)
	_ = listener.Close()
	target := &Target{IP: addr.IP, Port: addr.Port, OriginalTarget: addr.String()}

	ok, err := EtcdHandler(context.Background(), testDialer(t), 500*time.Millisecond, target, &Credential{Username: "root", Password: "x"})
	if ok || err == nil {
		t.Errorf("handler returned (%v, %v) for a port nothing listens on, want an error", ok, err)
	}
}

// fakeEtcdAuth is etcd's Auth service reduced to Authenticate. answer, when
// set, is returned for every request; otherwise root/Autumn2026! is the one
// valid logon.
type fakeEtcdAuth struct {
	pb.UnimplementedAuthServer
	answer error
}

func (s *fakeEtcdAuth) Authenticate(_ context.Context, r *pb.AuthenticateRequest) (*pb.AuthenticateResponse, error) {
	if s.answer != nil {
		return nil, s.answer
	}
	if r.Name == "root" && r.Password == "Autumn2026!" {
		return &pb.AuthenticateResponse{Header: &pb.ResponseHeader{}, Token: "token"}, nil
	}
	return nil, rpctypes.ErrGRPCAuthFailed
}

func startFakeEtcd(t *testing.T, auth *fakeEtcdAuth) *Target {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	pb.RegisterAuthServer(server, auth)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	addr := listener.Addr().(*net.TCPAddr)
	return &Target{IP: addr.IP, Port: addr.Port, OriginalTarget: addr.String()}
}

// TestEtcdHandlerSeparatesARefusalFromATroubledServer: only "authentication
// failed" is a verdict on the password. A member that is overloaded or has
// lost its leader also answers with an error, and counting that as a wrong
// password would quietly use up the wordlist.
func TestEtcdHandlerSeparatesARefusalFromATroubledServer(t *testing.T) {
	cases := []struct {
		name     string
		answer   error
		password string
		want     bool
		wantErr  bool
	}{
		{"valid password", nil, "Autumn2026!", true, false},
		{"wrong password", nil, "Winter2026!", false, false},
		// No logins exist, so none is valid; the no-auth check reports the
		// open server, and it only runs for a target that counts as reachable.
		{"authentication not enabled", rpctypes.ErrGRPCAuthNotEnabled, "x", false, false},
		{"request timed out inside the cluster", rpctypes.ErrGRPCTimeout, "x", false, true},
		{"server stopping", rpctypes.ErrGRPCStopped, "x", false, true},
		{"no leader", rpctypes.ErrGRPCNoLeader, "x", false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := startFakeEtcd(t, &fakeEtcdAuth{answer: tc.answer})

			ok, err := attempt(t, EtcdHandler, target, "root", tc.password)
			if ok != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("handler returned (%v, %v), want (%v, error: %v)", ok, err, tc.want, tc.wantErr)
			}
		})
	}
}
