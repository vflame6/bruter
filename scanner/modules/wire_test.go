package modules

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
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

func TestRServicesSendTheirHandshakeAndTrustTheStatusByte(t *testing.T) {
	services := []struct {
		name    string
		handler ModuleHandler
		// The request the service expects for user alice, password secret.
		// rlogin and rsh carry no password: the client user name goes twice.
		request string
	}{
		{"rexec", RexecHandler, "\x00\x00alice\x00secret\x00id\x00"},
		{"rlogin", RloginHandler, "\x00alice\x00alice\x00vt100/9600\x00"},
		{"rsh", RshHandler, "0\x00alice\x00alice\x00id\x00"},
	}
	replies := []struct {
		name    string
		reply   []byte // nil closes the connection without answering
		want    bool
		wantErr bool
	}{
		{"accepted", []byte{0x00}, true, false},
		{"refused", []byte{0x01}, false, false},
		{"no answer", nil, false, true},
	}

	for _, service := range services {
		for _, reply := range replies {
			t.Run(service.name+"/"+reply.name, func(t *testing.T) {
				var got capture
				target := startServer(t, func(conn net.Conn) {
					request := make([]byte, len(service.request))
					if _, err := io.ReadFull(conn, request); err != nil {
						return
					}
					got.set(request)
					_, _ = conn.Write(reply.reply)
				})

				ok, err := attempt(t, service.handler, target, "alice", "secret")
				if ok != reply.want || (err != nil) != reply.wantErr {
					t.Errorf("handler returned (%v, %v), want (%v, error: %v)", ok, err, reply.want, reply.wantErr)
				}
				if !bytes.Equal(got.get(), []byte(service.request)) {
					t.Errorf("request on the wire = %q, want %q", got.get(), service.request)
				}
			})
		}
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
		{"no acceptable method", []byte{0x05, 0xFF}, 0, false, false, "\x05\x01\x02"},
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
		wantErr bool
	}{
		{"authenticated", response(0x81, 0x0000), true, false},
		{"auth error", response(0x81, 0x0020), false, false},
		{"auth error, older servers", response(0x81, 0x0008), false, false},
		{"not a memcached response", response(0x00, 0x0000), false, false},
		{"reply cut short", response(0x81, 0x0000)[:10], false, true},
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
			if ok != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("handler returned (%v, %v), want (%v, error: %v)", ok, err, tc.want, tc.wantErr)
			}
			if !bytes.Equal(got.get(), wantRequest) {
				t.Errorf("request on the wire = % x, want % x", got.get(), wantRequest)
			}
		})
	}
}
