package utils

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// --- CustomTransport ---

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestCustomTransport_SetsHeaders(t *testing.T) {
	var capturedReq *http.Request
	inner := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		capturedReq = req
		return &http.Response{StatusCode: 200}, nil
	})

	ct := &CustomTransport{
		Transport: inner,
		UserAgent: "TestAgent/1.0",
	}

	req, _ := http.NewRequest("GET", "http://example.com", nil)
	_, err := ct.RoundTrip(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if capturedReq.Header.Get("User-Agent") != "TestAgent/1.0" {
		t.Errorf("User-Agent = %q, want %q", capturedReq.Header.Get("User-Agent"), "TestAgent/1.0")
	}
	if capturedReq.Header.Get("Accept-Language") != "en-US,en;q=0.9" {
		t.Errorf("Accept-Language = %q, want %q", capturedReq.Header.Get("Accept-Language"), "en-US,en;q=0.9")
	}
}

func TestCustomTransport_PropagatesError(t *testing.T) {
	testErr := errors.New("transport error")
	inner := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, testErr
	})

	ct := &CustomTransport{
		Transport: inner,
		UserAgent: "TestAgent",
	}

	req, _ := http.NewRequest("GET", "http://example.com", nil)
	_, err := ct.RoundTrip(req)
	if !errors.Is(err, testErr) {
		t.Errorf("expected %v, got %v", testErr, err)
	}
}

// --- NewProxyAwareDialer ---

func TestNewProxyAwareDialer_NoProxy(t *testing.T) {
	d, err := NewProxyAwareDialer("", "", 5*time.Second, "TestUA", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d == nil {
		t.Fatal("expected non-nil dialer")
	}
	if d.HTTPClient == nil {
		t.Error("expected non-nil HTTPClient")
	}
}

func TestNewProxyAwareDialer_InvalidProxyAuth(t *testing.T) {
	_, err := NewProxyAwareDialer("127.0.0.1:1080", "invalidformat", 5*time.Second, "TestUA", nil)
	if err == nil {
		t.Fatal("expected error for invalid proxy auth format")
	}
}

func TestNewProxyAwareDialer_ValidProxyAuth(t *testing.T) {
	// This won't actually connect, but should parse OK
	d, err := NewProxyAwareDialer("127.0.0.1:1080", "user:pass", 5*time.Second, "TestUA", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d == nil {
		t.Fatal("expected non-nil dialer")
	}
}

func TestNewProxyAwareDialer_WithLocalAddr(t *testing.T) {
	d, err := NewProxyAwareDialer("", "", 3*time.Second, "TestUA", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.HTTPClient == nil {
		t.Error("expected non-nil HTTPClient")
	}
}

// --- DialReservedContext ---

// reservedPortListener accepts loopback connections and reports the source
// port of each.
func reservedPortListener(t *testing.T) (addr string, sourcePorts <-chan int) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	ports := make(chan int, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			ports <- conn.RemoteAddr().(*net.TCPAddr).Port
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()
	return listener.Addr().String(), ports
}

// TestDialReservedContextConnectsFromBelow1024: the BSD r-services only listen
// to clients on a reserved source port. Where the system lets this process
// bind one, two connections open at once must each get their own; where it
// does not, the refusal has to be recognisable and say what to do about it.
func TestDialReservedContextConnectsFromBelow1024(t *testing.T) {
	addr, sourcePorts := reservedPortListener(t)

	d, err := NewProxyAwareDialer("", "", 2*time.Second, "TestUA", nil)
	if err != nil {
		t.Fatal(err)
	}

	seen := map[int]bool{}
	for range 2 {
		conn, err := d.DialReservedContext(context.Background(), "tcp", addr)
		if errors.Is(err, ErrReservedPortRefused) {
			if !strings.Contains(err.Error(), "root") {
				t.Errorf("refusal = %q, want it to say that root is needed", err)
			}
			t.Skip("this system keeps ports below 1024 for root; the explained refusal is all that can be checked here")
		}
		if err != nil {
			t.Fatalf("DialReservedContext: %v", err)
		}
		defer func() { _ = conn.Close() }()

		port := <-sourcePorts
		if port < 512 || port > 1023 {
			t.Errorf("connected from source port %d, want one from 512 to 1023", port)
		}
		if seen[port] {
			t.Errorf("source port %d was handed out twice", port)
		}
		seen[port] = true
	}
}

// TestDialReservedContextRefusesAProxy: behind a proxy the server sees the
// proxy's source port, so the attempt could only ever fail for a reason that
// has nothing to do with the account.
func TestDialReservedContextRefusesAProxy(t *testing.T) {
	addr, sourcePorts := reservedPortListener(t)

	// Nothing listens on the proxy address, and nothing should try it.
	d, err := NewProxyAwareDialer("127.0.0.1:1", "", 2*time.Second, "TestUA", nil)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := d.DialReservedContext(context.Background(), "tcp", addr)
	if err == nil {
		_ = conn.Close()
		t.Fatal("DialReservedContext connected although a proxy is configured")
	}
	if !strings.Contains(err.Error(), "proxy") {
		t.Errorf("error = %q, want it to name the proxy as the reason", err)
	}
	select {
	case port := <-sourcePorts:
		t.Errorf("the target was contacted directly, from port %d, bypassing the proxy", port)
	default:
	}
}

// TestDialReservedContextOutlastsALongWordlist: there are only 512 reserved
// ports, and a connection closed the ordinary way keeps its port busy for a
// minute or so afterwards. A list of more names than that has to get through
// all the same, and without waiting for ports to come free.
func TestDialReservedContextOutlastsALongWordlist(t *testing.T) {
	addr, sourcePorts := reservedPortListener(t)

	d, err := NewProxyAwareDialer("", "", 2*time.Second, "TestUA", nil)
	if err != nil {
		t.Fatal(err)
	}

	const attempts = 700
	start := time.Now()
	for i := range attempts {
		conn, err := d.DialReservedContext(context.Background(), "tcp", addr)
		if errors.Is(err, ErrReservedPortRefused) {
			t.Skip("this system keeps ports below 1024 for root")
		}
		if err != nil {
			t.Fatalf("connection %d of %d: %v", i+1, attempts, err)
		}
		if port := <-sourcePorts; port < 512 || port > 1023 {
			t.Fatalf("connection %d came from source port %d", i+1, port)
		}
		// The client hangs up first, as a handler does once it has its answer.
		_ = conn.Close()

		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Fatalf("%d connections took %s; a port is being waited for", i+1, elapsed.Round(time.Millisecond))
		}
	}
}

// TestDialTLSContextKeepsTheDialersTimeoutUnderALongerDeadline: a run can
// carry a deadline of its own, minutes or an hour away. A host that accepts
// the connection and never answers the TLS handshake must still be given up
// on after the dialer's timeout, not at the end of the run.
func TestDialTLSContextKeepsTheDialersTimeoutUnderALongerDeadline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() }) // accepted, and then silence
		}
	}()

	d, err := NewProxyAwareDialer("", "", 100*time.Millisecond, "TestUA", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		conn, err := d.DialTLSContext(ctx, "tcp", listener.Addr().String(), nil)
		if err == nil {
			_ = conn.Close()
		}
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Error("the handshake with a silent server succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the handshake is still waiting, long after the dialer's timeout of 100ms")
	}
}

// TestDialContextGivesAProxyTheDialersTimeout: the connection to the proxy is
// bounded by the dialer's timeout, and so has to be the wait for the proxy's
// answer about the target. A proxy that accepts and then says nothing must
// not hold an attempt for good.
func TestDialContextGivesAProxyTheDialersTimeout(t *testing.T) {
	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = proxyListener.Close() })
	go func() {
		for {
			conn, err := proxyListener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() }) // accepted, and then silence
		}
	}()

	d, err := NewProxyAwareDialer(proxyListener.Addr().String(), "", 100*time.Millisecond, "TestUA", nil)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		conn, err := d.DialContext(context.Background(), "tcp", "192.0.2.1:80")
		if err == nil {
			_ = conn.Close()
		}
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Error("the dial through a silent proxy succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the dial is still waiting for the proxy, long after the dialer's timeout of 100ms")
	}
}
