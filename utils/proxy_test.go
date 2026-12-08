package utils

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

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

// --proxy-auth is username:password. Building the dialer connects to nothing:
// the proxy is dialed when there is a target to reach through it.
func TestNewProxyAwareDialerReadsTheProxyAuth(t *testing.T) {
	if _, err := NewProxyAwareDialer("127.0.0.1:1080", "invalidformat", 5*time.Second, "TestUA", nil); err == nil {
		t.Error("expected an error for a proxy auth that is not username:password")
	}
	if _, err := NewProxyAwareDialer("127.0.0.1:1080", "user:pass", 5*time.Second, "TestUA", nil); err != nil {
		t.Errorf("unexpected error for user:pass: %v", err)
	}
}

// TestDialReservedContextRefusesAProxy: behind a proxy the server sees the
// proxy's source port, so the attempt could only ever fail for a reason that
// has nothing to do with the account. It is turned down before anything is
// dialed, the target least of all: that would go around the proxy.
func TestDialReservedContextRefusesAProxy(t *testing.T) {
	d, err := NewProxyAwareDialer("127.0.0.1:1", "", 2*time.Second, "TestUA", nil)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := d.DialReservedContext(context.Background(), "tcp", "127.0.0.1:514")
	if err == nil {
		_ = conn.Close()
		t.Fatal("DialReservedContext connected although a proxy is configured")
	}
	if !strings.Contains(err.Error(), "proxy") {
		t.Errorf("error = %q, want it to name the proxy as the reason", err)
	}
}
