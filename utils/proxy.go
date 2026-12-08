package utils

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/vflame6/bruter/logger"
	"golang.org/x/net/proxy"
)

// CustomTransport wraps http.Transport and adds a default User-Agent header.
type CustomTransport struct {
	Transport http.RoundTripper
	UserAgent string
}

// RoundTrip implements the http.RoundTripper interface.
// It is needed to make the HTTP requests look like browsers.
func (t *CustomTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Set the User-Agent header on the request.
	req.Header.Set("User-Agent", t.UserAgent)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	// Use the underlying transport to perform the actual request.
	return t.Transport.RoundTrip(req)
}

type ProxyAwareDialer struct {
	dialer     proxy.Dialer
	timeout    time.Duration
	proxied    bool   // connections go through a SOCKS proxy
	localAddr  net.IP // the interface address to connect from; nil for the system's choice
	HTTPClient *http.Client
	UserAgent  string
}

// NewProxyAwareDialer creates a dialer with optional SOCKS5 proxy and optional local address binding.
// localAddr binds outgoing connections to a specific interface IP (nil = OS default).
func NewProxyAwareDialer(proxyHost, proxyAuth string, timeout time.Duration, userAgent string, localAddr net.IP) (*ProxyAwareDialer, error) {
	var dialer proxy.Dialer

	// Build the base net.Dialer, optionally binding to a local interface address
	baseDialer := &net.Dialer{Timeout: timeout}
	if localAddr != nil {
		baseDialer.LocalAddr = &net.TCPAddr{IP: localAddr}
	}

	if proxyHost != "" {
		logger.Debugf("trying to set up proxy: %s", proxyHost)

		var auth *proxy.Auth

		if proxyAuth != "" {
			testProxyUsernamePassword := strings.SplitN(proxyAuth, ":", 2)
			if len(testProxyUsernamePassword) != 2 {
				return nil, errors.New("invalid proxy auth string, try USERNAME:PASSWORD")
			}
			auth = &proxy.Auth{
				User:     testProxyUsernamePassword[0],
				Password: testProxyUsernamePassword[1],
			}
		}

		d, err := proxy.SOCKS5("tcp", proxyHost, auth, baseDialer)
		if err != nil {
			return nil, err
		}
		dialer = d
	} else {
		dialer = baseDialer
	}

	d := &ProxyAwareDialer{
		dialer:    dialer,
		timeout:   timeout,
		proxied:   proxyHost != "",
		localAddr: localAddr,
		UserAgent: userAgent,
	}

	tr := &CustomTransport{
		Transport: &http.Transport{
			DialContext:     d.DialContext,
			TLSClientConfig: GetTLSConfig(),
		},
		UserAgent: userAgent,
	}

	httpClient := &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}

	d.HTTPClient = httpClient

	return d, nil
}

func (p *ProxyAwareDialer) Dial(network, addr string) (net.Conn, error) {
	return p.dialer.Dial(network, addr)
}

func (p *ProxyAwareDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	// A direct connection has the dialer's timeout built in. Through a proxy
	// that covers reaching the proxy only, and its answer about the target
	// would be waited for as long as the context allows, which may be for
	// good. The timeout is for the whole of it.
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	if cd, ok := p.dialer.(proxy.ContextDialer); ok {
		return cd.DialContext(ctx, network, addr)
	}
	return p.dialer.Dial(network, addr)
}

// ErrReservedPortRefused is returned by DialReservedContext when the system
// does not let this process bind a source port below 1024.
var ErrReservedPortRefused = errors.New("binding a source port below 1024 was refused: run bruter as root")

// The source ports the BSD r-services accept, as rresvport(3) hands them out.
const (
	firstReservedPort = 512
	reservedPorts     = 512
)

// nextReservedPort rotates the port DialReservedContext tries first, so that
// the port released last is the last to be used again.
var nextReservedPort atomic.Uint32

// DialReservedContext connects from a source port between 512 and 1023. The
// BSD r-services turn away clients on any other port: on the systems they
// were written for only root could bind one, which was their reason to
// believe what a client says about its user. Binding one still takes root on
// most systems.
func (p *ProxyAwareDialer) DialReservedContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if p.proxied {
		return nil, errors.New("the service judges a client by its source port, which a proxy replaces with its own: it cannot be tested through --proxy")
	}

	first := nextReservedPort.Add(1)
	for i := range uint32(reservedPorts) {
		port := firstReservedPort + int((first+i)%reservedPorts)

		dialer := net.Dialer{Timeout: p.timeout, LocalAddr: &net.TCPAddr{IP: p.localAddr, Port: port}}
		conn, err := dialer.DialContext(ctx, network, addr)
		switch {
		case err == nil:
			// There are only 512 of these ports, and a connection closed the
			// ordinary way keeps its port busy for a minute or so afterwards.
			// Closing with a reset gives it back at once.
			if tcp, ok := conn.(*net.TCPConn); ok {
				_ = tcp.SetLinger(0)
			}
			return conn, nil
		case sourcePortTaken(err):
			continue
		case bindRefused(err):
			return nil, fmt.Errorf("%w (%w)", ErrReservedPortRefused, err)
		default:
			return nil, err
		}
	}
	return nil, errors.New("every source port from 512 to 1023 is in use")
}

// sourcePortTaken reports whether a dial failed because its source port is in
// use: either bound by another socket, or still tied to an earlier connection
// to the same destination.
func sourcePortTaken(err error) bool {
	// Windows sockets number the first of these differently.
	const wsaAddressInUse = syscall.Errno(10048)
	return errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, wsaAddressInUse) || errors.Is(err, syscall.EADDRNOTAVAIL)
}

// bindRefused reports whether a dial failed because binding its source port
// needs privileges this process does not have.
func bindRefused(err error) bool {
	var call *os.SyscallError
	return errors.As(err, &call) && call.Syscall == "bind" && errors.Is(call.Err, os.ErrPermission)
}

// DialTimeout dials with a specific timeout (implements pq.Dialer interface)
func (p *ProxyAwareDialer) DialTimeout(network, addr string, timeout time.Duration) (net.Conn, error) {
	// Use the provided timeout or fall back to default
	if timeout == 0 {
		timeout = p.timeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return p.DialContext(ctx, network, addr)
}

// DialTLSContext establishes a TLS connection with context support
func (p *ProxyAwareDialer) DialTLSContext(ctx context.Context, network, addr string, config *tls.Config) (net.Conn, error) {
	conn, err := p.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}

	if config == nil {
		config = GetTLSConfig()
	}

	if config.ServerName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		config = config.Clone()
		config.ServerName = host
	}

	tlsConn := tls.Client(conn, config)

	// The handshake gets the dialer's timeout, or what is left of the
	// context's deadline if that is sooner. A run's own deadline can be an
	// hour away, which is no limit for one handshake.
	deadline := time.Now().Add(p.timeout)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}

	if err := tlsConn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, err
	}

	if err := tlsConn.Handshake(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	return tlsConn, nil
}

// DialAutoContext dials using TLS or plaintext based on the encryption flag, with context support.
func (p *ProxyAwareDialer) DialAutoContext(ctx context.Context, network, addr string, encryption bool) (net.Conn, error) {
	if encryption {
		return p.DialTLSContext(ctx, network, addr, GetTLSConfig())
	}
	return p.DialContext(ctx, network, addr)
}

// Direct reports whether connections are made straight from this host, from
// the source address the system picks: no proxy and no interface is set. A
// module whose library opens its own connections must not run otherwise, or
// its logons would leave from an address the operator did not choose.
func (p *ProxyAwareDialer) Direct() bool {
	return !p.proxied && p.localAddr == nil
}
