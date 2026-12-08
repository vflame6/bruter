package modules

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
	etcd "go.etcd.io/etcd/client/v3"
	"go.uber.org/zap"
	"google.golang.org/grpc"
)

// etcd's client logs through zap; none of it belongs in scan output.
var etcdLogger = zap.NewNop()

// etcdClient builds a client for the target. The client chooses its transport
// security from the TLS setting alone: plaintext when it is nil.
func etcdClient(dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target) (*etcd.Client, error) {
	cfg := etcd.Config{
		Logger:      etcdLogger,
		Endpoints:   []string{target.Addr()},
		DialTimeout: timeout,
		DialOptions: []grpc.DialOption{
			grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", addr)
			}),
		},
	}
	if target.Encryption {
		cfg.TLS = utils.GetTLSConfig()
	}
	return etcd.New(cfg)
}

// EtcdHandler is an implementation of ModuleHandler for etcd service
func EtcdHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	client, err := etcdClient(dialer, timeout, target)
	if err != nil {
		// connection error
		return false, err
	}
	defer func() { _ = client.Close() }()

	authCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	_, err = client.Authenticate(authCtx, credential.Username, credential.Password)
	switch {
	case err == nil:
		// successful connection and authentication
		return true, nil
	case strings.Contains(err.Error(), "etcdserver:"):
		// The server answered and turned the credential down (or has
		// authentication switched off, which leaves nothing to log in to).
		return false, nil
	default:
		// Nothing answered as etcd: a dead port, a failed TLS handshake, a
		// timeout. That says nothing about the password.
		return false, err
	}
}

// EtcdNoAuthHandler checks if etcd is accessible without authentication.
func EtcdNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	client, err := etcdClient(dialer, timeout, target)
	if err != nil {
		return false, err
	}
	defer func() { _ = client.Close() }()

	getCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	_, err = client.Get(getCtx, "health")
	if err != nil {
		errStr := err.Error()
		if strings.Contains(errStr, "permission denied") ||
			strings.Contains(errStr, "auth") ||
			strings.Contains(errStr, "user name is empty") {
			return false, nil
		}
		return false, err
	}

	return true, nil
}
