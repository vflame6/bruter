package modules

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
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
	case errors.Is(err, rpctypes.ErrAuthFailed), errors.Is(err, rpctypes.ErrUserEmpty):
		// The server judged the credential and turned it down.
		return false, nil
	case errors.Is(err, rpctypes.ErrAuthNotEnabled):
		// The server answered, but it has no logins: no credential is valid
		// here because none is needed, and none was refused either. That is
		// the no-auth check's finding to report.
		err := fmt.Errorf("etcd: the server has authentication switched off and asks for no credential (%w)", ErrNothingToTest)
		warnOnce("etcd-open/"+target.Addr(), "%v: there is none to find on %s", err, target.Addr())
		return false, err
	default:
		// Everything else says nothing about the password: a dead port, a
		// failed TLS handshake, a timeout, or a member that is overloaded,
		// stopping or without a leader.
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
