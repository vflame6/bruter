package modules

import (
	"context"
	"net"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/vflame6/bruter/utils"
)

type noopLogger struct{}

func (l *noopLogger) Printf(_ context.Context, _ string, _ ...interface{}) {}

func init() {
	redis.SetLogger(&noopLogger{})
}

// RedisHandler is an implementation of ModuleHandler for Redis service
func RedisHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	addr := target.Addr()

	// Create the Redis client options
	options := &redis.Options{
		Addr: addr, // Redis server address
		// TLS is done here: go-redis applies its TLSConfig option only in its
		// own dialer and ignores it once a custom one is set.
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialAutoContext(ctx, network, addr, target.Encryption)
		},
		DB:           0,
		Username:     credential.Username,
		Password:     credential.Password,
		MaxRetries:   -1,
		ReadTimeout:  timeout,
		WriteTimeout: timeout,
	}

	client := redis.NewClient(options)
	// The client keeps its connection in a pool until it is closed.
	defer func() { _ = client.Close() }()

	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	err := client.Ping(pingCtx).Err()

	if err != nil {
		if redis.IsAuthError(err) {
			// authentication error
			return false, nil
		}
		// not connected
		return false, err
	}

	// connected and authenticated
	return true, nil
}
