package modules

import (
	"context"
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
		Addr:         addr,               // Redis server address
		Dialer:       dialer.DialContext, // Set the custom dialer function
		DB:           0,
		Username:     credential.Username,
		MaxRetries:   -1,
		ReadTimeout:  timeout,
		WriteTimeout: timeout,
	}

	if credential.Password != "" {
		options.Password = credential.Password
	}

	if target.Encryption {
		options.TLSConfig = utils.GetTLSConfig()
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
