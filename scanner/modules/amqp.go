package modules

import (
	"context"
	"errors"
	"net"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/vflame6/bruter/utils"
)

// AMQPHandler is an implementation of ModuleHandler for AMQP service
func AMQPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	config := amqp.Config{
		// Passed here rather than inside the URI, where a password containing
		// @, / or : would have to be escaped to survive parsing.
		SASL: []amqp.Authentication{&amqp.PlainAuth{Username: credential.Username, Password: credential.Password}},
		Dial: func(network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			// Bounds the TLS and AMQP handshakes, so a host that accepts the
			// connection and then says nothing cannot hold the attempt forever.
			// The library lifts the deadline once the connection is open.
			if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		},
	}

	scheme := "amqp"
	if target.Encryption {
		// For amqps the library runs the TLS handshake itself, over the
		// connection Dial returns.
		scheme = "amqps"
		config.TLSClientConfig = utils.GetTLSConfig()
	}

	conn, err := amqp.DialConfig(scheme+"://"+target.Addr()+"/", config)
	if err != nil {
		if errors.Is(err, amqp.ErrCredentials) {
			// failed authentication
			return false, nil
		}
		// failed connection
		return false, err
	}

	// successful authentication
	_ = conn.Close()
	return true, nil
}
