package modules

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// AMQPHandler is an implementation of ModuleHandler for AMQP service
func AMQPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	var (
		socket   net.Conn
		timedOut atomic.Bool
	)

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
			socket = &deadlineWatch{Conn: conn, hit: &timedOut}
			return socket, nil
		},
	}

	scheme := "amqp"
	if target.Encryption {
		// For amqps the library runs the TLS handshake itself, over the
		// connection Dial returns.
		scheme = "amqps"
		config.TLSClientConfig = utils.GetTLSConfig()
	}

	if _, err := amqp.DialConfig(scheme+"://"+target.Addr()+"/", config); err != nil {
		var refusal *amqp.Error
		switch {
		case timedOut.Load():
			// The library reports anything that goes wrong right after the
			// logon as bad credentials, a timeout included. A broker that did
			// not answer has not judged the password.
			return false, fmt.Errorf("amqp: no answer from the broker within %s: %w", timeout, err)
		case errors.Is(err, amqp.ErrSASL):
			// The broker offers no way of logging on that this client has:
			// nothing was put to it.
			return false, err
		case errors.As(err, &refusal) && refusal.Code == amqp.AccessRefused:
			// failed authentication: the broker said so, or hung up on the
			// logon, which is how brokers refused before they said so
			return false, nil
		case errors.As(err, &refusal) && refusal.Server && refusal.Code == amqp.NotAllowed:
			reason := strings.ToLower(refusal.Reason)
			switch {
			case strings.Contains(reason, "vhost"):
				// RabbitMQ turns to the virtual host only after the logon has
				// passed. Being refused there means the account has no
				// permission on "/", or has reached a connection limit: the
				// password is right.
				logger.Successf("%s: %s password is correct, but the broker would not open the default virtual host (%s)", target.Addr(), credential.Username, refusal.Reason)
				return true, nil
			case strings.Contains(reason, "authentication failed"):
				// Apache Qpid refuses a logon with this same code.
				return false, nil
			}
			// The code alone does not say at which step the broker stopped.
			return false, err
		default:
			// failed connection
			return false, err
		}
	}

	// Successful authentication. The socket is dropped rather than closed the
	// AMQP way: the verdict is in, and the polite close waits for an answer
	// the broker is free never to send.
	_ = socket.Close()
	return true, nil
}

// deadlineWatch is a connection that remembers whether a read ran into its
// deadline.
type deadlineWatch struct {
	net.Conn
	hit *atomic.Bool
}

func (c *deadlineWatch) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		c.hit.Store(true)
	}
	return n, err
}
