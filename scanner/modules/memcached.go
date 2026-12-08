package modules

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/vflame6/bruter/utils"
)

// Status of a response in the binary protocol.
const (
	memcachedOK             = 0x0000
	memcachedAuthErrorOld   = 0x0008 // as early servers numbered it
	memcachedAuthError      = 0x0020
	memcachedUnknownCommand = 0x0081
)

// MemcachedHandler is an implementation of ModuleHandler for Memcached SASL authentication.
// Implements the Memcached binary protocol SASL auth (PLAIN mechanism) directly.
// No external libmemcached dependency required.
func MemcachedHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	addr := target.Addr()

	conn, err := dialer.DialAutoContext(ctx, "tcp", addr, target.Encryption)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Build SASL PLAIN auth value: \x00username\x00password
	authValue := make([]byte, 0, 1+len(credential.Username)+1+len(credential.Password))
	authValue = append(authValue, 0)
	authValue = append(authValue, []byte(credential.Username)...)
	authValue = append(authValue, 0)
	authValue = append(authValue, []byte(credential.Password)...)

	mechanism := "PLAIN"

	// Memcached binary protocol header (24 bytes) + extras.
	// Opcode 0x21 = SASL Auth
	header := make([]byte, 24)
	header[0] = 0x80                                                // Magic: request
	header[1] = 0x21                                                // Opcode: SASL Auth
	binary.BigEndian.PutUint16(header[2:4], uint16(len(mechanism))) // Key length
	header[4] = 0                                                   // Extras length
	header[5] = 0                                                   // Data type
	binary.BigEndian.PutUint16(header[6:8], 0)                      // vbucket / status
	totalBody := len(mechanism) + len(authValue)
	binary.BigEndian.PutUint32(header[8:12], uint32(totalBody)) // Total body length
	binary.BigEndian.PutUint32(header[12:16], 0)                // Opaque
	// CAS = 0 (bytes 16-23 already zeroed)

	// Send header + mechanism + auth value.
	packet := make([]byte, 0, 24+totalBody)
	packet = append(packet, header...)
	packet = append(packet, []byte(mechanism)...)
	packet = append(packet, authValue...)

	if _, err = conn.Write(packet); err != nil {
		return false, err
	}

	// Read response header (24 bytes).
	respHeader := make([]byte, 24)
	if _, err = io.ReadFull(conn, respHeader); err != nil {
		return false, err
	}

	if respHeader[0] != 0x81 { // Magic: response
		return false, fmt.Errorf("memcached: not a reply in the binary protocol (first byte %#02x)", respHeader[0])
	}

	// Only two answers are about the credential. A server that does not
	// know the command was started without SASL and asks nobody for one;
	// one that is out of memory or busy has not looked at it.
	switch status := binary.BigEndian.Uint16(respHeader[6:8]); status {
	case memcachedOK:
		return true, nil
	case memcachedAuthError, memcachedAuthErrorOld:
		return false, nil
	case memcachedUnknownCommand:
		err := fmt.Errorf("memcached: the server has SASL switched off and asks for no credential (%w)", ErrNothingToTest)
		warnOnce("memcached-open/"+addr, "%v: there is none to find on %s", err, addr)
		return false, err
	default:
		return false, fmt.Errorf("memcached: unexpected status %#04x in the answer to the logon", status)
	}
}

// MemcachedNoAuthHandler checks if Memcached is accessible without SASL
// authentication, with a command that a server with SASL on wants a logon
// for.
//
// It asks in the binary protocol first. That is all a server with SASL on
// speaks: it answers a binary command at once, with a refusal, and leaves a
// line of the text protocol unanswered for as long as the client waits. A
// server that does not answer in the binary protocol may be set up for the
// text protocol alone, and is asked in that.
func MemcachedNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// No-op: 24 bytes of header, and nothing after it.
	noop := make([]byte, 24)
	noop[0], noop[1] = 0x80, 0x0a

	reply, binaryErr := memcachedAsk(ctx, dialer, timeout, target, noop, 24)
	if binaryErr == nil && len(reply) == 24 && reply[0] == 0x81 {
		switch status := binary.BigEndian.Uint16(reply[6:8]); status {
		case memcachedOK:
			return true, nil
		case memcachedAuthError, memcachedAuthErrorOld:
			return false, nil
		default:
			return false, fmt.Errorf("memcached: unexpected status %#04x in the answer to a command without a logon", status)
		}
	}

	reply, err := memcachedAsk(ctx, dialer, timeout, target, []byte("version\r\n"), len("VERSION"))
	if err != nil {
		return false, err
	}
	return string(reply) == "VERSION", nil
}

// memcachedAsk sends one request on a connection of its own and returns the
// first want bytes of the answer.
func memcachedAsk(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, request []byte, want int) ([]byte, error) {
	conn, err := dialer.DialAutoContext(ctx, "tcp", target.Addr(), target.Encryption)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err = conn.Write(request); err != nil {
		return nil, err
	}
	reply := make([]byte, want)
	if _, err = io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	return reply, nil
}
