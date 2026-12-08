package modules

import (
	"context"
	"encoding/binary"
	"time"

	"github.com/vflame6/bruter/utils"
)

// RPCAP authentication types, as sent in an authentication request.
const (
	rpcapAuthNull     = 0 // no credentials
	rpcapAuthPassword = 1 // user name and password
)

// RPCAPHandler is an implementation of ModuleHandler for RPCAP (Remote Packet Capture).
// Implements the RPCAP authentication protocol (port 2002).
// Protocol: send auth request packet with username/password, check response opcode.
func RPCAPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return rpcapAuth(ctx, dialer, timeout, target, rpcapAuthPassword, credential.Username, credential.Password)
}

// RPCAPNoAuthHandler checks if RPCAP allows connections without authentication (null auth).
func RPCAPNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return rpcapAuth(ctx, dialer, timeout, target, rpcapAuthNull, "", "")
}

// rpcapAuth connects to the target, sends one authentication request of the
// given type and reports whether the server's reply accepts it.
func rpcapAuth(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, authType uint16, username, password string) (bool, error) {
	conn, err := dialer.DialAutoContext(ctx, "tcp", target.Addr(), target.Encryption)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	payloadLen := 8 + len(username) + len(password)
	packet := make([]byte, 0, 8+payloadLen)

	// Header:
	// Byte 0:    version (0x00)
	// Byte 1:    opcode (0x08 = auth request)
	// Bytes 2-3: unused
	// Bytes 4-7: payload length (big-endian uint32)
	packet = append(packet, 0x00, 0x08, 0x00, 0x00)
	packet = binary.BigEndian.AppendUint32(packet, uint32(payloadLen))

	// Auth payload:
	// Bytes 0-1: auth type (big-endian uint16)
	// Bytes 2-3: unused
	// Bytes 4-5: username length, of which only the low byte is filled in
	// Bytes 6-7: password length, of which only the low byte is filled in
	// then the username and the password
	packet = binary.BigEndian.AppendUint16(packet, authType)
	packet = append(packet, 0x00, 0x00)
	packet = append(packet, 0x00, byte(len(username)))
	packet = append(packet, 0x00, byte(len(password)))
	packet = append(packet, username...)
	packet = append(packet, password...)

	if _, err = conn.Write(packet); err != nil {
		return false, err
	}

	// One read of at most 8 bytes, the size of a header. Its second byte is
	// the reply's opcode.
	resp := make([]byte, 8)
	n, err := conn.Read(resp)
	if err != nil || n < 2 {
		return false, err
	}

	// Response opcode 0x88 = auth success (0x80 | 0x08).
	// Any other opcode is taken for auth failure.
	if resp[1] == 0x88 {
		return true, nil
	}
	return false, nil
}
