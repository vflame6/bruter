package modules

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/vflame6/bruter/utils"
)

// RPCAP authentication types, as sent in an authentication request.
const (
	rpcapAuthNull     = 0 // no credentials
	rpcapAuthPassword = 1 // user name and password
)

// RPCAP message types of a reply, and the error codes that turn a logon down
// (rpcap-protocol.h of libpcap).
const (
	rpcapMsgError     = 0x01
	rpcapMsgAuthReply = 0x88 // the request's type with the reply bit set

	rpcapErrAuth            = 3  // generic authentication error, as older daemons say it
	rpcapErrHostNotAllowed  = 10 // the daemon does not serve this host
	rpcapErrAuthFailed      = 18 // the user could not be authenticated
	rpcapErrAuthTypeRefused = 20 // the daemon does not take this kind of logon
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

	// Each length has 16 bits. Nothing longer can be a credential, and sent
	// with its length wrapped round it would be another one.
	if len(username) > 0xFFFF || len(password) > 0xFFFF {
		return false, nil
	}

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
	// Bytes 4-5: username length (big-endian uint16)
	// Bytes 6-7: password length (big-endian uint16)
	// then the username and the password
	packet = binary.BigEndian.AppendUint16(packet, authType)
	packet = append(packet, 0x00, 0x00)
	packet = binary.BigEndian.AppendUint16(packet, uint16(len(username)))
	packet = binary.BigEndian.AppendUint16(packet, uint16(len(password)))
	packet = append(packet, username...)
	packet = append(packet, password...)

	if _, err = conn.Write(packet); err != nil {
		return false, err
	}

	// The reply's header: version, message type, a 16-bit value and the
	// length of what follows.
	var header [8]byte
	if _, err = io.ReadFull(conn, header[:]); err != nil {
		return false, err
	}

	switch header[1] {
	case rpcapMsgAuthReply:
		return true, nil
	case rpcapMsgError:
		// The value is the error's code, and its text follows.
		code := binary.BigEndian.Uint16(header[2:4])
		switch {
		case code == rpcapErrAuth, code == rpcapErrAuthFailed:
			return false, nil
		case code == rpcapErrAuthTypeRefused && authType == rpcapAuthNull:
			// The daemon wants a credential: it is not open.
			return false, nil
		}
		text := make([]byte, min(binary.BigEndian.Uint32(header[4:8]), 512))
		n, _ := io.ReadFull(conn, text)
		err = fmt.Errorf("rpcap: the server answered with error %d: %s", code, text[:n])
		if code == rpcapErrHostNotAllowed {
			// Said to every client from a host that is not on the daemon's
			// list, whatever it sends.
			err = fmt.Errorf("%w (%w)", err, ErrNothingToTest)
			warnOnce("rpcap-host/"+target.Addr(), "rpcap %s: the daemon does not serve this host, so no credential can be tested from here", target.Addr())
		}
		return false, err
	}
	// Anything else has not judged the logon.
	return false, fmt.Errorf("rpcap: not an RPCAP reply: % x", header)
}
