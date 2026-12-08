package modules

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/vflame6/bruter/utils"
)

// CobaltStrikeHandler is an implementation of ModuleHandler for Cobalt Strike team server
// authentication (port 50050). Protocol sourced from thc-hydra hydra-cobaltstrike.c.
//
// Packet layout (261 bytes):
//
//	[0..3]   = 0x00 0x00 0xBE 0xEF  (magic header)
//	[4]      = len(password) as uint8, so at most 255
//	[5..260] = password bytes, zero-padded to 256 bytes
//
// Server responds with 4 bytes: [0x00, 0x00, 0xCA, 0xFE] = success, anything
// else = fail. A team server may also hang up on a wrong password without a
// word, so a closed connection is a refusal too. A server that says nothing
// until the time is up has given no verdict.
//
// credential.Username is unused — CS uses only a shared team password.
func CobaltStrikeHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// The packet has one byte for the password's length. A longer password
	// cannot be the team server's, and sending it with the length wrapped
	// round would test a different one.
	pass := []byte(credential.Password)
	if len(pass) > 255 {
		return false, nil
	}

	addr := target.Addr()

	conn, err := dialer.DialTLSContext(ctx, "tcp", addr, utils.GetTLSConfig())
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Build the 261-byte packet; what the password does not fill stays zero.
	var buf [261]byte
	buf[2] = 0xBE
	buf[3] = 0xEF
	buf[4] = byte(len(pass))
	copy(buf[5:], pass)

	if _, err = conn.Write(buf[:]); err != nil {
		return false, err
	}

	// Read 4-byte server response.
	var resp [4]byte
	if _, err = io.ReadFull(conn, resp[:]); err != nil {
		var network net.Error
		if errors.As(err, &network) && network.Timeout() {
			return false, fmt.Errorf("cobaltstrike: no answer to the password: %w", err)
		}
		return false, nil // closed/short read = wrong password
	}

	// [0x00, 0x00, 0xCA, 0xFE] = success
	if resp[0] == 0x00 && resp[1] == 0x00 && resp[2] == 0xCA && resp[3] == 0xFE {
		return true, nil
	}
	return false, nil
}
