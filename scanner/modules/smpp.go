package modules

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/vflame6/bruter/utils"
)

// SMPP 3.4 as far as a bind goes: the commands, and the statuses an SMSC
// answers one with (section 5.1.3).
const (
	smppCmdBindTransceiver     = 0x00000009
	smppCmdBindTransceiverResp = 0x80000009
	smppCmdUnbind              = 0x00000006

	smppStatusOK                = 0x00
	smppStatusBindFailed        = 0x0D // ESME_RBINDFAIL, what many SMSCs say to any bad logon
	smppStatusInvalidPassword   = 0x0E // ESME_RINVPASWD
	smppStatusInvalidSystemID   = 0x0F // ESME_RINVSYSID
	smppStatusInvalidSystemType = 0x53 // ESME_RINVSYSTYP
)

// SMPPHandler is an implementation of ModuleHandler for SMPP service
//
// It binds as a transceiver and reads the status of the SMSC's answer. The
// bind is spoken here and not through a client library: the protocol has an
// SMSC leave the body out of an answer that reports an error (SMPP 3.4,
// 4.1.6), and a library that insists on the body cannot tell such a refusal
// from a broken connection.
func SMPPHandler(ctx context.Context, d *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// TLS for SMPP wraps the whole session, so the target's flag settles how
	// to dial.
	conn, err := d.DialAutoContext(ctx, "tcp", target.Addr(), target.Encryption)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// bind_transceiver (4.1.5): system_id, password and an empty system_type
	// as C strings, interface_version 3.4, addr_ton, addr_npi and an empty
	// address_range.
	body := append([]byte(credential.Username), 0)
	body = append(append(body, credential.Password...), 0)
	body = append(body, 0, 0x34, 0, 0, 0)
	if _, err = conn.Write(smppFrame(smppCmdBindTransceiver, 1, body)); err != nil {
		return false, err
	}

	// The answer's header: command_length, command_id, command_status and
	// sequence_number. The status is the verdict; what follows the header,
	// if anything, is read past.
	var header [16]byte
	if _, err = io.ReadFull(conn, header[:]); err != nil {
		return false, err
	}
	length := binary.BigEndian.Uint32(header[0:4])
	command := binary.BigEndian.Uint32(header[4:8])
	status := binary.BigEndian.Uint32(header[8:12])
	if command != smppCmdBindTransceiverResp || length < 16 || length > 1024 {
		return false, fmt.Errorf("smpp: not an answer to a bind: command 0x%08x of %d bytes", command, length)
	}
	if _, err = io.CopyN(io.Discard, conn, int64(length-16)); err != nil {
		return false, err
	}

	switch status {
	case smppStatusOK:
		// Bound: the session is given up again at once.
		_, _ = conn.Write(smppFrame(smppCmdUnbind, 2, nil))
		_, _ = io.ReadFull(conn, header[:])
		return true, nil
	case smppStatusInvalidPassword, smppStatusInvalidSystemID, smppStatusBindFailed:
		return false, nil
	case smppStatusInvalidSystemType:
		// About the empty system_type every bind here carries, not about
		// the account: the SMSC says it to any credential.
		err = fmt.Errorf("smpp: the SMSC wants a system type with a bind, and turns every bind without one down (%w)", ErrNothingToTest)
		warnOnce("smpp-system-type/"+target.Addr(), "%v (%s)", err, target.Addr())
		return false, err
	}
	// The SMSC is busy, throttling, or bound already: no word on the logon.
	return false, fmt.Errorf("smpp: the SMSC answered the bind with status 0x%08x", status)
}

// smppFrame is one PDU: the header and the body.
func smppFrame(command, sequence uint32, body []byte) []byte {
	pdu := binary.BigEndian.AppendUint32(nil, uint32(16+len(body)))
	pdu = binary.BigEndian.AppendUint32(pdu, command)
	pdu = binary.BigEndian.AppendUint32(pdu, 0)
	pdu = binary.BigEndian.AppendUint32(pdu, sequence)
	return append(pdu, body...)
}
