package modules

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/linxGnu/gosmpp"
	"github.com/linxGnu/gosmpp/data"
	"github.com/linxGnu/gosmpp/pdu"
	"github.com/vflame6/bruter/utils"
)

// ErrSMPPAuth represents an authentication error (invalid credentials).
var ErrSMPPAuth = errors.New("authentication error")

// SMPPHandler is an implementation of ModuleHandler for SMPP service
func SMPPHandler(ctx context.Context, d *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	addr := target.Addr()

	// Create authentication config
	auth := gosmpp.Auth{
		SMSC:       addr,
		SystemID:   credential.Username,
		Password:   credential.Password,
		SystemType: "",
	}

	// TLS for SMPP wraps the whole session, so the target's flag settles how
	// to dial.
	dialer := func(smsc string) (net.Conn, error) {
		conn, err := d.DialAutoContext(ctx, "tcp", smsc, target.Encryption)
		if err != nil {
			return nil, err
		}
		// The library waits for the answer to its bind without a limit; the
		// timeouts in the settings below only apply once the session is up.
		_ = conn.SetDeadline(time.Now().Add(timeout))
		return conn, nil
	}

	// Session settings - minimal for connection check
	settings := gosmpp.Settings{
		ReadTimeout:  timeout,
		WriteTimeout: timeout,
		EnquireLink:  0, // Disable enquire link for checker

		// Minimal callbacks - we don't need to process PDUs for connection check
		OnPDU:            func(p pdu.PDU, responded bool) {},
		OnSubmitError:    func(p pdu.PDU, err error) {},
		OnReceivingError: func(err error) {},
		OnRebindingError: func(err error) {},
		OnClosed:         func(state gosmpp.State) {},
	}

	// Create session with Transceiver connector
	// Disable auto-rebind (rebindingInterval <= 0)
	session, err := gosmpp.NewSession(
		gosmpp.TRXConnector(dialer, auth),
		settings,
		0, // No auto-rebind
	)

	if err != nil {
		errType := classifySMPPError(err)
		// check for authentication error
		if errors.Is(errType, ErrSMPPAuth) {
			return false, nil
		}
		// connection error
		return false, err
	}

	// successful connection and authentication
	_ = session.Close()
	return true, nil
}

// classifySMPPError wraps an authentication error in ErrSMPPAuth and returns
// any other error as it is.
func classifySMPPError(err error) error {
	if err == nil {
		return nil
	}

	// Check for authentication errors (SMPP bind errors)
	if isSMPPAuthError(err) {
		return fmt.Errorf("%w: %v", ErrSMPPAuth, err)
	}

	// Default to connection error
	return err
}

// isSMPPAuthError checks if the error is authentication-related.
func isSMPPAuthError(err error) bool {
	// Check for gosmpp.BindError
	var bindErr gosmpp.BindError
	if errors.As(err, &bindErr) {
		switch bindErr.CommandStatus {
		case data.ESME_RINVPASWD: // Invalid Password
			return true
		case data.ESME_RINVSYSID: // Invalid System ID
			return true
		case data.ESME_RBINDFAIL: // Bind Failed (often auth-related)
			return true
		case data.ESME_RINVBNDSTS: // Incorrect BIND Status
			return true
		}
	}

	// Check error message for auth indicators
	errStr := strings.ToLower(err.Error())
	if utils.ContainsAny(errStr,
		"invalid password",
		"invalid system",
		"authentication",
		"bind failed",
		"access denied",
		"unauthorized",
		"command status: [13]", // ESME_RBINDFAIL
		"command status: [14]", // ESME_RINVPASWD
		"command status: [15]", // ESME_RINVSYSID
	) {
		return true
	}

	return false
}
