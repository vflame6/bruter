package modules

import (
	"bufio"
	"context"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
)

// sipNoCredentialKey, with a user name after it, marks on a target a user
// that the registrar takes a REGISTER from without asking for a credential.
const sipNoCredentialKey = "sip_no_credential/"

// SIPHandler is an implementation of ModuleHandler for SIP Digest authentication.
// Sends a REGISTER request, parses WWW-Authenticate, responds with Digest auth.
// Speaks SIP over TCP only, inside TLS when the target is marked encrypted;
// a registrar that listens on UDP alone is not reached.
func SIPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	// A user the registrar asks for no credential was reported when that
	// came out. Its other passwords have nothing to add, and would each be
	// taken as well.
	if _, known := target.GetExtra(sipNoCredentialKey + credential.Username); known {
		return false, nil
	}

	dialog, err := sipDial(ctx, dialer, timeout, target, credential.Username)
	if err != nil {
		return false, err
	}
	defer dialog.close()

	// The first REGISTER carries no credential, and the registrar is
	// expected to ask for one.
	code, status, err := dialog.register("")
	switch {
	case err != nil:
		return false, err
	case code == 200:
		return sipWithoutCredential(ctx, dialer, timeout, target, credential.Username)
	case code == 403 || code == 404:
		return false, nil
	case code != 401:
		return false, fmt.Errorf("sip: unexpected answer to REGISTER: %s", status)
	}
	challenge, err := readSIPHeaders(dialog.reader)
	if err != nil {
		return false, err
	}
	if challenge.nonce == "" {
		return false, fmt.Errorf("no WWW-Authenticate challenge received")
	}

	// Send authenticated REGISTER.
	authorization, err := challenge.authorization(credential.Username, credential.Password, "REGISTER", dialog.uri)
	if err != nil {
		warnOnce("sip-digest/"+target.Addr(), "sip %s: %v", target.Addr(), err)
		return false, err
	}

	// Only a 200 accepts the credential, and only another challenge or a
	// refusal of the user turns it down. Anything else, a server error for
	// one, says nothing about it.
	code, status, err = dialog.register(authorization)
	switch {
	case err != nil:
		return false, err
	case code == 200:
		return true, nil
	case code == 401 || code == 403 || code == 404:
		return false, nil
	default:
		return false, fmt.Errorf("sip: unexpected answer to REGISTER: %s", status)
	}
}

// SIPNoAuthHandler is the check for a registrar that takes a REGISTER from
// anybody. It asks for a user made up on the spot, so that the answer is the
// registrar's and not that of one account without a secret.
func SIPNoAuthHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	return sipRegistersAnybody(ctx, dialer, timeout, target)
}

// sipWithoutCredential is the verdict on a user whose REGISTER the registrar
// took without asking for a credential, as it would with any password. What
// that is worth depends on whom else it takes one from. From anybody: there
// is no credential to find on the registrar. From this user alone: the user
// has no secret, which is reported once, with the password that happened to
// be on trial.
func sipWithoutCredential(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, username string) (bool, error) {
	addr := target.Addr()

	open, err := sipRegistersAnybody(ctx, dialer, timeout, target)
	if err != nil {
		return false, err
	}
	if open {
		err := fmt.Errorf("sip: the registrar asks nobody for a credential (%w)", ErrNothingToTest)
		warnOnce("sip-open/"+addr, "%v: there is none to find on %s", err, addr)
		return false, err
	}

	if !target.FirstTime(sipNoCredentialKey + username) {
		return false, nil
	}
	logger.Successf("sip %s: %s registers without a credential; the password reported with it is the one that was on trial", addr, username)
	return true, nil
}

// sipRegistersAnybody reports whether the registrar takes a REGISTER without
// a credential from a user nobody has set up.
func sipRegistersAnybody(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target) (bool, error) {
	dialog, err := sipDial(ctx, dialer, timeout, target, randomName(10))
	if err != nil {
		return false, err
	}
	defer dialog.close()

	code, status, err := dialog.register("")
	switch {
	case err != nil:
		return false, err
	case code == 200:
		return true, nil
	case code == 401 || code == 407 || code == 403 || code == 404:
		return false, nil
	default:
		return false, fmt.Errorf("sip: unexpected answer to REGISTER: %s", status)
	}
}

// sipDialog is a connection to a registrar and the REGISTER requests one
// user sends on it.
type sipDialog struct {
	conn   net.Conn
	reader *bufio.Reader

	user      string
	host      string
	uri       string
	transport string // as Via names it
	sentBy    string // the client's own end of the connection
	callID    string
	tag       string
	cseq      int
}

// sipDial connects to the registrar for a dialog of the given user. The
// whole of it gets timeout to complete in.
func sipDial(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, user string) (*sipDialog, error) {
	// SIP typically uses UDP, but we use TCP for reliable brute-forcing.
	conn, err := dialer.DialAutoContext(ctx, "tcp", target.Addr(), target.Encryption)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	host := target.IP.String()
	dialog := &sipDialog{
		conn:      conn,
		reader:    bufio.NewReader(conn),
		user:      user,
		host:      host,
		uri:       "sip:" + host,
		transport: "TCP",
		sentBy:    conn.LocalAddr().String(),
		callID:    fmt.Sprintf("%d", rand.Int63()),
		tag:       fmt.Sprintf("%08x", rand.Uint32()),
	}
	if target.Encryption {
		dialog.transport = "TLS"
	}
	return dialog, nil
}

func (d *sipDialog) close() { _ = d.conn.Close() }

// register sends the next REGISTER of the dialog and reads the status line
// of the answer. A non-empty authorization goes out as the Authorization
// header.
//
// The request has what RFC 3261, 8.1.1 asks of every request, which a
// strict registrar turns a request down for the lack of: Max-Forwards, a tag
// on From, and on Via a branch of its own for each request. It has no
// Contact, so it registers nothing: the registrar answers with the bindings
// there are and adds none.
func (d *sipDialog) register(authorization string) (code int, status string, err error) {
	d.cseq++
	request := fmt.Sprintf(
		"REGISTER %s SIP/2.0\r\n"+
			"Via: SIP/2.0/%s %s;branch=z9hG4bK%08x;rport\r\n"+
			"Max-Forwards: 70\r\n"+
			"From: <sip:%s@%s>;tag=%s\r\n"+
			"To: <sip:%s@%s>\r\n"+
			"Call-ID: %s@%s\r\n"+
			"CSeq: %d REGISTER\r\n",
		d.uri,
		d.transport, d.sentBy, rand.Uint32(),
		d.user, d.host, d.tag,
		d.user, d.host,
		d.callID, d.host,
		d.cseq,
	)
	if authorization != "" {
		request += "Authorization: " + authorization + "\r\n"
	}
	request += "Content-Length: 0\r\n\r\n"

	if _, err := d.conn.Write([]byte(request)); err != nil {
		return 0, "", err
	}
	return readSIPStatus(d.reader)
}

// readSIPStatus reads the status line of the next final response and returns
// its code and the line. Provisional responses, the "100 Trying" that some
// registrars send first, are read past (RFC 3261, 17.1.2.2).
func readSIPStatus(reader *bufio.Reader) (int, string, error) {
	for {
		raw, err := reader.ReadString('\n')
		if err != nil {
			return 0, "", err
		}
		line := strings.TrimSpace(raw)

		version, rest, _ := strings.Cut(line, " ")
		digits, _, _ := strings.Cut(rest, " ")
		code, err := strconv.Atoi(digits)
		if version != "SIP/2.0" || err != nil || code < 100 || code > 699 {
			return 0, "", fmt.Errorf("sip: not a SIP response: %q", line)
		}
		if code >= 200 {
			return code, line, nil
		}
		if _, err := readSIPHeaders(reader); err != nil {
			return 0, "", err
		}
	}
}

// readSIPHeaders reads what follows the status line of a response, headers
// and body, and returns the Digest challenge among the headers: of several,
// the first the module can answer.
func readSIPHeaders(reader *bufio.Reader) (digestChallenge, error) {
	var (
		challenge digestChallenge
		body      int
	)
	for {
		raw, err := reader.ReadString('\n')
		if err != nil {
			return challenge, err
		}
		line := strings.TrimSpace(raw)
		if line == "" {
			break
		}

		name, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "www-authenticate":
			if scheme, _, _ := strings.Cut(value, " "); strings.EqualFold(scheme, "Digest") {
				challenge = preferDigestChallenge(challenge, parseDigestChallenge(value))
			}
		case "content-length", "l": // "l" is the compact form (RFC 3261, 7.3.3)
			body, _ = strconv.Atoi(value)
		}
	}

	if body > 0 {
		if _, err := reader.Discard(body); err != nil {
			return challenge, err
		}
	}
	return challenge, nil
}
