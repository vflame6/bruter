package modules

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// SIPHandler is an implementation of ModuleHandler for SIP Digest authentication.
// Sends a REGISTER request, parses WWW-Authenticate, responds with Digest auth.
// Speaks SIP over TCP only, inside TLS when the target is marked encrypted;
// a registrar that listens on UDP alone is not reached.
func SIPHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	addr := target.Addr()

	// SIP typically uses UDP, but we use TCP for reliable brute-forcing.
	conn, err := dialer.DialAutoContext(ctx, "tcp", addr, target.Encryption)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	reader := bufio.NewReader(conn)

	callID := fmt.Sprintf("%d", rand.Int63())
	host := target.IP.String()
	uri := "sip:" + host

	// register sends one REGISTER of the exchange. A non-empty authorization
	// goes out as the Authorization header.
	register := func(cseq int, authorization string) error {
		request := fmt.Sprintf(
			"REGISTER %s SIP/2.0\r\n"+
				"Via: SIP/2.0/TCP %s\r\n"+
				"From: <sip:%s@%s>\r\n"+
				"To: <sip:%s@%s>\r\n"+
				"Call-ID: %s@%s\r\n"+
				"CSeq: %d REGISTER\r\n",
			uri, host,
			credential.Username, host,
			credential.Username, host,
			callID, host,
			cseq,
		)
		if authorization != "" {
			request += "Authorization: " + authorization + "\r\n"
		}
		request += "Content-Length: 0\r\n\r\n"

		_, err := conn.Write([]byte(request))
		return err
	}

	// Send initial REGISTER (no auth).
	if err = register(1, ""); err != nil {
		return false, err
	}

	// The registrar is expected to ask for a credential. A 200 means that it
	// takes the registration without one, as it would with any: there is no
	// credential to find here.
	code, status, err := readSIPStatus(reader)
	switch {
	case err != nil:
		return false, err
	case code == 200:
		warnOnce("sip-open/"+addr, "%s registers a SIP client without asking for a credential: there is none to test", addr)
		return false, errors.New("sip: the registrar asks for no credential, so there is none to find")
	case code == 403 || code == 404:
		return false, nil
	case code != 401:
		return false, fmt.Errorf("sip: unexpected answer to REGISTER: %s", status)
	}
	challenge, err := readSIPHeaders(reader)
	if err != nil {
		return false, err
	}
	if challenge.nonce == "" {
		return false, fmt.Errorf("no WWW-Authenticate challenge received")
	}

	// Send authenticated REGISTER.
	authorization := challenge.authorization(credential.Username, credential.Password, "REGISTER", uri)
	if err = register(2, authorization); err != nil {
		return false, err
	}

	// Only a 200 accepts the credential, and only another challenge or a
	// refusal of the user turns it down. Anything else, a server error for
	// one, says nothing about it.
	code, status, err = readSIPStatus(reader)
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
// and body, and returns the Digest challenge among the headers: the last one
// if there are several.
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
				challenge = parseDigestChallenge(value)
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
