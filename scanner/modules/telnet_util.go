package modules

import (
	"bufio"
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// Telnet commands (RFC 854) and the two options a client is better off
// agreeing to.
const (
	iacByte    = 0xFF // Interpret As Command
	telnetSE   = 0xF0 // end of subnegotiation
	telnetSB   = 0xFA // subnegotiation
	telnetWILL = 0xFB
	telnetWONT = 0xFC
	telnetDO   = 0xFD
	telnetDONT = 0xFE

	telnetOptEcho = 1 // the server echoes
	telnetOptSGA  = 3 // suppress go-ahead
)

// telnetQuiet is how long a server may say nothing, after having said
// something, before it is taken to be waiting for the client.
const telnetQuiet = 1500 * time.Millisecond

// ansiSequence matches the control sequences a shell dresses its prompt in:
// colours, and the title of the terminal window.
var ansiSequence = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)`)

// telnetSession is the client's end of a Telnet connection: it reads the
// server's text and deals with the option negotiation that comes mixed into
// it.
type telnetSession struct {
	conn     net.Conn
	reader   *bufio.Reader
	deadline time.Time     // when the exchange is over, whatever its state
	quiet    time.Duration // see telnetQuiet
}

// newTelnetSession starts a session on a connection. The whole exchange gets
// timeout to complete in.
func newTelnetSession(conn net.Conn, timeout time.Duration) *telnetSession {
	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)
	return &telnetSession{conn: conn, reader: bufio.NewReader(conn), deadline: deadline, quiet: min(telnetQuiet, timeout/3)}
}

// send writes one line of input.
func (s *telnetSession) send(line string) error {
	_, err := s.conn.Write([]byte(line + "\r\n"))
	return err
}

// until reads the server's text until it holds one of the given markers,
// whatever their case, and returns all of it. It returns what was read and
// the error if the connection ends or times out first.
//
// Option negotiation is taken out of the text and answered. A server that
// offers to echo or to suppress go-aheads is told to; every other option is
// declined, which is all a server needs to know to get on with the login.
// Left unanswered, some wait; left in the text, an option's number reads as a
// character, and 35, 36 and 62 are '#', '$' and '>'.
func (s *telnetSession) until(markers ...string) (string, error) {
	text, _, err := s.read(nil, markers)
	return text, err
}

// untilPrompt reads like until, and also stops at a server that has gone
// quiet with one of the given prompts at the end of what it said: it is in a
// session and waits for a command. atPrompt tells which of the two ended the
// read. The prompts are those of a shell, so the characters alone settle
// nothing: a banner may be drawn with them, and a server may pause after its
// banner before it asks for a name.
func (s *telnetSession) untilPrompt(prompts []string, markers ...string) (text string, atPrompt bool, err error) {
	return s.read(prompts, markers)
}

func (s *telnetSession) read(prompts, markers []string) (string, bool, error) {
	// The pauses are only timed where they are looked at.
	if len(prompts) > 0 {
		defer func() { _ = s.conn.SetReadDeadline(s.deadline) }()
	}

	var text []byte
	for {
		if len(prompts) > 0 && s.reader.Buffered() == 0 {
			_ = s.conn.SetReadDeadline(earliest(s.deadline, time.Now().Add(s.quiet)))
		}
		b, err := s.reader.ReadByte()
		if err != nil {
			var network net.Error
			if len(prompts) > 0 && errors.As(err, &network) && network.Timeout() && time.Now().Before(s.deadline) {
				// A pause, and not the end of the exchange.
				if telnetAtPrompt(string(text), prompts) {
					return string(text), true, nil
				}
				continue
			}
			return string(text), false, err
		}
		if b == iacByte {
			literal, err := s.negotiate()
			if err != nil {
				return string(text), false, err
			}
			if !literal {
				continue
			}
		}
		text = append(text, b)

		lower := strings.ToLower(string(text))
		for _, marker := range markers {
			if strings.Contains(lower, strings.ToLower(marker)) {
				return string(text), false, nil
			}
		}
	}
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// telnetLoginWords are what a prompt for a name or a password ends in, in
// the spellings the modules do not look for by name.
var telnetLoginWords = []string{"username", "user name", "user", "login", "logon", "password", "passwd", "passcode", "account"}

// telnetAtPrompt reports whether text ends in one of the prompts: on its
// last line, which the server has left open, after anything a terminal
// would not show. A line that asks for a name or a password is no prompt for
// ending like one, as "Username>" does on some terminal servers.
func telnetAtPrompt(text string, prompts []string) bool {
	text = ansiSequence.ReplaceAllString(text, "")
	last := strings.TrimRight(text[strings.LastIndexAny(text, "\r\n")+1:], " \t")

	for _, prompt := range prompts {
		before, found := strings.CutSuffix(last, prompt)
		if !found {
			continue
		}
		before = strings.ToLower(strings.TrimRight(before, " \t"))
		for _, word := range telnetLoginWords {
			if strings.HasSuffix(before, word) {
				return false
			}
		}
		return true
	}
	return false
}

// negotiate reads the rest of a command that began with IAC and answers it.
// It reports whether the command was IAC itself, which stands for a byte 255
// in the text.
func (s *telnetSession) negotiate() (literal bool, err error) {
	command, err := s.reader.ReadByte()
	if err != nil {
		return false, err
	}

	switch command {
	case iacByte:
		return true, nil

	case telnetDO, telnetDONT, telnetWILL, telnetWONT:
		option, err := s.reader.ReadByte()
		if err != nil {
			return false, err
		}
		switch {
		case command == telnetDO:
			_, _ = s.conn.Write([]byte{iacByte, telnetWONT, option})
		case command == telnetWILL && (option == telnetOptEcho || option == telnetOptSGA):
			_, _ = s.conn.Write([]byte{iacByte, telnetDO, option})
		case command == telnetWILL:
			_, _ = s.conn.Write([]byte{iacByte, telnetDONT, option})
		}

	case telnetSB:
		// Whatever is being negotiated in detail, up to IAC SE.
		for previous := byte(0); ; {
			b, err := s.reader.ReadByte()
			if err != nil {
				return false, err
			}
			if previous == iacByte && b == telnetSE {
				break
			}
			previous = b
		}
	}
	return false, nil
}

// What servers that speak Telnet say to a logon they turn down. A word such
// as "failed" on its own is not among them: Red Hat's login says "There were
// 9 failed login attempts since the last successful login" to a user it has
// just let in.
var telnetRefusals = []string{
	"incorrect", "login failed", "login invalid", "invalid login", "authentication fail",
	"access denied", "permission denied", "bad password",
}

// telnetSays reports whether text holds one of the phrases, whatever their
// case.
func telnetSays(text string, phrases ...string) bool {
	return utils.ContainsAny(strings.ToLower(text), phrases...)
}
