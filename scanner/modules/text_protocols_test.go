package modules

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vflame6/bruter/utils"
)

// Wire-level tests for the handlers that speak a line-based text protocol:
// Cisco IOS over Telnet, NNTP, IRC and SMTP. Each one runs the real handler
// against a scripted server on loopback and checks both directions: every
// byte the handler sent, in order, and what it made of the replies.
//
// "Pinned as-is" marks a case that records what a handler does today although
// it looks wrong; the case is there so that a change to it is a decision.

// A scripted server's line ends in one of these when the connection ends with
// it. hangsUp: the server sends the text before it, if any, and closes the
// connection. givesUpWaiting: the same, after a moment in which anything the
// handler still sends is heard; for a server that would stay on the line, in
// front of a handler that is expected to keep quiet.
const (
	hangsUp        = "\x00hangs up"
	givesUpWaiting = "\x00gives up waiting"
)

// textPeer is the server's end of one connection in a scripted exchange.
type textPeer struct {
	conn        net.Conn
	reader      *bufio.Reader
	certificate tls.Certificate
	heard       strings.Builder // all that the handler sent, in order
	gone        bool            // the script hung up
}

// say sends text to the handler and reports whether the exchange goes on.
func (p *textPeer) say(text string) bool {
	text, waits := strings.CutSuffix(text, givesUpWaiting)
	text, last := strings.CutSuffix(text, hangsUp)
	_, _ = io.WriteString(p.conn, text)
	if waits {
		_ = p.conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
		rest, _ := io.ReadAll(p.reader)
		p.heard.Write(rest)
	}
	if last || waits {
		p.gone = true
		_ = p.conn.Close()
	}
	return !p.gone
}

// hear waits for the handler's next line and returns it, line ending
// included. It returns "" once the handler has closed the connection.
func (p *textPeer) hear() string {
	line, _ := p.reader.ReadString('\n')
	p.heard.WriteString(line)
	return line
}

// secure runs the server's side of a TLS handshake. The record of what was
// heard marks the spot with the oldest protocol version the handler offered,
// as in "[TLS 1.2+]": it shows where encryption began and with which settings.
func (p *textPeer) secure() bool {
	var oldest uint16
	secured := tls.Server(p.conn, &tls.Config{
		Certificates: []tls.Certificate{p.certificate},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			oldest = slices.Min(hello.SupportedVersions)
			return nil, nil
		},
	})
	if err := secured.Handshake(); err != nil {
		fmt.Fprintf(&p.heard, "[no TLS: %v]", err)
		return p.say(hangsUp)
	}
	fmt.Fprintf(&p.heard, "[%s+]", tls.VersionName(oldest))
	p.conn, p.reader = secured, bufio.NewReader(secured)
	return true
}

// serveText starts a loopback server that plays script on every connection,
// inside TLS from the first byte if overTLS is set. It returns the server's
// target and a function that waits for the handler's connections to end and
// tells what the server heard on each, in the order they were opened.
func serveText(t *testing.T, overTLS bool, script func(p *textPeer)) (*Target, func() []string) {
	t.Helper()

	type record struct {
		nth   int32
		heard string
	}
	var opened atomic.Int32
	ended := make(chan record, 16)
	certificate := newFakeNLA(t).certificate

	target := startServer(t, func(conn net.Conn) {
		p := &textPeer{conn: conn, reader: bufio.NewReader(conn), certificate: certificate}
		nth := opened.Add(1)
		defer func() { ended <- record{nth, p.heard.String()} }()

		// Nothing the server waits for may hold a test up: a handler that
		// has gone wrong is to fail it within seconds.
		_ = conn.SetDeadline(time.Now().Add(textPatience))

		if overTLS && !p.secure() {
			return
		}
		script(p)
		if !p.gone {
			// Whatever else the handler sends before it hangs up counts too,
			// and so does its not hanging up: the read then ends at the
			// deadline.
			rest, err := io.ReadAll(p.reader)
			p.heard.Write(rest)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				p.heard.WriteString("[never hung up]")
			}
			_ = p.conn.Close()
		}
	})
	target.Encryption = overTLS

	return target, func() []string {
		t.Helper()
		var records []record
		for len(records) < int(opened.Load()) {
			select {
			case r := <-ended:
				records = append(records, r)
			case <-time.After(textPatience + time.Second):
				t.Fatalf("the server is still busy with %d of the handler's %d connection(s)", int(opened.Load())-len(records), opened.Load())
			}
		}
		slices.SortFunc(records, func(a, b record) int { return cmp.Compare(a.nth, b.nth) })

		heard := make([]string, len(records))
		for i, r := range records {
			heard[i] = r.heard
		}
		return heard
	}
}

// converse plays a server that speaks in turns: it says each of its lines in
// order and waits for one line from the handler between any two.
func converse(p *textPeer, lines ...string) {
	for i, line := range lines {
		if i > 0 {
			p.hear()
		}
		if !p.say(line) {
			return
		}
	}
}

// textTimeout is the handler's own timeout where a test does not set one:
// long enough never to matter when all goes well. textPatience is how long a
// test waits for a handler, or a scripted server for anything, before the
// wait itself is the failure.
const (
	textTimeout  = 2 * time.Second
	textPatience = 3 * time.Second
)

// textAttempt runs a handler once as alice with the password "secret".
func textAttempt(t *testing.T, handler ModuleHandler, target *Target) (bool, error) {
	t.Helper()
	return textAttemptAs(t, handler, target, "alice", "secret", textTimeout)
}

// textAttemptAs runs a handler once. A handler that hangs must show as a
// failed test, not as a test run that waits: one that has not returned when
// patience runs out fails the test there and then.
func textAttemptAs(t *testing.T, handler ModuleHandler, target *Target, username, password string, timeout time.Duration) (bool, error) {
	t.Helper()

	type outcome struct {
		ok  bool
		err error
	}
	dialer := testDialer(t)
	done := make(chan outcome, 1)
	go func() {
		ok, err := handler(context.Background(), dialer, timeout, target, &Credential{Username: username, Password: password})
		done <- outcome{ok, err}
	}()

	select {
	case got := <-done:
		return got.ok, got.err
	case <-time.After(textPatience):
		t.Fatalf("the handler has not returned after %s; its own timeout was %s", textPatience, timeout)
		return false, nil
	}
}

// wantVerdict checks what a handler returned. wantErr is a fragment of the
// error it must have returned, "" for none.
func wantVerdict(t *testing.T, ok bool, err error, want bool, wantErr string) {
	t.Helper()
	if ok != want {
		t.Errorf("verdict = %v, want %v (error: %v)", ok, want, err)
	}
	switch {
	case wantErr == "" && err != nil:
		t.Errorf("unexpected error: %v", err)
	case wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)):
		t.Errorf("error = %v, want one containing %q", err, wantErr)
	}
}

// wantSent checks what the server heard: one string for each connection the
// handler opened.
func wantSent(t *testing.T, sent func() []string, want ...string) {
	t.Helper()
	if got := sent(); !slices.Equal(got, want) {
		t.Errorf("the handler sent %q, want %q", got, want)
	}
}

// textCase is one scripted server and what a handler, trying alice with the
// password "secret", has to send it and conclude from it.
type textCase struct {
	name    string
	server  []string // the server's lines, as converse plays them
	want    bool
	wantErr string
	sent    string
}

// runTextCases runs a handler against each case's server. opening is the
// number of lines the handler sends before the server has said anything.
func runTextCases(t *testing.T, handler ModuleHandler, opening int, cases []textCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, sent := serveText(t, false, func(p *textPeer) {
				for range opening {
					p.hear()
				}
				converse(p, tc.server...)
			})

			ok, err := textAttempt(t, handler, target)
			wantVerdict(t, ok, err, tc.want, tc.wantErr)
			wantSent(t, sent, tc.sent)
		})
	}
}

// What IOS prints on a vty, as far as its prompts for a user name and for a
// password.
const (
	iosBanner       = "\r\n\r\nUser Access Verification\r\n\r\n"
	iosAsksUser     = iosBanner + "Username: "
	iosAsksPassword = "\r\nPassword: "
)

func TestCiscoHandlerAnswersTheLoginPromptsAndReadsTheVerdict(t *testing.T) {
	const login = "alice\r\nsecret\r\n" // the user name, then the password

	runTextCases(t, CiscoHandler, 0, []textCase{
		{name: "let in, user mode", server: []string{iosAsksUser, iosAsksPassword, "\r\nRouter>"}, want: true, sent: login},
		{name: "let in, privileged mode", server: []string{iosAsksUser, iosAsksPassword, "\r\nRouter#"}, want: true, sent: login},
		// A line with only a password set never asks who is calling.
		{name: "line password only", server: []string{iosBanner + "Password: ", "\r\nRouter>"}, want: true, sent: "secret\r\n"},
		{name: "prompts in other spellings", server: []string{"\r\nlogin: ", "\r\npassword: ", "\r\nswitch>"}, want: true, sent: login},
		// IOS opens with Telnet option negotiation: WILL ECHO, WILL
		// SUPPRESS-GO-AHEAD, DO TERMINAL-TYPE, DO NAWS. None of it is answered.
		{name: "option negotiation first", server: []string{"\xff\xfb\x01\xff\xfb\x03\xff\xfd\x18\xff\xfd\x1f" + iosAsksUser, iosAsksPassword, "\r\nRouter>"}, want: true, sent: login},

		{name: "refused by the local user database", server: []string{iosAsksUser, iosAsksPassword, "\r\n% Login invalid\r\n\r\nUsername: "}, sent: login},
		{name: "refused by AAA", server: []string{iosAsksUser, iosAsksPassword, "\r\n% Authentication failed\r\n\r\nUsername: "}, sent: login},
		{name: "refused for the last time", server: []string{iosAsksUser, iosAsksPassword, "\r\n% Bad passwords\r\n" + hangsUp}, sent: login},
		// IOS answers a wrong line password by asking again, and says nothing
		// else before the third miss. The handler does not take that for a
		// refusal: it waits on, and the attempt ends as an error when the
		// device or its own timeout cuts it short. Pinned as-is.
		{name: "asked for the line password again", server: []string{iosBanner + "Password: ", "\r\nPassword: " + givesUpWaiting}, wantErr: "EOF", sent: "secret\r\n"},
		// CiscoEnableHandler reads this as a refused login. Pinned as-is.
		{name: "not authorized", server: []string{iosAsksUser, iosAsksPassword, "\r\n% Authorization failed.\r\n" + hangsUp}, wantErr: "EOF", sent: login},

		{name: "another service on the port", server: []string{"SSH-2.0-OpenSSH_9.6\r\n" + hangsUp}, wantErr: "EOF", sent: ""},
		{name: "hung up on at once", server: []string{hangsUp}, wantErr: "EOF", sent: ""},
		{name: "hung up on after the user name", server: []string{iosAsksUser, hangsUp}, wantErr: "EOF", sent: "alice\r\n"},
		{name: "hung up on after the password", server: []string{iosAsksUser, iosAsksPassword, hangsUp}, wantErr: "EOF", sent: login},
	})
}

func TestCiscoEnableHandlerLogsInAsTheUserAndTriesTheEnableSecret(t *testing.T) {
	const (
		// The user name doubles as the login password: the credential's
		// password is the enable secret under test.
		login  = "alice\r\nalice\r\n"
		enable = login + "enable\r\nsecret\r\n"
	)
	// A device that has let the user in and asks for the enable secret.
	asksSecret := []string{iosAsksUser, iosAsksPassword, "\r\nRouter>", "Password: "}

	runTextCases(t, CiscoEnableHandler, 0, []textCase{
		{name: "secret accepted", server: append(asksSecret, "\r\nRouter#"), want: true, sent: enable},
		{name: "line password only", server: []string{iosBanner + "Password: ", "\r\nRouter>", "Password: ", "\r\nRouter#"}, want: true, sent: "alice\r\nenable\r\nsecret\r\n"},

		{name: "secret refused by AAA", server: append(asksSecret, "\r\n% Access denied\r\n\r\nRouter>"), sent: enable},
		{name: "secret refused for the last time", server: append(asksSecret, "\r\n% Bad passwords\r\n\r\nRouter>"), sent: enable},
		// IOS answers a wrong secret by asking again, which the handler does
		// not take for a refusal: it waits on until the device or its own
		// timeout ends the attempt. Pinned as-is.
		{name: "asked for the secret again", server: append(asksSecret, "\r\nPassword: "+givesUpWaiting), wantErr: "EOF", sent: enable},
		// IOS says this in place of the password prompt. The handler looks for
		// it after sending a secret, and so never gets that far. Pinned as-is.
		{name: "no enable password set", server: []string{iosAsksUser, iosAsksPassword, "\r\nRouter>", "\r\n% No password set\r\nRouter>" + givesUpWaiting}, wantErr: "EOF", sent: login + "enable\r\n"},

		// The login was refused, so the secret was never tried. The handler
		// reports that as the secret being wrong. Pinned as-is.
		{name: "login refused by the local user database", server: []string{iosAsksUser, iosAsksPassword, "\r\n% Login invalid\r\n\r\nUsername: "}, sent: login},
		{name: "login refused by AAA", server: []string{iosAsksUser, iosAsksPassword, "\r\n% Authentication failed\r\n\r\nUsername: "}, sent: login},
		// The two handlers know a refused login by different words: this one
		// by "invalid" and "failed", CiscoHandler by IOS's full phrases. So
		// each takes for a refusal something the other does not. Pinned as-is.
		{name: "login not authorized", server: []string{iosAsksUser, iosAsksPassword, "\r\n% Authorization failed.\r\n" + hangsUp}, sent: login},
		{name: "login refused for the last time", server: []string{iosAsksUser, iosAsksPassword, "\r\n% Bad passwords\r\n" + hangsUp}, wantErr: "EOF", sent: login},
		// Nobody asks a user who is privileged already for a secret.
		{name: "privileged straight after login", server: []string{iosAsksUser, iosAsksPassword, "\r\nRouter#", "\r\nRouter#" + givesUpWaiting}, wantErr: "EOF", sent: login + "enable\r\n"},

		{name: "another service on the port", server: []string{"SSH-2.0-OpenSSH_9.6\r\n" + hangsUp}, wantErr: "EOF", sent: ""},
		{name: "hung up on at once", server: []string{hangsUp}, wantErr: "EOF", sent: ""},
		{name: "hung up on after the user name", server: []string{iosAsksUser, hangsUp}, wantErr: "EOF", sent: "alice\r\n"},
		{name: "hung up on after the login password", server: []string{iosAsksUser, iosAsksPassword, hangsUp}, wantErr: "EOF", sent: login},
		{name: "hung up on after enable", server: []string{iosAsksUser, iosAsksPassword, "\r\nRouter>", hangsUp}, wantErr: "EOF", sent: login + "enable\r\n"},
		{name: "hung up on after the secret", server: append(asksSecret, hangsUp), wantErr: "EOF", sent: enable},
	})
}

// TestCiscoHandlersSpeakPlaintextWhateverTheTargetSays: the scanner marks
// every target as encrypted until that has failed once. Telnet on these
// devices is plaintext, and the handlers do not try anything else.
func TestCiscoHandlersSpeakPlaintextWhateverTheTargetSays(t *testing.T) {
	cases := []struct {
		name    string
		handler ModuleHandler
		server  []string
		sent    string
	}{
		{"login", CiscoHandler, []string{iosAsksUser, iosAsksPassword, "\r\nRouter>"}, "alice\r\nsecret\r\n"},
		{"enable", CiscoEnableHandler, []string{iosAsksUser, iosAsksPassword, "\r\nRouter>", "Password: ", "\r\nRouter#"}, "alice\r\nalice\r\nenable\r\nsecret\r\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, sent := serveText(t, false, func(p *textPeer) { converse(p, tc.server...) })

			ok, err := textAttempt(t, tc.handler, encrypted(target))
			wantVerdict(t, ok, err, true, "")
			wantSent(t, sent, tc.sent)
		})
	}
}

// What vsftpd says in a logon.
const (
	ftpGreeting    = "220 (vsFTPd 3.0.5)\r\n"
	ftpAsksForPass = "331 Please specify the password.\r\n"
	ftpLetsIn      = "230 Login successful.\r\n"
)

func TestFTPHandlerLogsOnAndReadsTheVerdict(t *testing.T) {
	const (
		user  = "USER alice\r\n"
		logon = user + "PASS secret\r\n"
		quit  = "QUIT\r\n"
		// What the client library asks a server that has let it in.
		settingUp = "FEAT\r\nTYPE I\r\nOPTS UTF8 ON\r\n"
	)
	features := "211-Features:\r\n EPSV\r\n UTF8\r\n211 End\r\n"
	binary := "200 Switching to Binary mode.\r\n"
	utf8 := "200 Always in UTF8 mode.\r\n"

	runTextCases(t, FTPHandler, 0, []textCase{
		{name: "accepted", server: []string{ftpGreeting, ftpAsksForPass, ftpLetsIn, features, binary, utf8, "221 Goodbye.\r\n" + hangsUp}, want: true, sent: logon + settingUp + quit},
		{name: "password refused", server: []string{ftpGreeting, ftpAsksForPass, "530 Login incorrect.\r\n", "221 Goodbye.\r\n" + hangsUp}, sent: logon + quit},
		{name: "user name refused", server: []string{ftpGreeting, "530 Permission denied.\r\n", "221 Goodbye.\r\n" + hangsUp}, sent: user + quit},

		// No answer to the password is no verdict on it.
		{name: "hung up on after the password", server: []string{ftpGreeting, ftpAsksForPass, hangsUp}, wantErr: "EOF", sent: logon},
		{name: "hung up on after the user name", server: []string{ftpGreeting, hangsUp}, wantErr: "EOF", sent: user},

		{name: "client turned away", server: []string{"421 There are too many connections from your internet address.\r\n" + hangsUp}, wantErr: "421", sent: ""},
		{name: "another service on the port", server: []string{"SSH-2.0-OpenSSH_9.6\r\n" + hangsUp}, wantErr: "EOF", sent: ""},
		{name: "hung up on at once", server: []string{hangsUp}, wantErr: "EOF", sent: ""},
	})
}

// TestFTPHandlerGivesUpOnAServerThatGoesQuiet: the timeout bounds the whole
// logon, and a password the server never answered has not been refused.
func TestFTPHandlerGivesUpOnAServerThatGoesQuiet(t *testing.T) {
	target, sent := serveText(t, false, func(p *textPeer) {
		converse(p, ftpGreeting, ftpAsksForPass)
		p.hear()
	})

	ok, err := textAttemptAs(t, FTPHandler, target, "alice", "secret", 100*time.Millisecond)
	if ok || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("handler returned (%v, %v), want (false, a timeout)", ok, err)
	}
	wantSent(t, sent, "USER alice\r\nPASS secret\r\n")
}

const (
	newsGreeting    = "200 news.example.test InterNetNews NNRP server INN 2.7.1 ready (posting ok)\r\n"
	newsNoPosting   = "201 news.example.test InterNetNews NNRP server INN 2.7.1 ready (no posting)\r\n"
	newsTurnsAway   = "502 You have no permission to talk.  Goodbye.\r\n"
	newsAsksForPass = "381 Enter password\r\n"
)

func TestNNTPHandlerSendsAuthinfoAndReadsTheVerdict(t *testing.T) {
	const (
		user = "AUTHINFO USER alice\r\n"
		both = user + "AUTHINFO PASS secret\r\n"
	)

	runTextCases(t, NNTPHandler, 0, []textCase{
		{name: "accepted", server: []string{newsGreeting, newsAsksForPass, "281 Authentication succeeded\r\n"}, want: true, sent: both},
		{name: "accepted where posting is not allowed", server: []string{newsNoPosting, newsAsksForPass, "281 Authentication succeeded\r\n"}, want: true, sent: both},
		{name: "password refused", server: []string{newsGreeting, newsAsksForPass, "481 Authentication failed\r\n"}, sent: both},
		{name: "user name refused", server: []string{newsGreeting, "481 Authentication failed\r\n"}, sent: user},
		// RFC 4643, 2.3: a server that needs no password answers the user
		// name with 281, and the client is in. The handler calls that a
		// refusal. Pinned as-is.
		{name: "accepted on the user name alone", server: []string{newsGreeting, "281 Authentication accepted\r\n"}, sent: user},
		// The server will not look at a password sent in the clear, which
		// says nothing about this one. The handler calls that a refusal too.
		// Pinned as-is.
		{name: "encryption demanded first", server: []string{newsGreeting, "483 Encryption or stronger authentication required\r\n"}, sent: user},

		{name: "client turned away", server: []string{newsTurnsAway + hangsUp}, wantErr: `unexpected NNTP greeting: "502 You have no permission to talk.  Goodbye."`, sent: ""},
		{name: "another service on the port", server: []string{"SSH-2.0-OpenSSH_9.6\r\n" + hangsUp}, wantErr: `unexpected NNTP greeting: "SSH-2.0-OpenSSH_9.6"`, sent: ""},
		{name: "hung up on at once", server: []string{hangsUp}, wantErr: "EOF", sent: ""},
		{name: "hung up on after the user name", server: []string{newsGreeting, hangsUp}, wantErr: "EOF", sent: user},
		{name: "hung up on after the password", server: []string{newsGreeting, newsAsksForPass, hangsUp}, wantErr: "EOF", sent: both},
	})
}

func TestNNTPNoAuthHandlerAsksForTheGroupListWithoutLoggingIn(t *testing.T) {
	// The same whatever the credential: the check is about the server.
	const list = "LIST\r\n"

	runTextCases(t, NNTPNoAuthHandler, 0, []textCase{
		{name: "open to anyone", server: []string{newsGreeting, "215 Newsgroups in form \"group high low status\"\r\nexample.test 0000000001 0000000001 y\r\n.\r\n"}, want: true, sent: list},
		{name: "open to anyone, posting not allowed", server: []string{newsNoPosting, "215 Newsgroups in form \"group high low status\"\r\n.\r\n"}, want: true, sent: list},
		{name: "authentication required", server: []string{newsGreeting, "480 Authentication required for command\r\n"}, sent: list},
		{name: "command not understood", server: []string{newsGreeting, "500 What?\r\n"}, sent: list},
		// To NNTPHandler a greeting like these is an error: no NNTP service
		// answered. Here it is a plain "no". Pinned as-is.
		{name: "client turned away", server: []string{newsTurnsAway + hangsUp}, sent: ""},
		{name: "another service on the port", server: []string{"SSH-2.0-OpenSSH_9.6\r\n" + hangsUp}, sent: ""},

		{name: "hung up on at once", server: []string{hangsUp}, wantErr: "EOF", sent: ""},
		{name: "hung up on after the command", server: []string{newsGreeting, hangsUp}, wantErr: "EOF", sent: list},
	})
}

const (
	ircNotice  = ":irc.example.test NOTICE * :*** Looking up your hostname...\r\n"
	ircWelcome = ":irc.example.test 001 tester :Welcome to the ExampleNet IRC Network tester!tester@127.0.0.1\r\n"
)

// fixedIRCNick makes the handlers register as "tester" for the length of a
// test. They pick a nickname of their own for every attempt otherwise.
func fixedIRCNick(t *testing.T) {
	t.Helper()
	original := newIRCNick
	newIRCNick = func() string { return "tester" }
	t.Cleanup(func() { newIRCNick = original })
}

func TestIRCHandlerRegistersWithThePasswordAndReadsTheVerdict(t *testing.T) {
	fixedIRCNick(t)
	// The server password belongs to no user: the nickname is the module's
	// own, and the credential's user name is not sent.
	const registration = "PASS :secret\r\nNICK tester\r\nUSER tester 0 * :tester\r\n"

	runTextCases(t, ircKnownToAskForItsPassword, 3, []textCase{
		{name: "welcomed", server: []string{ircNotice + ircWelcome}, want: true, sent: registration},
		{name: "password mismatch", server: []string{ircNotice + ":irc.example.test 464 tester :Password incorrect\r\nERROR :Closing Link: 127.0.0.1 (Bad Password)\r\n" + hangsUp}, sent: registration},
		// Some servers hold the registration until a PING has been answered.
		{name: "pinged before the welcome", server: []string{ircNotice + "PING :1806240352\r\n", ircWelcome}, want: true, sent: registration + "PONG :1806240352\r\n"},
		// The server wants another nickname before it looks at the password.
		{name: "nickname in use", server: []string{":irc.example.test 433 * tester :Nickname is already in use.\r\n", ircWelcome}, want: true, sent: registration + "NICK tester\r\n"},
		// Some servers refuse a password with ERROR alone and no 464.
		{name: "password refused without a numeric", server: []string{"ERROR :Closing Link: 127.0.0.1 (Access denied: Bad password?)\r\n" + hangsUp}, sent: registration},
		// Turned away for a reason that has nothing to do with the password,
		// as by a server that allows a host only so many connections.
		{name: "turned away for another reason", server: []string{"ERROR :Closing link: (tester@127.0.0.1) [No more connections allowed from your host]\r\n" + hangsUp},
			wantErr: "No more connections allowed from your host", sent: registration},

		{name: "another service on the port", server: []string{"SSH-2.0-OpenSSH_9.6\r\n" + hangsUp}, wantErr: "EOF", sent: registration},
		{name: "hung up on", server: []string{hangsUp}, wantErr: "EOF", sent: registration},
	})
}

// ircKnownToAskForItsPassword is IRCHandler on a target that has been found to
// want a password before, so that the exchange is the one registration and
// nothing else.
func ircKnownToAskForItsPassword(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	target.SetExtra(ircPasswordKey, ircPasswordRequired)
	return IRCHandler(ctx, dialer, timeout, target, credential)
}

// ircServer is a server whose password is "secret", or which has none when
// open is set. It answers a registration and hangs up.
func ircServer(open bool) func(p *textPeer) {
	return func(p *textPeer) {
		first := p.hear()
		lines := 2 // NICK and USER
		if strings.HasPrefix(first, "PASS ") {
			lines = 3
		}
		for range lines - 1 {
			p.hear()
		}
		if open || first == "PASS :secret\r\n" {
			p.say(ircWelcome + hangsUp)
			return
		}
		p.say(":irc.example.test 464 tester :Password incorrect\r\n" + hangsUp)
	}
}

// TestIRCHandlerDoesNotTakeAnOpenServerForAPassword: a server with no password
// welcomes whatever PASS it is sent. Every word of a wordlist would come back
// as its password, so a welcome only counts once the server has been seen to
// turn away a client that sends none.
func TestIRCHandlerDoesNotTakeAnOpenServerForAPassword(t *testing.T) {
	fixedIRCNick(t)
	const (
		withPassword    = "PASS :secret\r\nNICK tester\r\nUSER tester 0 * :tester\r\n"
		withoutPassword = "NICK tester\r\nUSER tester 0 * :tester\r\n"
	)

	t.Run("a server with no password", func(t *testing.T) {
		target, sent := serveText(t, false, ircServer(true))

		ok, err := textAttempt(t, IRCHandler, target)
		wantVerdict(t, ok, err, false, "asks for no password")
		// Once known, it is not asked again.
		ok, err = textAttempt(t, IRCHandler, target)
		wantVerdict(t, ok, err, false, "asks for no password")

		wantSent(t, sent, withPassword, withoutPassword)
	})

	t.Run("a server with a password", func(t *testing.T) {
		target, sent := serveText(t, false, ircServer(false))

		ok, err := textAttempt(t, IRCHandler, target)
		wantVerdict(t, ok, err, true, "")
		// The second logon needs no second look.
		ok, err = textAttempt(t, IRCHandler, target)
		wantVerdict(t, ok, err, true, "")

		wantSent(t, sent, withPassword, withoutPassword, withPassword)
	})
}

// TestIRCHandlerSendsThePasswordAsItIs: the registration is put together from
// the password, which may hold anything a format string would trip on, and
// spaces: it goes out as a last parameter, behind a colon, which is the one
// place a parameter can hold them (RFC 2812, 2.3.1).
func TestIRCHandlerSendsThePasswordAsItIs(t *testing.T) {
	fixedIRCNick(t)
	target, sent := serveText(t, false, func(p *textPeer) {
		for range 3 {
			p.hear()
		}
		p.say(ircWelcome)
	})

	ok, err := textAttemptAs(t, ircKnownToAskForItsPassword, target, "al%sice", "two words, 100%d%%", textTimeout)
	wantVerdict(t, ok, err, true, "")
	wantSent(t, sent, "PASS :two words, 100%d%%\r\nNICK tester\r\nUSER tester 0 * :tester\r\n")
}

// TestIRCHandlersPickANicknameOfTheirOwnForEveryAttempt: attempts run side by
// side against one server, which lets a nickname in once.
func TestIRCHandlersPickANicknameOfTheirOwnForEveryAttempt(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		nick := newIRCNick()
		if !regexp.MustCompile(`^[a-z][a-z0-9]{7}$`).MatchString(nick) {
			t.Fatalf("nickname %q, want a letter followed by seven letters or digits", nick)
		}
		if seen[nick] {
			t.Fatalf("nickname %q was handed out twice in 50 attempts", nick)
		}
		seen[nick] = true
	}
}

func TestIRCNoPasswordHandlerRegistersWithoutAPassword(t *testing.T) {
	fixedIRCNick(t)
	// The same whatever the credential: the check is about the server.
	const registration = "NICK tester\r\nUSER tester 0 * :tester\r\n"

	runTextCases(t, IRCNoPasswordHandler, 2, []textCase{
		{name: "welcomed", server: []string{ircNotice + ircWelcome}, want: true, sent: registration},
		{name: "password required", server: []string{ircNotice + ":irc.example.test 464 tester :Password required\r\nERROR :Closing Link: 127.0.0.1 (Bad Password)\r\n" + hangsUp}, sent: registration},
		{name: "pinged before the welcome", server: []string{ircNotice + "PING :1806240352\r\n", ircWelcome}, want: true, sent: registration + "PONG :1806240352\r\n"},
		{name: "nickname in use", server: []string{":irc.example.test 433 * tester :Nickname is already in use.\r\n", ircWelcome}, want: true, sent: registration + "NICK tester\r\n"},

		{name: "another service on the port", server: []string{"SSH-2.0-OpenSSH_9.6\r\n" + hangsUp}, wantErr: "EOF", sent: registration},
		{name: "hung up on", server: []string{hangsUp}, wantErr: "EOF", sent: registration},
	})
}

// TestNNTPAndIRCHandlersSpeakTLSToAnEncryptedTarget: "[TLS 1.0+]" at the head
// of what the server heard says that a TLS handshake came before anything
// else, and that it offered every protocol version down to the oldest, as the
// scanner's own TLS settings have it.
func TestNNTPAndIRCHandlersSpeakTLSToAnEncryptedTarget(t *testing.T) {
	fixedIRCNick(t)
	cases := []struct {
		name    string
		handler ModuleHandler
		opening int
		server  []string
		sent    string
	}{
		{"nntp", NNTPHandler, 0, []string{newsGreeting, newsAsksForPass, "281 Authentication succeeded\r\n"}, "AUTHINFO USER alice\r\nAUTHINFO PASS secret\r\n"},
		{"nntp no-auth", NNTPNoAuthHandler, 0, []string{newsGreeting, "215 Newsgroups follow\r\n.\r\n"}, "LIST\r\n"},
		{"irc", ircKnownToAskForItsPassword, 3, []string{ircWelcome}, "PASS :secret\r\nNICK tester\r\nUSER tester 0 * :tester\r\n"},
		{"irc no-password", IRCNoPasswordHandler, 2, []string{ircWelcome}, "NICK tester\r\nUSER tester 0 * :tester\r\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, sent := serveText(t, true, func(p *textPeer) {
				for range tc.opening {
					p.hear()
				}
				converse(p, tc.server...)
			})

			ok, err := textAttempt(t, tc.handler, target)
			wantVerdict(t, ok, err, true, "")
			wantSent(t, sent, "[TLS 1.0+]"+tc.sent)
		})
	}
}

func b64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// fakeSMTP is a mail server reduced to what SMTPHandler deals with: the
// greeting, EHLO, STARTTLS, and AUTH by the PLAIN and LOGIN mechanisms. Each
// field is one of its replies. Left empty, it is answered the way a server
// would that offers both mechanisms, no STARTTLS, and has no such account.
type fakeSMTP struct {
	greeting   string
	ehlo       string
	helo       string
	startTLS   string // a 220 goes on to the handshake
	plain      string // the verdict on AUTH PLAIN
	loginOpens string // the first answer to AUTH LOGIN, if not the prompt for a user name
	login      string // the verdict on AUTH LOGIN
}

const (
	smtpAccepts      = "235 2.7.0 Authentication successful\r\n"
	smtpRefuses      = "535 5.7.8 Error: authentication failed: UGFzc3dvcmQ6\r\n"
	smtpNoPlain      = "504 5.3.3 AUTH mechanism PLAIN not available\r\n"
	smtpNoLogin      = "504 5.3.3 AUTH mechanism LOGIN not available\r\n"
	smtpNotACommand  = "502 5.5.2 Error: command not recognized\r\n"
	smtpWithStartTLS = "250-mail.example.test\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n"
	smtpTLSGoAhead   = "220 2.0.0 Ready to start TLS\r\n"
)

func (s fakeSMTP) serve(p *textPeer) {
	if !p.say(cmp.Or(s.greeting, "220 mail.example.test ESMTP\r\n")) {
		return
	}
	for {
		command := p.hear()
		if command == "" {
			return // the handler has hung up
		}
		reply := s.answer(p, command)
		if !p.say(reply) {
			return
		}
		if command == "STARTTLS\r\n" && strings.HasPrefix(reply, "220 ") && !p.secure() {
			return
		}
	}
}

func (s fakeSMTP) answer(p *textPeer, command string) string {
	switch {
	case strings.HasPrefix(command, "EHLO "):
		return cmp.Or(s.ehlo, "250-mail.example.test\r\n250 AUTH PLAIN LOGIN\r\n")
	case strings.HasPrefix(command, "HELO "):
		return cmp.Or(s.helo, "250 mail.example.test\r\n")
	case command == "STARTTLS\r\n":
		return cmp.Or(s.startTLS, "502 5.5.1 Error: command not implemented\r\n")
	case strings.HasPrefix(command, "AUTH PLAIN "):
		return cmp.Or(s.plain, smtpRefuses)
	case command == "AUTH LOGIN\r\n":
		return s.loginVerdict(p)
	case command == "QUIT\r\n":
		return "221 2.0.0 Bye\r\n"
	}
	return "500 5.5.2 Error: bad syntax\r\n"
}

// loginVerdict plays the two prompts of AUTH LOGIN and returns the server's
// last word on the exchange.
func (s fakeSMTP) loginVerdict(p *textPeer) string {
	first := cmp.Or(s.loginOpens, "334 "+b64("Username:")+"\r\n")
	for _, prompt := range []string{first, "334 " + b64("Password:") + "\r\n"} {
		if !strings.HasPrefix(prompt, "334 ") {
			return prompt
		}
		p.say(prompt)
		if p.hear() == "*\r\n" {
			// The client cancels an exchange this way (RFC 4954, section 4).
			return "501 5.7.0 Authentication aborted\r\n"
		}
	}
	return cmp.Or(s.login, smtpRefuses)
}

// What SMTPHandler sends, as alice with the password "secret".
const (
	smtpHello  = "EHLO localhost\r\n"
	smtpLeaves = "QUIT\r\n"
	// After a refusal: net/smtp cancels the exchange, though it is over, and
	// leaves.
	smtpGivesUp = "*\r\n" + smtpLeaves
)

var (
	smtpPlain = "AUTH PLAIN " + b64("\x00alice\x00secret") + "\r\n"
	smtpLogin = "AUTH LOGIN\r\n" + b64("alice") + "\r\n" + b64("secret") + "\r\n"
)

// TestSMTPHandlerTriesPlainThenLoginOnAFreshConnection covers a server on
// loopback, which net/smtp trusts with a PLAIN password in the clear. Any
// other host gets one only inside TLS; without TLS the first connection ends
// before AUTH, and LOGIN on the second is all the server sees.
func TestSMTPHandlerTriesPlainThenLoginOnAFreshConnection(t *testing.T) {
	cases := []struct {
		name    string
		overTLS bool
		server  fakeSMTP
		want    bool
		wantErr string
		sent    []string // on each connection
	}{
		{name: "PLAIN accepted", server: fakeSMTP{plain: smtpAccepts}, want: true,
			sent: []string{smtpHello + smtpPlain + smtpLeaves}},
		// A refusal is final: the password is not tried again with LOGIN.
		{name: "PLAIN refused", server: fakeSMTP{plain: smtpRefuses},
			sent: []string{smtpHello + smtpPlain + smtpGivesUp}},
		{name: "no PLAIN, LOGIN accepted", server: fakeSMTP{plain: smtpNoPlain, login: smtpAccepts}, want: true,
			sent: []string{smtpHello + smtpPlain + smtpGivesUp, smtpHello + smtpLogin + smtpLeaves}},
		{name: "no PLAIN, LOGIN refused", server: fakeSMTP{plain: smtpNoPlain, login: smtpRefuses},
			sent: []string{smtpHello + smtpPlain + smtpGivesUp, smtpHello + smtpLogin + smtpGivesUp}},
		{name: "neither mechanism", server: fakeSMTP{plain: smtpNoPlain, loginOpens: smtpNoLogin},
			wantErr: "5.3.3 AUTH mechanism LOGIN not available",
			sent:    []string{smtpHello + smtpPlain + smtpGivesUp, smtpHello + "AUTH LOGIN\r\n" + smtpGivesUp}},
		{name: "a LOGIN prompt for neither name nor password", server: fakeSMTP{plain: smtpNoPlain, loginOpens: "334 " + b64("Hello") + "\r\n"},
			wantErr: `unexpected LOGIN prompt: "Hello"`,
			sent:    []string{smtpHello + smtpPlain + smtpGivesUp, smtpHello + "AUTH LOGIN\r\n" + smtpGivesUp}},

		{name: "EHLO not understood", server: fakeSMTP{ehlo: smtpNotACommand, plain: smtpAccepts}, want: true,
			sent: []string{smtpHello + "HELO localhost\r\n" + smtpPlain + smtpLeaves}},
		{name: "neither EHLO nor HELO understood", server: fakeSMTP{ehlo: smtpNotACommand, helo: smtpNotACommand},
			wantErr: "5.5.2 Error: command not recognized",
			sent:    []string{smtpHello + "HELO localhost\r\n" + smtpLeaves, smtpHello + "HELO localhost\r\n" + smtpLeaves}},

		// The greeting is not a reply to AUTH: whatever its wording, it is
		// never read as a verdict on the password.
		{name: "client turned away", server: fakeSMTP{greeting: "554 5.7.1 Service unavailable; access denied\r\n" + hangsUp},
			wantErr: "5.7.1 Service unavailable; access denied", sent: []string{""}},
		{name: "another service on the port", server: fakeSMTP{greeting: "SSH-2.0-OpenSSH_9.6\r\n" + hangsUp},
			wantErr: "EOF", sent: []string{""}},
		{name: "hung up on at once", server: fakeSMTP{greeting: hangsUp},
			wantErr: "EOF", sent: []string{""}},
		{name: "hung up on during AUTH", server: fakeSMTP{plain: hangsUp, loginOpens: hangsUp},
			wantErr: "EOF", sent: []string{smtpHello + smtpPlain, smtpHello + "AUTH LOGIN\r\n"}},

		// A plaintext connection moves to TLS where the server offers it. The
		// handshake offers TLS 1.2 and up, not the older versions the
		// scanner's own TLS settings allow everywhere else. Pinned as-is.
		{name: "STARTTLS offered", server: fakeSMTP{ehlo: smtpWithStartTLS, startTLS: smtpTLSGoAhead, plain: smtpAccepts}, want: true,
			sent: []string{smtpHello + "STARTTLS\r\n" + "[TLS 1.2+]" + smtpHello + smtpPlain + smtpLeaves}},
		// The password goes out in the clear if the upgrade does not happen.
		{name: "STARTTLS offered and then refused", server: fakeSMTP{ehlo: smtpWithStartTLS, startTLS: "454 4.7.0 TLS not available due to local problem\r\n", plain: smtpAccepts}, want: true,
			sent: []string{smtpHello + "STARTTLS\r\n" + smtpPlain + smtpLeaves}},
		{name: "STARTTLS offered, LOGIN after PLAIN", server: fakeSMTP{ehlo: smtpWithStartTLS, startTLS: smtpTLSGoAhead, plain: smtpNoPlain, login: smtpAccepts}, want: true,
			sent: []string{smtpHello + "STARTTLS\r\n" + "[TLS 1.2+]" + smtpHello + smtpPlain + smtpGivesUp, smtpHello + "STARTTLS\r\n" + "[TLS 1.2+]" + smtpHello + smtpLogin + smtpLeaves}},
		// Inside TLS already, an offer of STARTTLS is not taken up.
		{name: "TLS from the first byte", overTLS: true, server: fakeSMTP{ehlo: smtpWithStartTLS, plain: smtpAccepts}, want: true,
			sent: []string{"[TLS 1.0+]" + smtpHello + smtpPlain + smtpLeaves}},
		{name: "TLS from the first byte, LOGIN after PLAIN", overTLS: true, server: fakeSMTP{ehlo: smtpWithStartTLS, plain: smtpNoPlain, login: smtpAccepts}, want: true,
			sent: []string{"[TLS 1.0+]" + smtpHello + smtpPlain + smtpGivesUp, "[TLS 1.0+]" + smtpHello + smtpLogin + smtpLeaves}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, sent := serveText(t, tc.overTLS, tc.server.serve)

			ok, err := textAttempt(t, SMTPHandler, target)
			wantVerdict(t, ok, err, tc.want, tc.wantErr)
			wantSent(t, sent, tc.sent...)
		})
	}
}

// TestSMTPHandlerTakesARefusalFromTheCodeOrWordingOfTheReply: a failed AUTH is
// a verdict on the password only if the reply has one of two codes or four
// words in it. PLAIN and LOGIN are judged alike.
func TestSMTPHandlerTakesARefusalFromTheCodeOrWordingOfTheReply(t *testing.T) {
	replies := []struct {
		name    string
		reply   string
		refusal bool
	}{
		{"the code for bad credentials", "535 5.7.8 Username and Password not accepted", true},
		{"the code for a mechanism too weak", "534 5.7.9 Application-specific password required", true},
		{"the word credentials", "530 5.7.0 Credentials rejected", true},
		{"the word denied, in capitals", "550 5.7.1 ACCESS DENIED", true},
		// What follows are not verdicts on the password, and are read as one
		// for a word in them. Pinned as-is.
		//
		// The mechanism is not offered; the next one is never tried.
		{"the word authentication, mechanism unknown", "504 5.7.4 Unrecognized authentication type", true},
		// The server does no AUTH at all.
		{"the word authentication, AUTH not enabled", "503 5.5.1 Error: authentication not enabled", true},
		// RFC 4954, section 6: the server could not check right now.
		{"the word authentication, temporary failure", "454 4.7.0 Temporary authentication failure", true},
		// The exchange was malformed.
		{"the word invalid", "501 5.5.2 Invalid base64 data", true},
		// It is the client's address that the server objects to.
		{"the word denied", "554 5.7.1 Client host rejected: Access denied", true},

		{"none of them", "451 4.3.0 Internal server error", false},
		{"none of them, mechanism not available", "504 5.3.3 AUTH mechanism not available", false},
	}

	for _, tc := range replies {
		t.Run("PLAIN answered with "+tc.name, func(t *testing.T) {
			target, sent := serveText(t, false, fakeSMTP{plain: tc.reply + "\r\n", login: smtpAccepts}.serve)

			// What is not a refusal sends the handler on to LOGIN, which this
			// server accepts.
			ok, err := textAttempt(t, SMTPHandler, target)
			wantVerdict(t, ok, err, !tc.refusal, "")
			if connections := len(sent()); (connections == 1) != tc.refusal {
				t.Errorf("the handler opened %d connection(s); refusal: %v", connections, tc.refusal)
			}
		})

		t.Run("LOGIN answered with "+tc.name, func(t *testing.T) {
			target, sent := serveText(t, false, fakeSMTP{plain: smtpNoPlain, login: tc.reply + "\r\n"}.serve)

			// What is not a refusal comes back as the error it is: the
			// reply's text, after its code.
			wantErr := ""
			if !tc.refusal {
				_, wantErr, _ = strings.Cut(tc.reply, " ")
			}
			ok, err := textAttempt(t, SMTPHandler, target)
			wantVerdict(t, ok, err, false, wantErr)
			if connections := len(sent()); connections != 2 {
				t.Errorf("the handler opened %d connection(s), want 2", connections)
			}
		})
	}
}

// TestTextHandlersGiveUpOnASilentServer: the timeout has to bound an attempt
// on a host that accepts the connection and then says nothing, and the
// attempt must not leave its connection behind.
func TestTextHandlersGiveUpOnASilentServer(t *testing.T) {
	fixedIRCNick(t)
	cases := []struct {
		name    string
		handler ModuleHandler
		sent    string // before the handler starts to wait
	}{
		{"cisco", CiscoHandler, ""},
		{"cisco-enable", CiscoEnableHandler, ""},
		{"smtp", SMTPHandler, ""},
		{"nntp", NNTPHandler, ""},
		{"nntp no-auth", NNTPNoAuthHandler, ""},
		{"irc", IRCHandler, "PASS :secret\r\nNICK tester\r\nUSER tester 0 * :tester\r\n"},
		{"irc no-password", IRCNoPasswordHandler, "NICK tester\r\nUSER tester 0 * :tester\r\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// A script with nothing in it: the server only waits for the
			// handler to hang up.
			target, sent := serveText(t, false, func(*textPeer) {})

			ok, err := textAttemptAs(t, tc.handler, target, "alice", "secret", 30*time.Millisecond)
			if ok || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("handler returned (%v, %v), want (false, a timeout)", ok, err)
			}
			wantSent(t, sent, tc.sent)
		})
	}
}

// TestSMTPHandlerGivesUpOnASilentServerAtItsSecondConnectionToo: the
// connection for LOGIN is a new one, with a deadline of its own.
func TestSMTPHandlerGivesUpOnASilentServerAtItsSecondConnectionToo(t *testing.T) {
	var connections atomic.Int32
	target, sent := serveText(t, false, func(p *textPeer) {
		if connections.Add(1) == 1 {
			fakeSMTP{plain: smtpNoPlain}.serve(p)
		}
	})

	ok, err := textAttemptAs(t, SMTPHandler, target, "alice", "secret", 100*time.Millisecond)
	if ok || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("handler returned (%v, %v), want (false, a timeout)", ok, err)
	}
	wantSent(t, sent, smtpHello+smtpPlain+smtpGivesUp, "")
}
