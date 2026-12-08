package modules

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/nakagami/firebirdsql"
	"github.com/sijms/go-ora/v2/network"
	"github.com/vflame6/bruter/logger"
	"github.com/vflame6/bruter/utils"
	"golang.org/x/crypto/ssh"
)

// Tests for the modules that share a logon path with one another: the two SSH
// modules, the four that go through database/sql, and SMPP, which dials the
// way the hand-written protocols do. Each handler runs against a server on
// loopback that speaks enough of its protocol to accept or refuse a logon.

// closesAtOnce is a server that closes every connection as soon as it is made.
func closesAtOnce(net.Conn) {}

// counted makes a scripted server keep count of the connections it holds.
func counted(open *atomic.Int32, handle func(net.Conn)) func(net.Conn) {
	return func(conn net.Conn) {
		open.Add(1)
		defer open.Add(-1)
		handle(conn)
	}
}

// stillOpen gives the connections a counted server holds a moment to end and
// returns how many did not.
func stillOpen(open *atomic.Int32) int32 {
	deadline := time.Now().Add(2 * time.Second)
	for open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	return open.Load()
}

// outcome is what a handler returned, reduced to what the scanner acts on.
type outcome struct {
	valid  bool
	failed bool // the handler returned an error
}

var (
	accepted = outcome{valid: true}
	refused  = outcome{}
	errored  = outcome{failed: true}
)

func (o outcome) String() string {
	switch o {
	case accepted:
		return "(true, nil)"
	case refused:
		return "(false, nil)"
	case errored:
		return "(false, error)"
	}
	return "(true, error)"
}

func outcomeOf(valid bool, err error) outcome {
	return outcome{valid: valid, failed: err != nil}
}

// --- SSH ---

// sshKey is a key pair generated for a test.
type sshKey struct {
	public ssh.PublicKey
	pem    string // the private key, unencrypted, in OpenSSH's PEM form
}

func newSSHKey(t *testing.T) sshKey {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	return sshKey{public: sshPublic, pem: string(pem.EncodeToMemory(block))}
}

// offer is how fakeSSH notes this key being put to it for a user.
func (k sshKey) offer(user string) string {
	return "publickey " + user + " " + ssh.FingerprintSHA256(k.public)
}

// fakeSSH is an SSH server with one account, alice, which it lets in by the
// password Autumn2026! and by one public key. It notes every credential put
// to it.
type fakeSSH struct {
	authorized ssh.PublicKey // alice's key; nil when she has none
	hostKey    ssh.Signer

	// The ways of logging on this server does not offer at all.
	noPasswords, noKeys bool
	// maxAuthTries, when set, is the number of failed logons after which the
	// server disconnects (sshd's MaxAuthTries).
	maxAuthTries int
	// acceptPassword, when set, decides in place of the account's password.
	acceptPassword func(user, password string) bool
	// algorithms, where set, are all the server knows of their kind.
	algorithms ssh.Config

	mu          sync.Mutex
	connections int
	offered     []string
}

func newFakeSSH(t *testing.T, authorized ssh.PublicKey) *fakeSSH {
	t.Helper()

	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeSSH{authorized: authorized, hostKey: hostSigner}
}

func (f *fakeSSH) note(offer string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.offered = append(f.offered, offer)
}

// seen returns how many connections were made and what was offered on them.
func (f *fakeSSH) seen() (int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connections, slices.Clone(f.offered)
}

func (f *fakeSSH) serve(raw net.Conn) {
	f.mu.Lock()
	f.connections++
	f.mu.Unlock()

	config := &ssh.ServerConfig{Config: f.algorithms, MaxAuthTries: f.maxAuthTries}
	config.AddHostKey(f.hostKey)
	if !f.noPasswords {
		config.PasswordCallback = func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			f.note("password " + conn.User() + ":" + string(password))
			ok := conn.User() == "alice" && string(password) == "Autumn2026!"
			if f.acceptPassword != nil {
				ok = f.acceptPassword(conn.User(), string(password))
			}
			if !ok {
				return nil, errors.New("wrong password")
			}
			return nil, nil
		}
	}
	if !f.noKeys {
		config.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			f.note("publickey " + conn.User() + " " + ssh.FingerprintSHA256(key))
			if conn.User() != "alice" || f.authorized == nil || !bytes.Equal(key.Marshal(), f.authorized.Marshal()) {
				return nil, errors.New("not this account's key")
			}
			return nil, nil
		}
	}

	conn, channels, requests, err := ssh.NewServerConn(raw, config)
	if err != nil {
		return // the logon was refused, or the client went away
	}
	go ssh.DiscardRequests(requests)
	go func() {
		for channel := range channels {
			_ = channel.Reject(ssh.Prohibited, "this server only answers logons")
		}
	}()
	_ = conn.Wait()
}

// sshDisconnects is a server that greets as SSH and then sends
// SSH_MSG_DISCONNECT (RFC 4253, 11.1) with the given description. It does so
// before any key exchange, while packets still travel in the clear.
func sshDisconnects(reason uint32, description string) func(net.Conn) {
	return func(conn net.Conn) {
		payload := []byte{1} // SSH_MSG_DISCONNECT
		payload = binary.BigEndian.AppendUint32(payload, reason)
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(description)))
		payload = append(payload, description...)
		payload = binary.BigEndian.AppendUint32(payload, 0) // no language tag

		// RFC 4253, 6: packet length, padding length, payload and at least
		// four bytes of padding, the whole a multiple of eight bytes.
		padding := 8 - (5+len(payload))%8
		if padding < 4 {
			padding += 8
		}
		packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
		packet = append(packet, byte(padding))
		packet = append(packet, payload...)
		packet = append(packet, make([]byte, padding)...)

		_, _ = conn.Write(append([]byte("SSH-2.0-OpenSSH_9.6\r\n"), packet...))
		// The client hangs up once it has read the message.
		_, _ = io.Copy(io.Discard, conn)
	}
}

// captureLog redirects the program's console output for the length of a test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	logger.SetOutput(&out)
	t.Cleanup(func() { logger.SetOutput(os.Stdout) })
	return &out
}

func TestSSHHandlerLogsOnWithThePassword(t *testing.T) {
	cases := []struct {
		name               string
		username, password string
		want               outcome
	}{
		{"valid password", "alice", "Autumn2026!", accepted},
		{"wrong password", "alice", "Winter2026!", refused},
		{"unknown user", "mallory", "Autumn2026!", refused},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newFakeSSH(t, nil)
			target := startServer(t, server.serve)

			if got := outcomeOf(attempt(t, SSHHandler, target, tc.username, tc.password)); got != tc.want {
				t.Errorf("handler returned %v, want %v", got, tc.want)
			}

			connections, offered := server.seen()
			if want := []string{"password " + tc.username + ":" + tc.password}; connections != 1 || !slices.Equal(offered, want) {
				t.Errorf("%d connection(s) offering %q, want one offering %q", connections, offered, want)
			}
		})
	}
}

// TestSSHHoleHandlerOffersThePasswordTwiceOnOneConnection: the check needs the
// second attempt to arrive on the connection the first one primed, so it
// cannot be two runs of the password handler.
func TestSSHHoleHandlerOffersThePasswordTwiceOnOneConnection(t *testing.T) {
	probe := "password root:" + SSHHoleProbePassword()

	cases := []struct {
		name       string
		acceptFrom int // the attempt a vulnerable server gives way at; 0 for never
		want       outcome
	}{
		{"a server that gives way on the second attempt", 2, accepted},
		{"a server that refuses both", 0, refused},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newFakeSSH(t, nil)
			attempts := 0
			server.acceptPassword = func(string, string) bool {
				attempts++
				return attempts == tc.acceptFrom
			}
			target := startServer(t, server.serve)

			if got := outcomeOf(attempt(t, SSHHoleHandler, target, "root", SSHHoleProbePassword())); got != tc.want {
				t.Errorf("handler returned %v, want %v", got, tc.want)
			}

			connections, offered := server.seen()
			if connections != 1 || !slices.Equal(offered, []string{probe, probe}) {
				t.Errorf("%d connection(s) carrying %d password attempt(s), want one carrying the probe twice", connections, len(offered))
			}
		})
	}
}

func TestSSHKeyHandlerLogsOnWithTheKey(t *testing.T) {
	account, stranger := newSSHKey(t), newSSHKey(t)

	keyFile := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyFile, []byte(account.pem), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		username  string
		key       string // what the module is given in place of a password
		want      outcome
		wantOffer string
	}{
		{"the account's key, given as PEM", "alice", account.pem, accepted, account.offer("alice")},
		{"the account's key, given as a file", "alice", keyFile, accepted, account.offer("alice")},
		{"a key the server does not know", "alice", stranger.pem, refused, stranger.offer("alice")},
		{"the key of another account", "mallory", account.pem, refused, account.offer("mallory")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newFakeSSH(t, account.public)
			target := startServer(t, server.serve)

			if got := outcomeOf(attempt(t, SSHKeyHandler, target, tc.username, tc.key)); got != tc.want {
				t.Errorf("handler returned %v, want %v", got, tc.want)
			}

			connections, offered := server.seen()
			if want := []string{tc.wantOffer}; connections != 1 || !slices.Equal(offered, want) {
				t.Errorf("%d connection(s) offering %q, want one offering %q", connections, offered, want)
			}
		})
	}
}

// TestSSHKeyHandlerOpensAKeyEncryptedWithAnEmptyPassphrase: a key file can be
// encrypted and still have no passphrase to ask for.
func TestSSHKeyHandlerOpensAKeyEncryptedWithAnEmptyPassphrase(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	block, err := x509.EncryptPEMBlock(rand.Reader, "EC PRIVATE KEY", der, nil, x509.PEMCipherAES128) //nolint:staticcheck // the only way to write the legacy encrypted PEM that such key files use
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	server := newFakeSSH(t, public)
	target := startServer(t, server.serve)

	if got := outcomeOf(attempt(t, SSHKeyHandler, target, "alice", string(pem.EncodeToMemory(block)))); got != accepted {
		t.Errorf("handler returned %v, want %v", got, accepted)
	}
}

// TestSSHKeyHandlerRefusesKeyMaterialItCannotLoadWithoutConnecting: a key
// that cannot be read or parsed counts as a refused credential, and the
// target is not contacted over it. The reachability probe leans on this: it
// submits a placeholder path and must come back without an error.
func TestSSHKeyHandlerRefusesKeyMaterialItCannotLoadWithoutConnecting(t *testing.T) {
	dir := t.TempDir()
	notAKey := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(notAKey, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte("a passphrase"))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		key  string
	}{
		{"a file that does not exist", filepath.Join(dir, "missing")},
		{"a directory", dir},
		{"no value at all", ""},
		{"a file that holds no key", notAKey},
		{"PEM that holds no key", "-----BEGIN OPENSSH PRIVATE KEY-----\nbm90IGEga2V5\n-----END OPENSSH PRIVATE KEY-----\n"},
		{"a key behind a passphrase", string(pem.EncodeToMemory(protected))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newFakeSSH(t, nil)
			target := startServer(t, server.serve)

			if got := outcomeOf(attempt(t, SSHKeyHandler, target, "alice", tc.key)); got != refused {
				t.Errorf("handler returned %v, want %v", got, refused)
			}
			if connections, _ := server.seen(); connections != 0 {
				t.Errorf("the target was contacted %d time(s) over a key that cannot be used", connections)
			}
		})
	}
}

// TestSSHModulesOfferTheAlgorithmsOldServersNeed: the devices these modules
// are pointed at are often years behind, so both offer the key exchanges,
// ciphers, MACs and host key signatures that the library has retired and no
// longer offers unless asked.
func TestSSHModulesOfferTheAlgorithmsOldServersNeed(t *testing.T) {
	account := newSSHKey(t)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	sha1Signer, err := ssh.NewSignerWithAlgorithms(rsaSigner.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		configure func(*fakeSSH)
	}{
		{"key exchange", func(f *fakeSSH) {
			f.algorithms.KeyExchanges = []string{ssh.InsecureKeyExchangeDH1SHA1}
		}},
		{"cipher", func(f *fakeSSH) {
			f.algorithms.Ciphers = []string{ssh.InsecureCipherAES128CBC}
		}},
		{"MAC", func(f *fakeSSH) {
			// A MAC is only negotiated for a cipher that does not bring its own.
			f.algorithms.Ciphers = []string{ssh.CipherAES128CTR}
			f.algorithms.MACs = []string{ssh.InsecureHMACSHA196}
		}},
		{"host key signature", func(f *fakeSSH) { f.hostKey = sha1Signer }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newFakeSSH(t, account.public)
			tc.configure(server)
			target := startServer(t, server.serve)

			if got := outcomeOf(attempt(t, SSHHandler, target, "alice", "Autumn2026!")); got != accepted {
				t.Errorf("password module returned %v, want %v", got, accepted)
			}
			if got := outcomeOf(attempt(t, SSHKeyHandler, target, "alice", account.pem)); got != accepted {
				t.Errorf("key module returned %v, want %v", got, accepted)
			}
		})
	}
}

// TestSSHModulesHangUpAfterALogon: a logon that succeeded leaves a session
// open on the server until the client closes it.
func TestSSHModulesHangUpAfterALogon(t *testing.T) {
	account := newSSHKey(t)
	server := newFakeSSH(t, account.public)

	var open atomic.Int32
	target := startServer(t, counted(&open, server.serve))

	if got := outcomeOf(attempt(t, SSHHandler, target, "alice", "Autumn2026!")); got != accepted {
		t.Fatalf("password module returned %v, want %v", got, accepted)
	}
	if got := outcomeOf(attempt(t, SSHKeyHandler, target, "alice", account.pem)); got != accepted {
		t.Fatalf("key module returned %v, want %v", got, accepted)
	}
	if n := stillOpen(&open); n != 0 {
		t.Errorf("%d session(s) still open after the handlers returned", n)
	}
}

// TestSSHModulesReadAFailedHandshakeEachTheirOwnWay: the two modules connect
// and shake hands the same way and then part: each has its own reading of a
// handshake that did not end in a logon.
func TestSSHModulesReadAFailedHandshakeEachTheirOwnWay(t *testing.T) {
	account := newSSHKey(t)

	sshServer := func(configure func(*fakeSSH)) func(*testing.T) *Target {
		return func(t *testing.T) *Target {
			server := newFakeSSH(t, account.public)
			configure(server)
			return startServer(t, server.serve)
		}
	}
	scripted := func(handle func(net.Conn)) func(*testing.T) *Target {
		return func(t *testing.T) *Target { return startServer(t, handle) }
	}

	cases := []struct {
		name   string
		server func(*testing.T) *Target
		// What each module makes of it, given the account's real credential.
		password, key outcome
		// Whether the password module tells the operator that the server
		// takes no passwords.
		announced bool
	}{
		{
			name:     "a server that takes passwords only",
			server:   sshServer(func(f *fakeSSH) { f.noKeys = true }),
			password: accepted, key: refused,
		},
		{
			// No password was judged here: the server never let the client
			// offer one. A whole wordlist would be spent the same way.
			name:     "a server that takes keys only",
			server:   sshServer(func(f *fakeSSH) { f.noPasswords = true }),
			password: errored, key: accepted, announced: true,
		},
		{
			name:     "a server that says it has no method to offer",
			server:   scripted(sshDisconnects(14, "No supported authentication methods available")),
			password: errored, key: refused, announced: true,
		},
		{
			name:     "a server that says it takes keys only",
			server:   scripted(sshDisconnects(14, "Permission denied (publickey).")),
			password: errored, key: refused, announced: true,
		},
		{
			name:     "a server that says it takes keys and one more method",
			server:   scripted(sshDisconnects(14, "Permission denied (publickey,keyboard-interactive).")),
			password: errored, key: refused, announced: true,
		},
		{
			// sshd with MaxAuthTries 1: it answers the one wrong password it
			// allows by disconnecting, and that is its verdict on the password.
			name: "a server that allows one failed logon and then disconnects",
			server: sshServer(func(f *fakeSSH) {
				f.noKeys, f.maxAuthTries, f.acceptPassword = true, 1, func(string, string) bool { return false }
			}),
			password: refused, key: refused,
		},
		{
			name:     "a server that disconnects for another reason",
			server:   scripted(sshDisconnects(11, "The server is shutting down")),
			password: errored, key: errored,
		},
		{
			name:     "a server that is not SSH",
			server:   scripted(says("220 mail.example.org ESMTP Postfix\r\n")),
			password: errored, key: errored,
		},
		{
			// What OpenSSH does to a client it is penalising for earlier
			// failures: the password was not looked at.
			name:     "a server that hangs up at once",
			server:   scripted(closesAtOnce),
			password: errored, key: errored,
		},
		{
			name:     "a port nothing listens on",
			server:   closedPort,
			password: errored, key: errored,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			log := captureLog(t)
			target := tc.server(t)

			if got := outcomeOf(attempt(t, SSHHandler, target, "alice", "Autumn2026!")); got != tc.password {
				t.Errorf("password module returned %v, want %v", got, tc.password)
			}
			announcement := "SSH server " + target.Addr() + " does not support password authentication"
			if announced := strings.Contains(log.String(), announcement); announced != tc.announced {
				t.Errorf("password module announced a server without passwords: %v, want %v (console: %q)", announced, tc.announced, log)
			}

			log.Reset()
			if got := outcomeOf(attempt(t, SSHKeyHandler, target, "alice", account.pem)); got != tc.key {
				t.Errorf("key module returned %v, want %v", got, tc.key)
			}
			if log.Len() != 0 {
				t.Errorf("key module wrote to the console: %q", log)
			}
		})
	}
}

// TestSSHModulesGiveUpOnASilentServer: the timeout has to bound the handshake
// as well as the connect, or a host that accepts the connection and then says
// nothing holds a worker for good.
func TestSSHModulesGiveUpOnASilentServer(t *testing.T) {
	account := newSSHKey(t)

	t.Run("password", func(t *testing.T) {
		withinTimeout(t, SSHHandler, &Credential{Username: "alice", Password: "Autumn2026!"})
	})
	t.Run("key", func(t *testing.T) {
		withinTimeout(t, SSHKeyHandler, &Credential{Username: "alice", Password: account.pem})
	})
}

// --- SMPP ---

// The SMPP 3.4 commands the module exchanges with an SMSC.
const (
	smppBindTransceiver     = 0x00000009
	smppBindTransceiverResp = 0x80000009
	smppUnbind              = 0x00000006
	smppUnbindResp          = 0x80000006
)

// smppPDU frames one PDU (SMPP 3.4, 3.2): command_length, command_id,
// command_status and sequence_number, then the body.
func smppPDU(command, status, sequence uint32, body string) []byte {
	pdu := binary.BigEndian.AppendUint32(nil, uint32(16+len(body)))
	pdu = binary.BigEndian.AppendUint32(pdu, command)
	pdu = binary.BigEndian.AppendUint32(pdu, status)
	pdu = binary.BigEndian.AppendUint32(pdu, sequence)
	return append(pdu, body...)
}

func readSMPPPDU(conn net.Conn) (command, sequence uint32, body string, err error) {
	header := make([]byte, 16)
	if _, err = io.ReadFull(conn, header); err != nil {
		return 0, 0, "", err
	}
	// A bind is a few dozen bytes; anything much longer is not SMPP.
	length := binary.BigEndian.Uint32(header)
	if length < 16 || length > 1024 {
		return 0, 0, "", fmt.Errorf("not an SMPP PDU: command_length %d", length)
	}
	rest := make([]byte, length-16)
	if _, err = io.ReadFull(conn, rest); err != nil {
		return 0, 0, "", err
	}
	return binary.BigEndian.Uint32(header[4:]), binary.BigEndian.Uint32(header[12:]), string(rest), nil
}

// smscSession is what a fakeSMSC saw of one connection.
type smscSession struct {
	command uint32 // the first PDU's command_id
	body    string // and its body
	unbound bool   // the client took its leave with an unbind
}

// fakeSMSC plays an SMSC as far as the bind: it answers the first PDU with a
// bind_transceiver_resp of the given status and body, and a client it let in
// may then unbind.
func fakeSMSC(status uint32, body string, sessions chan<- smscSession) func(net.Conn) {
	return func(conn net.Conn) {
		var session smscSession
		defer func() { sessions <- session }()

		command, sequence, request, err := readSMPPPDU(conn)
		if err != nil {
			return
		}
		session.command, session.body = command, request
		_, _ = conn.Write(smppPDU(smppBindTransceiverResp, status, sequence, body))
		if status != 0 {
			return
		}

		if command, sequence, _, err = readSMPPPDU(conn); err == nil && command == smppUnbind {
			session.unbound = true
			_, _ = conn.Write(smppPDU(smppUnbindResp, 0, sequence, ""))
		}
	}
}

// insideTLS makes a scripted server speak its protocol inside TLS.
func insideTLS(t *testing.T, handle func(net.Conn)) func(net.Conn) {
	t.Helper()
	certificate := newFakeNLA(t).certificate
	return func(raw net.Conn) {
		handle(tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate}}))
	}
}

// sessionOf waits for what a fakeSMSC saw of its connection.
func sessionOf(t *testing.T, sessions <-chan smscSession) smscSession {
	t.Helper()
	select {
	case session := <-sessions:
		return session
	case <-time.After(3 * time.Second):
		t.Fatal("the server saw no connection end")
		return smscSession{}
	}
}

// bind_transceiver (SMPP 3.4, 4.1.5) for alice / secret: system_id, password
// and an empty system_type as C strings, interface_version 3.4, then addr_ton,
// addr_npi and an empty address_range.
const smppBindOfAlice = "alice\x00" + "secret\x00" + "\x00" + "\x34" + "\x00\x00" + "\x00"

func TestSMPPHandlerBindsAsATransceiverAndReadsTheStatus(t *testing.T) {
	cases := []struct {
		name   string
		status uint32
		body   string // of the response; a system_id unless noted
		want   outcome
	}{
		{"ESME_ROK", 0x00, "SMSC\x00", accepted},
		{"ESME_RINVPASWD, invalid password", 0x0E, "\x00", refused},
		{"ESME_RINVSYSID, invalid system id", 0x0F, "\x00", refused},
		{"ESME_RBINDFAIL, bind failed", 0x0D, "\x00", refused},
		{"ESME_RINVBNDSTS, incorrect bind status", 0x04, "\x00", refused},
		// Pinned as found: the module's search for "invalid system" in the
		// error also catches "Invalid system_type field", which is about the
		// empty system_type the module sends and not about the account.
		{"ESME_RINVSYSTYP, invalid system type", 0x53, "\x00", refused},
		{"ESME_RSYSERR, system error", 0x08, "\x00", errored},
		{"ESME_RALYBND, already bound", 0x05, "\x00", errored},
		{"ESME_RTHROTTLED, throttled", 0x58, "\x00", errored},
		// Pinned as found: an SMSC may leave the body out of a response that
		// reports an error. The client library then fails to parse the
		// response, and a refused password comes back as an error.
		{"ESME_RINVPASWD answered with a header alone", 0x0E, "", errored},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sessions := make(chan smscSession, 1)
			target := startServer(t, fakeSMSC(tc.status, tc.body, sessions))

			if got := outcomeOf(attempt(t, SMPPHandler, target, "alice", "secret")); got != tc.want {
				t.Errorf("handler returned %v, want %v", got, tc.want)
			}

			session := sessionOf(t, sessions)
			if session.command != smppBindTransceiver || session.body != smppBindOfAlice {
				t.Errorf("first PDU: command 0x%08x with body %q, want bind_transceiver with %q", session.command, session.body, smppBindOfAlice)
			}
			if session.unbound != (tc.want == accepted) {
				t.Errorf("unbind received: %v, want one only after a successful bind", session.unbound)
			}
		})
	}
}

// TestSMPPHandlerGivesUpOnASilentServer: the client library waits for the
// answer to its bind without a limit of its own.
func TestSMPPHandlerGivesUpOnASilentServer(t *testing.T) {
	withinTimeout(t, SMPPHandler, &Credential{Username: "alice", Password: "secret"})
}

func TestSMPPHandlerReportsAServerThatIsNotAnSMSC(t *testing.T) {
	cases := []struct {
		name   string
		server func(*testing.T) *Target
	}{
		{"another protocol on the port", func(t *testing.T) *Target { return startServer(t, says("SSH-2.0-OpenSSH_9.6\r\n")) }},
		{"a server that hangs up at once", func(t *testing.T) *Target { return startServer(t, closesAtOnce) }},
		{"a port nothing listens on", closedPort},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := outcomeOf(attempt(t, SMPPHandler, tc.server(t), "alice", "secret")); got != errored {
				t.Errorf("handler returned %v, want %v", got, errored)
			}
		})
	}
}

// TestSMPPHandlerBindsInsideTLSWhenTheTargetIsEncrypted: TLS for SMPP is a
// plain wrapper around the same exchange, with no upgrade step of its own. A
// target that turns out to speak the other of the two has to come back as an
// error, which is what makes the scanner retry it in plaintext.
func TestSMPPHandlerBindsInsideTLSWhenTheTargetIsEncrypted(t *testing.T) {
	cases := []struct {
		name            string
		serverTLS       bool
		targetEncrypted bool
		status          uint32
		want            outcome
		wantBind        bool // the bind reached the SMSC
	}{
		{"TLS, bound", true, true, 0x00, accepted, true},
		{"TLS, invalid password", true, true, 0x0E, refused, true},
		{"encrypted target, plaintext SMSC", false, true, 0x00, errored, false},
		{"plaintext target, TLS SMSC", true, false, 0x00, errored, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sessions := make(chan smscSession, 1)
			serve := fakeSMSC(tc.status, "SMSC\x00", sessions)
			if tc.serverTLS {
				serve = insideTLS(t, serve)
			}
			target := startServer(t, serve)
			target.Encryption = tc.targetEncrypted

			if got := outcomeOf(attempt(t, SMPPHandler, target, "alice", "secret")); got != tc.want {
				t.Errorf("handler returned %v, want %v", got, tc.want)
			}

			session := sessionOf(t, sessions)
			if bound := session.command == smppBindTransceiver && session.body == smppBindOfAlice; bound != tc.wantBind {
				t.Errorf("the SMSC read command 0x%08x with body %q; a bind for alice: %v, want %v", session.command, session.body, bound, tc.wantBind)
			}
		})
	}
}

// TestSMPPHandlerGivesATLSHandshakeTheDialersTimeout: a server that takes the
// connection and never answers the handshake must not hold a worker for
// longer than a connection is allowed, and that is the dialer's timeout
// whatever deadline the run as a whole is under.
func TestSMPPHandlerGivesATLSHandshakeTheDialersTimeout(t *testing.T) {
	contexts := map[string]func() (context.Context, context.CancelFunc){
		"a run without a deadline": func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		},
		// The MCP server runs every scan under one.
		"a run with a distant deadline": func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), time.Minute)
		},
	}

	for name, newContext := range contexts {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			target := encrypted(startServer(t, func(net.Conn) { <-release }))
			// Registered after the server so that it runs first: the server's
			// own cleanup waits for this handler to return.
			t.Cleanup(func() { close(release) })

			dialer, err := utils.NewProxyAwareDialer("", "", 200*time.Millisecond, "bruter-test", nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := newContext()
			defer cancel()

			done := make(chan outcome, 1)
			go func() {
				done <- outcomeOf(SMPPHandler(ctx, dialer, 200*time.Millisecond, target, &Credential{Username: "alice", Password: "secret"}))
			}()

			select {
			case got := <-done:
				if got != errored {
					t.Errorf("handler returned %v, want %v", got, errored)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("handler is still waiting on the TLS handshake, long after the dialer's 200ms timeout")
			}
		})
	}
}

// --- MySQL ---

// The capability flags the fake server announces (MySQL client/server
// protocol, "Capabilities Flags").
const (
	mysqlLongPassword     = 0x00000001
	mysqlProtocol41       = 0x00000200
	mysqlSSL              = 0x00000800
	mysqlSecureConnection = 0x00008000
	mysqlPluginAuth       = 0x00080000
)

// mysqlPacket frames a payload: a three-byte length, least significant first,
// and a sequence number that counts up within one exchange.
func mysqlPacket(sequence byte, payload []byte) []byte {
	packet := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), sequence}
	return append(packet, payload...)
}

func readMySQLPacket(conn net.Conn) (sequence byte, payload []byte, err error) {
	header := make([]byte, 4)
	if _, err = io.ReadFull(conn, header); err != nil {
		return 0, nil, err
	}
	payload = make([]byte, int(header[0])|int(header[1])<<8|int(header[2])<<16)
	_, err = io.ReadFull(conn, payload)
	return header[3], payload, err
}

// mysqlError is an ERR packet. A server that turns a client away before its
// greeting has not agreed on a protocol yet and leaves the SQL state out.
func mysqlError(code uint16, sqlState, message string) []byte {
	payload := binary.LittleEndian.AppendUint16([]byte{0xff}, code)
	if sqlState != "" {
		payload = append(append(payload, '#'), sqlState...)
	}
	return append(payload, message...)
}

var mysqlOK = []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}

// mysqlNativeToken is a client's answer to a challenge under
// mysql_native_password: SHA1(password) XOR SHA1(challenge + SHA1(SHA1(password))),
// and nothing at all for an empty password.
func mysqlNativeToken(password string, challenge []byte) []byte {
	if password == "" {
		return nil
	}
	hashed := sha1.Sum([]byte(password))
	twice := sha1.Sum(hashed[:])
	mask := sha1.Sum(append(slices.Clone(challenge), twice[:]...))

	token := make([]byte, len(hashed))
	for i := range token {
		token[i] = hashed[i] ^ mask[i]
	}
	return token
}

// fakeMySQL is a MySQL server with one account that logs on with
// mysql_native_password. It notes how each connection went.
type fakeMySQL struct {
	user, password string
	// certificate makes the server offer TLS, as the protocol has it: asked
	// for by the client in plaintext, before it says who it is.
	certificate *tls.Certificate
	// turnAway, when set, is sent in place of the greeting.
	turnAway []byte
	// refusal replaces the ERR 1045 a bad logon is answered with.
	refusal []byte

	mu          sync.Mutex
	connections int
	logons      []string // "tls" or "plain", the user, and whether the server let it in
	commands    []byte   // the commands sent after a logon
}

func (f *fakeMySQL) note(logon string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logons = append(f.logons, logon)
}

// seen returns the connections made, the logons on them and the commands that
// followed.
func (f *fakeMySQL) seen() (int, []string, []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connections, slices.Clone(f.logons), slices.Clone(f.commands)
}

func (f *fakeMySQL) serve(conn net.Conn) {
	f.mu.Lock()
	f.connections++
	f.mu.Unlock()

	if f.turnAway != nil {
		_, _ = conn.Write(mysqlPacket(0, f.turnAway))
		return
	}

	challenge := []byte("12345678abcdefghijkl")
	capabilities := uint32(mysqlLongPassword | mysqlProtocol41 | mysqlSecureConnection | mysqlPluginAuth)
	if f.certificate != nil {
		capabilities |= mysqlSSL
	}

	// Protocol::HandshakeV10.
	greeting := append([]byte{10}, "8.0.36\x00"...)
	greeting = binary.LittleEndian.AppendUint32(greeting, 1) // connection id
	greeting = append(append(greeting, challenge[:8]...), 0)
	greeting = binary.LittleEndian.AppendUint16(greeting, uint16(capabilities))
	greeting = append(greeting, 45) // utf8mb4
	greeting = binary.LittleEndian.AppendUint16(greeting, 2)
	greeting = binary.LittleEndian.AppendUint16(greeting, uint16(capabilities>>16))
	greeting = append(greeting, byte(len(challenge)+1))
	greeting = append(greeting, make([]byte, 10)...)
	greeting = append(append(greeting, challenge[8:]...), 0)
	greeting = append(greeting, "mysql_native_password\x00"...)
	if _, err := conn.Write(mysqlPacket(0, greeting)); err != nil {
		return
	}

	// Protocol::HandshakeResponse41: capabilities, packet size, character set
	// and 23 reserved bytes, then the user and the answer to the challenge.
	sequence, response, err := readMySQLPacket(conn)
	if err != nil || len(response) < 32 {
		return
	}
	transport := "plain"
	if len(response) == 32 && binary.LittleEndian.Uint32(response)&mysqlSSL != 0 {
		// Protocol::SSLRequest is the same header with nothing after it.
		conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*f.certificate}})
		transport = "tls"
		if sequence, response, err = readMySQLPacket(conn); err != nil || len(response) < 32 {
			return
		}
	}
	user, rest, _ := bytes.Cut(response[32:], []byte{0})
	if len(rest) == 0 || len(rest) < 1+int(rest[0]) {
		return
	}
	token := rest[1 : 1+int(rest[0])]

	if string(user) != f.user || !bytes.Equal(token, mysqlNativeToken(f.password, challenge)) {
		f.note(transport + " " + string(user) + ": refused")
		refusal := f.refusal
		if refusal == nil {
			refusal = mysqlError(1045, "28000", "Access denied for user '"+string(user)+"'@'127.0.0.1' (using password: YES)")
		}
		_, _ = conn.Write(mysqlPacket(sequence+1, refusal))
		return
	}
	f.note(transport + " " + string(user) + ": let in")
	_, _ = conn.Write(mysqlPacket(sequence+1, mysqlOK))

	for {
		_, command, err := readMySQLPacket(conn)
		if err != nil || len(command) == 0 {
			return
		}
		f.mu.Lock()
		f.commands = append(f.commands, command[0])
		f.mu.Unlock()
		if command[0] != 0x0e { // anything but COM_PING ends the session
			return
		}
		_, _ = conn.Write(mysqlPacket(1, mysqlOK))
	}
}

func TestMySQLHandlerLogsOnAndReadsTheServersAnswer(t *testing.T) {
	tooManyConnections := mysqlError(1040, "", "Too many connections")
	hostNotAllowed := mysqlError(1130, "", "Host '127.0.0.1' is not allowed to connect to this MySQL server")
	socketOnly := mysqlError(1698, "28000", "Access denied for user 'root'@'localhost'")
	locked := mysqlError(3118, "HY000", "Access denied for user 'root'@'127.0.0.1'. Account is locked.")

	cases := []struct {
		name               string
		server             *fakeMySQL
		username, password string
		want               outcome
		wantLogon          string // "" when the client must not get as far as a logon
	}{
		{
			name:     "valid password",
			server:   &fakeMySQL{user: "root", password: "Autumn2026!"},
			username: "root", password: "Autumn2026!",
			want: accepted, wantLogon: "plain root: let in",
		},
		{
			name:     "wrong password",
			server:   &fakeMySQL{user: "root", password: "Autumn2026!"},
			username: "root", password: "Winter2026!",
			want: refused, wantLogon: "plain root: refused",
		},
		{
			name:     "unknown user",
			server:   &fakeMySQL{user: "root", password: "Autumn2026!"},
			username: "mallory", password: "Autumn2026!",
			want: refused, wantLogon: "plain mallory: refused",
		},
		{
			name:     "an account without a password",
			server:   &fakeMySQL{user: "root", password: ""},
			username: "root", password: "",
			want: accepted, wantLogon: "plain root: let in",
		},
		{
			// The password is spliced into a data source name, where these
			// characters separate its parts.
			name:     "a password full of punctuation",
			server:   &fakeMySQL{user: "root", password: `p@ss:w/rd?tls=true#(x)`},
			username: "root", password: `p@ss:w/rd?tls=true#(x)`,
			want: accepted, wantLogon: "plain root: let in",
		},
		{
			name:     "refused in other words that deny access",
			server:   &fakeMySQL{user: "root", password: "Autumn2026!", refusal: socketOnly},
			username: "root", password: "Winter2026!",
			want: refused, wantLogon: "plain root: refused",
		},
		{
			// Pinned as found: the server says the account is locked, which
			// no password changes, and the module reads "Access denied" as
			// this password being wrong.
			name:     "a locked account",
			server:   &fakeMySQL{user: "root", password: "Autumn2026!", refusal: locked},
			username: "root", password: "Winter2026!",
			want: refused, wantLogon: "plain root: refused",
		},
		{
			// Not about the account: the server has no room for the client.
			name:     "too many connections",
			server:   &fakeMySQL{turnAway: tooManyConnections},
			username: "root", password: "Autumn2026!",
			want: errored,
		},
		{
			name:     "a client host the server does not serve",
			server:   &fakeMySQL{turnAway: hostNotAllowed},
			username: "root", password: "Autumn2026!",
			want: errored,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := startServer(t, tc.server.serve)

			if got := outcomeOf(attempt(t, MySQLHandler, target, tc.username, tc.password)); got != tc.want {
				t.Errorf("handler returned %v, want %v", got, tc.want)
			}

			// One attempt is one logon: a retry would cost the account a
			// second failure for the same guess.
			connections, logons, _ := tc.server.seen()
			wantLogons := []string{}
			if tc.wantLogon != "" {
				wantLogons = append(wantLogons, tc.wantLogon)
			}
			if connections != 1 || !slices.Equal(logons, wantLogons) {
				t.Errorf("%d connection(s) with logons %q, want one with %q", connections, logons, wantLogons)
			}
		})
	}
}

// TestMySQLHandlerAsksForTLSWhenTheTargetIsEncrypted: MySQL upgrades to TLS
// inside its own protocol. An encrypted target that offers none is an error,
// and the password is not sent to it in the clear.
func TestMySQLHandlerAsksForTLSWhenTheTargetIsEncrypted(t *testing.T) {
	certificate := newFakeNLA(t).certificate

	cases := []struct {
		name            string
		serverTLS       bool
		targetEncrypted bool
		want            outcome
		wantLogons      []string
	}{
		{"encrypted target, server with TLS", true, true, accepted, []string{"tls root: let in"}},
		{"encrypted target, server without TLS", false, true, errored, []string{}},
		{"plaintext target, server with TLS", true, false, accepted, []string{"plain root: let in"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := &fakeMySQL{user: "root", password: "Autumn2026!"}
			if tc.serverTLS {
				server.certificate = &certificate
			}
			target := startServer(t, server.serve)
			target.Encryption = tc.targetEncrypted

			if got := outcomeOf(attempt(t, MySQLHandler, target, "root", "Autumn2026!")); got != tc.want {
				t.Errorf("handler returned %v, want %v", got, tc.want)
			}
			if _, logons, _ := server.seen(); !slices.Equal(logons, tc.wantLogons) {
				t.Errorf("logons = %q, want %q", logons, tc.wantLogons)
			}
		})
	}
}

// TestMySQLHandlerPingsOnceAndClosesItsConnection: the handle the module opens
// is a connection pool, which keeps its connection until it is closed.
func TestMySQLHandlerPingsOnceAndClosesItsConnection(t *testing.T) {
	var open atomic.Int32
	server := &fakeMySQL{user: "root", password: "Autumn2026!"}
	target := startServer(t, counted(&open, server.serve))

	// The module also limits the lifetime of a pooled connection to its
	// timeout. A long one keeps that from closing the connection for it.
	ok, err := MySQLHandler(context.Background(), testDialer(t), time.Minute, target, &Credential{Username: "root", Password: "Autumn2026!"})
	if got := outcomeOf(ok, err); got != accepted {
		t.Fatalf("handler returned %v, want %v", got, accepted)
	}
	if n := stillOpen(&open); n != 0 {
		t.Errorf("%d connection(s) still open after the handler returned", n)
	}
	// COM_PING, then COM_QUIT.
	if _, _, commands := server.seen(); !bytes.Equal(commands, []byte{0x0e, 0x01}) {
		t.Errorf("commands after the logon = % x, want a ping and a quit (0e 01)", commands)
	}
}

// --- Microsoft SQL Server ---

// tdsPacket frames one TDS message as a single packet (MS-TDS 2.2.3.1): type,
// status, the length including this header, and four bytes clients ignore.
func tdsPacket(kind byte, payload []byte) []byte {
	packet := []byte{kind, 0x01} // end of message
	packet = binary.BigEndian.AppendUint16(packet, uint16(8+len(payload)))
	packet = append(packet, 0, 0, 1, 0)
	return append(packet, payload...)
}

// readTDSPacket reads a message that fits one packet, as a logon does.
func readTDSPacket(conn net.Conn) (kind byte, payload []byte, err error) {
	header := make([]byte, 8)
	if _, err = io.ReadFull(conn, header); err != nil {
		return 0, nil, err
	}
	length := int(binary.BigEndian.Uint16(header[2:]))
	if length < 8 || header[1]&0x01 == 0 {
		return 0, nil, fmt.Errorf("not a single-packet TDS message: % x", header)
	}
	payload = make([]byte, length-8)
	_, err = io.ReadFull(conn, payload)
	return header[0], payload, err
}

// tdsDone is a DONE token, which ends every response.
func tdsDone(status uint16) []byte {
	token := binary.LittleEndian.AppendUint16([]byte{0xfd}, status)
	token = binary.LittleEndian.AppendUint16(token, 0) // current command
	return binary.LittleEndian.AppendUint64(token, 0)  // row count
}

// tdsError is an ERROR token and the DONE that reports a failed request.
func tdsError(number uint32, message string) []byte {
	body := binary.LittleEndian.AppendUint32(nil, number)
	body = append(body, 1, 14) // state and severity class
	body = binary.LittleEndian.AppendUint16(body, uint16(len(utf16le(message))/2))
	body = append(body, utf16le(message)...)
	body = append(body, 0, 0)                        // no server name, no procedure name
	body = binary.LittleEndian.AppendUint32(body, 1) // line number

	token := binary.LittleEndian.AppendUint16([]byte{0xaa}, uint16(len(body)))
	return append(append(token, body...), tdsDone(0x0002)...)
}

// tdsLoginAck is a LOGINACK token for TDS 7.4 and the DONE that follows it.
func tdsLoginAck() []byte {
	body := []byte{1, 0x74, 0x00, 0x00, 0x04} // T-SQL interface, TDS 7.4
	body = append(body, byte(len("fake")))
	body = append(body, utf16le("fake")...)
	body = append(body, 16, 0, 0, 0) // program version

	token := binary.LittleEndian.AppendUint16([]byte{0xad}, uint16(len(body)))
	return append(append(token, body...), tdsDone(0)...)
}

// login7Field returns the string a LOGIN7 message (MS-TDS 2.2.6.4) points to
// with the offset and length found at the given position of its header.
func login7Field(login []byte, at int) []byte {
	if len(login) < at+4 {
		return nil
	}
	offset := int(binary.LittleEndian.Uint16(login[at:]))
	length := 2 * int(binary.LittleEndian.Uint16(login[at+2:]))
	if offset+length > len(login) {
		return nil
	}
	return login[offset : offset+length]
}

// preloginOption returns the value of one option of a PRELOGIN message
// (MS-TDS 2.2.6.5): a table of token, offset and length that FF ends, with
// the values after it.
func preloginOption(message []byte, token byte) []byte {
	for at := 0; at+5 <= len(message) && message[at] != 0xff; at += 5 {
		offset := int(binary.BigEndian.Uint16(message[at+1:]))
		length := int(binary.BigEndian.Uint16(message[at+3:]))
		if message[at] == token && offset+length <= len(message) {
			return message[offset : offset+length]
		}
	}
	return nil
}

// What a client can say about encryption in PRELOGIN.
const (
	tdsEncryptOff    = 0x00 // for the logon only, if the server can
	tdsEncryptNotSup = 0x02 // not at all
)

// fakeMSSQL is a SQL Server with one SQL login. It offers no encryption, so
// that the logon it is sent can be read. It notes every logon.
type fakeMSSQL struct {
	user, password string
	// answer, when set, is what every logon is answered with, in place of the
	// server's own verdict.
	answer []byte

	mu          sync.Mutex
	connections int
	encryption  []byte   // what each client said about encryption
	logons      []string // "user:password"
}

// seen returns how many connections were made, what the clients said about
// encryption and the logons they sent.
func (f *fakeMSSQL) seen() (int, []byte, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connections, slices.Clone(f.encryption), slices.Clone(f.logons)
}

func (f *fakeMSSQL) serve(conn net.Conn) {
	f.mu.Lock()
	f.connections++
	f.mu.Unlock()

	kind, prelogin, err := readTDSPacket(conn)
	if err != nil || kind != 0x12 {
		return
	}
	f.mu.Lock()
	f.encryption = append(f.encryption, preloginOption(prelogin, 0x01)...)
	f.mu.Unlock()
	// The answer has the same shape (MS-TDS 2.2.6.5).
	_, _ = conn.Write(tdsPacket(0x04, []byte{
		0x00, 0x00, 0x0b, 0x00, 0x06, // VERSION: six bytes at offset 11
		0x01, 0x00, 0x11, 0x00, 0x01, // ENCRYPTION: one byte at offset 17
		0xff,
		16, 0, 0x10, 0x00, 0, 0, // SQL Server 2022
		tdsEncryptNotSup,
	}))

	kind, login, err := readTDSPacket(conn)
	if err != nil || kind != 0x10 {
		return
	}
	user := fromUTF16LE(login7Field(login, 40))
	// The password is sent with the two halves of each byte swapped and the
	// result XORed with A5.
	hidden := slices.Clone(login7Field(login, 44))
	for i, b := range hidden {
		b ^= 0xa5
		hidden[i] = b<<4 | b>>4
	}
	password := fromUTF16LE(hidden)

	f.mu.Lock()
	f.logons = append(f.logons, user+":"+password)
	f.mu.Unlock()

	switch {
	case f.answer != nil:
		_, _ = conn.Write(tdsPacket(0x04, f.answer))
		return
	case user != f.user || password != f.password:
		_, _ = conn.Write(tdsPacket(0x04, tdsError(18456, "Login failed for user '"+user+"'.")))
		return
	}
	_, _ = conn.Write(tdsPacket(0x04, tdsLoginAck()))

	// What follows is the ping, a SQL batch.
	for {
		if kind, _, err := readTDSPacket(conn); err != nil || kind != 0x01 {
			return
		}
		_, _ = conn.Write(tdsPacket(0x04, tdsDone(0)))
	}
}

func TestMSSQLHandlerLogsOnAndReadsTheServersAnswer(t *testing.T) {
	mustChange := tdsError(18488, "Login failed for user 'sa'.  Reason: The password of the account must be changed.")
	noRoom := tdsError(17809, "Could not connect because the maximum number of '1' user connections has already been reached.")

	cases := []struct {
		name               string
		server             *fakeMSSQL
		username, password string
		encrypted          bool
		want               outcome
		wantLogon          string
	}{
		{
			name:     "valid password",
			server:   &fakeMSSQL{user: "sa", password: "Autumn2026!"},
			username: "sa", password: "Autumn2026!",
			want: accepted, wantLogon: "sa:Autumn2026!",
		},
		{
			// Until a target is known to be plaintext the module leaves
			// encryption to the driver, which asks for it for the logon and
			// goes without when the server has none.
			name:     "valid password, target not yet known to be plaintext",
			server:   &fakeMSSQL{user: "sa", password: "Autumn2026!"},
			username: "sa", password: "Autumn2026!", encrypted: true,
			want: accepted, wantLogon: "sa:Autumn2026!",
		},
		{
			name:     "wrong password",
			server:   &fakeMSSQL{user: "sa", password: "Autumn2026!"},
			username: "sa", password: "Winter2026!",
			want: refused, wantLogon: "sa:Winter2026!",
		},
		{
			name:     "unknown login",
			server:   &fakeMSSQL{user: "sa", password: "Autumn2026!"},
			username: "mallory", password: "Autumn2026!",
			want: refused, wantLogon: "mallory:Autumn2026!",
		},
		{
			// The credential travels inside a URL.
			name:     "a password full of punctuation",
			server:   &fakeMSSQL{user: "sa", password: `p@ss:w/rd?x=1&y#%41+z`},
			username: "sa", password: `p@ss:w/rd?x=1&y#%41+z`,
			want: accepted, wantLogon: `sa:p@ss:w/rd?x=1&y#%41+z`,
		},
		{
			// A space is the one character that escaping for a query string
			// gets wrong in the user part of a URL: it would arrive as a plus.
			name:     "the right password, which has a space in it",
			server:   &fakeMSSQL{user: "sa", password: "Autumn 2026!"},
			username: "sa", password: "Autumn 2026!",
			want: accepted, wantLogon: "sa:Autumn 2026!",
		},
		{
			// Pinned as found: the server only says this to a client that
			// gave the right password, and the module reads "Login failed".
			name:     "the right password, which the server wants changed",
			server:   &fakeMSSQL{user: "sa", password: "Autumn2026!", answer: mustChange},
			username: "sa", password: "Autumn2026!",
			want: refused, wantLogon: "sa:Autumn2026!",
		},
		{
			// Not about the login: the server has no room for the client.
			name:     "no connections left",
			server:   &fakeMSSQL{user: "sa", password: "Autumn2026!", answer: noRoom},
			username: "sa", password: "Autumn2026!",
			want: errored, wantLogon: "sa:Autumn2026!",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := startServer(t, tc.server.serve)
			target.Encryption = tc.encrypted

			if got := outcomeOf(attempt(t, MSSQLHandler, target, tc.username, tc.password)); got != tc.want {
				t.Errorf("handler returned %v, want %v", got, tc.want)
			}

			// One attempt is one logon: a retry would cost the account a
			// second failure for the same guess.
			connections, encryption, logons := tc.server.seen()
			if want := []string{tc.wantLogon}; connections != 1 || !slices.Equal(logons, want) {
				t.Errorf("%d connection(s) with logons %q, want one with %q", connections, logons, want)
			}
			wantEncryption := []byte{tdsEncryptNotSup}
			if tc.encrypted {
				wantEncryption = []byte{tdsEncryptOff}
			}
			if !bytes.Equal(encryption, wantEncryption) {
				t.Errorf("the client's word on encryption = % x, want % x", encryption, wantEncryption)
			}
		})
	}
}

func TestMSSQLHandlerClosesItsConnection(t *testing.T) {
	var open atomic.Int32
	server := &fakeMSSQL{user: "sa", password: "Autumn2026!"}
	target := startServer(t, counted(&open, server.serve))

	if got := outcomeOf(attempt(t, MSSQLHandler, target, "sa", "Autumn2026!")); got != accepted {
		t.Fatalf("handler returned %v, want %v", got, accepted)
	}
	if n := stillOpen(&open); n != 0 {
		t.Errorf("%d connection(s) still open after the handler returned", n)
	}
}

// --- Firebird ---

// firebirdAnswers is a Firebird server that answers a connection request
// with an op_response carrying one error code in its status vector. A real
// server first runs the key exchange that proves the password; the fake goes
// straight to how that ends.
func firebirdAnswers(gdsCode uint32) func(net.Conn) {
	return func(conn net.Conn) {
		if _, err := conn.Read(make([]byte, 4096)); err != nil { // op_connect
			return
		}
		reply := binary.BigEndian.AppendUint32(nil, 9)        // op_response
		reply = append(reply, make([]byte, 16)...)            // object handle, object id, no data
		reply = binary.BigEndian.AppendUint32(reply, 1)       // isc_arg_gds
		reply = binary.BigEndian.AppendUint32(reply, gdsCode) //
		reply = binary.BigEndian.AppendUint32(reply, 0)       // isc_arg_end
		_, _ = conn.Write(reply)
		// The client hangs up once it has read the error.
		_, _ = io.Copy(io.Discard, conn)
	}
}

func TestFirebirdHandlerReadsTheServersError(t *testing.T) {
	cases := []struct {
		name    string
		gdsCode uint32
		want    outcome
	}{
		// "Your user name and password are not defined."
		{"isc_login", firebirdsql.ISCLogin, refused},
		{"isc_unavailable, unavailable database", firebirdsql.ISCUnavailable, errored},
		{"isc_connect_reject, connection rejected by remote interface", firebirdsql.ISCConnectReject, errored},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var connections atomic.Int32
			answer := firebirdAnswers(tc.gdsCode)
			target := startServer(t, func(conn net.Conn) {
				connections.Add(1)
				answer(conn)
			})

			if got := outcomeOf(attempt(t, FirebirdHandler, target, "SYSDBA", "masterkey")); got != tc.want {
				t.Errorf("handler returned %v, want %v", got, tc.want)
			}
			if n := connections.Load(); n != 1 {
				t.Errorf("%d connections for one attempt, want 1", n)
			}
		})
	}
}

// --- the modules that go through database/sql ---

// sqlModules are the handlers that open a database/sql handle and ping it.
// Oracle's does too, and is not among them because it never gets as far as a
// server (TestOracleHandlerFailsBeforeItConnects).
var sqlModules = map[string]ModuleHandler{
	"mysql":    MySQLHandler,
	"mssql":    MSSQLHandler,
	"firebird": FirebirdHandler,
}

// stubConnector is a database/sql connector whose connections come from a
// function, so that a test decides how a ping ends.
type stubConnector func(ctx context.Context) (driver.Conn, error)

func (c stubConnector) Connect(ctx context.Context) (driver.Conn, error) { return c(ctx) }
func (c stubConnector) Driver() driver.Driver                            { return nil }

// stubConn is a connection that can only be closed.
type stubConn struct{ closed *atomic.Bool }

func (c stubConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c stubConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }
func (c stubConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestPingSQLTurnsAPingIntoAVerdictAndClosesTheHandle(t *testing.T) {
	denied := errors.New("logon denied")
	unreachable := errors.New("no route to host")
	reading := func(err error, _ bool) bool { return err == denied }

	cases := []struct {
		name    string
		pingErr error
		want    bool
		wantErr error
	}{
		{"the ping succeeds", nil, true, nil},
		{"the ping fails with what the module calls a refusal", denied, false, nil},
		{"the ping fails in any other way", unreachable, false, unreachable},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var connected, closed atomic.Bool
			db := sql.OpenDB(stubConnector(func(context.Context) (driver.Conn, error) {
				if tc.pingErr != nil {
					return nil, tc.pingErr
				}
				connected.Store(true)
				return stubConn{&closed}, nil
			}))

			ok, err := pingSQL(context.Background(), db, time.Second, reading)
			if ok != tc.want || err != tc.wantErr {
				t.Errorf("pingSQL returned (%v, %v), want (%v, %v)", ok, err, tc.want, tc.wantErr)
			}
			if connected.Load() && !closed.Load() {
				t.Error("the connection the ping opened was left open")
			}
			if err := db.Ping(); err == nil || !strings.Contains(err.Error(), "database is closed") {
				t.Errorf("the handle can still be used after pingSQL: Ping returned %v", err)
			}
		})
	}
}

// TestPingSQLTellsTheModuleWhetherItsTimeWasUp: an error that comes back once
// the attempt's time is over may be about that and nothing else, so the module
// is told, and a ping is not waited for any longer than that.
func TestPingSQLTellsTheModuleWhetherItsTimeWasUp(t *testing.T) {
	unreachable := errors.New("no route to host")
	fails := func(context.Context) (driver.Conn, error) { return nil, unreachable }
	// A server that takes the connection and says nothing.
	waits := func(ctx context.Context) (driver.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	cases := []struct {
		name        string
		connect     stubConnector
		timeout     time.Duration
		cancelAfter time.Duration // the run is cancelled then; 0 for never
		wantExpired bool
	}{
		{"an error within the time allowed", fails, time.Minute, 0, false},
		{"the time allowed runs out", waits, 50 * time.Millisecond, 0, true},
		{"the run is cancelled", waits, time.Minute, 50 * time.Millisecond, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancelAfter > 0 {
				time.AfterFunc(tc.cancelAfter, cancel)
			}

			type told struct {
				outcome
				asked, expired bool
			}
			done := make(chan told, 1)
			go func() {
				var got told
				got.outcome = outcomeOf(pingSQL(ctx, sql.OpenDB(tc.connect), tc.timeout, func(_ error, expired bool) bool {
					got.asked, got.expired = true, expired
					return false
				}))
				done <- got
			}()

			select {
			case got := <-done:
				if got.outcome != errored {
					t.Errorf("pingSQL returned %v, want %v", got.outcome, errored)
				}
				if !got.asked || got.expired != tc.wantExpired {
					t.Errorf("the module was asked: %v, and told its time was up: %v, want %v", got.asked, got.expired, tc.wantExpired)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("pingSQL is still waiting on the ping")
			}
		})
	}
}

// dialRefused is the error of a refused connection to a port, as the net
// package words it: "dial tcp 10.0.0.5:<port>: connect: connection refused".
func dialRefused(port int) error {
	return &net.OpError{
		Op: "dial", Net: "tcp",
		Addr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 5), Port: port},
		Err:  os.NewSyscallError("connect", syscall.ECONNREFUSED),
	}
}

// TestSQLRefusalsAreReadFromTheErrorText: a driver reports a refused logon as
// an error like any other, and each module picks it out by what the error
// says. The errors here are of the drivers' own types and carry the servers'
// wording.
func TestSQLRefusalsAreReadFromTheErrorText(t *testing.T) {
	const late = true // the ping's time was up when the error came back

	mysqlDenied := &mysql.MySQLError{Number: 1045, SQLState: [5]byte{'2', '8', '0', '0', '0'}, Message: "Access denied for user 'root'@'10.0.0.9' (using password: YES)"}
	mssqlFailed := mssql.Error{Number: 18456, State: 8, Class: 14, Message: "login error: Login failed for user 'sa'."}
	firebirdLogin := &firebirdsql.FbError{GDSCodes: []int{firebirdsql.ISCLogin}, Message: "Your user name and password are not defined. Ask your database administrator to set up a Firebird login.\n"}
	oracleDenied := &network.OracleError{ErrCode: 1017, ErrMsg: "ORA-01017: invalid username/password; logon denied"}

	cases := []struct {
		module  string
		reading func(err error, expired bool) bool
		name    string
		err     error
		expired bool
		want    bool
	}{
		{"mysql", mysqlRefused, "error 1045, access denied", mysqlDenied, !late, true},
		{"mysql", mysqlRefused, "error 1045 from a server that speaks French", &mysql.MySQLError{Number: 1045, SQLState: [5]byte{'2', '8', '0', '0', '0'}, Message: "Accès refusé pour l'utilisateur: 'root'@'@10.0.0.9' (mot de passe: OUI)"}, !late, true},
		{"mysql", mysqlRefused, "error 1698, access denied to a socket-only account", &mysql.MySQLError{Number: 1698, SQLState: [5]byte{'2', '8', '0', '0', '0'}, Message: "Access denied for user 'root'@'localhost'"}, !late, true},
		{"mysql", mysqlRefused, "error 1040, too many connections", &mysql.MySQLError{Number: 1040, Message: "Too many connections"}, !late, false},
		{"mysql", mysqlRefused, "a connection that broke", mysql.ErrInvalidConn, !late, false},
		{"mysql", mysqlRefused, "a ping that ran out of time", context.DeadlineExceeded, late, false},
		{"mysql", mysqlRefused, "a port nothing listens on", dialRefused(3306), !late, false},
		// Pinned as found: the number is looked for anywhere in the error, and
		// a network error names the address, so an unreachable server on such
		// a port reads as one that refused the password.
		{"mysql", mysqlRefused, "a port nothing listens on, with 1045 in its number", dialRefused(31045), !late, true},

		{"mssql", mssqlRefused, "error 18456, login failed", mssqlFailed, !late, true},
		{"mssql", mssqlRefused, "error 18456 from a server that speaks German", mssql.Error{Number: 18456, State: 8, Class: 14, Message: "login error: Fehler bei der Anmeldung für den Benutzer 'sa'."}, !late, true},
		{"mssql", mssqlRefused, "error 18452, login from an untrusted domain", mssql.Error{Number: 18452, Message: "login error: Login failed. The login is from an untrusted domain and cannot be used with Integrated authentication."}, !late, true},
		{"mssql", mssqlRefused, "error 17809, no connections left", mssql.Error{Number: 17809, Message: "login error: Could not connect because the maximum number of '1' user connections has already been reached."}, !late, false},
		{"mssql", mssqlRefused, "a connection that broke", io.EOF, !late, false},
		{"mssql", mssqlRefused, "a ping that ran out of time", context.DeadlineExceeded, late, false},
		{"mssql", mssqlRefused, "a port nothing listens on", dialRefused(1433), !late, false},
		// Pinned as found, as for MySQL.
		{"mssql", mssqlRefused, "a port nothing listens on, numbered 18456", dialRefused(18456), !late, true},

		{"firebird", firebirdRefused, "isc_login, user name and password not defined", firebirdLogin, !late, true},
		{"firebird", firebirdRefused, "isc_login_error, error during login", &firebirdsql.FbError{GDSCodes: []int{firebirdsql.ISCLoginError}, Message: "Error occurred during login, please check server firebird.log for details\n"}, !late, true},
		// Pinned as found: the server cannot open its own user database, a
		// fault no credential causes or cures, and the word "password" in
		// its complaint makes that a refused logon.
		{"firebird", firebirdRefused, "isc_psw_attach, the server's user database is out of reach", &firebirdsql.FbError{GDSCodes: []int{firebirdsql.ISCPswAttach}, Message: "cannot attach to password database\n"}, !late, true},
		{"firebird", firebirdRefused, "isc_unavailable, unavailable database", &firebirdsql.FbError{GDSCodes: []int{firebirdsql.ISCUnavailable}, Message: "unavailable database\n"}, !late, false},
		{"firebird", firebirdRefused, "a connection that broke", io.EOF, !late, false},
		{"firebird", firebirdRefused, "a ping that ran out of time", context.DeadlineExceeded, late, false},
		{"firebird", firebirdRefused, "a port nothing listens on", dialRefused(3050), !late, false},

		{"oracle", oracleRefused, "ORA-01017, logon denied", oracleDenied, !late, true},
		{"oracle", oracleRefused, "ORA-01017 from a server that speaks German", &network.OracleError{ErrCode: 1017, ErrMsg: "ORA-01017: Benutzername/Kennwort ungültig; Anmeldung abgelehnt"}, !late, true},
		{"oracle", oracleRefused, "ORA-00988, missing or invalid password", &network.OracleError{ErrCode: 988, ErrMsg: "ORA-00988: missing or invalid password(s)"}, !late, true},
		// Pinned as found: the server says this to a client whose password
		// was right, and the module reads "logon denied".
		{"oracle", oracleRefused, "ORA-01045, the right password for a user who may not open a session", &network.OracleError{ErrCode: 1045, ErrMsg: "ORA-01045: user SCOTT lacks CREATE SESSION privilege; logon denied"}, !late, true},
		{"oracle", oracleRefused, "ORA-28000, account locked", &network.OracleError{ErrCode: 28000, ErrMsg: "ORA-28000: The account is locked."}, !late, false},
		{"oracle", oracleRefused, "ORA-12514, service unknown to the listener", network.NewOracleError(12514), !late, false},
		{"oracle", oracleRefused, "what the driver says of the module's connection string", errors.New("empty SID and service name"), !late, false},
		{"oracle", oracleRefused, "a ping that ran out of time", context.DeadlineExceeded, late, false},
		{"oracle", oracleRefused, "a port nothing listens on", dialRefused(1521), !late, false},

		// Pinned as found: the modules differ on a refusal that comes back
		// when the ping's time is already up. MySQL and MSSQL read it for
		// what it says; Firebird and Oracle do not read an error that late.
		{"mysql", mysqlRefused, "access denied, as the time runs out", mysqlDenied, late, true},
		{"mssql", mssqlRefused, "login failed, as the time runs out", mssqlFailed, late, true},
		{"firebird", firebirdRefused, "isc_login, as the time runs out", firebirdLogin, late, false},
		{"oracle", oracleRefused, "ORA-01017, as the time runs out", oracleDenied, late, false},
	}

	for _, tc := range cases {
		t.Run(tc.module+"/"+tc.name, func(t *testing.T) {
			if got := tc.reading(tc.err, tc.expired); got != tc.want {
				t.Errorf("%q read as a refused logon: %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestSQLHandlersReportAServerThatIsNotTheirs: only the database can turn a
// password down. Calling anything else a refusal would use up the wordlist on
// a port that is closed or belongs to another service.
func TestSQLHandlersReportAServerThatIsNotTheirs(t *testing.T) {
	servers := map[string]func(*testing.T) *Target{
		"another protocol on the port":   func(t *testing.T) *Target { return startServer(t, says("SSH-2.0-OpenSSH_9.6\r\n")) },
		"a server that hangs up at once": func(t *testing.T) *Target { return startServer(t, closesAtOnce) },
		"a port nothing listens on": func(t *testing.T) *Target {
			// A dial error names the port, and the MySQL module takes "1045"
			// anywhere in an error for the server's refusal (pinned in
			// TestSQLRefusalsAreReadFromTheErrorText). Keep it out of this one.
			target := closedPort(t)
			for strings.Contains(strconv.Itoa(target.Port), "1045") {
				target = closedPort(t)
			}
			return target
		},
	}

	for module, handler := range sqlModules {
		for name, server := range servers {
			for _, useTLS := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/tls=%v", module, name, useTLS), func(t *testing.T) {
					target := server(t)
					target.Encryption = useTLS

					if got := outcomeOf(attempt(t, handler, target, "alice", "secret")); got != errored {
						t.Errorf("handler returned %v, want %v", got, errored)
					}
				})
			}
		}
	}
}

// TestSQLHandlersGiveUpOnASilentServerWhenTheirTimeIsUp: the timeout has to
// bound the logon as well as the connection, or one host that accepts
// connections and says nothing stalls a worker for good.
func TestSQLHandlersGiveUpOnASilentServerWhenTheirTimeIsUp(t *testing.T) {
	// MSSQL is left out: the module gives its driver the timeout in whole
	// seconds, and one short enough for a test comes out as none.
	for _, module := range []string{"mysql", "firebird"} {
		t.Run(module, func(t *testing.T) {
			release := make(chan struct{})
			target := startServer(t, func(net.Conn) { <-release })
			// Registered after the server so that it runs first: the server's
			// own cleanup waits for this handler to return.
			t.Cleanup(func() { close(release) })

			done := make(chan outcome, 1)
			go func() {
				done <- outcomeOf(sqlModules[module](context.Background(), testDialer(t), 200*time.Millisecond, target, &Credential{Username: "alice", Password: "secret"}))
			}()

			select {
			case got := <-done:
				if got != errored {
					t.Errorf("handler returned %v, want %v", got, errored)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("handler is still waiting on a silent server, long after its 200ms timeout")
			}
		})
	}
}

// TestSQLHandlersStopWhenTheRunIsCancelled: the context a handler is given is
// the run's, and an attempt that is waiting on a server has to end with it
// rather than sit out its own timeout.
func TestSQLHandlersStopWhenTheRunIsCancelled(t *testing.T) {
	for _, module := range []string{"mysql", "firebird"} {
		t.Run(module, func(t *testing.T) {
			release := make(chan struct{})
			target := startServer(t, func(net.Conn) { <-release })
			t.Cleanup(func() { close(release) })

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			time.AfterFunc(50*time.Millisecond, cancel)

			done := make(chan outcome, 1)
			go func() {
				done <- outcomeOf(sqlModules[module](ctx, testDialer(t), 30*time.Second, target, &Credential{Username: "alice", Password: "secret"}))
			}()

			select {
			case got := <-done:
				if got != errored {
					t.Errorf("handler returned %v, want %v", got, errored)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("handler is still waiting on the server, long after the run was cancelled")
			}
		})
	}
}

// TestOracleHandlerFailsBeforeItConnects is pinned as found: the connection
// string the module builds names no service, and the driver turns that down
// before it dials. Every attempt is an error and no server is ever contacted,
// so nothing else about this module can be shown against a server.
func TestOracleHandlerFailsBeforeItConnects(t *testing.T) {
	var connections atomic.Int32
	target := startServer(t, func(net.Conn) { connections.Add(1) })

	ok, err := attempt(t, OracleHandler, target, "system", "oracle")
	if ok || err == nil || !strings.Contains(err.Error(), "empty SID and service name") {
		t.Errorf("handler returned (%v, %v), want the driver's error about a missing service name", ok, err)
	}
	if n := connections.Load(); n != 0 {
		t.Errorf("the target was contacted %d time(s), want none", n)
	}
}

// --- the dialer ---

// behindADeadProxy is a dialer set to connect through a SOCKS proxy that is
// not there: whatever goes through it fails, and whatever reaches a server
// anyway did not go through it.
func behindADeadProxy(t *testing.T) *utils.ProxyAwareDialer {
	t.Helper()
	dialer, err := utils.NewProxyAwareDialer(closedPort(t).Addr(), "", 2*time.Second, "bruter-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	return dialer
}

// dialCase is a handler that connects through the dialer it is given, and
// what to run it with.
type dialCase struct {
	name      string
	handler   ModuleHandler
	password  string
	encrypted bool
}

func dialCases(t *testing.T) []dialCase {
	return []dialCase{
		{"ssh", SSHHandler, "secret", false},
		{"ssh-hole", SSHHoleHandler, "secret", false},
		{"sshkey", SSHKeyHandler, newSSHKey(t).pem, false},
		{"smpp", SMPPHandler, "secret", false},
		{"smpp over TLS", SMPPHandler, "secret", true},
		{"mysql", MySQLHandler, "secret", false},
		{"mysql over TLS", MySQLHandler, "secret", true},
		{"mssql", MSSQLHandler, "secret", false},
		{"mssql over TLS", MSSQLHandler, "secret", true},
	}
}

// TestHandlersConnectThroughTheDialerTheyAreGiven: the dialer carries the
// operator's proxy and source interface. A handler that connects any other
// way sends its logons from an address the operator did not choose.
func TestHandlersConnectThroughTheDialerTheyAreGiven(t *testing.T) {
	for _, tc := range dialCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			var connections atomic.Int32
			target := startServer(t, func(net.Conn) { connections.Add(1) })
			target.Encryption = tc.encrypted

			ok, err := tc.handler(context.Background(), behindADeadProxy(t), 2*time.Second, target, &Credential{Username: "alice", Password: tc.password})
			if ok || err == nil || !strings.Contains(err.Error(), "socks connect") {
				t.Errorf("handler returned (%v, %v), want the proxy's connection error", ok, err)
			}
			if n := connections.Load(); n != 0 {
				t.Errorf("the target was reached %d time(s) around the proxy", n)
			}
		})
	}
}

// TestHandlersDoNotConnectOnceTheRunIsCancelled: a handler dials under the
// context of the run, so a run that has been stopped opens no more
// connections.
func TestHandlersDoNotConnectOnceTheRunIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for _, tc := range dialCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			var connections atomic.Int32
			target := startServer(t, func(net.Conn) { connections.Add(1) })
			target.Encryption = tc.encrypted

			ok, err := tc.handler(ctx, testDialer(t), 2*time.Second, target, &Credential{Username: "alice", Password: tc.password})
			if ok || !errors.Is(err, context.Canceled) {
				t.Errorf("handler returned (%v, %v), want the cancellation as its error", ok, err)
			}
			if n := connections.Load(); n != 0 {
				t.Errorf("the target was reached %d time(s) after the run was cancelled", n)
			}
		})
	}
}

// TestHandlersWhoseDriverDialsOnItsOwnDoNotGoAroundTheProxy: the Firebird and
// Neo4j drivers open their connections themselves and take no dialer. Run
// with --proxy or --iface, these modules would connect straight from an
// address the operator did not choose, so they decline instead.
func TestHandlersWhoseDriverDialsOnItsOwnDoNotGoAroundTheProxy(t *testing.T) {
	handlers := map[string]ModuleHandler{
		"firebird":            FirebirdHandler,
		"neo4j":               Neo4jHandler,
		"neo4j no-auth check": Neo4jNoAuthHandler,
	}

	bound, err := utils.NewProxyAwareDialer("", "", 2*time.Second, "bruter-test", net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	dialers := map[string]struct {
		dialer  *utils.ProxyAwareDialer
		reached bool // the handler may connect
	}{
		"behind a proxy":        {behindADeadProxy(t), false},
		"bound to an interface": {bound, false},
		"with neither":          {testDialer(t), true},
	}

	for module, handler := range handlers {
		for name, tc := range dialers {
			t.Run(module+"/"+name, func(t *testing.T) {
				var connections atomic.Int32
				target := startServer(t, func(net.Conn) { connections.Add(1) })

				ok, err := handler(context.Background(), tc.dialer, 500*time.Millisecond, target, &Credential{Username: "alice", Password: "secret"})
				if ok {
					t.Fatalf("handler returned (%v, %v) for a server that hangs up", ok, err)
				}
				if reached := connections.Load() > 0; reached != tc.reached {
					t.Errorf("the target was reached: %v, want %v (error: %v)", reached, tc.reached, err)
				}
				if !tc.reached && (err == nil || !strings.Contains(err.Error(), "--proxy")) {
					t.Errorf("error = %v, want it to say that the module cannot be used with --proxy or --iface", err)
				}
			})
		}
	}
}

// TestADeclinedModuleSaysSoOnTheConsole: a handler's error reaches the console
// in debug mode only, and a run that found nothing would read as "nothing to
// find". The reason a module cannot run at all is printed, once.
func TestADeclinedModuleSaysSoOnTheConsole(t *testing.T) {
	warned.Clear()
	log := captureLog(t)
	target := startServer(t, closesAtOnce)

	for range 3 {
		_, _ = FirebirdHandler(context.Background(), behindADeadProxy(t), time.Second, target, &Credential{Username: "alice", Password: "secret"})
	}

	const notice = "firebird: the client library connects on its own, so the module cannot be used with --proxy or --iface"
	if got := strings.Count(log.String(), notice); got != 1 {
		t.Errorf("the console holds the notice %d time(s), want once: %q", got, log)
	}
}
