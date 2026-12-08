package utils

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestGetTLSConfig_InsecureSkipVerify(t *testing.T) {
	cfg := GetTLSConfig()
	if !cfg.InsecureSkipVerify {
		t.Error("expected InsecureSkipVerify = true")
	}
}

func TestGetTLSConfig_MinVersion(t *testing.T) {
	cfg := GetTLSConfig()
	if cfg.MinVersion != tls.VersionTLS10 {
		t.Errorf("expected MinVersion = TLS 1.0 (%d), got %d", tls.VersionTLS10, cfg.MinVersion)
	}
}

func TestGetTLSConfig_MutationSafety(t *testing.T) {
	cfg1 := GetTLSConfig()
	cfg1.ServerName = "example.com"

	cfg2 := GetTLSConfig()
	if cfg2.ServerName == "example.com" {
		t.Error("mutating a clone should not affect subsequent clones")
	}
}

// The tests below connect to servers of the kind the tool is for: old, and
// set up without care. Go turns each of them away by default, before a
// certificate is even shown to the caller, and a target that cannot be
// reached is one whose passwords go untested without a word.

// serverCertificate makes a self-signed certificate for a test server with
// the given key.
func serverCertificate(t *testing.T, key crypto.Signer) (der []byte, parsed *x509.Certificate) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(127),
		Subject:      pkix.Name{CommonName: "device.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, parsed
}

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("making a %d-bit RSA key for the server: %v", bits, err)
	}
	return key
}

// connect runs a TLS server with the given configuration on loopback and has
// a client with the tool's configuration complete a handshake with it.
func connect(t *testing.T, server *tls.Config) error {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", server)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_ = conn.(*tls.Conn).Handshake()
		_, _ = io.Copy(io.Discard, conn)
	}()

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", listener.Addr().String(), GetTLSConfig())
	if err != nil {
		return err
	}
	return conn.Close()
}

func TestTLSReachesAServerThatOnlyKnowsRSAKeyExchange(t *testing.T) {
	key := rsaKey(t, 2048)
	der, leaf := serverCertificate(t, key)

	// What a server of fifteen years ago has to offer, and all it has.
	err := connect(t, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}},
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
		MaxVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Errorf("no connection to a server with RSA key exchange only: %v", err)
	}
}

func TestTLSReachesAServerWhoseCertificateHasANegativeSerialNumber(t *testing.T) {
	key := rsaKey(t, 2048)
	der, leaf := serverCertificate(t, key)

	// The serial number 127 is the one byte 0x7F; with its top bit set the
	// same byte is a negative number. Samba writes such a serial into the
	// certificate it makes for itself about every other time, and many a
	// device has one. The signature no longer fits, which nobody checks.
	at := bytes.Index(der, []byte{0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x7f})
	if at < 0 {
		t.Fatal("the serial number is not where the certificate was expected to have it")
	}
	der[at+7] = 0xff

	// The server is given the certificate as it was, so that it has nothing
	// to parse: the client is the one under test.
	err := connect(t, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}},
	})
	if err != nil {
		t.Errorf("no connection to a server whose certificate has a negative serial number: %v", err)
	}
}

func TestTLSReachesAServerWithAShortRSAKey(t *testing.T) {
	key := rsaKey(t, 768)
	der, leaf := serverCertificate(t, key)

	err := connect(t, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}},
	})
	if err != nil {
		t.Errorf("no connection to a server with a 768-bit RSA key: %v", err)
	}
}

func TestTLSReachesAServerThatSignsWithSHA1(t *testing.T) {
	key := rsaKey(t, 2048)
	der, leaf := serverCertificate(t, key)

	// TLS 1.2 with a handshake signed over SHA-1, which is all some servers
	// of that time do.
	err := connect(t, &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf,
			SupportedSignatureAlgorithms: []tls.SignatureScheme{tls.PKCS1WithSHA1},
		}},
		MaxVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Errorf("no connection to a server that signs its handshake with SHA-1: %v", err)
	}
}
