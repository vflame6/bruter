package utils

import "crypto/tls"

// TLSConfig is how the tool speaks TLS to a target: to whatever is there. A
// target is not a peer to be trusted or refused. Its certificate is not
// verified, and every protocol version and cipher suite the library has is
// on offer, those it leaves out by default included: RSA key exchange, 3DES
// and RC4 are all that a server of fifteen years ago may know, and a server
// that cannot be reached is one whose passwords are not tested.
//
// The same goes for three checks the library makes whatever the
// configuration, which the godebug lines of go.mod switch off: a certificate
// with a negative serial number, an RSA key of less than 1024 bits, and a
// handshake signed over SHA-1.
var TLSConfig = &tls.Config{
	InsecureSkipVerify: true,
	MinVersion:         tls.VersionTLS10, // Allow older TLS for compatibility
	CipherSuites:       everyCipherSuite(),
}

// everyCipherSuite lists the cipher suites the library implements, the ones
// it calls insecure with the rest. The suites of TLS 1.3 are not chosen
// here: the library offers them whatever this says.
func everyCipherSuite() []uint16 {
	var ids []uint16
	for _, suite := range tls.CipherSuites() {
		ids = append(ids, suite.ID)
	}
	for _, suite := range tls.InsecureCipherSuites() {
		ids = append(ids, suite.ID)
	}
	return ids
}

// GetTLSConfig returns a clone of the base TLS config so each caller
// can safely mutate fields (e.g. ServerName) without racing other callers.
func GetTLSConfig() *tls.Config {
	return TLSConfig.Clone()
}
