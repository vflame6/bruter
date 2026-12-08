package modules

import (
	"crypto/sha256"
	"fmt"
	"math/rand"
	"slices"
	"strings"

	"github.com/vflame6/bruter/utils"
)

// digestChallenge holds the parameters of a Digest challenge that shape the
// answer to it. It serves RTSP and SIP alike; each finds the parameters in
// its own way.
type digestChallenge struct {
	realm     string
	nonce     string
	qop       string // what the server offers; empty asks for the RFC 2069 form
	opaque    string
	algorithm string // as the server wrote it; empty stands for MD5
}

// hash returns the hash function of the challenge's algorithm, and whether
// it is the "-sess" variant, in which the key is bound to the two nonces. It
// fails for an algorithm the module does not have.
func (c digestChallenge) hash() (hash func(string) string, session bool, err error) {
	name, session := strings.CutSuffix(strings.ToUpper(c.algorithm), "-SESS")
	switch name {
	case "", "MD5":
		return utils.MD5Hex, session, nil
	case "SHA-256":
		return func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }, session, nil
	}
	return nil, false, fmt.Errorf("digest: the server asks for the %s algorithm, which this module does not have (%w)", c.algorithm, ErrNothingToTest)
}

// answerable reports whether the module can answer the challenge at all.
func (c digestChallenge) answerable() bool {
	_, _, err := c.hash()
	return err == nil && c.nonce != ""
}

// protection picks the quality of protection to answer with from those the
// server offers: "auth" where it is among them, "auth-int" where that is all
// there is, and "" for a challenge without the parameter.
func (c digestChallenge) protection() string {
	offered := strings.FieldsFunc(c.qop, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	switch {
	case slices.Contains(offered, "auth"):
		return "auth"
	case slices.Contains(offered, "auth-int"):
		return "auth-int"
	}
	return ""
}

// authorization returns the Authorization header value that answers the
// challenge for one request without a body (RFC 2617, 3.2.2, and RFC 7616
// for SHA-256). When the challenge offers qop the answer carries a nonce
// count and a fresh client nonce; otherwise it is the older form without
// them. It fails for a challenge whose algorithm the module does not have.
func (c digestChallenge) authorization(username, password, method, uri string) (string, error) {
	hash, session, err := c.hash()
	if err != nil {
		return "", err
	}
	const nc = "00000001"
	cnonce := fmt.Sprintf("%08x", rand.Uint32())

	ha1 := hash(username + ":" + c.realm + ":" + password)
	if session {
		ha1 = hash(ha1 + ":" + c.nonce + ":" + cnonce)
	}

	qop := c.protection()
	ha2 := hash(method + ":" + uri)
	if qop == "auth-int" {
		// With the hash of the body, which these requests do not have.
		ha2 = hash(method + ":" + uri + ":" + hash(""))
	}

	var response, extra string
	switch {
	case qop != "":
		response = hash(ha1 + ":" + c.nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)
		extra = fmt.Sprintf(`, qop=%s, nc=%s, cnonce="%s"`, qop, nc, cnonce)
	default:
		response = hash(ha1 + ":" + c.nonce + ":" + ha2)
		if session {
			extra = fmt.Sprintf(`, cnonce="%s"`, cnonce)
		}
	}

	header := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s"`,
		username, c.realm, c.nonce, uri, response) + extra
	if c.algorithm != "" {
		// A server that names the algorithm has it named back to it.
		header += ", algorithm=" + c.algorithm
	}
	if c.opaque != "" {
		header += fmt.Sprintf(`, opaque="%s"`, c.opaque)
	}
	return header, nil
}

// preferDigestChallenge decides between two challenges of one response, the
// one kept so far and the next: a server may send one for each algorithm it
// takes, the one it would rather have first (RFC 7616, 3.7). The first that
// can be answered is kept.
func preferDigestChallenge(kept, next digestChallenge) digestChallenge {
	if kept.answerable() {
		return kept
	}
	return next
}

// parseDigestChallenge reads the parameters of a Digest challenge from the
// value of a WWW-Authenticate header: the scheme name, then name=value pairs
// separated by commas (RFC 7235, 2.1). A value in quotes may hold commas and
// equals signs, and a quote escaped with a backslash does not end it. Values
// are kept as they were sent, escapes included.
func parseDigestChallenge(header string) digestChallenge {
	var challenge digestChallenge
	// The scheme name comes first; the parameters follow the space after it.
	_, rest, _ := strings.Cut(strings.TrimSpace(header), " ")

	for {
		equals := strings.IndexByte(rest, '=')
		if equals < 0 {
			return challenge
		}
		// Whatever stands before the name, back to the last comma, is a
		// parameter without a value and of no interest.
		name := rest[:equals]
		name = strings.ToLower(strings.TrimSpace(name[strings.LastIndexByte(name, ',')+1:]))
		rest = strings.TrimLeft(rest[equals+1:], " \t")

		var value string
		if strings.HasPrefix(rest, `"`) {
			end := 1
			for end < len(rest) && rest[end] != '"' {
				if rest[end] == '\\' {
					end++
				}
				end++
			}
			end = min(end, len(rest))
			value, rest = rest[1:end], rest[min(end+1, len(rest)):]
		} else {
			value, rest, _ = strings.Cut(rest, ",")
			value = strings.TrimSpace(value)
		}

		switch name {
		case "realm":
			challenge.realm = value
		case "nonce":
			challenge.nonce = value
		case "qop":
			challenge.qop = value
		case "opaque":
			challenge.opaque = value
		case "algorithm":
			challenge.algorithm = value
		}
	}
}
