package modules

import (
	"fmt"
	"math/rand"
	"strings"

	"github.com/vflame6/bruter/utils"
)

// digestChallenge holds the parameters of a Digest challenge that shape the
// answer to it. It serves RTSP and SIP alike; each finds the parameters in
// its own way.
type digestChallenge struct {
	realm  string
	nonce  string
	qop    string // what the server offers; empty asks for the RFC 2069 form
	opaque string
}

// authorization returns the Authorization header value that answers the
// challenge for one request (RFC 2617, 3.2.2). When the challenge offers
// qop the answer is the qop=auth form, with a nonce count and a fresh client
// nonce; otherwise it is the older form without them.
func (c digestChallenge) authorization(username, password, method, uri string) string {
	ha1 := utils.MD5Hex(username + ":" + c.realm + ":" + password)
	ha2 := utils.MD5Hex(method + ":" + uri)

	var response, qop string
	if strings.Contains(c.qop, "auth") {
		const nc = "00000001"
		cnonce := fmt.Sprintf("%08x", rand.Uint32())
		response = utils.MD5Hex(ha1 + ":" + c.nonce + ":" + nc + ":" + cnonce + ":auth:" + ha2)
		qop = fmt.Sprintf(`, qop=auth, nc=%s, cnonce="%s"`, nc, cnonce)
	} else {
		response = utils.MD5Hex(ha1 + ":" + c.nonce + ":" + ha2)
	}

	header := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s"`,
		username, c.realm, c.nonce, uri, response) + qop
	if c.opaque != "" {
		header += fmt.Sprintf(`, opaque="%s"`, c.opaque)
	}
	return header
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
		}
	}
}
