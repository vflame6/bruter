package modules

import (
	"bufio"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/vflame6/bruter/utils"
)

// TeamSpeakHandler is an implementation of ModuleHandler for TeamSpeak 3 ServerQuery.
// Connects on port 10011, reads the TS3 banner, logs in, and parses the error response.
func TeamSpeakHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
	addr := target.Addr()

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	reader := bufio.NewReader(conn)

	// Read banner — first line must be "TS3".
	line1, err := reader.ReadString('\n')
	if err != nil {
		return false, err
	}
	if !strings.Contains(line1, "TS3") {
		return false, fmt.Errorf("not a TS3 server: %q", strings.TrimSpace(line1))
	}

	// The second line is the welcome message, unless the server has banned
	// the client's address: then it is an error line, and all there is.
	line2, _ := reader.ReadString('\n')
	if id, message, found := ts3Error(line2); found && id != 0 {
		return false, fmt.Errorf("teamspeak: %s", message)
	}

	// Send login command.
	if _, err = fmt.Fprintf(conn, "login %s %s\n", ts3Escape(credential.Username), ts3Escape(credential.Password)); err != nil {
		return false, err
	}

	// Read response lines until we see "error id=".
	var respLines []string
	for {
		line, err := reader.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			respLines = append(respLines, trimmed)
		}
		if strings.Contains(line, "error id=") {
			break
		}
		if err != nil {
			break
		}
	}
	response := strings.Join(respLines, " ")

	// Every command is answered with an error line; its id is the verdict.
	const invalidLogin = 520 // "invalid loginname or password"
	id, message, found := ts3Error(response)
	switch {
	case !found:
		return false, fmt.Errorf("unexpected TS3 response: %s", response)
	case id == 0:
		return true, nil
	case id == invalidLogin:
		return false, nil
	default:
		// A ban for too many wrong passwords, flood protection: the server
		// answers every login alike now, whatever the password.
		return false, fmt.Errorf("teamspeak: %s", message)
	}
}

// ts3Escaper writes a value the way a ServerQuery command carries one: a
// command is a line of words, so whatever would end a word or the line is
// escaped (ServerQuery manual, "Escaping").
var ts3Escaper = strings.NewReplacer(
	`\`, `\\`, `/`, `\/`, ` `, `\s`, `|`, `\p`,
	"\a", `\a`, "\b", `\b`, "\f", `\f`, "\n", `\n`, "\r", `\r`, "\t", `\t`, "\v", `\v`,
)

func ts3Escape(value string) string {
	return ts3Escaper.Replace(value)
}

// ts3Error reads the error line that ends a ServerQuery reply:
// "error id=<number> msg=<text> [extra_msg=<text>]", in which a space is
// written as "\s". It returns the id and the text.
func ts3Error(reply string) (id int, message string, found bool) {
	_, line, found := strings.Cut(reply, "error id=")
	if !found {
		return 0, "", false
	}
	digits, rest, _ := strings.Cut(line, " ")
	id, err := strconv.Atoi(strings.TrimSpace(digits))
	if err != nil {
		return 0, "", false
	}

	var parts []string
	for field := range strings.FieldsSeq(rest) {
		if _, text, ok := strings.Cut(field, "msg="); ok {
			parts = append(parts, strings.ReplaceAll(text, `\s`, " "))
		}
	}
	return id, strings.Join(parts, ": "), true
}
