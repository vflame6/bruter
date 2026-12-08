package modules

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Tests for the modules that authenticate over HTTP. Each runs the real
// handler against a local server and checks the request it sent and how it
// read the status that came back.

// seen is the last request an httpStub received.
type seen struct {
	Method      string
	URI         string
	Host        string
	User        string
	Pass        string
	HasBasic    bool
	ContentType string
	Body        string
}

// httpStub is a local HTTP server that answers every request with one status
// and body, and remembers the last request.
type httpStub struct {
	server *httptest.Server
	status int
	body   string
	// challenges are sent as WWW-Authenticate headers, one each.
	challenges []string

	mu   sync.Mutex
	last seen
}

func newHTTPStub(t *testing.T, useTLS bool, status int, body string) *httpStub {
	t.Helper()

	stub := &httpStub{status: status, body: body}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, _ := io.ReadAll(r.Body)
		user, pass, hasBasic := r.BasicAuth()

		stub.mu.Lock()
		stub.last = seen{
			Method: r.Method, URI: r.RequestURI, Host: r.Host,
			User: user, Pass: pass, HasBasic: hasBasic,
			ContentType: r.Header.Get("Content-Type"), Body: string(payload),
		}
		stub.mu.Unlock()

		for _, challenge := range stub.challenges {
			w.Header().Add("WWW-Authenticate", challenge)
		}
		w.WriteHeader(stub.status)
		_, _ = io.WriteString(w, stub.body)
	})

	if useTLS {
		stub.server = httptest.NewTLSServer(handler)
	} else {
		stub.server = httptest.NewServer(handler)
	}
	t.Cleanup(stub.server.Close)
	return stub
}

// target points at the stub the way the scanner would for a host given as
// original, which is what the Host header is derived from.
func (s *httpStub) target(t *testing.T, original string, useTLS bool) *Target {
	t.Helper()

	parsed, err := url.Parse(s.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return &Target{IP: net.ParseIP(host), Port: port, OriginalTarget: original, Encryption: useTLS}
}

// port is the port the stub listens on, as text.
func (s *httpStub) port() string {
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(s.server.URL, "https://"), "http://"))
	return port
}

func (s *httpStub) request() seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// statusModules are the handlers that decide purely on the status code of one
// request. want describes that request; valid lists the statuses that mean the
// credential (or the absence of one) was accepted.
var statusModules = []struct {
	name    string
	handler ModuleHandler
	// authenticated handlers send HTTP Basic and must report a status they do
	// not recognize as an error; the no-auth checks send no credential and
	// read anything else as "not open".
	authenticated bool
	want          seen
	valid         []int
}{
	{"http-basic", HTTPBasicHandler, true, seen{Method: "GET", URI: "/"}, []int{200}},
	{"http-basic no-auth", HTTPBasicNoAuthHandler, false, seen{Method: "GET", URI: "/"}, []int{200}},
	{"couchdb", CouchDBHandler, true, seen{Method: "GET", URI: "/_session"}, []int{200}},
	{"couchdb no-auth", CouchDBNoAuthHandler, false, seen{Method: "GET", URI: "/_session"}, []int{200}},
	{"influxdb", InfluxDBHandler, true, seen{Method: "GET", URI: "/query?q=SHOW+DATABASES"}, []int{200}},
	{"influxdb no-auth", InfluxDBNoAuthHandler, false, seen{Method: "GET", URI: "/query?q=SHOW+DATABASES"}, []int{200}},
	{"elasticsearch", ElasticsearchHandler, true, seen{Method: "GET", URI: "/_cluster/health"}, []int{200}},
	{"elasticsearch no-auth", ElasticsearchNoAuthHandler, false, seen{Method: "GET", URI: "/_cluster/health"}, []int{200}},
	{"svn", SVNHandler, true, seen{Method: "OPTIONS", URI: "/"}, []int{200, 204, 207}},
	{"svn no-auth", SVNNoAuthHandler, false, seen{Method: "OPTIONS", URI: "/"}, []int{200, 204, 207}},
	{"winrm", WinRMHandler, true, seen{
		Method: "POST", URI: "/wsman",
		ContentType: "application/soap+xml;charset=UTF-8", Body: winrmIdentifyBody,
	}, []int{200}},
}

func TestStatusModulesSendTheirRequestAndReadTheStatus(t *testing.T) {
	// Statuses every module is checked against: the ones any of them accepts,
	// the two that mean "refused", and one that means neither.
	statuses := []int{200, 204, 207, 302, 401, 403, 500}

	for _, module := range statusModules {
		for _, status := range statuses {
			t.Run(module.name+"/"+strconv.Itoa(status), func(t *testing.T) {
				stub := newHTTPStub(t, false, status, "")
				target := stub.target(t, "intranet.example:"+stub.port(), false)

				ok, err := module.handler(context.Background(), testDialer(t), 2*time.Second, target,
					&Credential{Username: "alice", Password: "s3cret"})

				accepted := false
				for _, valid := range module.valid {
					accepted = accepted || valid == status
				}
				refused := status == 401 || status == 403
				wantErr := module.authenticated && !accepted && !refused
				if ok != accepted || (err != nil) != wantErr {
					t.Errorf("status %d: handler returned (%v, %v), want (%v, error: %v)", status, ok, err, accepted, wantErr)
				}

				want := module.want
				want.Host = "intranet.example:" + stub.port()
				if module.authenticated {
					want.User, want.Pass, want.HasBasic = "alice", "s3cret", true
				}
				if got := stub.request(); got != want {
					t.Errorf("request:\n got %+v\nwant %+v", got, want)
				}
			})
		}
	}
}

// TestStatusModulesTellARefusalFromAServerThatTakesAnotherKindOfLogon: a 401
// is the server's verdict on a Basic credential only where Basic is what it
// asks for. One that asks for Negotiate, NTLM or a token has not looked at
// the credential, and answers the right one the same: Windows Remote
// Management does, unless it is set up otherwise.
func TestStatusModulesTellARefusalFromAServerThatTakesAnotherKindOfLogon(t *testing.T) {
	cases := []struct {
		name       string
		challenges []string
		asksFor    string // what the console names, "" where the 401 is a refusal
	}{
		{"Basic asked for", []string{`Basic realm="WSMAN"`}, ""},
		{"Basic among others", []string{"Negotiate", "Kerberos", `Basic realm="WSMAN"`}, ""},
		{"basic in another case", []string{`BASIC realm="x"`}, ""},
		{"no challenge at all", nil, ""},
		{"Negotiate and Kerberos only", []string{"Negotiate", "Kerberos"}, "Negotiate, Kerberos"},
		{"NTLM only", []string{"NTLM"}, "NTLM"},
		{"Digest only", []string{`Digest realm="intranet", nonce="abc123"`}, "Digest"},
		{"a token", []string{`Bearer realm="api"`}, "Bearer"},
	}

	for _, module := range statusModules {
		if !module.authenticated {
			continue
		}
		for _, tc := range cases {
			t.Run(module.name+"/"+tc.name, func(t *testing.T) {
				warned.Clear()
				log := captureLog(t)
				stub := newHTTPStub(t, false, 401, "")
				stub.challenges = tc.challenges
				target := stub.target(t, "intranet.example:"+stub.port(), false)

				var ok bool
				var err error
				for range 2 {
					ok, err = module.handler(context.Background(), testDialer(t), 2*time.Second, target,
						&Credential{Username: "alice", Password: "s3cret"})
				}

				if tc.asksFor == "" {
					if ok || err != nil || log.Len() != 0 {
						t.Errorf("handler returned (%v, %v) and the console says %q, want a refusal and nothing said", ok, err, log)
					}
					return
				}
				if ok || !errors.Is(err, ErrNothingToTest) {
					t.Errorf("handler returned (%v, %v), want an error that says there is nothing to test", ok, err)
				}
				want := "the server asks for " + tc.asksFor + " credentials"
				if got := strings.Count(log.String(), want); got != 1 {
					t.Errorf("the console says %q %d time(s), want once: %q", want, got, log)
				}
			})
		}
	}
}

func TestStatusModulesUseHTTPSWhenTheTargetIsEncrypted(t *testing.T) {
	for _, module := range statusModules {
		t.Run(module.name, func(t *testing.T) {
			stub := newHTTPStub(t, true, 200, "")
			target := stub.target(t, "intranet.example", true)

			ok, err := module.handler(context.Background(), testDialer(t), 2*time.Second, target,
				&Credential{Username: "alice", Password: "s3cret"})
			if !ok || err != nil {
				t.Errorf("handler returned (%v, %v) against an HTTPS server, want (true, nil)", ok, err)
			}
		})
	}
}

// TestHostHeaderFollowsHowTheTargetWasGiven: a target given by name has to
// reach the server under that name, or name-based virtual hosts answer for the
// wrong site. The port belongs in the header whenever it is not the scheme's
// default (RFC 9110, section 7.2).
func TestHostHeaderFollowsHowTheTargetWasGiven(t *testing.T) {
	stub := newHTTPStub(t, false, 200, "")
	address := "127.0.0.1:" + stub.port()

	cases := []struct {
		name     string
		original string
		wantHost string
	}{
		{"bare address", "127.0.0.1", address},
		{"address with port", address, address},
		{"name", "intranet.example", "intranet.example:" + stub.port()},
		{"name with port", "intranet.example:" + stub.port(), "intranet.example:" + stub.port()},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := stub.target(t, tc.original, false)
			if _, err := HTTPBasicHandler(context.Background(), testDialer(t), 2*time.Second, target, &Credential{}); err != nil {
				t.Fatalf("handler: %v", err)
			}
			if got := stub.request().Host; got != tc.wantHost {
				t.Errorf("Host header = %q, want %q", got, tc.wantHost)
			}
		})
	}
}

func TestTargetRequestNamesTheHostTheWayABrowserWould(t *testing.T) {
	cases := []struct {
		name       string
		original   string
		ip         string
		port       int
		encryption bool
		wantURL    string
		wantHost   string // "" leaves the header to the URL
	}{
		{"name on the http default port", "intranet.example", "192.0.2.10", 80, false, "http://192.0.2.10:80/x", "intranet.example"},
		{"name on the https default port", "intranet.example", "192.0.2.10", 443, true, "https://192.0.2.10:443/x", "intranet.example"},
		{"name on another port", "intranet.example:5984", "192.0.2.10", 5984, false, "http://192.0.2.10:5984/x", "intranet.example:5984"},
		{"https default port spoken in plaintext", "intranet.example:443", "192.0.2.10", 443, false, "http://192.0.2.10:443/x", "intranet.example:443"},
		{"address", "192.0.2.10", "192.0.2.10", 8080, false, "http://192.0.2.10:8080/x", ""},
		{"address with port", "192.0.2.10:8080", "192.0.2.10", 8080, false, "http://192.0.2.10:8080/x", ""},
		{"IPv6 address", "2001:db8::1", "2001:db8::1", 8080, false, "http://[2001:db8::1]:8080/x", ""},
		{"IPv6 address with port", "[2001:db8::1]:8080", "2001:db8::1", 8080, false, "http://[2001:db8::1]:8080/x", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := &Target{IP: net.ParseIP(tc.ip), Port: tc.port, OriginalTarget: tc.original, Encryption: tc.encryption}

			req, err := newTargetRequest(context.Background(), target, "GET", "/x", nil)
			if err != nil {
				t.Fatalf("newTargetRequest: %v", err)
			}
			if got := req.URL.String(); got != tc.wantURL {
				t.Errorf("URL = %q, want %q", got, tc.wantURL)
			}
			wantHost := tc.wantHost
			if wantHost == "" {
				wantHost = req.URL.Host
			}
			if req.Host != wantHost {
				t.Errorf("Host = %q, want %q", req.Host, wantHost)
			}
		})
	}
}

func TestVaultHandlerPostsThePasswordAndReadsTheBody(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		want    bool
		wantErr bool
	}{
		{"token issued", 200, `{"auth":{"client_token":"hvs.x"}}`, true, false},
		{"valid login that may not mint a root token", 400, `{"errors":["auth methods cannot create root tokens"]}`, true, false},
		{"wrong password", 400, `{"errors":["invalid username or password"]}`, false, false},
		// An empty password is turned down before anything is looked up.
		{"no password", 400, `{"errors":["missing password"]}`, false, false},
		// Neither says anything about the password.
		{"sealed", 503, `{"errors":["Vault is sealed"]}`, false, true},
		{"too many requests", 429, `{"errors":["rate limit quota exceeded"]}`, false, true},
		{"not a vault server", 200, `<html>welcome</html>`, false, true},
		{"no such page on another server", 404, `<html>not found</html>`, false, true},
		// Vault says of a path that nothing is mounted there only to a
		// request with a token, such as one that came through a proxy that
		// adds its own. There is no logon to test then.
		{"no userpass method, said to a token's holder", 404, `{"errors":["no handler for route \"auth/userpass/login/alice\". route entry not found."]}`, false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			warned.Clear()
			stub := newHTTPStub(t, false, tc.status, tc.body)
			target := stub.target(t, "vault.example:"+stub.port(), false)

			ok, err := VaultHandler(context.Background(), testDialer(t), 2*time.Second, target,
				&Credential{Username: "alice", Password: "s3cret"})
			if ok != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("handler returned (%v, %v), want (%v, error: %v)", ok, err, tc.want, tc.wantErr)
			}
			if nothing := strings.Contains(tc.body, "no handler for route"); errors.Is(err, ErrNothingToTest) != nothing {
				t.Errorf("the error says that there is nothing to test: %v, want %v (%v)", !nothing, nothing, err)
			}

			want := seen{
				Method: "POST", URI: "/v1/auth/userpass/login/alice", Host: "vault.example:" + stub.port(),
				ContentType: "application/json", Body: `{"password":"s3cret"}`,
			}
			if got := stub.request(); got != want {
				t.Errorf("request:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

// fakeVault answers logons to the userpass method the way Vault does: a
// wrong password and a user it does not have with one refusal, a user it has
// locked out, and a method that is not enabled, with another.
type fakeVault struct {
	enabled   bool              // the userpass method is
	passwords map[string]string // of the users there are
	locked    map[string]bool

	mu       sync.Mutex
	requests []string // the users logons were asked for, in order
}

func (f *fakeVault) start(t *testing.T) *Target {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, isLogin := strings.CutPrefix(r.URL.Path, "/v1/auth/userpass/login/")
		var sent struct{ Password string }
		_ = json.NewDecoder(r.Body).Decode(&sent)

		f.mu.Lock()
		f.requests = append(f.requests, user)
		f.mu.Unlock()

		switch password, known := f.passwords[user]; {
		case !isLogin || !f.enabled || f.locked[user]:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"errors":["permission denied"]}`)
		case known && password == sent.Password:
			_, _ = io.WriteString(w, `{"auth":{"client_token":"hvs.x"}}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"errors":["invalid username or password"]}`)
		}
	}))
	t.Cleanup(server.Close)

	address := server.Listener.Addr().(*net.TCPAddr)
	return &Target{IP: address.IP, Port: address.Port, OriginalTarget: address.String()}
}

// asked returns the users logons were asked for since the last call, with
// any name the module made up shown as "<made up>".
func (f *fakeVault) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	users := f.requests
	f.requests = nil
	for i, user := range users {
		if _, known := f.passwords[user]; !known && len(user) == 12 {
			users[i] = "<made up>"
		}
	}
	return users
}

// TestVaultHandlerTellsALockedUserFromAWrongPassword: Vault locks a user for
// a time after a number of wrong passwords, and answers every logon for it
// with "permission denied" while that lasts, the right password included.
// That is no refusal of the password. It is also what a server without the
// userpass method says, which a logon for a user nobody has tells apart:
// Vault has no lock for one it does not have.
func TestVaultHandlerTellsALockedUserFromAWrongPassword(t *testing.T) {
	logon := func(t *testing.T, target *Target, user, password string) outcome {
		t.Helper()
		return outcomeOf(VaultHandler(context.Background(), testDialer(t), 2*time.Second, target, &Credential{Username: user, Password: password}))
	}
	check := func(t *testing.T, what string, got, want outcome, asked, wantAsked []string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: read as %v, want %v", what, got, want)
		}
		if !slices.Equal(asked, wantAsked) {
			t.Errorf("%s: logons were asked for %q, want %q", what, asked, wantAsked)
		}
	}

	t.Run("a locked user", func(t *testing.T) {
		warned.Clear()
		log := captureLog(t)
		vault := &fakeVault{enabled: true, passwords: map[string]string{"alice": "secret", "bob": "hunter2"}, locked: map[string]bool{"alice": true}}
		target := vault.start(t)

		// The right password, as it happens. The user that was made up is
		// what shows that the method is there.
		check(t, "alice's password", logon(t, target, "alice", "secret"), notTested, vault.asked(), []string{"alice", "<made up>"})
		// Nothing more is asked about a user that is known to be locked.
		check(t, "alice's next password", logon(t, target, "alice", "another"), notTested, vault.asked(), nil)
		check(t, "bob's wrong password", logon(t, target, "bob", "wrong"), refused, vault.asked(), []string{"bob"})
		check(t, "bob's password", logon(t, target, "bob", "hunter2"), accepted, vault.asked(), []string{"bob"})

		if got := strings.Count(log.String(), "user alice is locked out"); got != 1 {
			t.Errorf("the console says so %d time(s), want once: %q", got, log)
		}
	})

	t.Run("a user locked on a server that has answered logons before", func(t *testing.T) {
		warned.Clear()
		vault := &fakeVault{enabled: true, passwords: map[string]string{"alice": "secret"}, locked: map[string]bool{}}
		target := vault.start(t)

		check(t, "a wrong password", logon(t, target, "alice", "wrong"), refused, vault.asked(), []string{"alice"})
		vault.locked["alice"] = true
		// The method is known to be there: no user has to be made up.
		check(t, "the right one, after the lock", logon(t, target, "alice", "secret"), notTested, vault.asked(), []string{"alice"})
	})

	t.Run("a server without the userpass method", func(t *testing.T) {
		warned.Clear()
		log := captureLog(t)
		vault := &fakeVault{passwords: map[string]string{}}
		target := vault.start(t)

		for range 2 {
			ok, err := VaultHandler(context.Background(), testDialer(t), 2*time.Second, target, &Credential{Username: "alice", Password: "secret"})
			if ok || !errors.Is(err, ErrNothingToTest) {
				t.Errorf("handler returned (%v, %v), want an error that says there is nothing to test", ok, err)
			}
		}
		if got := strings.Count(log.String(), "the userpass method is not enabled"); got != 1 {
			t.Errorf("the console says so %d time(s), want once: %q", got, log)
		}
	})
}

// TestVaultNoAuthHandlerAsksForWhatNeedsAToken: the check reports a server
// that answers a request without a token as if it had one, as a Vault proxy
// does that is set to add its own. The health endpoint says nothing of that:
// every Vault answers it for anybody.
func TestVaultNoAuthHandlerAsksForWhatNeedsAToken(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		want    bool
		wantErr bool
	}{
		{"answered as to a token's holder", 200, `{"request_id":"07d7","data":{"display_name":"token","policies":["root"]}}`, true, false},
		{"permission denied", 403, `{"errors":["permission denied"]}`, false, false},
		{"missing client token, as older servers say", 400, `{"errors":["missing client token"]}`, false, false},
		{"some other service", 200, `<html>welcome</html>`, false, false},
		{"no such page on another service", 404, `not found`, false, false},
		// A sealed server answers nobody, token or not.
		{"sealed", 503, `{"errors":["Vault is sealed"]}`, false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := newHTTPStub(t, false, tc.status, tc.body)
			target := stub.target(t, "vault.example:"+stub.port(), false)

			ok, err := VaultNoAuthHandler(context.Background(), testDialer(t), 2*time.Second, target, &Credential{})
			if ok != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("handler returned (%v, %v), want (%v, error: %v)", ok, err, tc.want, tc.wantErr)
			}
			want := seen{Method: "GET", URI: "/v1/auth/token/lookup-self", Host: "vault.example:" + stub.port()}
			if got := stub.request(); got != want {
				t.Errorf("request:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestHTTPFormHandlerPostsTheLoginFormWithItsDefaults(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		want    bool
		wantErr bool
	}{
		{"unauthorized", 401, false, false},
		{"forbidden", 403, false, false},
		// A plain 200 could be either the application or the login page again.
		{"page served again", 200, false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := newHTTPStub(t, false, tc.status, "")
			target := stub.target(t, "app.example", false)

			ok, err := HTTPFormHandler(context.Background(), testDialer(t), 2*time.Second, target,
				&Credential{Username: "alice", Password: "s3cret"})
			if ok != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("handler returned (%v, %v), want (%v, error: %v)", ok, err, tc.want, tc.wantErr)
			}

			want := seen{
				Method: "POST", URI: "/login", Host: "app.example:" + stub.port(),
				ContentType: "application/x-www-form-urlencoded", Body: "password=s3cret&username=alice",
			}
			if got := stub.request(); got != want {
				t.Errorf("request:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

// TestHTTPFormHandlerHonoursItsOptions covers the form description the scanner
// attaches to the target from the --form-* flags.
func TestHTTPFormHandlerHonoursItsOptions(t *testing.T) {
	cases := []struct {
		name   string
		extras map[string]string
		status int
		body   string
		want   bool
	}{
		{
			name:   "failure text present",
			extras: map[string]string{FormFailKey: "Invalid credentials"},
			status: 200, body: "<p>Invalid credentials</p>", want: false,
		},
		{
			name:   "failure text absent",
			extras: map[string]string{FormFailKey: "Invalid credentials"},
			status: 200, body: "<p>Welcome back</p>", want: true,
		},
		{
			name:   "success text present",
			extras: map[string]string{FormSuccessKey: "Welcome back"},
			status: 200, body: "<p>Welcome back</p>", want: true,
		},
		{
			name:   "success text absent",
			extras: map[string]string{FormSuccessKey: "Welcome back"},
			status: 200, body: "<p>Try again</p>", want: false,
		},
		{
			// When both are given the success text decides.
			name:   "success text outranks failure text",
			extras: map[string]string{FormSuccessKey: "Welcome back", FormFailKey: "Welcome"},
			status: 200, body: "<p>Welcome back</p>", want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := newHTTPStub(t, false, tc.status, tc.body)
			target := stub.target(t, "app.example", false)
			target.SetExtra(FormPathKey, "/auth/signin")
			target.SetExtra(FormUserKey, "login")
			target.SetExtra(FormPassKey, "pwd")
			target.SetExtra(FormExtraKey, "csrf=abc&submit=Sign+in")
			for key, value := range tc.extras {
				target.SetExtra(key, value)
			}

			ok, err := HTTPFormHandler(context.Background(), testDialer(t), 2*time.Second, target,
				&Credential{Username: "alice", Password: "s3cret"})
			if ok != tc.want || err != nil {
				t.Errorf("handler returned (%v, %v), want (%v, nil)", ok, err, tc.want)
			}

			want := seen{
				Method: "POST", URI: "/auth/signin", Host: "app.example:" + stub.port(),
				ContentType: "application/x-www-form-urlencoded",
				Body:        "csrf=abc&login=alice&pwd=s3cret&submit=Sign+in",
			}
			if got := stub.request(); got != want {
				t.Errorf("request:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

// --- redirects ---

// sessionApp is a login form the way most applications build one: the POST is
// answered with a redirect, to the landing page with a session cookie when the
// logon worked and back to the form when it did not. With flash, the error
// text travels in a cookie too; without, in the query string.
func sessionApp(t *testing.T, flash bool) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if r.PostFormValue("username") == "alice" && r.PostFormValue("password") == "Autumn2026!" {
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "good"})
				http.Redirect(w, r, "/home", http.StatusFound)
				return
			}
			if flash {
				http.SetCookie(w, &http.Cookie{Name: "flash", Value: "bad"})
				http.Redirect(w, r, "/login", http.StatusFound)
			} else {
				http.Redirect(w, r, "/login?error=1", http.StatusFound)
			}
			return
		}
		if c, err := r.Cookie("flash"); r.URL.Query().Get("error") == "1" || (err == nil && c.Value == "bad") {
			_, _ = io.WriteString(w, "<p>Invalid credentials</p>")
		}
		_, _ = io.WriteString(w, "<form>Please sign in</form>")
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err != nil || c.Value != "good" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "<h1>Welcome back</h1>")
	})

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

// targetFor points at an httptest server the way the scanner would.
func targetFor(t *testing.T, server *httptest.Server, original string) *Target {
	t.Helper()
	stub := &httpStub{server: server}
	if original == "" {
		original = "127.0.0.1:" + stub.port()
	}
	return stub.target(t, original, false)
}

func TestHTTPFormHandlerFollowsTheLoginLikeABrowser(t *testing.T) {
	cases := []struct {
		name   string
		flash  bool
		extras map[string]string
	}{
		{"no marker: landing somewhere other than the form is a logon", false, nil},
		{"success text on the landing page", false, map[string]string{FormSuccessKey: "Welcome back"}},
		{"failure text on the page the form sends back to", false, map[string]string{FormFailKey: "Invalid credentials"}},
		{"failure text kept in the session", true, map[string]string{FormFailKey: "Invalid credentials"}},
	}

	for _, tc := range cases {
		for password, want := range map[string]bool{"Autumn2026!": true, "Winter2026!": false} {
			t.Run(tc.name+"/"+password, func(t *testing.T) {
				target := targetFor(t, sessionApp(t, tc.flash), "")
				for key, value := range tc.extras {
					target.SetExtra(key, value)
				}

				ok, err := HTTPFormHandler(context.Background(), testDialer(t), 2*time.Second, target,
					&Credential{Username: "alice", Password: password})
				if ok != want || err != nil {
					t.Errorf("handler returned (%v, %v), want (%v, nil)", ok, err, want)
				}
			})
		}
	}
}

// basicAuthBehindARedirect answers / with a redirect to where, and serves /app/
// behind HTTP Basic authentication for alice.
func basicAuthBehindARedirect(t *testing.T, where string) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, where, http.StatusFound)
	})
	mux.HandleFunc("/app/", func(w http.ResponseWriter, r *http.Request) {
		if user, pass, ok := r.BasicAuth(); !ok || user != "alice" || pass != "Autumn2026!" {
			w.Header().Set("WWW-Authenticate", `Basic realm="app"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "ok")
	})

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

// TestHTTPBasicHandlerFollowsRedirectsOnlyOnTheTarget: a redirect within the
// site is followed with the credential still attached. One that leads to
// another host or scheme is a different service: following it would either
// drop the credential, and call every password wrong, or hand it to a host
// nobody asked to test.
func TestHTTPBasicHandlerFollowsRedirectsOnlyOnTheTarget(t *testing.T) {
	t.Run("within the site", func(t *testing.T) {
		for password, want := range map[string]bool{"Autumn2026!": true, "Winter2026!": false} {
			target := targetFor(t, basicAuthBehindARedirect(t, "/app/"), "")
			ok, err := attempt(t, HTTPBasicHandler, target, "alice", password)
			if ok != want || err != nil {
				t.Errorf("password %q: handler returned (%v, %v), want (%v, nil)", password, ok, err, want)
			}
		}
	})

	t.Run("within the site, by the name the target was given as", func(t *testing.T) {
		server := basicAuthBehindARedirect(t, "placeholder")
		port := (&httpStub{server: server}).port()
		// The application redirects to its own name; the connection must stay
		// on the address under test.
		server.Config.Handler = redirectRootTo(server.Config.Handler, "http://intranet.example:"+port+"/app/")
		target := targetFor(t, server, "intranet.example:"+port)

		if ok, err := attempt(t, HTTPBasicHandler, target, "alice", "Autumn2026!"); !ok || err != nil {
			t.Errorf("handler returned (%v, %v), want (true, nil)", ok, err)
		}
	})

	t.Run("to another host", func(t *testing.T) {
		var elsewhere atomic.Int32
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.Add(1) }))
		t.Cleanup(other.Close)
		// Same machine, but a different port is a different service.
		target := targetFor(t, basicAuthBehindARedirect(t, other.URL+"/app/"), "")

		ok, err := attempt(t, HTTPBasicHandler, target, "alice", "Autumn2026!")
		if ok || err == nil {
			t.Fatalf("handler returned (%v, %v), want an error naming the redirect", ok, err)
		}
		if !strings.Contains(err.Error(), other.URL) {
			t.Errorf("error = %v, want it to name %s", err, other.URL)
		}
		if n := elsewhere.Load(); n != 0 {
			t.Errorf("%d request(s) were sent to the host the redirect named", n)
		}
	})
}

// redirectRootTo wraps a handler so that / redirects to where instead.
func redirectRootTo(next http.Handler, where string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, where, http.StatusFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// TestVaultHandlerKeepsTheUsernameInOnePathSegment: the username is part of
// the URL path, where /, ? and # would otherwise turn it into a different
// request.
func TestVaultHandlerKeepsTheUsernameInOnePathSegment(t *testing.T) {
	cases := map[string]string{
		"alice":      "/v1/auth/userpass/login/alice",
		"ops/alice":  "/v1/auth/userpass/login/ops%2Falice",
		"alice?x=1":  "/v1/auth/userpass/login/alice%3Fx=1",
		"alice#frag": "/v1/auth/userpass/login/alice%23frag",
		"100%":       "/v1/auth/userpass/login/100%25",
	}

	for username, wantURI := range cases {
		t.Run(username, func(t *testing.T) {
			stub := newHTTPStub(t, false, 400, `{"errors":["invalid username or password"]}`)
			target := stub.target(t, "127.0.0.1", false)

			if ok, err := attempt(t, VaultHandler, target, username, "s3cret"); ok || err != nil {
				t.Errorf("handler returned (%v, %v), want (false, nil)", ok, err)
			}
			if got := stub.request().URI; got != wantURI {
				t.Errorf("request URI = %q, want %q", got, wantURI)
			}
		})
	}
}

// TestVaultHandlersDoNotFollowARedirectToAnotherHost: a redirect is the
// target's to send, and a POST that follows one (307) carries the password
// with it. The host it names was not chosen by anyone running the scan.
func TestVaultHandlersDoNotFollowARedirectToAnotherHost(t *testing.T) {
	handlers := map[string]ModuleHandler{"login": VaultHandler, "no-auth check": VaultNoAuthHandler}

	for name, handler := range handlers {
		t.Run(name, func(t *testing.T) {
			var elsewhere atomic.Int32
			other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				elsewhere.Add(1)
				_, _ = w.Write([]byte(`{"auth":{"client_token":"s.token"},"initialized":true}`))
			}))
			t.Cleanup(other.Close)

			vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
			}))
			t.Cleanup(vault.Close)

			ok, err := attempt(t, handler, targetFor(t, vault, ""), "alice", "Autumn2026!")
			if ok {
				t.Errorf("handler reported a logon that another host answered (error: %v)", err)
			}
			if n := elsewhere.Load(); n != 0 {
				t.Errorf("%d request(s) were sent to the host the redirect named", n)
			}
		})
	}
}
