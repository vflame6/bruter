package modules

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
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
	{"http-basic", HTTPBasicHandler, true, seen{Method: "GET", URI: "/"}, []int{200, 302}},
	{"http-basic no-auth", HTTPBasicNoAuthHandler, false, seen{Method: "GET", URI: "/"}, []int{200, 302}},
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
		{"permission denied", 403, `{"errors":["permission denied"]}`, false, false},
		{"not a vault server", 200, `<html>welcome</html>`, false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := newHTTPStub(t, false, tc.status, tc.body)
			target := stub.target(t, "vault.example:"+stub.port(), false)

			ok, err := VaultHandler(context.Background(), testDialer(t), 2*time.Second, target,
				&Credential{Username: "alice", Password: "s3cret"})
			if ok != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("handler returned (%v, %v), want (%v, error: %v)", ok, err, tc.want, tc.wantErr)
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

func TestVaultNoAuthHandlerReadsTheHealthEndpoint(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"health answers", 200, `{"initialized":true,"sealed":false}`, true},
		{"some other service", 200, `<html>welcome</html>`, false},
		{"sealed or standby", 503, `{"initialized":true,"sealed":true}`, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := newHTTPStub(t, false, tc.status, tc.body)
			target := stub.target(t, "vault.example:"+stub.port(), false)

			ok, err := VaultNoAuthHandler(context.Background(), testDialer(t), 2*time.Second, target, &Credential{})
			if ok != tc.want || err != nil {
				t.Errorf("handler returned (%v, %v), want (%v, nil)", ok, err, tc.want)
			}
			want := seen{Method: "GET", URI: "/v1/sys/health", Host: "vault.example:" + stub.port()}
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
		{"redirected after login", 302, true, false},
		{"unauthorized", 401, false, false},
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
