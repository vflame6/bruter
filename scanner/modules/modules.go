package modules

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/vflame6/bruter/utils"
)

// Modules stores all available services for bruteforce
var Modules = map[string]Module{
	"amqp": {
		Help:        "AMQP module (port 5672)",
		DefaultPort: 5672, Handler: AMQPHandler, DefaultUsername: "guest", DefaultPassword: "guest",
	},
	"asterisk": {
		Help:        "Asterisk Manager Interface module (port 5038)",
		DefaultPort: 5038, Handler: AsteriskHandler, DefaultUsername: "admin", DefaultPassword: "admin",
	},
	"cassandra": {
		Help:        "Apache Cassandra CQL module (port 9042)",
		DefaultPort: 9042, Handler: CassandraHandler, DefaultUsername: "cassandra", DefaultPassword: "cassandra",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: CassandraNoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"cisco": {
		Help:        "Cisco IOS Telnet module (port 23)",
		DefaultPort: 23, Handler: CiscoHandler, DefaultUsername: "cisco", DefaultPassword: "cisco",
		VulnChecks: []VulnCheck{
			{Name: "no-password", Handler: CiscoNoPasswordHandler, Creds: []Credential{
				{Username: "", Password: ""},
			}},
		},
		DefaultCreds: []Credential{
			{Username: "admin", Password: ""},
			{Username: "admin", Password: "admin"},
		},
	},
	"cisco-enable": {
		Help:        "Cisco IOS enable-mode password module (port 23)",
		DefaultPort: 23, Handler: CiscoEnableHandler, DefaultUsername: "cisco", DefaultPassword: "cisco",
	},
	"cobaltstrike": {
		Help:        "Cobalt Strike team server module (port 50050)",
		DefaultPort: 50050, Handler: CobaltStrikeHandler, DefaultUsername: "", DefaultPassword: "password",
		PasswordOnly: true,
	},
	"clickhouse": {
		Help:        "ClickHouse native protocol module (port 9000)",
		DefaultPort: 9000, Handler: ClickHouseHandler, DefaultUsername: "default", DefaultPassword: "",
		VulnChecks: []VulnCheck{
			{Name: "default-no-password", Handler: ClickHouseHandler, Creds: []Credential{
				{Username: "default", Password: ""},
			}},
		},
	},
	"couchdb": {
		Help:        "Apache CouchDB module (port 5984)",
		DefaultPort: 5984, Handler: CouchDBHandler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: CouchDBNoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"elasticsearch": {
		Help:        "Elasticsearch module (port 9200)",
		DefaultPort: 9200, Handler: ElasticsearchHandler, DefaultUsername: "elastic", DefaultPassword: "elastic",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: ElasticsearchNoAuthHandler, Creds: []Credential{{}}},
		},
		DefaultCreds: []Credential{
			{Username: "elastic", Password: "changeme"},
		},
	},
	"etcd": {
		Help:        "etcd module (port 2379)",
		DefaultPort: 2379, Handler: EtcdHandler, DefaultUsername: "root", DefaultPassword: "123",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: EtcdNoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"firebird": {
		Help:        "Firebird SQL module (port 3050)",
		DefaultPort: 3050, Handler: FirebirdHandler, DefaultUsername: "SYSDBA", DefaultPassword: "masterkey",
	},
	"ftp": {
		Help:        "FTP module (port 21)",
		DefaultPort: 21, Handler: FTPHandler, DefaultUsername: "anonymous", DefaultPassword: "anonymous",
		VulnChecks: []VulnCheck{
			{Name: "anonymous-login", Handler: FTPHandler, Creds: []Credential{
				{Username: "anonymous", Password: ""},
				{Username: "anonymous", Password: "anonymous"},
				{Username: "ftp", Password: "ftp"},
			}},
		},
		DefaultCreds: []Credential{
			{Username: "admin", Password: "admin"},
		},
	},
	"http-basic": {
		Help:        "HTTP Basic Auth module (port 80 / 443 TLS)",
		DefaultPort: 80, Handler: HTTPBasicHandler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: HTTPBasicNoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"http-form": {
		Help:        "HTTP form POST module (port 80 / 443 TLS)",
		DefaultPort: 80, Handler: HTTPFormHandler, DefaultUsername: "admin", DefaultPassword: "admin",
	},
	"http-proxy": {
		Help:        "HTTP proxy authentication module (port 8080)",
		DefaultPort: 8080, Handler: HTTPProxyHandler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: HTTPProxyNoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"imap": {
		Help:        "IMAP module (port 143 / 993 TLS)",
		DefaultPort: 143, Handler: IMAPHandler, DefaultUsername: "admin", DefaultPassword: "admin",
	},
	// Both Kerberos modules need a realm: --domain, or usernames written as
	// user@REALM.
	"kerberos": {
		Help:        "Kerberos pre-authentication module, the usual AD spray channel (port 88, needs --domain)",
		DefaultPort: 88, Handler: KerberosHandler,
		// No default credential: a failed logon for a real account, such as
		// administrator, increments its lockout counter on the domain
		// controller, so the probe uses a principal that cannot exist.
		SkipDefaultCredProbe: true,
	},
	"kerberos-enum": {
		Help:        "Kerberos user enumeration and AS-REP roastable account discovery, submits no password (port 88, needs --domain)",
		DefaultPort: 88, Handler: KerberosEnumHandler, UsernameOnly: true,
	},
	"influxdb": {
		Help:        "InfluxDB module (port 8086)",
		DefaultPort: 8086, Handler: InfluxDBHandler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: InfluxDBNoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"irc": {
		Help:        "IRC server password module (port 6667)",
		DefaultPort: 6667, Handler: IRCHandler, DefaultUsername: "", DefaultPassword: "password",
		PasswordOnly: true,
		VulnChecks: []VulnCheck{
			{Name: "no-password", Handler: IRCNoPasswordHandler, Creds: []Credential{{}}},
		},
	},
	"ldap": {
		Help:        "LDAP module (port 389 / 636 TLS)",
		DefaultPort: 389, Handler: LDAPHandler, DefaultUsername: "cn=admin,dc=example,dc=com", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "anonymous-bind", Handler: LDAPHandler, Creds: []Credential{
				{Username: "", Password: ""},
			}},
		},
	},
	"memcached": {
		Help:        "Memcached SASL auth module (port 11211)",
		DefaultPort: 11211, Handler: MemcachedHandler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: MemcachedNoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"mongo": {
		Help:        "MongoDB module (port 27017)",
		DefaultPort: 27017, Handler: MongoHandler, DefaultUsername: "", DefaultPassword: "",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: MongoHandler, Creds: []Credential{
				{Username: "", Password: ""},
			}},
		},
		DefaultCreds: []Credential{
			{Username: "admin", Password: "admin"},
			{Username: "admin", Password: "password"},
		},
	},
	"mssql": {
		Help:        "Microsoft SQL Server module (port 1433)",
		DefaultPort: 1433, Handler: MSSQLHandler, DefaultUsername: "sa", DefaultPassword: "sa",
		VulnChecks: []VulnCheck{
			{Name: "empty-password", Handler: MSSQLHandler, Creds: []Credential{
				{Username: "sa", Password: ""},
			}},
		},
		DefaultCreds: []Credential{
			{Username: "sa", Password: "Password1"},
		},
	},
	"mysql": {
		Help:        "MySQL module (port 3306)",
		DefaultPort: 3306, Handler: MySQLHandler, DefaultUsername: "root", DefaultPassword: "root",
		VulnChecks: []VulnCheck{
			{Name: "empty-password", Handler: MySQLHandler, Creds: []Credential{
				{Username: "root", Password: ""},
			}},
		},
		DefaultCreds: []Credential{
			{Username: "root", Password: "mysql"},
		},
	},
	"neo4j": {
		Help:        "Neo4j Bolt protocol module (port 7687)",
		DefaultPort: 7687, Handler: Neo4jHandler, DefaultUsername: "neo4j", DefaultPassword: "neo4j",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: Neo4jNoAuthHandler, Creds: []Credential{{}}},
		},
		DefaultCreds: []Credential{
			{Username: "neo4j", Password: "changeme"},
		},
	},
	"nntp": {
		Help:        "NNTP AUTHINFO module (port 119 / 563 TLS)",
		DefaultPort: 119, Handler: NNTPHandler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: NNTPNoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"oracle": {
		Help:        "Oracle Database module (port 1521)",
		DefaultPort: 1521, Handler: OracleHandler, DefaultUsername: "system", DefaultPassword: "oracle",
		DefaultCreds: []Credential{
			{Username: "system", Password: "manager"},
			{Username: "sys", Password: "change_on_install"},
		},
	},
	"pop3": {
		Help:        "POP3 module (port 110 / 995 TLS)",
		DefaultPort: 110, Handler: POP3Handler, DefaultUsername: "admin", DefaultPassword: "admin",
	},
	"postgres": {
		Help:        "PostgreSQL module (port 5432)",
		DefaultPort: 5432, Handler: PostgresHandler, DefaultUsername: "postgres", DefaultPassword: "postgres",
		VulnChecks: []VulnCheck{
			{Name: "trust-auth", Handler: PostgresTrustHandler, Creds: []Credential{
				{Username: "postgres", Password: ""},
			}},
		},
	},
	"radmin": {
		Help:        "Radmin 2.x module (port 4899)",
		DefaultPort: 4899, Handler: RadminHandler, DefaultUsername: "", DefaultPassword: "password",
		PasswordOnly: true,
	},
	"redis": {
		Help:        "Redis module (port 6379)",
		DefaultPort: 6379, Handler: RedisHandler, DefaultUsername: "default", DefaultPassword: "",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: RedisHandler, Creds: []Credential{
				{Username: "default", Password: ""},
			}},
		},
	},
	"rexec": {
		Help:        "BSD rexec module (port 512)",
		DefaultPort: 512, Handler: RexecHandler, DefaultUsername: "root", DefaultPassword: "root",
	},
	"rlogin": {
		Help:        "BSD rlogin host trust module (port 513, run as root)",
		DefaultPort: 513, Handler: RloginHandler, UsernameOnly: true,
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: RloginHandler, Creds: []Credential{
				{Username: "root", Password: ""},
			}},
		},
	},
	"rpcap": {
		Help:        "RPCAP remote packet capture module (port 2002)",
		DefaultPort: 2002, Handler: RPCAPHandler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: RPCAPNoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"rsh": {
		Help:        "BSD rsh host trust module (port 514, run as root)",
		DefaultPort: 514, Handler: RshHandler, UsernameOnly: true,
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: RshHandler, Creds: []Credential{
				{Username: "root", Password: ""},
			}},
		},
	},
	"rtsp": {
		Help:        "RTSP Basic/Digest Auth module (port 554)",
		DefaultPort: 554, Handler: RTSPHandler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: RTSPNoAuthHandler, Creds: []Credential{{}}},
		},
		DefaultCreds: []Credential{
			{Username: "admin", Password: "12345"},
			{Username: "admin", Password: "password"},
		},
	},
	"s7": {
		Help:        "Siemens S7 PLC password module (port 102)",
		DefaultPort: 102, Handler: S7Handler, DefaultUsername: "", DefaultPassword: "",
		PasswordOnly: true,
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: S7Handler, Creds: []Credential{
				{Username: "", Password: ""},
			}},
		},
	},
	"sip": {
		Help:        "SIP Digest authentication module (port 5060)",
		DefaultPort: 5060, Handler: SIPHandler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: SIPNoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"smpp": {
		Help:        "SMPP module (port 2775)",
		DefaultPort: 2775, Handler: SMPPHandler, DefaultUsername: "smppclient1", DefaultPassword: "password",
	},
	"smb": {
		Help:        "SMB module (port 445)",
		DefaultPort: 445, Handler: SMBHandler, DefaultUsername: "Administrator", DefaultPassword: "",
		VulnChecks: []VulnCheck{
			{Name: "null-session", Handler: SMBNullSessionHandler, Creds: []Credential{
				{Username: "Guest", Password: ""},
			}},
		},
		DefaultCreds: []Credential{
			{Username: "Administrator", Password: "password"},
			{Username: "admin", Password: "admin"},
		},
	},
	"smtp": {
		Help:        "SMTP AUTH module (port 25 / 465 TLS / 587 STARTTLS)",
		DefaultPort: 25, Handler: SMTPHandler, DefaultUsername: "admin", DefaultPassword: "admin",
	},
	"smtp-enum": {
		Help:        "SMTP user enumeration via VRFY/RCPT (port 25)",
		DefaultPort: 25, Handler: SMTPEnumHandler, UsernameOnly: true,
	},
	"snmp": {
		Help:        "SNMP v1/v2c community string module (port 161 UDP)",
		DefaultPort: 161, Handler: SNMPHandler, DefaultUsername: "", DefaultPassword: "public",
		PasswordOnly: true,
		VulnChecks: []VulnCheck{
			{Name: "default-community", Handler: SNMPHandler, Creds: []Credential{
				{Username: "", Password: "public"},
				{Username: "", Password: "private"},
			}},
		},
	},
	"socks5": {
		Help:        "SOCKS5 username/password authentication module (port 1080)",
		DefaultPort: 1080, Handler: SOCKS5Handler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: SOCKS5NoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"ssh": {
		Help:        "SSH module (port 22)",
		DefaultPort: 22, Handler: SSHHandler, DefaultUsername: "root", DefaultPassword: "123456",
		VulnChecks: []VulnCheck{
			{Name: "ssh-hole", Handler: SSHHoleHandler, Creds: []Credential{
				{Username: "root", Password: SSHHoleProbePassword()},
				{Username: "alpine", Password: SSHHoleProbePassword()},
			}},
		},
		DefaultCreds: []Credential{
			{Username: "root", Password: "root"},
			{Username: "root", Password: "toor"},
			{Username: "admin", Password: "admin"},
			{Username: "pi", Password: "raspberry"},
			{Username: "ubuntu", Password: "ubuntu"},
		},
	},
	"sshkey": {
		Help:        "SSH public key authentication module (port 22)",
		DefaultPort: 22, Handler: SSHKeyHandler, DefaultUsername: "root", DefaultPassword: "/path/to/key",
	},
	"svn": {
		Help:        "Subversion HTTP/WebDAV module (port 80 / 443 TLS)",
		DefaultPort: 80, Handler: SVNHandler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "anonymous-access", Handler: SVNNoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"teamspeak": {
		Help:        "TeamSpeak 3 ServerQuery module (port 10011)",
		DefaultPort: 10011, Handler: TeamSpeakHandler, DefaultUsername: "serveradmin", DefaultPassword: "admin",
	},
	"telnet": {
		Help:        "Telnet module (port 23 / TLS)",
		DefaultPort: 23, Handler: TelnetHandler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "no-password", Handler: TelnetNoPasswordHandler, Creds: []Credential{{}}},
		},
		DefaultCreds: []Credential{
			{Username: "admin", Password: ""},
			{Username: "root", Password: "root"},
			{Username: "root", Password: ""},
		},
	},
	"vault": {
		Help:        "HashiCorp Vault userpass module (port 8200)",
		DefaultPort: 8200, Handler: VaultHandler, DefaultUsername: "admin", DefaultPassword: "admin",
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: VaultNoAuthHandler, Creds: []Credential{{}}},
		},
	},
	"vmauthd": {
		Help:        "VMware vmauthd module (port 902)",
		DefaultPort: 902, Handler: VMAuthdHandler, DefaultUsername: "root", DefaultPassword: "vmware",
	},
	"xmpp": {
		Help:        "XMPP SASL authentication module (port 5222)",
		DefaultPort: 5222, Handler: XMPPHandler, DefaultUsername: "admin", DefaultPassword: "admin",
	},
	"rdp": {
		Help:        "RDP NLA/CredSSP module (port 3389)",
		DefaultPort: 3389, Handler: RDPHandler, DefaultUsername: "Administrator", DefaultPassword: "password",
		DefaultCreds: []Credential{
			{Username: "Administrator", Password: ""},
			{Username: "admin", Password: "admin"},
		},
	},
	"vnc": {
		Help:        "VNC module (port 5900)",
		DefaultPort: 5900, Handler: VNCHandler, DefaultUsername: "", DefaultPassword: "admin",
		PasswordOnly: true,
		VulnChecks: []VulnCheck{
			{Name: "no-auth", Handler: VNCNoAuthHandler, Creds: []Credential{{}}},
		},
		DefaultCreds: []Credential{
			{Username: "", Password: "password"},
			{Username: "", Password: ""},
			{Username: "", Password: "1234"},
		},
	},
	"winrm": {
		Help:        "WinRM Basic Auth module (port 5985 / 5986 TLS)",
		DefaultPort: 5985, Handler: WinRMHandler, DefaultUsername: "Administrator", DefaultPassword: "password",
		DefaultCreds: []Credential{
			{Username: "Administrator", Password: ""},
		},
	},
}

func init() {
	guardHandlers()
}

// guardHandlers wraps every handler in the registry, those of the
// vulnerability checks included, so that a panic in one ends that attempt
// with an error and not the whole run. Handlers read what servers send, many
// of them through client libraries that take it on trust, and a server only
// has to cut a reply short to find the place where one indexes past the end.
//
// It does not reach a goroutine that a library starts on its own.
func guardHandlers() {
	for name, module := range Modules {
		module.Handler = guarded(name, module.Handler)
		for i := range module.VulnChecks {
			module.VulnChecks[i].Handler = guarded(name, module.VulnChecks[i].Handler)
		}
		Modules[name] = module
	}
}

func guarded(name string, handler ModuleHandler) ModuleHandler {
	return func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (ok bool, err error) {
		defer func() {
			if r := recover(); r != nil {
				ok, err = false, fmt.Errorf("%s: the module failed on what the server sent: %v", name, r)
			}
		}()
		return handler(ctx, dialer, timeout, target, credential)
	}
}

// Names lists every registered module, sorted.
func Names() []string {
	names := make([]string, 0, len(Modules))
	for name := range Modules {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// VulnCheck defines an authentication vulnerability check for a module.
// Each check has its own handler and credentials specific to the vulnerability.
type VulnCheck struct {
	Name    string
	Handler ModuleHandler
	Creds   []Credential
}

type Module struct {
	// Help is the one-line description shown for the module's command. It
	// names the port or ports the service is normally found on.
	Help string

	DefaultPort     int
	Handler         ModuleHandler
	DefaultUsername string
	DefaultPassword string
	VulnChecks      []VulnCheck
	DefaultCreds    []Credential

	// UsernameOnly marks a module that is given an account and no password:
	// one that tells whether an account exists, or whether a host trusts it.
	// The credential's password field is ignored. The scanner collapses the
	// password list to a single empty entry, so each account is tried once
	// rather than once per password, the command line does not ask for
	// --password, and the reachability probe asks about a made-up account.
	UsernameOnly bool

	// PasswordOnly marks a module whose protocol has no user names, such as a
	// VNC password or an SNMP community string: the credential's username is
	// ignored. The scanner then tries each password once instead of once per
	// username, and the command line does not ask for --username.
	PasswordOnly bool

	// SkipDefaultCredProbe suppresses the default-credential attempt inside
	// the reachability probe. Set it where that attempt would spend a real
	// account's lockout budget before the run's own schedule begins.
	SkipDefaultCredProbe bool
}

// ProbesDefaultCreds reports whether the reachability probe may submit this
// module's default credentials.
func (m Module) ProbesDefaultCreds() bool {
	return !m.UsernameOnly && !m.SkipDefaultCredProbe
}

// Target is a struct for each bruteforce target
// by default, Encryption is set to true to try to connect with encryption at default check
type Target struct {
	IP             net.IP
	Port           int
	OriginalTarget string // raw input string before DNS resolution (e.g. "hostname:8080" or "::1")
	Encryption     bool
	Success        bool
	Retries        int
	Mutex          sync.Mutex
	Extra          map[string]string // module-specific data populated during probe (e.g. RTSP path)
}

// SetExtra stores a key-value pair in the target's Extra map (thread-safe via Mutex).
func (t *Target) SetExtra(key, value string) {
	t.Mutex.Lock()
	defer t.Mutex.Unlock()
	if t.Extra == nil {
		t.Extra = make(map[string]string)
	}
	t.Extra[key] = value
}

// FirstTime reports whether key is new to the target, and marks it. Of
// several callers at once only one is told so: it is for what is to be said
// or done once per target however many attempts come upon it.
func (t *Target) FirstTime(key string) bool {
	t.Mutex.Lock()
	defer t.Mutex.Unlock()
	if _, seen := t.Extra[key]; seen {
		return false
	}
	if t.Extra == nil {
		t.Extra = make(map[string]string)
	}
	t.Extra[key] = "yes"
	return true
}

// GetExtra retrieves a value from the target's Extra map (thread-safe via Mutex).
func (t *Target) GetExtra(key string) (string, bool) {
	t.Mutex.Lock()
	defer t.Mutex.Unlock()
	if t.Extra == nil {
		return "", false
	}
	v, ok := t.Extra[key]
	return v, ok
}

// Addr returns the target address as "host:port".
func (t *Target) Addr() string {
	return net.JoinHostPort(t.IP.String(), strconv.Itoa(t.Port))
}

type Credential struct {
	Username string
	Password string
}

// ModuleHandler is a type function for one bruteforce thread
// the return values are:
// IsAuthenticated (bool) to test if authentication is successful
// ERROR (error) for any errors
type ModuleHandler func(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error)
