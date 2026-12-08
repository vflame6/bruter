// Package parser reads scan output and maps every service in it to the bruter
// module that can test it. It understands nmap (GNMAP and XML), Nessus and
// Nexpose files, and host:port or JSON lines piped from other tools.
package parser

// Target is one service a scan found: where it is and which module tests it.
type Target struct {
	Host    string // IP or hostname
	Port    int    // port number
	Service string // bruter module name
}

// serviceMap maps nmap service names to bruter module names.
// Keys are lowercase nmap service names from nmap-services / scan output.
var serviceMap = map[string]string{
	"ftp":    "ftp",
	"ssh":    "ssh",
	"telnet": "telnet",
	"smtp":   "smtp",
	// http/https services are intentionally excluded — http-basic produces
	// too many false positives and must be run manually via the http-basic command.
	"pop3":          "pop3",
	"pop3s":         "pop3",
	"imap":          "imap",
	"imaps":         "imap",
	"snmp":          "snmp",
	"ldap":          "ldap",
	"ldaps":         "ldap",
	"ms-sql-s":      "mssql",
	"ms-sql-m":      "mssql",
	"mysql":         "mysql",
	"postgresql":    "postgres",
	"redis":         "redis",
	"mongodb":       "mongo",
	"mongod":        "mongo",
	"vnc":           "vnc",
	"vnc-http":      "vnc",
	"amqp":          "amqp",
	"amqps":         "amqp",
	"smpp":          "smpp",
	"smb":           "smb",
	"microsoft-ds":  "smb",
	"netbios-ssn":   "smb",
	"socks5":        "socks5",
	"socks":         "socks5",
	"rtsp":          "rtsp",
	"xmpp-client":   "xmpp",
	"xmpp-server":   "xmpp",
	"jabber":        "xmpp",
	"rexec":         "rexec",
	"rlogin":        "rlogin",
	"rsh":           "rsh",
	"shell":         "rsh",
	"login":         "rlogin",
	"exec":          "rexec",
	"irc":           "irc",
	"kerberos-sec":  "kerberos",
	"kerberos":      "kerberos",
	"ircs":          "irc",
	"asterisk":      "asterisk",
	"clickhouse":    "clickhouse",
	"etcd-client":   "etcd",
	"vault":         "vault",
	"teamspeak":     "teamspeak",
	"cobaltstrike":  "cobaltstrike",
	"wsman":         "winrm",
	"wsmans":        "winrm",
	"winrm":         "winrm",
	"ms-wbt-server": "rdp",
	"vmauthd":       "vmauthd",
	"cassandra":     "cassandra",
	"couchdb":       "couchdb",
	"elasticsearch": "elasticsearch",
	"firebird":      "firebird",
	"influxdb":      "influxdb",
	"memcache":      "memcached",
	"memcached":     "memcached",
	"neo4j":         "neo4j",
	"nntp":          "nntp",
	"nntps":         "nntp",
	"oracle":        "oracle",
	"oracle-tns":    "oracle",
	"radmin":        "radmin",
	"rpcap":         "rpcap",
	"s7comm":        "s7",
	"iso-tsap":      "s7",
	"sip":           "sip",
	"sip-tls":       "sip",
	"smtp-enum":     "smtp-enum",
	// svn/svnserve (port 3690) is deliberately absent: the svn module speaks
	// Subversion over HTTP, not the svnserve protocol.
	"http-proxy": "http-proxy",
	// https/https-alt excluded — see http comment above.
	"submission": "smtp",
	"smtps":      "smtp",
}

// MapService maps an nmap service name to a bruter module name.
// Returns the module name and true if found, or ("", false) if unmapped.
func MapService(nmapService string) (string, bool) {
	mod, ok := serviceMap[nmapService]
	return mod, ok
}
