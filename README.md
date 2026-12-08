<h1 align="center">
  bruter
</h1>

<h4 align="center">The widest-coverage network brute-forcer, driven straight from your nmap, Nessus and Nexpose scans.</h4>

<p align="center">
<a href="https://github.com/vflame6/bruter/actions/workflows/ci.yml"><img src="https://github.com/vflame6/bruter/actions/workflows/ci.yml/badge.svg?branch=main"></a>
<a href="https://github.com/vflame6/bruter/releases"><img src="https://img.shields.io/github/release/vflame6/bruter"></a>
<a href="https://github.com/vflame6/bruter/blob/main/LICENSE"><img src="https://img.shields.io/github/license/vflame6/bruter"></a>
<a href="https://github.com/vflame6/bruter/issues"><img src="https://img.shields.io/badge/contributions-welcome-brightgreen.svg?style=flat"></a>
<a href="https://t.me/vflame6"><img src="https://img.shields.io/badge/Follow-@vflame6-33a3e1?style=flat&logo=telegram"></a>
</p>

Created by Maksim Radaev/[@vflame6](https://github.com/vflame6)

---

Point `bruter` at an nmap, Nessus or Nexpose file and it figures out which of its
56 protocol modules to run against every service in it. No Python, no plugin
directory, no per-service invocation — one static binary that reaches modern
data stores and C2 panels as readily as it does SSH.

> `bruter` is for authorized security testing only: systems you own, or systems
> you have explicit written permission to test. Using it against anything else
> is likely illegal.

## Features

![bruter](static/bruter_demo.png)

- **56 protocols** — from SSH and SMB through to ClickHouse, Cassandra, Neo4j,
  etcd, InfluxDB, CouchDB, Elasticsearch, Vault, AMQP, SMPP and Cobalt Strike
  team servers
- **Scan file auto-detection** — feed nmap (GNMAP/XML), Nessus or Nexpose output
  straight in and `bruter all` maps every discovered service to a module
- **Finds misconfigurations, not just passwords** — `--vulns` checks null
  sessions, anonymous binds, no-auth data stores and vendor defaults without
  firing a single wordlist attempt
- **Built-in default wordlists** — usernames and passwords with `--defaults`
- **Parallel execution** — configurable per-host threading and concurrent hosts
- **Smart probing** — auto-detects TLS and tests default credentials before brute
- **No hits that are not credentials** — a server that lets anybody in, or
  answers every logon alike, is reported once as `[any-credential]` instead of
  as one "valid" pair after another
- **Open services are findings in every run** — a target that asks for no
  credential at all (a Telnet shell without a login, a VNC desktop without a
  password, an open registrar, cache or key store) gets the module's checks
  even without `--vulns`, so the result names what it is instead of the run
  ending on "0 found"
- **Says what it could not test** — an attempt that got no answer is tried
  again when the rest of the list is done, and what still got none is counted
  at the end of the run, not passed off as a wrong password. So is a password
  put to an account the server had locked: it stays out of the checkpoint,
  and a later `--resume` tries it again
- **SOCKS5 proxy support** — with optional proxy authentication
- **Interface binding** — bind to a specific network interface with `-I`
- **JSONL output** — `-j` for piping into your own tooling
- **Resumable** — `--resume state.ck` and a run that dies at hour six picks up
  where it stopped

## Modules

| Category | Modules |
|----------|---------|
| **Databases & data stores** | `clickhouse`, `cassandra`, `neo4j`, `etcd`, `influxdb`, `couchdb`, `elasticsearch`, `mongo`, `redis`, `memcached`, `mysql`, `mssql`, `postgres`, `oracle`, `firebird` |
| **Secrets & C2** | `vault`, `cobaltstrike` |
| **Message queues** | `amqp`, `smpp` |
| **Windows & directory** | `kerberos`, `kerberos-enum`, `ldap`, `smb`, `winrm`, `rdp` |
| **Remote access** | `ssh`, `sshkey`, `telnet`, `vnc`, `radmin`, `vmauthd`, `rexec`, `rlogin`, `rsh` |
| **Mail** | `smtp`, `smtp-enum`, `imap`, `pop3`, `nntp` |
| **Web / HTTP** | `http-basic`, `http-form`, `http-proxy` |
| **File sharing** | `ftp`, `svn` |
| **Chat** | `irc`, `xmpp` |
| **Network** | `socks5`, `snmp`, `rtsp`, `rpcap` |
| **VoIP** | `asterisk`, `teamspeak`, `sip` |
| **Cisco** | `cisco`, `cisco-enable` |
| **Industrial** | `s7` |

`bruter -L` lists every module with its default port.

`rsh` and `rlogin` take no password: they test whether the target trusts this
host for a user. Their servers only answer a client that connects from a source
port below 1024, so both have to be run as root.

`oracle` needs `--database`: an Oracle listener serves several databases and
lets nobody log on without naming one, by service name (`XEPDB1`, `ORCL`) or
by SID. Mind the wordlist length: a default Oracle profile locks an account
for a day after ten failed logons. `firebird` takes `--database` too, for a
path or alias, but finds a password without one, and `postgres` for a
database other than `postgres`.

Several servers answer the right password of an account that may not log on
with something other than a logon: an expired or must-change password, a
disabled account, a role without the right to connect, a missing home
directory or default database, an SSH server that wants a key or a code
after the password. Where the server says so to the right password only,
bruter reports the credential and prints the reason next to it.

`winrm`, like `http-basic`, `couchdb`, `elasticsearch`, `influxdb` and `svn`,
sends HTTP Basic credentials. A server that asks for Negotiate, NTLM or a
token instead has not looked at them, and answers the right password like any
other: bruter says so once and tries nothing on it. Windows Remote Management
takes Basic only where that has been switched on, and then for local accounts
only, so a domain account's right password is refused there.

A plain run opens with the module's default credential, which for `smb`,
`rdp` and `winrm` is the built-in Administrator: one failed logon on that
account for every host. `--spray` opens with a name that does not exist.

An account that needs no password at all is reported once, with the password
that happened to be on trial, and the console says so: a Telnet login or a
SIP registrar that never asks one, and a PostgreSQL server set to trust its
clients, which lets a role in with any password. The role's other passwords
are not sent.

A locked account is the opposite case: the server turns it down before it
looks at the password, the right one as much as any. MySQL, Oracle, SQL
Server, Vault, a Windows or Samba logon and a KDC all do. Those passwords are
not reported as wrong: the end of the run counts them as not tested, and they
are left out of the `--resume` checkpoint. Vault locks a user for fifteen
minutes after five wrong passwords unless it is told otherwise, so against
Vault a plain wordlist tests five passwords per user; `--spray` with a
`--delay` to match is the way through a longer list.

## Usage

```
bruter -h
```

This will display help for the tool. Here are all the switches it supports.

```yaml
usage: bruter [<flags>] <command> [<args> ...]

bruter is a network services bruteforce tool.

Flags:
  -h, --[no-]help                Show context-sensitive help (also try
                                 --help-long and --help-man).
  -t, --target=TARGET            Target host or file with targets. Format host
                                 or host:port, one per line
  -n, --input-file=INPUT-FILE    Scan output file (nmap GNMAP/XML, Nessus
                                 .nessus, Nexpose XML — auto-detected). Use with
                                 'all' command.
  -u, --username=USERNAME        Username or file with usernames
  -p, --password=PASSWORD        Password or file with passwords
      --combo=COMBO              Combo wordlist file with user:pass pairs,
                                 one per line
      --[no-]defaults            Use built-in default username and password
                                 wordlists (user-specified -u/-p take priority)
      --[no-]vulns               Run auth vulnerability checks and protocol
                                 default credentials only (no wordlist
                                 brute-force)
      --[no-]user-as-pass        Try username as password for each user
      --[no-]blank               Try blank/empty password for each user
      --[no-]reversed            Try reversed username as password for each user
  -N, --concurrent-services=4    Number of services to scan on host in parallel
                                 ('all' only)
  -C, --concurrent-hosts=32      Number of hosts in parallel
  -c, --concurrent-threads=5     Number of parallel threads per service
      --[no-]no-stats            Disable progress bar for better performance
  -d, --delay=0s                 Delay between each attempt. Will always use
                                 single thread if set
      --timeout=10s              Connection timeout in seconds
  -f, --[no-]stop-on-success     Stop bruteforcing current host when first valid
                                 credentials found (-f per host, -F global)
  -F, --[no-]stop-on-success-global  
                                 Stop the entire run on first successful login
                                 across all hosts
      --max-retries=30           Number of connection errors to stop bruteforce
                                 the host. Specify 0 to disable this behavior
      --[no-]spray               Lockout-safe spraying: try one credential group
                                 against every user and host, then sleep --delay
                                 before the next
  -O, --order=password           Credential ordering: 'password' tries one
                                 password across all users (default), 'user'
                                 tries all passwords for one user
      --jitter=0s                Random variation of up to this much, either
                                 way, applied to --delay between spray rounds
      --max-attempts-per-user=0  Cap authentication attempts per username across
                                 the whole campaign, attempts in a --resume
                                 checkpoint included; aborts once every account
                                 reaches it. 0 to disable
      --domain=""                Active Directory or Kerberos realm for modules
                                 that need one (kerberos, kerberos-enum).
                                 Usernames written as user@REALM override it
      --database=""              Database to log on to: a service name or SID
                                 for oracle, which needs one (XEPDB1, ORCL);
                                 a path or alias for firebird; a database other
                                 than postgres for postgres
      --mcp-scope=""             File listing the hosts and CIDR blocks an MCP
                                 client may test, one per line. Without it the
                                 server exposes read-only tools only
      --resume=""                Checkpoint file for attempted credentials.
                                 Reused on the next run to skip what was already
                                 tried
      --proxy=""                 SOCKS-proxy address to use for connection in
                                 format IP:PORT
      --proxy-auth=""            Proxy username and password in format
                                 username:password
  -I, --iface=""                 Network interface to bind outgoing connections
                                 to (e.g. eth0)
      --user-agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"  
                                 User-Agent for HTTP connections
      --form-path="/login"       http-form: path the login form is posted to
      --form-user="username"     http-form: name of the form field holding the
                                 username
      --form-pass="password"     http-form: name of the form field holding the
                                 password
      --form-fail=""             http-form: text the response contains when a
                                 login is rejected
      --form-success=""          http-form: text the response contains when
                                 a login is accepted; takes priority over
                                 --form-fail
      --form-extra=""            http-form: further form fields to send, as a
                                 query string (e.g. 'csrf=abc&submit=Login')
  -s, --service=""               Filter services in 'all' mode (comma-separated,
                                 e.g. ftp,ssh,smb)
  -L, --[no-]list-services       List all supported services and exit
  -q, --[no-]quiet               Enable quiet mode, print results only
  -D, --[no-]debug               Enable debug mode, print all logs
  -v, --[no-]verbose             Enable verbose mode, log every attempt with
                                 timestamp
  -j, --[no-]json                Output results as JSONL (one JSON object per
                                 line)
  -o, --output=""                Filename to write output in raw format
      --[no-]version             Show application version.

Commands: all amqp asterisk cassandra cisco cisco-enable clickhouse cobaltstrike couchdb elasticsearch etcd firebird ftp http-basic http-form http-proxy imap influxdb irc kerberos kerberos-enum ldap mcp memcached mongo mssql mysql neo4j nntp oracle pop3 postgres radmin rdp redis rexec rlogin rpcap rsh rtsp s7 sip smb smpp smtp smtp-enum snmp socks5 ssh sshkey svn teamspeak telnet vault vmauthd vnc winrm xmpp
```

### Quick Examples

**Auto-detect every service from an nmap scan:**

```shell
nmap -sV -oG scan.gnmap 10.0.0.0/24
bruter all -n scan.gnmap --defaults
```

**Filter specific services from scan results:**

```shell
bruter all -n scan.gnmap --defaults -s ssh,ftp,rdp
```

**Misconfiguration pass with no wordlist attempts:**

```shell
bruter all -n scan.xml --vulns
```

**Lockout-safe password spray across domain controllers:**

```shell
bruter smb -t dcs.txt -u users.txt -p seasons.txt \
    --spray --delay 35m --jitter 5m --max-attempts-per-user 3
```

**Brute-force SSH with a password list:**

```shell
bruter ssh -t 192.168.1.10 -u root -p /usr/share/wordlists/passwords.txt
```

**Multiple targets from a file:**

```shell
bruter ssh -t targets.txt -u users.txt -p passwords.txt -C 50 -c 5
```

**Use built-in default wordlists:**

```shell
bruter mysql -t 10.0.0.5:3306 --defaults
```

**Oracle, which has to be told the database:**

```shell
bruter oracle -t 10.0.0.7 --database ORCL --defaults
```

**Quick credential checks (username as password, blank, reversed):**

```shell
bruter ssh -t 10.0.0.5 -u users.txt --user-as-pass --blank --reversed
```

### Target Format

Targets use `host` or `host:port` format. If port is omitted, the module default is used. Multiple targets can be comma-separated or listed in a file (one per line).

```
192.168.0.11
192.168.0.12:2222
10.0.0.1,10.0.0.2,10.0.0.3
```

## MCP server

`bruter mcp` speaks the Model Context Protocol on stdio, so an agent can drive
it:

```shell
bruter mcp --mcp-scope engagement-scope.txt
```

```json
{
  "mcpServers": {
    "bruter": {
      "command": "bruter",
      "args": ["mcp", "--mcp-scope", "/engagements/acme/scope.txt"]
    }
  }
}
```

`engagement-scope.txt` lists one IP, CIDR block or hostname per line:

```
# acme internal, 2026-11
10.10.20.0/24
dc01.corp.local
```

An agent skill covering both the CLI and the MCP tools lives in
[`skills/bruter/`](skills/bruter/SKILL.md):

```shell
npx skills add github.com/vflame6/bruter
```

## Installation

### Debian, Ubuntu, Kali

```shell
VER=$(curl -fsSL https://api.github.com/repos/vflame6/bruter/releases/latest | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
curl -fsSLO "https://github.com/vflame6/bruter/releases/download/v${VER}/bruter_${VER}_linux_amd64.deb"
sudo dpkg -i "bruter_${VER}_linux_amd64.deb"
```

### Fedora, RHEL, openSUSE

```shell
VER=$(curl -fsSL https://api.github.com/repos/vflame6/bruter/releases/latest | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
sudo rpm -i "https://github.com/vflame6/bruter/releases/download/v${VER}/bruter_${VER}_linux_amd64.rpm"
```

### macOS

```shell
brew tap vflame6/bruter https://github.com/vflame6/bruter
brew trust vflame6/bruter
brew install bruter
```

### Arch and Alpine

`.pkg.tar.zst` and `.apk` packages are attached to every
[release](https://github.com/vflame6/bruter/releases), alongside static
binaries for Linux and Windows (amd64, arm64, 386) and macOS (amd64, arm64).

### From source

Requires **Go 1.26+** (the floor comes from `golang.org/x/crypto` and gRPC).

```shell
go install -v github.com/vflame6/bruter@latest
```

```shell
git clone https://github.com/vflame6/bruter.git
cd bruter
go build -o bruter .
```

### Docker

```shell
docker build -t bruter .
docker run --rm bruter ssh -t 10.0.0.1 -u admin -p passwords.txt
```

Packages install shell completions for bash and zsh automatically. For a
tarball install, the scripts are in `completions/`.

## Contributing

Contributions are welcome — new modules especially.
[CONTRIBUTING.md](CONTRIBUTING.md) walks through adding a protocol module end
to end: the handler contract, the registry entry (which is also what gives the
module its command), teaching the scan importers about it, and the tests to
update.

## License

MIT — see [LICENSE](LICENSE).
