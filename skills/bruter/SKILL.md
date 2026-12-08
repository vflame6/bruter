---
name: bruter
description: Use when testing network service credentials during an authorized engagement - brute-forcing or password-spraying SSH, SMB, RDP, Kerberos, databases and 50+ other protocols, importing nmap/Nessus/Nexpose scans, or finding unauthenticated services. Covers the bruter CLI and its MCP server.
---

# bruter

`bruter` tests credentials against 56 network protocols from one static binary,
and can read an nmap, Nessus or Nexpose scan file directly.

## Before anything else

Credential testing is only legitimate inside an authorized engagement. Before
putting traffic on the wire, confirm with your human partner:

1. **The target list.** Specific hosts or CIDR blocks they have authorization for.
2. **The lockout policy**, if Active Directory accounts are in play. You need
   the threshold and the observation window to pick safe spray settings.

Do not infer scope from a scan file, a hostname, or a previous task. A scan
file tells you what exists, not what you are allowed to touch. If scope is
unclear, ask.

## Via MCP (preferred when available)

The operator starts the server:

```shell
bruter mcp --mcp-scope engagement-scope.txt
```

`engagement-scope.txt` lists one IP, CIDR block or hostname per line. Tools:

| Tool | What it does |
|------|--------------|
| `list_services` | Every module and its default port |
| `parse_scan` | Parse a scan file; each finding flagged `in_scope` |
| `check_scope` | Which targets are authorized |
| `run_module` | Test credentials against one protocol |
| `spray` | Lockout-safe spraying, one password per round |

Rules:

- `spray` requires `max_attempts_per_user`. The budget is shared across the
  whole server session, so calling `spray` again does not give accounts a fresh
  allowance, and asking for a different value is refused.
- Call `check_scope` before `run_module` or `spray`. Out-of-scope targets are
  refused and **nothing** runs — not even the in-scope part of the request.
- If `run_module` and `spray` are missing from the tool list, the operator
  started the server without a scope file. Say so and stop; do not look for
  another way to run the scan.
- Against AD accounts use `spray`, never `run_module`. `run_module` has no
  per-account limit.

## Via the CLI

Pick a module and give it targets plus wordlists. A target is a host or
`host:port`; pass several as a comma-separated list or as a file with one per
line. CIDR ranges are not expanded: list the hosts.

```shell
bruter ssh -t targets.txt -u users.txt -p passwords.txt
bruter mysql -t 10.10.20.31:3306 --defaults
```

Drive it from a scan instead of naming services yourself:

```shell
bruter all -n scan.gnmap --defaults -s ssh,ftp,rdp
```

Find unauthenticated and default-credential services without firing a single
wordlist attempt — a good, quiet first pass:

```shell
bruter all -n scan.xml --vulns
```

Add `-j` to get each hit as a JSON line, and `-o results.txt` to save hits to
a file. With both, the JSON lines go to the file and are not printed.

## Password spraying against Active Directory

This is the one workflow where getting the flags wrong does damage: locking out
a few hundred accounts is an outage you caused.

```shell
bruter kerberos -t dc01.corp.local --domain corp.local \
    -u users.txt -p seasons.txt \
    --spray --delay 35m --jitter 5m --max-attempts-per-user 3
```

- `--spray` tries one password against every user **and every host**, then
  sleeps. One attempt per account per host per round — so three domain
  controllers cost each account three attempts per round, because the lockout
  counter is on the directory, not the host. Spray one host if you only need to
  know whether a password is valid.
- `--delay` must exceed the domain's lockout observation window, so each round
  starts with the counters reset. 30+ minutes is typical; ask, do not guess.
- `--jitter` randomizes the pause. Must not exceed `--delay`.
- `--max-attempts-per-user` caps attempts per account across the whole
  campaign and aborts once every account hits it. Attempts recorded in a
  `--resume` checkpoint count, so a resumed run does not start the count
  again. Set it **below** the lockout threshold, leaving the user room to log
  in normally.
- `--order user` exists but empties one account's budget at a time. Do not use
  it against a live directory.

Long runs die. Add `--resume state.ck` and the same command picks up where it
stopped instead of re-spending lockout budget on work already done.

## Kerberos

```shell
# Which accounts exist? Submits no password, so it costs no lockout budget.
bruter kerberos-enum -t dc01.corp.local --domain corp.local -u users.txt

# Password validation via AS-REQ pre-authentication.
bruter kerberos -t dc01.corp.local --domain corp.local -u users.txt -p pw.txt --spray --delay 35m
```

`-p` is optional for `kerberos-enum` and `smtp-enum`: they ignore the password.
So do `rsh` and `rlogin`, which test whether the target trusts this host for a
user; both must run as root, because their servers only answer a client on a
source port below 1024. The reverse holds for `snmp`, `vnc`, `radmin`, `s7`,
`irc` and `cobaltstrike`, whose secrets belong to no user: give them `-p` alone.

Run `kerberos-enum` first: it is free in lockout terms, it tells you which
names are real before you spend attempts on them, and it flags accounts with
pre-authentication disabled, which are AS-REP roastable.

Both modules need a realm, from `--domain` or usernames written as
`user@REALM`.

## Oracle

```shell
bruter oracle -t 10.10.20.40 --database ORCL -u users.txt -p pw.txt
```

`oracle` needs `--database`: the listener lets nobody log on without the name
of a database. It takes a service name (`XEPDB1`, `ORCL.corp.local`) or a SID;
ask for it, or take it from a SID-guessing tool. A default Oracle profile
locks an account for a day after ten failed logons, so keep the password list
per account below that. A locked account answers every password alike; bruter
says so once and counts what it could not test at the end of the run.

## Reading the output

A successful login is reported as `[module] host:port [username] [password]`. With `-j` each
hit is one JSON object. `--vulns` findings name the check that fired
(`null-session`, `anonymous-bind`, `no-auth`, …). A target that asks for no
credential at all gets those checks in any run, so a `[no-auth]` or
`[no-password]` line can turn up without `--vulns`: it is why the wordlist
was not run there.

Four kinds of line need reading with care:

- `[any-credential] host:port [] []` — the server accepted a username and
  password that were made up for the check. It checks none (authentication
  switched off, or a honeypot), so nothing else is tried on it and no pair is
  reported. That it is open is the finding.
- `[+] ... password is correct, but ...` next to a hit — the server said so to
  the right password only (expired, must change, account disabled, no right
  to connect, a further logon step asked for). The credential is real; the
  account may not log on as it is, or not with this alone.
- `[+] ... is let in without a password` / `registers without a credential` —
  the account has no password (Telnet, SIP), or the server asks it for none
  (PostgreSQL set to trust its clients). It is reported once, with the
  password that happened to be on trial.
- `[-] host:port: N credential(s) got no answer and were not tested` at the
  end — those attempts ended in errors twice. They are **not** known to be
  wrong. Rerun with `--resume FILE` (the checkpoint holds only what was
  answered), with fewer threads if the server was turning connections away.
- `[-] host:port: N credential(s) were not tested: the server turned the
  account down before it looked at a password` — the account was locked out,
  blocked or (at a KDC) disabled or expired when they were tried. They are
  **not** known to be wrong either, and `--resume FILE` tries them again once
  the lock is over. A line like `no answer to the check(s) no-auth` says the
  same of a `--vulns` check.

A `[-]` line saying a server "asks for no credential", "blocks this host" or
"locks an account" explains why a wordlist found nothing there; pass it on.

Treat recovered credentials as sensitive: report them to your human partner,
do not paste them into anything that leaves the engagement, and do not reuse
them against hosts outside scope.

## Flags worth knowing

| Flag | Why |
|------|-----|
| `-C` / `-c` | Concurrent hosts / threads per host. Lower them on fragile targets |
| `--max-retries` | Give up on a host after this many connection errors (default 30) |
| `-f` / `-F` | Stop on first success, per host / globally |
| `--timeout` | Per-connection timeout, default 10s |
| `--proxy` | SOCKS5, with `--proxy-auth` |
| `-I` | Bind to an interface, e.g. a VPN tun |
| `-L` | List every module and port |

`bruter -h` is the full reference.
