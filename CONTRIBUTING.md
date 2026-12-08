# Contributing to bruter

Thanks for helping out. New protocol modules, scan-format parsers and bug fixes
are all welcome.

`bruter` is a tool for authorized security testing. Contributions are expected
to serve that purpose: testing systems you own or have written permission to
test. Pull requests whose only purpose is evading detection or attacking third
parties will be closed.

---

## Development setup

Go **1.26 or newer** is required. The floor comes from the dependency graph —
`golang.org/x/crypto`, `golang.org/x/net`, `google.golang.org/grpc` and the
OpenTelemetry packages all declare `go 1.26.0` — so it cannot be lowered
without pinning older crypto libraries.

```shell
git clone https://github.com/vflame6/bruter.git
cd bruter
go build -o bruter .
```

Run the same checks CI runs before you open a pull request:

```shell
gofmt -l .                  # must print nothing
go vet ./...
go test ./...
golangci-lint run ./...     # config in .golangci.yml
```

CI additionally runs `go test -race ./...`, `govulncheck`, and
`goreleaser check --config .github/goreleaser.yaml`. It builds and tests on
Linux and Windows against the Go floor and current stable.

CI does not run the scripts in `tests/`. Those you run yourself, all of them,
before you submit anything: see [Testing](#testing).

## Repository layout

| Path | What lives there |
|------|------------------|
| `main.go` | CLI definition (kingpin flags; commands come from the module registry) |
| `scanner/` | Scheduling, concurrency, progress, result formatting |
| `scanner/spray.go` | `--spray` scheduling and the per-account attempt budget |
| `scanner/state.go` | `--resume` checkpointing |
| `scanner/modules/` | One file per protocol, plus the `Modules` registry |
| `parser/` | nmap GNMAP/XML, Nessus and Nexpose scan importers |
| `mcpserver/` | `bruter mcp`: MCP tools and the scope allowlist that gates them |
| `utils/` | Dialers, proxy/TLS helpers, DNS, file and string helpers |
| `wordlists/` | Embedded default wordlists (`--defaults`) |
| `skills/bruter/` | Agent skill published for `npx skills add` |
| `tests/` | Docker-based integration scripts, one per module (`addc.sh` covers the four Active Directory ones) |

## Testing

There are two kinds of tests, and they do not overlap.

**Go tests** (`go test ./...`) cover what can be verified without a remote
party: command-line validation, how the scanner schedules and counts attempts
(with stub handlers), the `--resume` checkpoint, output formats, scan-file
parsing, the module registry. They open no sockets. Do not write a Go test
that stands in for a network service: no fake server, no canned reply, no
hard-coded status code or error text that a server "would" send. A test like
that checks the assumption it was written from, not the service.

**The scripts in `tests/`** cover everything a module does on the wire. Each
starts the real service in a local container, runs bruter against it and
asserts on what bruter reports. They are the only tests of `scanner/modules`:
a handler has no Go test.

**Run the full `tests/` suite before you submit anything**, whatever the
change: a pull request, a commit to `main`, a release. A change to the
scanner, the dialer or a shared helper can break any module, and CI does not
run the scripts (they need Docker):

```shell
go build -o bruter .
for script in tests/*.sh; do
    [ "$script" = tests/lib.sh ] && continue
    BRUTER_BIN=./bruter "$script" >/dev/null 2>&1 && echo "PASS $script" || echo "FAIL $script"
done
```

Every script has to pass. With the images already pulled that takes about ten
minutes; run a failing script on its own to see what it says.

---

## Adding a module

A module is one function plus one registry entry. Everything else — the CLI
command, concurrency, retries, proxying, interface binding, progress, output
formats — is handled for you.

### 1. Write the handler

Create `scanner/modules/<name>.go` with a function matching `ModuleHandler`:

```go
func ModuleHandler(
    ctx context.Context,
    dialer *utils.ProxyAwareDialer,
    timeout time.Duration,
    target *Target,
    credential *Credential,
) (bool, error)
```

Always dial through the supplied `dialer` (never `net.Dial` directly) so
`--proxy`, `--iface` and `--timeout` keep working. `scanner/modules/socks5.go`
is a good short reference; `ftp.go` shows TLS auto-detection.
A client library that can only open connections itself is the one exception,
and a narrow one: the handler then has to decline when `dialer.Direct()` is
false (see `scanner/modules/firebird.go`), because the alternative is logons
that leave from an address the operator did not choose.

```go
package modules

import (
    "context"
    "time"

    "github.com/vflame6/bruter/utils"
)

// ExampleHandler is an implementation of ModuleHandler for the Example protocol.
func ExampleHandler(ctx context.Context, dialer *utils.ProxyAwareDialer, timeout time.Duration, target *Target, credential *Credential) (bool, error) {
    conn, err := dialer.DialContext(ctx, "tcp", target.Addr())
    if err != nil {
        return false, err
    }
    defer func() { _ = conn.Close() }()

    _ = conn.SetDeadline(time.Now().Add(timeout))

    // ... speak the protocol, send credential.Username / credential.Password ...

    return authenticated, nil
}
```

**The return contract is the one thing worth getting right:**

| Return | Meaning | Scanner behaviour |
|--------|---------|-------------------|
| `true, nil` | Credentials are valid | Recorded as a hit; honours `-f` / `-F` |
| `false, nil` | Credentials are wrong | Moves to the next pair |
| `_, err` | Transport or protocol failure | Increments the host's error count; the host is abandoned at `--max-retries` |

Returning an error for a rejected password is the most common mistake: it burns
the retry budget and makes `bruter` give up on a perfectly reachable host after
30 wrong guesses.

The opposite mistake costs more: `false, nil` for anything that is not the
server's word on the credential. A dropped connection, a timeout, "too many
connections", a ban, a mechanism the server does not offer: none of them says
the password is wrong, and reported as a refusal they make bruter skip a
credential that may be the valid one. Return the error. The scanner tries
such a credential once more at the end of the list and tells the operator
what stayed untested.

Read the verdict from what the protocol defines for it, a status or reply
code, and not from the words of a message: those change with the server's
version and language, and a number looked for in a text turns up in ports and
addresses too. Check on a real server which answers only the right password
gets (an expired password, a locked account, a second step) and return `true`
for them with a `logger.Successf` line saying why the logon still failed.

Three cases have their own way out:

- The service asks nobody for a credential, or only for a kind the module does
  not send. Return an error that wraps `ErrNothingToTest` and say why with
  `warnOnce`: the scanner then skips the wordlist on that target and runs the
  module's checks on it, with `--vulns` or without, so give the module a
  check that reports the open service. A check gets a handler of its own that
  asks without a credential; the module's handler with a made-up one cannot
  tell an open service from an account without a password.
- The server turns the account down before it looks at the password: locked
  out, blocked for failed logons. Return an error that wraps
  `ErrAccountLocked`, with a `warnOnce` line naming the account. The scanner
  counts the credential as not tested, keeps it out of the checkpoint, does
  not try it again in the run and does not hold it against the host.
- The service accepts everything. Nothing to do: the scanner puts a made-up
  credential to a target that accepts the first one, and reports
  `[any-credential]` in place of hits.

An account that needs no password at all (the server never asks for one) is
reported once: mark it with `target.FirstTime` and answer its other passwords
with `false, nil`, or every password of the list becomes a hit.

Other expectations:

- Respect `ctx` cancellation — the handler must return promptly on Ctrl+C.
- Set a deadline from `timeout` on every connection. A host that accepts the
  connection and never answers must cost a worker its timeout and no more, or
  one such host holds the run for good.
- One connection per attempt, closed with `defer`; no package-level state.
- Handlers run concurrently on the same `*Target`. Use `target.SetExtra` /
  `target.GetExtra` for data discovered during probing, never a bare field.
- For protocols that may or may not be wrapped in TLS, use
  `dialer.DialAutoContext(ctx, "tcp", addr, target.Encryption)`.

If your module needs a run option that the handler signature does not carry —
the Kerberos modules need a realm, for instance — add it to `scanner.Options`,
attach it in `Scanner.annotateTarget`, and read it in the handler with
`target.GetExtra`. Do not reach for a package-level variable: `all` mode runs
many modules concurrently off copies of the scanner.

### 2. Register it

Add an entry to `Modules` in `scanner/modules/modules.go`:

```go
"example": {
    Help:        "Example protocol module (port 1234)",
    DefaultPort: 1234, Handler: ExampleHandler,
    DefaultUsername: "admin", DefaultPassword: "admin",
},
```

That entry is also the CLI wiring: `bruter example` exists as soon as it is in
the map, with `Help` as its description, and `bruter -L`, the MCP server and
the piped-input parser pick the module up from the same place. `Help` has to
name the default port; a test holds the two together.

`DefaultUsername` / `DefaultPassword` are the pair the reachability probe tries
first; if it works, it is reported as a finding. Leave them out for a module
that sets `UsernameOnly` or `SkipDefaultCredProbe`, which never submits them.

If the protocol has no user names at all (a VNC password, an SNMP community
string), set `PasswordOnly: true`: the command line then stops asking for `-u`
and each password is tried once instead of once per username. `UsernameOnly: true`
is the mirror image for a module that is given an account and no password: one
that tells you whether an account exists, or whether a host trusts it.

Two optional fields add more value than a wordlist ever will:

```go
"example": {
    Help:        "Example protocol module (port 1234)",
    DefaultPort: 1234, Handler: ExampleHandler,
    DefaultUsername: "admin", DefaultPassword: "admin",

    // --vulns: auth bypasses, reported as findings rather than guesses.
    VulnChecks: []VulnCheck{
        {Name: "no-auth", Handler: ExampleNoAuthHandler, Creds: []Credential{{}}},
    },

    // Vendor defaults tried before the wordlist.
    DefaultCreds: []Credential{
        {Username: "admin", Password: "example"},
    },
},
```

### 3. Teach the scan importers about it

So that `bruter all -n scan.xml` picks the service up:

- `parser/parser.go` — add every nmap service name that maps to your module to
  `serviceMap` (include TLS variants, e.g. `example` and `examples`).
- `parser/nessus.go` — if Nessus uses a different `svc_name`, normalize it in
  `mapNessusService`.
- `parser/stdin.go` — add the default port to `portServiceMap` for piped
  `fingerprintx` / `naabu` JSON that carries no service name.

### 4. Update the tests

- The handler gets no Go test: its test is the script of the next step (see
  [Testing](#testing)).
- `parser/golden_test.go` asserts every `serviceMap` value resolves to a real
  module, so a typo there fails the build rather than silently dropping targets.
  There is nothing to add for it.
- If you set `PasswordOnly` or `UsernameOnly`, add the module to the list in
  `TestPasswordOnlyModulesAreTheOnesWithoutUserNames` or
  `TestUsernameOnlyModulesAreTheOnesWithoutPasswords` (`main_test.go`). The
  lists are there so that these flags, which change what the command line
  asks for, are never set or dropped by accident.
- If you extended a sample scan in `parser/testdata/`, regenerate the expected
  output and **read the diff** before committing it:

  ```shell
  go test ./parser -update
  git diff parser/testdata/golden
  ```

### 5. Add an integration script

`tests/<name>.sh` starts the real service in a local container, runs the
module against it and asserts on the result lines. `tests/lib.sh` does the
plumbing: the container is published on `127.0.0.1` only, on a port Docker
picks, and is removed when the script exits.

```shell
#!/usr/bin/env bash
# Example service: admin / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container srv 1234 -e ADMIN_PASSWORD=12345678 some/image
wait_banner srv '^220 ' # or: wait_exec srv its-client ping / wait_log srv 'listening on'
addr="$(container_addr srv)"

run_bruter example -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[example] $addr [admin] [12345678]"
```

`expect_only` holds when the run reported exactly the given lines, so a module
that also "finds" accounts the server does not have fails the script. The
comment at the top of `tests/lib.sh` lists the other helpers.

One server with one good account is the easy half. Passwords get lost in the
states around it, so start the service in each one the module can meet: set
up to ask for no credential, with an account that has no password, with an
account that is disabled or has to change its password, and with a lockout
after a few wrong passwords (run with `-c 1` so that the order is the
list's). `expect_said` and `expect_not_said` check what the console told the
operator, such as the count of what was not tested.

The script is the module's test, and the only one: nothing but the real
service says whether a module logs on to the real thing. CI does not run the
scripts (they need Docker), so they are run by hand, the new one and all the
others with it.

```shell
tests/example.sh                      # tests the working tree, with `go run .`
BRUTER_BIN=./bruter tests/example.sh  # tests a binary you built
```

### 6. Add it to the README

New modules go in the module table, under the category that fits.

---

## Pull requests

- One logical change per pull request.
- `gofmt -l .` prints nothing; `go vet`, `go test ./...` and `golangci-lint run`
  are clean.
- The full `tests/` suite passes on your change, whatever the change was (see
  [Testing](#testing)). Say so in the pull request.
- Describe how you tested it. For a module, that means the service you ran it
  against.
- Protocol quirks and magic byte sequences deserve a comment with a reference
  (RFC number, vendor doc). Future readers will not re-derive them.

## Releases

Maintainers only. Pushing a tag runs `.github/workflows/release.yml`, which
builds 8 platform archives, `.deb` / `.rpm` / `.apk` / Arch packages, and
updates the Homebrew tap.

### Homebrew tap

There is no setup and no extra repository: **this repo is the tap.** Each
release commits the generated `Casks/bruter.rb` to `main` here, using the
workflow's own `GITHUB_TOKEN`, so no personal access token is involved.

That file is generated. Do not edit it by hand; change the `homebrew_casks`
block in `.github/goreleaser.yaml` instead.

The trade-off is on the user's side. Homebrew's short form

```shell
brew tap vflame6/tap        # expands to github.com/vflame6/homebrew-tap
```

always prepends `homebrew-` to the repository name, so reaching a tap that is
not named that way means giving the URL once:

```shell
brew tap vflame6/bruter https://github.com/vflame6/bruter
brew trust vflame6/bruter
brew install bruter
```

`brew trust` is unavoidable: Homebrew will not load a formula or a cask from a
non-official tap without it, whatever the tap is named.

Moving to a one-command `brew install vflame6/tap/bruter` would mean creating
a `vflame6/homebrew-tap` repository and a PAT with `contents: write` on it,
because `GITHUB_TOKEN` cannot push to a second repository.

The tap ships a cask rather than a formula, which is what GoReleaser supports
now that `brews` is deprecated. Homebrew installs casks on macOS only; Linux
users are served by the `.deb`, `.rpm`, `.apk` and Arch packages.
