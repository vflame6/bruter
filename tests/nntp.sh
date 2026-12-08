#!/usr/bin/env bash
# NNTP logon (AUTHINFO USER and PASS): admin / 12345678 on e2e-nntp, a news
# server written for test suites, in the clear and inside TLS.
#
# It is nobody's production server. It is somebody else's reading of the
# protocol, though: what it makes of the module's commands, and the module of
# its replies, is two implementations agreeing.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The project publishes source and no image; this builds it in a container.
build_image bruter-test-nntp <<'DOCKERFILE'
FROM golang:1.27-alpine AS build
RUN CGO_ENABLED=0 go install github.com/scryer-media/e2e-nntp/cmd/e2e-nntp@v0.1.0
FROM alpine:3.20
COPY --from=build /go/bin/e2e-nntp /usr/local/bin/e2e-nntp
DOCKERFILE

# One server, listening in the clear on 119 and for TLS on 563, with a
# certificate it makes for itself. Each container publishes one of the two.
serve='mkdir -p /srv/articles /srv/tls && printf %s 12345678 >/srv/password && chmod 600 /srv/password &&
	exec e2e-nntp serve -data-dir /srv/articles -username admin -password-file /srv/password \
		-listen 0.0.0.0:119 -tls-listen 0.0.0.0:563 -generate-test-tls -tls-dir /srv/tls -tls-ip-address 127.0.0.1'
start_container plain 119 --init bruter-test-nntp sh -c "$serve"
start_container tls 563 --init bruter-test-nntp sh -c "$serve"
wait_banner plain '^200 '
wait_exec tls sh -c 'nc -z 127.0.0.1 563'
plain="$(container_addr plain)" tls="$(container_addr tls)"

run_bruter nntp -t "$plain,$tls" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[nntp] $plain [admin] [12345678]" "[nntp] $tls [admin] [12345678]"
expect_not_said "got no answer"

# The server lets nobody read without a logon, and the check has nothing to
# report on it.
run_bruter nntp --vulns -t "$plain"
expect_only
expect_not_said "no answer to the check"
