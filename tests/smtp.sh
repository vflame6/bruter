#!/usr/bin/env bash
# SMTP AUTH on GreenMail: admin / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# GreenMail listens on the loopback interface only unless told otherwise.
options='-Dgreenmail.setup.test.smtp -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.users=admin:12345678'
start_container mail 3025 -e GREENMAIL_OPTS="$options" greenmail/standalone:2.1.2
wait_banner mail '^220 '
addr="$(container_addr mail)"

run_bruter smtp -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[smtp] $addr [admin] [12345678]"
