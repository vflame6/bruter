#!/usr/bin/env bash
# POP3 on GreenMail: admin / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# GreenMail listens on the loopback interface only unless told otherwise.
options='-Dgreenmail.setup.test.pop3 -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.users=admin:12345678'
start_container mail 3110 -e GREENMAIL_OPTS="$options" greenmail/standalone:2.1.2
wait_banner mail '^\+OK'
addr="$(container_addr mail)"

run_bruter pop3 -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[pop3] $addr [admin] [12345678]"
