#!/usr/bin/env bash
# IMAP on GreenMail: admin / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# GreenMail listens on the loopback interface only unless told otherwise.
options='-Dgreenmail.setup.test.imap -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.users=admin:12345678'
start_container mail 3143 -e GREENMAIL_OPTS="$options" greenmail/standalone:2.1.2
wait_banner mail '^\* OK'
addr="$(container_addr mail)"

run_bruter imap -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[imap] $addr [admin] [12345678]"
