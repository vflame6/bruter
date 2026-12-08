#!/usr/bin/env bash
# SIP registration on Asterisk (PJSIP, over TCP): admin / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The image's own pjsip.conf has no transport; this one listens on TCP, which
# is what the module speaks, and knows a single endpoint.
start_container pbx 5060 andrius/asterisk:latest sh -c '
	printf "%s\n" "[transport-tcp]" "type = transport" "protocol = tcp" "bind = 0.0.0.0:5060" \
		"[admin]" "type = endpoint" "context = default" "disallow = all" "allow = ulaw" "auth = admin" "aors = admin" \
		"[admin]" "type = auth" "auth_type = userpass" "username = admin" "password = 12345678" \
		"[admin]" "type = aor" "max_contacts = 1" >/etc/asterisk/pjsip.conf
	exec asterisk -f -U asterisk'
wait_exec pbx sh -c 'asterisk -rx "pjsip show transports" | grep -q transport-tcp'
addr="$(container_addr pbx)"

# Asterisk challenges every name alike, known or not, so only the password
# tells the endpoint from the rest.
run_bruter sip -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[sip] $addr [admin] [12345678]"
