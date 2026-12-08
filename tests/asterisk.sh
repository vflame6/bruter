#!/usr/bin/env bash
# Asterisk Manager Interface: admin / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The interface is switched off in the image's own manager.conf.
start_container pbx 5038 andrius/asterisk:latest sh -c '
	printf "%s\n" "[general]" "enabled = yes" "bindaddr = 0.0.0.0" \
		"[admin]" "secret = 12345678" >/etc/asterisk/manager.conf
	exec asterisk -f -U asterisk'
wait_banner pbx '^Asterisk Call Manager'
addr="$(container_addr pbx)"

run_bruter asterisk -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[asterisk] $addr [admin] [12345678]"
