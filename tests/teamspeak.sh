#!/usr/bin/env bash
# TeamSpeak 3 ServerQuery: serveradmin / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The server bans a client for ten minutes after three wrong passwords, and
# after ten commands in three seconds unless its address is on the allowlist.
# Both are switched off here: once the client is banned there is nothing left
# to test. The image is built for amd64 only.
start_container ts 10011 --platform linux/amd64 -e TS3SERVER_LICENSE=accept \
	-e TS3SERVER_SERVERADMIN_PASSWORD=12345678 -e TS3SERVER_QUERY_SKIPBRUTEFORCECHECK=1 \
	--entrypoint sh teamspeak:latest \
	-c 'echo 0.0.0.0/0 >/var/ts3server/query_ip_allowlist.txt && exec entrypoint.sh ts3server'
wait_banner ts '^TS3'
addr="$(container_addr ts)"

run_bruter teamspeak -t "$addr" -u serveradmin -p "$PASSWORDS"
expect_only "[teamspeak] $addr [serveradmin] [12345678]"
