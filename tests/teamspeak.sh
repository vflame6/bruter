#!/usr/bin/env bash
# TeamSpeak 3 ServerQuery, twice: serveradmin / 12345678, and serveradmin with
# a password that has to be escaped on the wire.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The server bans a client for ten minutes after three wrong passwords, and
# after ten commands in three seconds unless its address is on the allowlist.
# Both are switched off here: once the client is banned there is nothing left
# to test. The image is built for amd64 only.
ts3() {
	start_container "$1" 10011 --platform linux/amd64 -e TS3SERVER_LICENSE=accept \
		-e TS3SERVER_SERVERADMIN_PASSWORD="$2" -e TS3SERVER_QUERY_SKIPBRUTEFORCECHECK=1 \
		--entrypoint sh teamspeak:latest \
		-c 'echo 0.0.0.0/0 >/var/ts3server/query_ip_allowlist.txt && exec entrypoint.sh ts3server'
}
ts3 ts 12345678
# A ServerQuery command is a line of words: a space, a slash or a pipe inside
# a value goes out as \s, \/ or \p, or the server reads something else.
ts3 odd 'Autumn 2026/x|y'
wait_banner ts '^TS3'
wait_banner odd '^TS3'
addr="$(container_addr ts)" odd="$(container_addr odd)"

run_bruter teamspeak -t "$addr" -u serveradmin -p "$PASSWORDS"
expect_only "[teamspeak] $addr [serveradmin] [12345678]"

lists=""
temp_dir lists
printf '%s\n' 'Autumn' 'Autumn 2026' 'Autumn 2026/x|y' >"$lists/passwords.txt"
run_bruter teamspeak -t "$odd" -u serveradmin -p "$lists/passwords.txt"
expect_only "[teamspeak] $odd [serveradmin] [Autumn 2026/x|y]"
