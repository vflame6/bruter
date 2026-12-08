#!/usr/bin/env bash
# The cisco and cisco-enable modules against a login that talks like Cisco
# IOS: the local user admin / 12345678 on one device, on another admin with
# its name for a password and the enable secret 12345678, and a third that
# asks for no login at all.
#
# There is no IOS to run in a container. What answers here is a shell script
# with IOS's prompts and replies, behind a real Telnet daemon, so the Telnet
# side of it is the real thing and the dialogue is as good as the script.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

build_image bruter-test-ios <<'DOCKERFILE'
FROM alpine:3.20
RUN apk add --no-cache busybox-extras
RUN cat >/ios <<'SH' && chmod +x /ios
#!/bin/sh
# IOS at a vty with "login local": three tries at the login, then at the
# enable secret, each wrong one answered the way IOS does. With NO_LOGIN set
# it is a vty with "no login": the session begins at once.
ask_hidden() { printf '%s' "$1"; stty -echo; read -r answer; stty echo; printf '\r\n'; }

session() {
	while :; do
		printf '\r\nRouter>'
		read -r command
		case "$command" in
		enable)
			misses=0
			while [ "$misses" -lt 3 ]; do
				ask_hidden 'Password: '
				if [ "$answer" = "$ENABLE_SECRET" ]; then
					printf '\r\nRouter#'
					read -r command
					exit 0
				fi
				misses=$((misses + 1))
			done
			printf '%% Bad secrets\r\n'
			;;
		exit | quit) exit 0 ;;
		esac
	done
}

[ -z "$NO_LOGIN" ] || session

printf '\r\nUser Access Verification\r\n\r\n'
tries=0
while [ "$tries" -lt 3 ]; do
	printf 'Username: '
	read -r user
	ask_hidden 'Password: '
	[ "$user" = admin ] && [ "$answer" = "$LOGIN_PASS" ] && session
	printf '%% Login invalid\r\n\r\n'
	tries=$((tries + 1))
done
printf '%% Bad passwords\r\n'
SH
ENTRYPOINT ["telnetd", "-F", "-l", "/ios"]
DOCKERFILE

start_container router 23 --init -e LOGIN_PASS=12345678 -e ENABLE_SECRET=unused bruter-test-ios
start_container enable 23 --init -e LOGIN_PASS=admin -e ENABLE_SECRET=12345678 bruter-test-ios
start_container open 23 --init -e NO_LOGIN=yes -e ENABLE_SECRET=12345678 bruter-test-ios
for name in router enable open; do
	wait_exec "$name" sh -c 'nc -z 127.0.0.1 23'
done
router="$(container_addr router)" enable="$(container_addr enable)" open="$(container_addr open)"

run_bruter cisco -t "$router" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[cisco] $router [admin] [12345678]"
expect_not_said "got no answer"

# cisco-enable logs in with the user name as the password, and then puts each
# word of the list to the device as the enable secret.
run_bruter cisco-enable -t "$enable" -u admin -p "$PASSWORDS"
expect_only "[cisco-enable] $enable [admin] [12345678]"
expect_not_said "got no answer"

# A line that asks for no login has no credential to find. The wordlist is
# not run on it, the operator is told why, and the module's check says what
# that makes the line, in a run that asked for no checks as well.
run_bruter cisco -t "$open" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[no-password] $open [] []"
expect_said "the device gives a session without a login" "there is no credential to find on $open"

# With --vulns the same, and nothing of the line that asks.
run_bruter cisco --vulns -t "$open,$router"
expect_only "[no-password] $open [] []"

# Its enable secret is as much of a secret as on any other.
run_bruter cisco-enable -t "$open" -u admin -p "$PASSWORDS"
expect_only "[cisco-enable] $open [admin] [12345678]"
