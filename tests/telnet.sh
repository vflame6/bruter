#!/usr/bin/env bash
# Telnet logon on BusyBox telnetd: admin / 12345678, the same on a host that
# greets a user who has logged on with a word about failed logons, a daemon
# that asks for no login, and an account without a password.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

build_image bruter-test-telnetd <<'DOCKERFILE'
FROM alpine:3.20
RUN apk add --no-cache busybox-extras \
 && adduser -D admin && echo 'admin:12345678' | chpasswd
ENTRYPOINT ["telnetd", "-F", "-l", "/bin/login"]
DOCKERFILE

start_container plain 23 --init bruter-test-telnetd
# Red Hat's login tells a user who gets in how many failed logons came before
# ("There were 9 failed login attempts since the last successful login"). On a
# host under a wordlist that is every successful logon, and a client that
# takes the word "failed" for a refusal misses the password it has just found.
start_container motd 23 --init --entrypoint sh bruter-test-telnetd \
	-c 'echo "Last failed login: Tue Dec  8 13:02:11 UTC 2026 from 10.0.0.9 on pts/0" >/etc/motd
	    echo "There were 9 failed login attempts since the last successful login." >>/etc/motd
	    exec telnetd -F -l /bin/login'
# The daemon as it runs on many an embedded device: a shell where the login
# belongs, for whoever connects.
start_container open 23 --init --entrypoint telnetd bruter-test-telnetd -F -l /bin/sh
# And a login that knows an account without a password.
start_container nopw 23 --init --entrypoint sh bruter-test-telnetd \
	-c 'adduser -D visitor && passwd -d visitor && exec telnetd -F -l /bin/login'
for name in plain motd open nopw; do
	wait_exec "$name" sh -c 'nc -z 127.0.0.1 23'
done
plain="$(container_addr plain)" motd="$(container_addr motd)"
open="$(container_addr open)" nopw="$(container_addr nopw)"

run_bruter telnet -t "$plain,$motd" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[telnet] $plain [admin] [12345678]" "[telnet] $motd [admin] [12345678]"
expect_not_said "got no answer"

# No login, so no credential to find: the wordlist is not run, the operator
# is told why, and the module's check says what that makes the server, in a
# run that asked for no checks as well.
run_bruter telnet -t "$open" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[no-password] $open [] []"
expect_said "the server hands out a shell without a login" "there is no credential to find on $open"

# With --vulns the same, and nothing of the server that asks for a login.
run_bruter telnet --vulns -t "$open,$plain"
expect_only "[no-password] $open [] []"

# The account without a password is let in whatever password is on trial.
# It is reported once, with the first, and the console says what that is
# worth; admin's password is found as on any other server.
lists=""
temp_dir lists
printf '%s\n' visitor admin >"$lists/users.txt"
run_bruter telnet -t "$nopw" -u "$lists/users.txt" -p "$PASSWORDS" -c 1
expect_only "[telnet] $nopw [visitor] [123456]" "[telnet] $nopw [admin] [12345678]"
expect_said "visitor is let in without a password"
