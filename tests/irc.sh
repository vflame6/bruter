#!/usr/bin/env bash
# IRC server password on InspIRCd, twice: one server with the password
# 12345678, which belongs to no user, and one without a password.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container irc 6667 -e INSP_CONNECT_PASSWORD=12345678 inspircd/inspircd-docker:latest
start_container open 6667 inspircd/inspircd-docker:latest
wait_banner irc ' NOTICE '
wait_banner open ' NOTICE '
addr="$(container_addr irc)" open="$(container_addr open)"

# One thread: InspIRCd allows a host three connections at a time and closes
# the rest, and the passwords on those would go untested.
#
# The second server has no password. It welcomes a client whatever PASS it
# sends, so no word of the list is its password: the list is not run on it,
# and the module's check says what that makes the server, in a run that asked
# for no checks as well.
run_bruter irc -t "$addr,$open" -p "$PASSWORDS" -c 1
expect_only "[irc] $addr [] [12345678]" "[no-password] $open [] []"
expect_said "$open asks for no IRC server password"

# With --vulns the check is all there is, and it says nothing of the server
# that has a password.
run_bruter irc --vulns -t "$addr,$open" -c 1
expect_only "[no-password] $open [] []"
