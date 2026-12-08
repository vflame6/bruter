#!/usr/bin/env bash
# IRC server password on InspIRCd: 12345678. It belongs to no user.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container irc 6667 -e INSP_CONNECT_PASSWORD=12345678 inspircd/inspircd-docker:latest
wait_banner irc ' NOTICE '
addr="$(container_addr irc)"

# One thread: InspIRCd allows a host three connections at a time and closes
# the rest, and the passwords on those would go untested.
run_bruter irc -t "$addr" -p "$PASSWORDS" -c 1
expect_only "[irc] $addr [] [12345678]"
