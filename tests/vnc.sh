#!/usr/bin/env bash
# VNC password authentication on TigerVNC: 12345678 on a server that keeps
# answering, the same on one as it comes, which stops answering a host after
# five wrong passwords, and a server that asks for no password.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# TigerVNC blocks a client for a while after five wrong passwords. The
# threshold is raised on the first server, so that the whole list gets an
# answer.
start_container vnc 5901 -e VNC_PW=12345678 --entrypoint sh consol/rocky-xfce-vnc:latest \
	-c 'mkdir -p ~/.vnc && echo BlacklistThreshold=1000000 >~/.vnc/config && exec /dockerstartup/vnc_startup.sh --wait'
start_container stock 5901 -e VNC_PW=12345678 consol/rocky-xfce-vnc:latest
# And a desktop that asks whoever connects for nothing.
start_container open 5901 -e VNC_PW=12345678 --entrypoint sh consol/rocky-xfce-vnc:latest \
	-c 'mkdir -p ~/.vnc && echo SecurityTypes=None >~/.vnc/config && exec /dockerstartup/vnc_startup.sh --wait'
for name in vnc stock open; do
	wait_banner "$name" '^RFB '
done
addr="$(container_addr vnc)" stock="$(container_addr stock)" open="$(container_addr open)"

# VNC reads the first eight characters of a password and no more, so the
# server takes 123456789 as well.
run_bruter vnc -t "$addr" -p "$PASSWORDS"
expect_only "[vnc] $addr [] [12345678]" "[vnc] $addr [] [123456789]"

# One at a time on the second server, so that the order is the list's. The
# third password gets in. The five wrong ones after it are one too many: from
# there on the server turns the host away before it looks at a password, the
# right one included, for ten seconds and twice as long after every further
# try. Those passwords were not refused, and bruter has to say that they were
# not tested.
run_bruter vnc -t "$stock" -p "$PASSWORDS" -c 1
expect_only "[vnc] $stock [] [123456789]"
expect_said "vnc $stock: the server blocks this host after a number of wrong passwords" \
	"$stock: 3 credential(s) got no answer"

# No password, so none to find: the list is not run on the open desktop, the
# operator is told why, and the module's check says what that makes the
# server, in a run that asked for no checks as well.
run_bruter vnc -t "$open" -p "$PASSWORDS"
expect_only "[no-auth] $open [] []"
expect_said "vnc: the server asks for no password" "there is none to find on $open"

# With --vulns the same, and nothing of the server that asks for a password.
run_bruter vnc --vulns -t "$open,$addr"
expect_only "[no-auth] $open [] []"
