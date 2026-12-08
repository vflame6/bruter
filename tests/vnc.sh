#!/usr/bin/env bash
# VNC password authentication on TigerVNC: 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# TigerVNC blocks a client for a while after five wrong passwords. The
# threshold is raised here, so that the whole list gets an answer.
start_container vnc 5901 -e VNC_PW=12345678 --entrypoint sh consol/rocky-xfce-vnc:latest \
	-c 'mkdir -p ~/.vnc && echo BlacklistThreshold=1000000 >~/.vnc/config && exec /dockerstartup/vnc_startup.sh --wait'
wait_banner vnc '^RFB '
addr="$(container_addr vnc)"

# VNC reads the first eight characters of a password and no more, so the
# server takes 123456789 as well.
run_bruter vnc -t "$addr" -p "$PASSWORDS"
expect_only "[vnc] $addr [] [12345678]" "[vnc] $addr [] [123456789]"
