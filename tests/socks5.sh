#!/usr/bin/env bash
# SOCKS5 proxy with username/password authentication: admin / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container proxy 1080 -e PROXY_USER=admin -e PROXY_PASSWORD=12345678 serjs/go-socks5-proxy
wait_log proxy 'Start listening proxy service'
addr="$(container_addr proxy)"

run_bruter socks5 -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[socks5] $addr [admin] [12345678]"
