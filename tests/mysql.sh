#!/usr/bin/env bash
# MySQL 8: root / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container db 3306 -e MYSQL_ROOT_PASSWORD=12345678 mysql:8
# Over TCP: while the image sets the database up, its server has a socket only.
wait_exec db mysqladmin ping -h 127.0.0.1 --silent
addr="$(container_addr db)"

run_bruter mysql -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[mysql] $addr [root] [12345678]"
