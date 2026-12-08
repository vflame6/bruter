#!/usr/bin/env bash
# PostgreSQL with password authentication: postgres / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container db 5432 -e POSTGRES_PASSWORD=12345678 postgres
# Over TCP: while the image sets the database up, its server has a socket only.
wait_exec db pg_isready -h 127.0.0.1
addr="$(container_addr db)"

run_bruter postgres -t "$addr" -u postgres -p "$PASSWORDS"
expect_only "[postgres] $addr [postgres] [12345678]"
