#!/usr/bin/env bash
# Firebird 5: SYSDBA / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container db 3050 -e FIREBIRD_ROOT_PASSWORD=12345678 -e FIREBIRD_DATABASE=test.fdb firebirdsql/firebird:5
# The image sets the database up without the network first, so its own client
# gets in before the server listens. Only the port says that it does.
wait_log db 'Starting Firebird TCP/IP server'
wait_exec db bash -c 'exec 3<>/dev/tcp/127.0.0.1/3050'
addr="$(container_addr db)"

# A client has to name a database, and this server does not have the example
# one bruter asks for by default. Firebird checks the logon before it looks for
# the database, so the right password is the one that gets "no such file".
run_bruter firebird -t "$addr" -u SYSDBA -p "$PASSWORDS"
expect_only "[firebird] $addr [SYSDBA] [12345678]"
expect_said 'the server has no database "employee"'

# With a database it does have.
run_bruter firebird -t "$addr" -u SYSDBA -p "$PASSWORDS" --database /var/lib/firebird/data/test.fdb
expect_only "[firebird] $addr [SYSDBA] [12345678]"
expect_not_said "the server has no database"
