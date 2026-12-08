#!/usr/bin/env bash
# Oracle Database 23ai Free: admin / 12345678 in the pluggable database
# FREEPDB1, named to the listener as a service, and system / 12345678 in the
# instance FREE, named as a SID.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container db 1521 -e ORACLE_PASSWORD=12345678 -e APP_USER=admin -e APP_USER_PASSWORD=12345678 gvenzl/oracle-free:23-slim-faststart
wait_log db 'DATABASE IS READY TO USE'
addr="$(container_addr db)"

# Ten failed logons lock an Oracle account for a day by default, and the
# wordlist holds ten wrong passwords. A locked account answers every password
# alike, the right one included.
container_exec db sqlplus -s / as sysdba <<'SQL'
whenever sqlerror exit failure
alter profile default limit failed_login_attempts unlimited;
alter session set container = FREEPDB1;
alter profile default limit failed_login_attempts unlimited;
SQL

run_bruter oracle -t "$addr" -u "$USERNAMES" -p "$PASSWORDS" --database FREEPDB1
expect_only "[oracle] $addr [admin] [12345678]"

# With a domain set on the server its services are FREE.corp.example and
# FREEPDB1.corp.example, and FREE is left as the SID of the instance: the name
# an operator gets from guessing SIDs. The listener knows no service by it.
container_exec db sqlplus -s / as sysdba <<'SQL'
whenever sqlerror exit failure
alter system set db_domain = 'corp.example' scope = spfile;
shutdown immediate
startup
alter system register;
SQL
wait_exec db sh -c 'lsnrctl services | grep -q "FREE.corp.example"'

run_bruter oracle -t "$addr" -u system -p "$PASSWORDS" --database FREE
expect_only "[oracle] $addr [system] [12345678]"
