#!/usr/bin/env bash
# Oracle Database 23ai Free: admin / 12345678 in the pluggable database
# FREEPDB1, named to the listener as a service, an account the database locks
# for wrong passwords, and system / 12345678 in the instance FREE, named as a
# SID.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container db 1521 -e ORACLE_PASSWORD=12345678 -e APP_USER=admin -e APP_USER_PASSWORD=12345678 gvenzl/oracle-free:23-slim-faststart
wait_log db 'DATABASE IS READY TO USE'
addr="$(container_addr db)"

# Ten failed logons lock an Oracle account for a day by default, and the
# wordlist holds ten wrong passwords. A locked account answers every password
# alike, the right one included, so the limit goes. And every logon is audited,
# to see below what the database is told about the client that makes it.
container_exec db sqlplus -s / as sysdba <<'SQL'
whenever sqlerror exit failure
alter profile default limit failed_login_attempts unlimited;
alter session set container = FREEPDB1;
alter profile default limit failed_login_attempts unlimited;
create audit policy every_logon actions logon;
audit policy every_logon;
SQL

run_bruter oracle -t "$addr" -u "$USERNAMES" -p "$PASSWORDS" --database FREEPDB1
expect_only "[oracle] $addr [admin] [12345678]"

# The Oracle driver would send the name of this machine, of the account bruter
# runs as and the path of the program with every logon. The audit trail holds
# what arrived instead, the same for every attempt.
client="$(
	container_exec db sqlplus -s / as sysdba <<'SQL'
set heading off feedback off pagesize 0
alter session set container = FREEPDB1;
select distinct os_username || ' at ' || userhost || ' on ' || terminal || ' with ' || client_program_name
from unified_audit_trail where action_name = 'LOGON' and client_program_name not like 'sqlplus%';
SQL
)"
expect_same "the client as the database recorded it" "$client" "user at localhost on localhost with client"

# An account under a profile that locks it after three failed logons. From
# then on the database answers every password alike, the right one included:
# those were not refused, and bruter has to say that they were not tested.
# One at a time, so that the order is the list's.
container_exec db sqlplus -s / as sysdba <<'SQL'
whenever sqlerror exit failure
alter session set container = FREEPDB1;
create profile three_tries limit failed_login_attempts 3;
create user visitor identified by "12345678" profile three_tries;
grant create session to visitor;
SQL
run_bruter oracle -t "$addr" -u visitor -p "$PASSWORDS" --database FREEPDB1 -c 1
expect_only
expect_said "account visitor is locked" \
	"$addr: 8 credential(s) were not tested: the server turned the account down before it looked at a password"
expect_not_said "got no answer"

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
