#!/usr/bin/env bash
# PostgreSQL logon: postgres / 12345678 on a server that checks passwords
# itself, with a role that may not log in and one that may not connect to the
# database; a server that asks nobody for a password; and one that has a
# directory check the password.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container db 5432 -e POSTGRES_PASSWORD=12345678 postgres
start_container trust 5432 -e POSTGRES_HOST_AUTH_METHOD=trust postgres

# The directory, and a server that has it check every password: it binds as
# cn=<role>,dc=example,dc=org with what the client sent. The line for that
# goes to the top of pg_hba.conf while the image sets the server up.
directory="cn=admin,dc=example,dc=org"
start_container ldap 389 -e LDAP_INIT_ORG_DN=dc=example,dc=org -e LDAP_INIT_ROOT_USER_DN="$directory" \
	-e LDAP_INIT_ROOT_USER_PW=12345678 vegardit/openldap:latest
wait_exec ldap ldapwhoami -x -H ldap://127.0.0.1 -D "$directory" -w 12345678
ldap_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(container_name ldap)")"
setup="$(
	cat <<'SH'
psql -v ON_ERROR_STOP=1 -U postgres -c 'CREATE ROLE admin LOGIN'
sed -i "1i host all all all ldap ldapserver=$LDAP_IP ldapprefix=\"cn=\" ldapsuffix=\",dc=example,dc=org\"" "$PGDATA/pg_hba.conf"
SH
)"
# shellcheck disable=SC2016  # the container's shell is the one to expand it
start_container pgldap 5432 -e POSTGRES_PASSWORD=unused -e LDAP_IP="$ldap_ip" -e SETUP="$setup" --entrypoint sh postgres \
	-c 'printf "%s\n" "$SETUP" >/docker-entrypoint-initdb.d/ldap.sh && exec docker-entrypoint.sh postgres'

for name in db trust pgldap; do
	wait_exec "$name" pg_isready -h 127.0.0.1
done
db="$(container_addr db)" trust="$(container_addr trust)" pgldap="$(container_addr pgldap)"

run_bruter postgres -t "$db" -u postgres -p "$PASSWORDS"
expect_only "[postgres] $db [postgres] [12345678]"

# After a logon that went through, bruter asks the server whether the role
# was asked for a password at all: a startup with nothing after it. The
# server is to make no failed logon of that. Of this run it notes one, for
# the default credential the run opens with.
failures() { docker logs "$(container_name db)" 2>&1 | grep -c 'FATAL:  password authentication failed' || true; }
before="$(failures)"
run_bruter postgres -t "$db" -u postgres -p 12345678
expect_only "[postgres] $db [postgres] [12345678]"
expect_same "failed logons the server noted in a run with one wrong password" "$(($(failures) - before))" "1"

# The server looks at the password first and at the rest after. A role that
# may not log in, and one that may not connect to the database, are turned
# down with a password that was right, which is what was asked.
container_exec db psql -v ON_ERROR_STOP=1 -U postgres <<'SQL'
CREATE ROLE "default" PASSWORD 'iloveyou' NOLOGIN;
CREATE ROLE admin LOGIN PASSWORD 'princess';
CREATE DATABASE shop;
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
SQL
run_bruter postgres -t "$db" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[postgres] $db [default] [iloveyou]" "[postgres] $db [admin] [princess]"
expect_said "default's password is correct, but the role is not permitted to log in" \
	'admin'"'"'s password is correct, but the role may not connect to the database "postgres"'
expect_not_said "got no answer"

# --database names the one to log on to: one the role may connect to, and
# one that is not there.
run_bruter postgres -t "$db" -u admin -p "$PASSWORDS" --database shop
expect_only "[postgres] $db [admin] [princess]"
expect_not_said "may not connect"
run_bruter postgres -t "$db" -u postgres -p "$PASSWORDS" --database nosuch
expect_only "[postgres] $db [postgres] [12345678]"
expect_said 'the server has no database "nosuch"'

# A server that asks for no password lets every role in that it has, with
# whatever password, and says of the others that it has no such role. That
# is an answer: the names of the list are turned down, not left untested.
run_bruter postgres -t "$trust" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[postgres] $trust [postgres] [postgres]"
expect_said "postgres is let in without a password"
expect_not_said "got no answer"

# Every password of a list would be let in for such a role, each a hit with
# a password that is not the role's. It is reported once, with the first
# that was tried, which is the default one the run opens with.
run_bruter postgres -t "$trust" -u postgres -p "$PASSWORDS"
expect_only "[postgres] $trust [postgres] [postgres]"
expect_said "postgres is let in without a password"

# The check says the same of the server in its own words, and nothing of
# the one that asks.
run_bruter postgres --vulns -t "$trust,$db"
expect_hit "[trust-auth] $trust [postgres] []"
expect_no_hit " $db "

# A wrong password that the directory turned down comes back under another
# code than one the server checked itself. It is a wrong password all the same.
run_bruter postgres -t "$pgldap" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[postgres] $pgldap [admin] [12345678]"
expect_not_said "got no answer"
