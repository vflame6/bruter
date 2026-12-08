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
expect_not_said "got no answer"

run_bruter postgres --vulns -t "$trust,$db"
expect_hit "[trust-auth] $trust [postgres] []"
expect_no_hit " $db "

# A wrong password that the directory turned down comes back under another
# code than one the server checked itself. It is a wrong password all the same.
run_bruter postgres -t "$pgldap" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[postgres] $pgldap [admin] [12345678]"
expect_not_said "got no answer"
