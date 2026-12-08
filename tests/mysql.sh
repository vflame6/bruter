#!/usr/bin/env bash
# MySQL 8: root / 12345678, two accounts whose right password the server
# does not answer with a logon, one that it blocks for wrong passwords, and a
# second server that takes one client at a time.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container db 3306 -e MYSQL_ROOT_PASSWORD=12345678 mysql:8
# Over TCP: while the image sets the database up, its server has a socket only.
wait_exec db mysqladmin ping -h 127.0.0.1 --silent
addr="$(container_addr db)"

# A locked account and one whose password has expired. MySQL checks the
# password first and says "locked" or "expired" to the right one only; a wrong
# one gets "access denied" like any other.
container_exec db mysql -h 127.0.0.1 -uroot -p12345678 <<'SQL'
CREATE USER 'default'@'%' IDENTIFIED BY 'iloveyou' ACCOUNT LOCK;
CREATE USER 'admin'@'%' IDENTIFIED BY 'princess' PASSWORD EXPIRE;
SQL

run_bruter mysql -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[mysql] $addr [root] [12345678]" "[mysql] $addr [default] [iloveyou]" "[mysql] $addr [admin] [princess]"
expect_said "default's password is correct, but the account is locked" \
	"admin's password is correct but has expired"

# An account the server blocks after three wrong passwords in a row. From the
# third on it answers every password alike, the right one included: those
# were not refused, and bruter has to say that they were not tested. One at a
# time, so that the order is the list's.
container_exec db mysql -h 127.0.0.1 -uroot -p12345678 <<'SQL'
CREATE USER 'visitor'@'%' IDENTIFIED BY '12345678' FAILED_LOGIN_ATTEMPTS 3 PASSWORD_LOCK_TIME 1;
SQL
run_bruter mysql -t "$addr" -u visitor -p "$PASSWORDS" -c 1
expect_only
expect_said "account visitor is blocked for failed logons" \
	"$addr: 9 credential(s) were not tested: the server turned the account down before it looked at a password"
expect_not_said "got no answer"

# The second server has room for one connection, and bruter comes with five at
# a time. Those it has no room for are turned away with "too many
# connections", which says nothing about their passwords; each has to be put
# to the server again, or the right one may be among those that were skipped.
start_container small 3306 -e MYSQL_ROOT_PASSWORD=12345678 mysql:8 --max-connections=1
wait_exec small mysqladmin ping -h 127.0.0.1 --silent
container_exec small mysql -h 127.0.0.1 -uroot -p12345678 <<'SQL'
CREATE USER 'admin'@'%' IDENTIFIED BY '12345678';
SQL
small="$(container_addr small)"

run_bruter mysql -t "$small" -u admin -p "$PASSWORDS" --max-retries 100
expect_only "[mysql] $small [admin] [12345678]"
expect_said "no answer for admin:"
expect_not_said "got no answer and"
