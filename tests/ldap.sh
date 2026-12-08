#!/usr/bin/env bash
# LDAP simple bind on OpenLDAP: cn=admin,dc=example,dc=org / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

admin="cn=admin,dc=example,dc=org"
start_container ldap 389 -e LDAP_INIT_ORG_DN=dc=example,dc=org -e LDAP_INIT_ROOT_USER_DN="$admin" \
	-e LDAP_INIT_ROOT_USER_PW=12345678 vegardit/openldap:latest
# Over TCP: while the image sets the directory up, slapd has a socket only.
wait_exec ldap ldapwhoami -x -H ldap://127.0.0.1 -D "$admin" -w 12345678
addr="$(container_addr ldap)"

# The module binds with the name as given, so it has to be a DN.
run_bruter ldap -t "$addr" -u "$admin" -p "$PASSWORDS"
expect_only "[ldap] $addr [$admin] [12345678]"

# OpenLDAP accepts an anonymous bind unless it is told not to.
run_bruter ldap --vulns -t "$addr"
expect_only "[anonymous-bind] $addr [] []"
