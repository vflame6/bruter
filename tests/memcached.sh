#!/usr/bin/env bash
# Memcached SASL logon: admin / 12345678 on a server started with SASL on,
# and a server as it comes, which asks nobody for anything.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The image's memcached reads its accounts from a file when it is told where
# that is. It looks a user up as name@hostname, so the container is given a
# host name to go by.
start_container auth 11211 --hostname cache --user root \
	-e MEMCACHED_SASL_PWDB=/tmp/accounts -e SASL_CONF_PATH=/tmp/memcached.conf --entrypoint sh memcached:alpine \
	-c 'echo "mech_list: plain" >/tmp/memcached.conf && echo "admin@cache:12345678" >/tmp/accounts && exec memcached -u memcache -S'
start_container open 11211 memcached:alpine
for name in auth open; do
	wait_exec "$name" sh -c 'nc -z 127.0.0.1 11211'
done
auth="$(container_addr auth)" open="$(container_addr open)"

run_bruter memcached -t "$auth" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[memcached] $auth [admin] [12345678]"
expect_not_said "got no answer"

# With SASL off the server does not know the logon at all: it asks for no
# credential, so there is none to find. The list is not run, the operator is
# told why, and the module's check says what that makes the server.
run_bruter memcached -t "$open" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[no-auth] $open [] []"
expect_said "the server has SASL switched off and asks for no credential"

# The check has an answer from the server with SASL on as well: a refusal,
# and at once.
run_bruter memcached --vulns -t "$open,$auth"
expect_only "[no-auth] $open [] []"
expect_not_said "no answer to the check"
