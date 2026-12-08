#!/usr/bin/env bash
# Cassandra 4.1, twice: one server with password authentication, where admin /
# 12345678 exists next to the cassandra / cassandra it is installed with, and
# one as installed, which asks nobody to log on.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

heap=(-e MAX_HEAP_SIZE=512M -e HEAP_NEWSIZE=128M)
start_container open 9042 "${heap[@]}" cassandra:4.1
start_container auth 9042 "${heap[@]}" cassandra:4.1 sh -c \
	"sed -i 's/^authenticator:.*/authenticator: PasswordAuthenticator/' /etc/cassandra/cassandra.yaml && exec docker-entrypoint.sh cassandra -f -Dcassandra.superuser_setup_delay_ms=0"
wait_exec open cqlsh -e 'describe cluster'
wait_exec auth cqlsh -u cassandra -p cassandra -e 'describe cluster'
container_exec auth cqlsh -u cassandra -p cassandra -e "CREATE ROLE admin WITH PASSWORD = '12345678' AND LOGIN = true"
auth="$(container_addr auth)" open="$(container_addr open)"

# The open server takes whatever it is sent. Reporting what was tried on it as
# valid would be wrong every time; the finding is that it checks nothing.
run_bruter cassandra -t "$auth,$open" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[cassandra] $auth [cassandra] [cassandra]" "[cassandra] $auth [admin] [12345678]" \
	"[any-credential] $open [] []"
expect_said "$open accepted a credential that was made up for the check"

run_bruter cassandra --vulns -t "$auth,$open"
expect_only "[cassandra] $auth [cassandra] [cassandra]" "[any-credential] $open [] []" "[no-auth] $open [] []"
