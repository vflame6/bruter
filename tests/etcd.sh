#!/usr/bin/env bash
# etcd with authentication enabled, root / password, and etcd as it comes,
# with authentication off.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

for name in etcd open; do
	start_container "$name" 2379 quay.io/coreos/etcd:v3.5.21 etcd \
		--listen-client-urls http://0.0.0.0:2379 --advertise-client-urls http://0.0.0.0:2379
done
for name in etcd open; do
	wait_exec "$name" etcdctl endpoint health
done
container_exec etcd etcdctl user add root:password
container_exec etcd etcdctl user grant-role root root
container_exec etcd etcdctl auth enable
addr="$(container_addr etcd)" open="$(container_addr open)"

run_bruter etcd -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[etcd] $addr [root] [password]"

# A server with authentication off has no logons, so no credential to find.
# The list is not run on it, the operator is told why, and the module's check
# says what that makes the server.
run_bruter etcd -t "$open" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[no-auth] $open [] []"
expect_said "the server has authentication switched off and asks for no credential"

# The check has an answer from the other server as well: a refusal.
run_bruter etcd --vulns -t "$open,$addr"
expect_only "[no-auth] $open [] []"
expect_not_said "no answer to the check"
