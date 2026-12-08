#!/usr/bin/env bash
# etcd with authentication enabled: root / password.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container etcd 2379 quay.io/coreos/etcd:v3.5.21 etcd \
	--listen-client-urls http://0.0.0.0:2379 --advertise-client-urls http://0.0.0.0:2379
wait_exec etcd etcdctl endpoint health
container_exec etcd etcdctl user add root:password
container_exec etcd etcdctl user grant-role root root
container_exec etcd etcdctl auth enable
addr="$(container_addr etcd)"

run_bruter etcd -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[etcd] $addr [root] [password]"
