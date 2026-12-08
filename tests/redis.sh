#!/usr/bin/env bash
# Redis, twice: one server without a password and one with requirepass.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container open 6379 redis
start_container auth 6379 redis redis-server --requirepass 12345678
wait_exec open redis-cli ping
wait_exec auth redis-cli -a 12345678 ping
open="$(container_addr open)" auth="$(container_addr auth)"

# Only the open server answers without a password.
run_bruter redis --vulns -t "$open,$auth"
expect_hit "[no-auth] $open [default] []"
expect_no_hit " $auth "

# requirepass is the password of the user "default" and of nobody else.
run_bruter redis -t "$auth" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[redis] $auth [default] [12345678]"
