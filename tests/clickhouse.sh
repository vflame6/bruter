#!/usr/bin/env bash
# ClickHouse, twice: one server whose default user has no password and one
# where it has the password 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container open 9000 -e CLICKHOUSE_SKIP_USER_SETUP=1 clickhouse/clickhouse-server
start_container auth 9000 -e CLICKHOUSE_PASSWORD=12345678 clickhouse/clickhouse-server
wait_exec open clickhouse-client --query 'SELECT 1'
wait_exec auth clickhouse-client --password 12345678 --query 'SELECT 1'
open="$(container_addr open)" auth="$(container_addr auth)"

run_bruter clickhouse -t "$open,$auth" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[clickhouse] $open [default] []" "[clickhouse] $auth [default] [12345678]"
