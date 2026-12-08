#!/usr/bin/env bash
# Neo4j 5, twice: one server with neo4j / 12345678, and one with
# authentication switched off.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container auth 7687 -e NEO4J_AUTH=neo4j/12345678 neo4j:5-community
start_container open 7687 -e NEO4J_AUTH=none neo4j:5-community
wait_log auth 'Started\.'
wait_log open 'Started\.'
auth="$(container_addr auth)" open="$(container_addr open)"

# Eight wrong passwords come before the right one in the wordlist. After three
# in a row Neo4j answers every logon for the account alike for five seconds,
# the right password included, so the account is only found by waiting those
# locks out.
run_bruter neo4j -t "$auth" -u neo4j -p "$PASSWORDS"
expect_only "[neo4j] $auth [neo4j] [12345678]"
expect_said "locks an account for some seconds"
expect_not_said "got no answer"

# The other server lets anybody in. Whatever is tried on it would come back as
# valid; the finding is that it checks nothing.
run_bruter neo4j -t "$open" -u neo4j -p "$PASSWORDS"
expect_only "[any-credential] $open [] []"
expect_said "accepted a credential that was made up for the check"

# The module's own check for that still has its say with --vulns.
run_bruter neo4j --vulns -t "$auth,$open"
expect_only "[any-credential] $open [] []" "[no-auth] $open [] []"
