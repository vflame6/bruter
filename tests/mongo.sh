#!/usr/bin/env bash
# MongoDB, twice: one server without access control and one with a root user,
# admin / password.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# While the image creates the user its server listens on the loopback
# interface only, so the probe goes to the container's own address.
ready() {
	container_exec "$1" sh -c 'mongosh --quiet --host "$(hostname -i)" --eval "db.runCommand({ ping: 1 })"'
}

start_container open 27017 mongo
start_container auth 27017 -e MONGO_INITDB_ROOT_USERNAME=admin -e MONGO_INITDB_ROOT_PASSWORD=password mongo
wait_for open ready open
wait_for auth ready auth
open="$(container_addr open)" auth="$(container_addr auth)"

run_bruter mongo -t "$open,$auth" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[mongo] $open [] []" "[mongo] $auth [admin] [password]"
