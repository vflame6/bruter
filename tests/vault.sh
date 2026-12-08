#!/usr/bin/env bash
# HashiCorp Vault, userpass method: root / password and admin / 12345678 on a
# server that locks nobody out; default / 12345678 on one that locks a user
# out after five wrong passwords, as Vault does unless told otherwise; and a
# Vault proxy that adds its own token to whatever it passes on.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

for name in vault locks; do
	start_container "$name" 8200 -e VAULT_DEV_ROOT_TOKEN_ID=root \
		-e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=root hashicorp/vault:latest
done
# A development server and, in front of it, a proxy that logs on by itself
# and lends its token to every request that comes without one.
proxy_setup="$(
	cat <<'SH'
vault server -dev -dev-root-token-id=root -dev-listen-address=127.0.0.1:8200 >/tmp/server.log 2>&1 &
until VAULT_ADDR=http://127.0.0.1:8200 vault status >/dev/null 2>&1; do sleep 1; done
echo root >/tmp/token
cat >/tmp/proxy.hcl <<CONF
vault { address = "http://127.0.0.1:8200" }
auto_auth { method { type = "token_file" config = { token_file_path = "/tmp/token" } } }
api_proxy { use_auto_auth_token = true }
listener "tcp" { address = "0.0.0.0:8100" tls_disable = true }
CONF
exec vault proxy -config=/tmp/proxy.hcl
SH
)"
# shellcheck disable=SC2016  # the container's shell is the one to expand it
start_container proxy 8100 -e SETUP="$proxy_setup" --entrypoint sh hashicorp/vault:latest -c 'eval "$SETUP"'

for name in vault locks; do
	wait_exec "$name" vault status
	container_exec "$name" vault auth enable userpass
done
wait_exec proxy sh -c 'wget -q -O- http://127.0.0.1:8100/v1/sys/health >/dev/null'

container_exec vault vault auth tune -user-lockout-disable=true userpass/
container_exec vault vault write auth/userpass/users/root password=password policies=root
container_exec vault vault write auth/userpass/users/admin password=12345678 policies=default
# The lock itself as Vault sets it, after five wrong passwords. Its length is
# cut from fifteen minutes to a few seconds, so that the script can outwait it.
container_exec locks vault auth tune -user-lockout-duration=8s -user-lockout-counter-reset-duration=8s userpass/
container_exec locks vault write auth/userpass/users/default password=12345678 policies=default
addr="$(container_addr vault)" locks="$(container_addr locks)" proxy="$(container_addr proxy)"

run_bruter vault -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[vault] $addr [root] [password]" "[vault] $addr [admin] [12345678]"

# One at a time, so that the order is the list's: five wrong passwords, and
# from there on the server answers every one alike, the right one among them.
# Those were not refused, and bruter has to say that they were not tested.
run=""
temp_dir run
run_bruter vault -t "$locks" -u default -p "$PASSWORDS" -c 1 --resume "$run/checkpoint"
expect_only
expect_said "user default is locked out for wrong passwords" \
	"$locks: 6 credential(s) were not tested: the server turned the account down before it looked at a password"
expect_not_said "got no answer"

# They are not in the checkpoint either. Once the lock is over, the same
# command goes on with them and finds the password the lock kept back.
sleep 10
run_bruter vault -t "$locks" -u default -p "$PASSWORDS" -c 1 --resume "$run/checkpoint"
expect_only "[vault] $locks [default] [12345678]"

# The proxy answers a request without a token as it would its owner. That is
# the check's finding, and a Vault as it comes gives it none: its health
# endpoint, which answers anybody, is no sign of anything.
run_bruter vault --vulns -t "$proxy,$addr"
expect_only "[no-auth] $proxy [] []"
