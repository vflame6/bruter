#!/usr/bin/env bash
# HashiCorp Vault with the userpass method: root / password, admin / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# VAULT_ADDR and VAULT_TOKEN are for the vault commands run in the container.
start_container vault 8200 -e VAULT_DEV_ROOT_TOKEN_ID=root \
	-e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=root hashicorp/vault:latest
wait_exec vault vault status
container_exec vault vault auth enable userpass
# Vault locks a user out after five wrong passwords.
container_exec vault vault auth tune -user-lockout-disable=true userpass/
# A user holding the root policy cannot log in, but Vault only says so once
# the password was right, which is how the module tells.
container_exec vault vault write auth/userpass/users/root password=password policies=root
container_exec vault vault write auth/userpass/users/admin password=12345678 policies=default
addr="$(container_addr vault)"

run_bruter vault -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[vault] $addr [root] [password]" "[vault] $addr [admin] [12345678]"
