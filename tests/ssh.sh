#!/usr/bin/env bash
# SSH password authentication on OpenSSH: admin / 12345678, and the same on a
# server that wants a key as well after the password.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# OpenSSH 9.8 and later refuse a client for a while after a few failed logins
# (PerSourcePenalties), which no wordlist gets past at full speed, so it is
# switched off. The image copies this file into its own configuration on start.
start_container ssh 2222 -e USER_NAME=admin -e USER_PASSWORD=12345678 -e PASSWORD_ACCESS=true -e LOG_STDOUT=true \
	--entrypoint sh lscr.io/linuxserver/openssh-server:latest \
	-c 'echo "PerSourcePenalties no" >>/etc/ssh/sshd_config && exec /init'

# A logon in two steps: the password, and then a key.
start_container steps 2222 -e USER_NAME=admin -e USER_PASSWORD=12345678 -e PASSWORD_ACCESS=true -e LOG_STDOUT=true \
	--entrypoint sh lscr.io/linuxserver/openssh-server:latest \
	-c 'printf "%s\n" "PerSourcePenalties no" "AuthenticationMethods password,publickey" >>/etc/ssh/sshd_config && exec /init'
wait_banner ssh '^SSH-2\.0-'
wait_banner steps '^SSH-2\.0-'
addr="$(container_addr ssh)" steps="$(container_addr steps)"

run_bruter ssh -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[ssh] $addr [admin] [12345678]"

# The second server answers the right password with "partial success" and
# asks for a key; a wrong one it turns down like any server. The password is
# right, which is the finding, and the console says that it is not all the
# server wants.
run_bruter ssh -t "$steps" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[ssh] $steps [admin] [12345678]"
expect_said "admin's password is correct, but the server asks for a further step after it (publickey)"
expect_not_said "does not support password authentication" "got no answer"
