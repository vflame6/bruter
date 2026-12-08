#!/usr/bin/env bash
# SSH password authentication on OpenSSH: admin / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# OpenSSH 9.8 and later refuse a client for a while after a few failed logins
# (PerSourcePenalties), which no wordlist gets past at full speed, so it is
# switched off. The image copies this file into its own configuration on start.
start_container ssh 2222 -e USER_NAME=admin -e USER_PASSWORD=12345678 -e PASSWORD_ACCESS=true -e LOG_STDOUT=true \
	--entrypoint sh lscr.io/linuxserver/openssh-server:latest \
	-c 'echo "PerSourcePenalties no" >>/etc/ssh/sshd_config && exec /init'
wait_banner ssh '^SSH-2\.0-'
addr="$(container_addr ssh)"

run_bruter ssh -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[ssh] $addr [admin] [12345678]"
