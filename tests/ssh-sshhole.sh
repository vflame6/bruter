#!/usr/bin/env bash
# The sshhole flaw of OpenSSH 8.8 on musl: an account whose shadow field is "*"
# is let in with any password of 257 to 1024 bytes. The --vulns check tries it
# on root and alpine. Here root is locked outright ("!") and alpine is the
# account with "*", so the check should report alpine alone, with the 300-byte
# password it used.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

build_image bruter-test-sshhole <<'DOCKERFILE'
FROM alpine@sha256:19b4bcc4f60e99dd5ebdca0cbce22c503bbcff197549d7e19dab4f22254dc864
RUN apk add --no-cache openssh-server=8.8_p1-r1 \
	&& ssh-keygen -A \
	&& adduser -D alice \
	&& echo 'alice:correcthorse' | chpasswd \
	&& adduser -D alpine \
	&& sed -i 's/^alpine:[^:]*/alpine:*/' /etc/shadow \
	&& printf '%s\n' \
		'Port 22' \
		'ListenAddress 0.0.0.0' \
		'HostKey /etc/ssh/ssh_host_ed25519_key' \
		'PermitRootLogin yes' \
		'PasswordAuthentication yes' \
		'PermitEmptyPasswords no' \
		'AllowUsers root alice alpine' \
		> /etc/ssh/sshd_config
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e"]
DOCKERFILE

start_container sshd 22 bruter-test-sshhole
wait_banner sshd '^SSH-2\.0-'
addr="$(container_addr sshd)"

run_bruter ssh --vulns -t "$addr"
expect_only "[ssh-hole] $addr [alpine] [$(printf 'A%.0s' {1..300})]"
