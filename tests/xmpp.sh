#!/usr/bin/env bash
# XMPP on Prosody: admin@127.0.0.1 / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The module logs in as user@<target host>, so the server has to serve the
# domain 127.0.0.1, and Prosody wants TLS before a login, for which it needs a
# certificate of that name. The image is built for amd64 only.
start_container xmpp 5222 --platform linux/amd64 -e LOCAL=admin -e DOMAIN=127.0.0.1 -e PASSWORD=12345678 \
	--entrypoint sh prosody/prosody:latest -c '
	cd /etc/prosody
	sed -i "s/^VirtualHost \"localhost\"/VirtualHost \"127.0.0.1\"/" prosody.cfg.lua
	openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 \
		-keyout certs/127.0.0.1.key -out certs/127.0.0.1.crt 2>/dev/null
	chown prosody certs/127.0.0.1.*
	exec /entrypoint.sh prosody -F'
wait_log xmpp "Activated service 'c2s' on"
addr="$(container_addr xmpp)"

run_bruter xmpp -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[xmpp] $addr [admin] [12345678]"
