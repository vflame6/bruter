#!/usr/bin/env bash
# RDP with Network Level Authentication on FreeRDP's shadow server:
# alice / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

build_image bruter-test-rdp <<'DOCKERFILE'
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
	&& apt-get install -y --no-install-recommends freerdp2-shadow-x11 xvfb winpr-utils \
	&& rm -rf /var/lib/apt/lists/* \
	&& mkdir -p /etc/winpr \
	&& winpr-hash -u alice -p 12345678 -f sam > /etc/winpr/SAM
CMD ["sh", "-c", "Xvfb :1 -screen 0 1024x768x24 >/dev/null 2>&1 & sleep 1; DISPLAY=:1 exec freerdp-shadow-cli /port:3389 /sec:nla /sam-file:/etc/winpr/SAM"]
DOCKERFILE

start_container rdp 3389 bruter-test-rdp
# From inside the container, where a connection is the server's own doing.
wait_exec rdp bash -c 'exec 3<>/dev/tcp/127.0.0.1/3389'
addr="$(container_addr rdp)"

run_bruter rdp -t "$addr" -u alice -p "$PASSWORDS"
expect_only "[rdp] $addr [alice] [12345678]"
