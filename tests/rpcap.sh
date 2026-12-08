#!/usr/bin/env bash
# RPCAP on rpcapd, twice: one daemon that wants admin / 12345678, a system
# account, and one that also lets a client in without any credential.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# No distribution packages rpcapd, so it is built from libpcap's source.
build_image bruter-test-rpcapd <<'DOCKERFILE'
FROM ubuntu:22.04 AS build
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends build-essential flex bison curl ca-certificates xz-utils \
 && curl -fsSL https://www.tcpdump.org/release/libpcap-1.10.5.tar.xz | tar -xJ -C /tmp \
 && cd /tmp/libpcap-1.10.5 && ./configure --enable-remote --disable-shared >/dev/null && make -j4 >/dev/null

FROM ubuntu:22.04
COPY --from=build /tmp/libpcap-1.10.5/rpcapd/rpcapd /usr/local/sbin/rpcapd
RUN useradd -m admin && echo 'admin:12345678' | chpasswd
ENTRYPOINT ["rpcapd", "-4", "-p", "2002"]
DOCKERFILE

# rpcapd checks a password against the system's accounts, which takes root.
start_container auth 2002 --init bruter-test-rpcapd
start_container open 2002 --init bruter-test-rpcapd -n
wait_exec auth bash -c 'exec 3<>/dev/tcp/127.0.0.1/2002'
wait_exec open bash -c 'exec 3<>/dev/tcp/127.0.0.1/2002'
auth="$(container_addr auth)" open="$(container_addr open)"

run_bruter rpcap -t "$auth" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[rpcap] $auth [admin] [12345678]"
expect_not_said "got no answer"

run_bruter rpcap --vulns -t "$auth,$open"
expect_only "[no-auth] $open [] []"
