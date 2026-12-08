#!/usr/bin/env bash
# SNMP v2c communities on net-snmp: public, which the image comes with and the
# module tries on its own, and 12345678 from the wordlist.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The image is built for amd64 only.
start_container snmp 161/udp --platform linux/amd64 --entrypoint sh polinux/snmpd -c '
	echo "rocommunity 12345678" >>/etc/snmp/snmpd.conf
	exec /bootstrap.sh'
wait_exec snmp snmpget -v2c -c 12345678 127.0.0.1 1.3.6.1.2.1.1.1.0
addr="$(container_addr snmp)"

# A wrong community gets no answer at all, so every miss costs two timeouts.
run_bruter snmp -t "$addr" -p "$PASSWORDS" --timeout 3s
expect_only "[snmp] $addr [] [public]" "[snmp] $addr [] [12345678]"
