#!/usr/bin/env bash
# The BSD r-services on the netkit servers: rexec with a password, rsh and
# rlogin by host trust. admin / 12345678 exists and trusts its own host for
# itself; nobody else is trusted.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# inetd stops a service that is asked for more than 256 times a minute; the
# limit is raised so that a wordlist gets through.
build_image bruter-test-rservices <<'DOCKERFILE'
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
	&& apt-get install -y --no-install-recommends rsh-server openbsd-inetd netbase \
	&& rm -rf /var/lib/apt/lists/* \
	&& useradd -m admin \
	&& echo 'admin:12345678' | chpasswd \
	&& printf 'localhost admin\n127.0.0.1 admin\n' > /home/admin/.rhosts \
	&& chown admin: /home/admin/.rhosts && chmod 600 /home/admin/.rhosts \
	&& printf '%s\n' \
		'exec  stream tcp nowait.10000 root /usr/sbin/in.rexecd  in.rexecd' \
		'login stream tcp nowait.10000 root /usr/sbin/in.rlogind in.rlogind' \
		'shell stream tcp nowait.10000 root /usr/sbin/in.rshd    in.rshd' > /etc/inetd.conf
CMD ["/usr/sbin/inetd", "-i"]
DOCKERFILE

# rshd and rlogind only answer a client on a source port below 1024, and
# Docker's port publishing replaces the source port. So bruter runs inside the
# container here, as root, against the services' own ports.
start_container rserv 512 bruter-test-rservices
wait_exec rserv bash -c 'exec 3<>/dev/tcp/127.0.0.1/514'

run_bruter_inside rserv rexec -t 127.0.0.1:512 -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[rexec] 127.0.0.1:512 [admin] [12345678]"

# No password in these two: the finding is that the host is trusted.
run_bruter_inside rserv rsh -t 127.0.0.1:514 -u "$USERNAMES"
expect_only "[rsh] 127.0.0.1:514 [admin] []"

run_bruter_inside rserv rlogin -t 127.0.0.1:513 -u "$USERNAMES"
expect_only "[rlogin] 127.0.0.1:513 [admin] []"

# The check that comes with --vulns asks about root, which trusts nobody.
run_bruter_inside rserv rsh --vulns -t 127.0.0.1:514
expect_only
