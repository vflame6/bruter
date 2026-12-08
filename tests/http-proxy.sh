#!/usr/bin/env bash
# HTTP proxy on Squid, three times: one that wants admin / 12345678, one that
# forwards for anybody, and one that turns everybody away.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# bruter asks a proxy for http://www.example.com/. Inside these containers
# that name is the container itself, where a small web server answers, so the
# script needs no way out to the internet.
build_image bruter-test-squid <<'DOCKERFILE'
FROM ubuntu:22.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends squid apache2-utils busybox \
 && rm -rf /var/lib/apt/lists/* \
 && htpasswd -bc /etc/squid/passwd admin 12345678 \
 && mkdir -p /var/www && echo ok >/var/www/index.html \
 && printf '%s\n' 'http_port 3128' \
      'auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd' \
      'auth_param basic realm proxy' 'acl known proxy_auth REQUIRED' \
      'http_access allow known' 'http_access deny all' >/etc/squid/auth.conf \
 && printf '%s\n' 'http_port 3128' 'http_access allow all' >/etc/squid/open.conf \
 && printf '%s\n' 'http_port 3128' 'http_access deny all' >/etc/squid/closed.conf
ENTRYPOINT ["sh", "-c", "busybox httpd -p 80 -h /var/www && exec squid -N -f /etc/squid/$0.conf"]
CMD ["auth"]
DOCKERFILE

for proxy in auth open closed; do
	start_container "$proxy" 3128 --init --add-host www.example.com:127.0.0.1 bruter-test-squid "$proxy"
done
for proxy in auth open closed; do
	wait_exec "$proxy" bash -c 'exec 3<>/dev/tcp/127.0.0.1/3128'
done
auth="$(container_addr auth)" open="$(container_addr open)" closed="$(container_addr closed)"

# Only the first proxy tells one client from another. The other two say the
# same to any credential as to none, 200 and 403, and bruter must not take
# either for a credential that works. The list is not run on them, and the
# module's check says which of the two forwards for anybody, in a run that
# asked for no checks as well.
run_bruter http-proxy -t "$auth,$open,$closed" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[http-proxy] $auth [admin] [12345678]" "[no-auth] $open [] []"
expect_said "http-proxy $open: the proxy answers a client without a credential the same as one with" \
	"http-proxy $closed: the proxy answers a client without a credential the same as one with"

# With --vulns the check is all there is.
run_bruter http-proxy --vulns -t "$auth,$open,$closed"
expect_only "[no-auth] $open [] []"
