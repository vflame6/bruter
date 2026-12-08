#!/usr/bin/env bash
# HTTP Basic authentication on nginx: admin / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The page is the stock one, a file. A "return 200" would answer before nginx
# got as far as checking the password.
start_container web 80 nginx:alpine sh -c '
	echo "admin:{PLAIN}12345678" >/etc/nginx/htpasswd
	echo "auth_basic restricted; auth_basic_user_file /etc/nginx/htpasswd;" >/etc/nginx/conf.d/auth.conf
	exec nginx -g "daemon off;"'
wait_exec web curl -fsS -u admin:12345678 http://127.0.0.1/
addr="$(container_addr web)"

run_bruter http-basic -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[http-basic] $addr [admin] [12345678]"
