#!/usr/bin/env bash
# SIP registration on Asterisk (PJSIP, over TCP): admin / 12345678 on a
# registrar that challenges for an MD5 digest, the same on one that takes
# SHA-256 digests only, and a user the registrar asks for no credential. Then
# Kamailio as it comes, which takes a REGISTER from anybody.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The image's own pjsip.conf has no transport; this one listens on TCP, which
# is what the module speaks, and knows two endpoints: admin, and visitor,
# which has no auth section and so no secret. Further lines for admin's auth
# section may follow the name.
pbx() {
	local name=$1
	shift
	start_container "$name" 5060 andrius/asterisk:latest sh -c '
		printf "%s\n" "[transport-tcp]" "type = transport" "protocol = tcp" "bind = 0.0.0.0:5060" \
			"[visitor]" "type = endpoint" "context = default" "disallow = all" "allow = ulaw" "aors = visitor" \
			"[visitor]" "type = aor" "max_contacts = 1" \
			"[admin]" "type = endpoint" "context = default" "disallow = all" "allow = ulaw" "auth = admin" "aors = admin" \
			"[admin]" "type = aor" "max_contacts = 1" \
			"[admin]" "type = auth" "auth_type = userpass" "username = admin" "password = 12345678" "$@" >/etc/asterisk/pjsip.conf
		exec asterisk -f -U asterisk' sh "$@"
}
pbx md5
# A client that answers every challenge in MD5 gets a refusal for the right
# password here.
pbx sha256 'supported_algorithms_uas = SHA-256'
# Kamailio's stock configuration has authentication switched off.
build_image bruter-test-kamailio <<'DOCKERFILE'
FROM alpine:3.20
RUN apk add --no-cache kamailio kamailio-db kamailio-json
ENTRYPOINT ["kamailio", "-DD", "-E", "-m", "64", "-M", "8"]
DOCKERFILE
start_container open 5060 bruter-test-kamailio
for name in md5 sha256; do
	wait_exec "$name" sh -c 'asterisk -rx "pjsip show transports" | grep -q transport-tcp'
done
wait_exec open sh -c 'nc -z 127.0.0.1 5060'
md5="$(container_addr md5)" sha256="$(container_addr sha256)" open="$(container_addr open)"

# Asterisk challenges every name alike, known or not, so only the password
# tells the endpoint from the rest.
run_bruter sip -t "$md5,$sha256" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[sip] $md5 [admin] [12345678]" "[sip] $sha256 [admin] [12345678]"

# visitor registers without a credential, so with any password. It is
# reported once, with the first of the list, and the console says what that
# is worth; admin's password is found as before.
lists=""
temp_dir lists
printf '%s\n' visitor admin >"$lists/users.txt"
run_bruter sip -t "$md5" -u "$lists/users.txt" -p "$PASSWORDS" -c 1
expect_only "[sip] $md5 [visitor] [123456]" "[sip] $md5 [admin] [12345678]"
expect_said "visitor registers without a credential"

# Nobody is asked for a credential on the open registrar, so there is none to
# find: the list is not run on it, the operator is told why, and the module's
# check says what that makes the registrar, in a run that asked for no checks
# as well.
run_bruter sip -t "$open" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[no-auth] $open [] []"
expect_said "the registrar asks nobody for a credential" "there is none to find on $open"

# With --vulns the same, and nothing of the registrar that asks.
run_bruter sip --vulns -t "$open,$md5"
expect_only "[no-auth] $open [] []"
