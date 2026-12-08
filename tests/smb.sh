#!/usr/bin/env bash
# SMB on Samba: admin / 12345678 on a server that turns unknown names away
# and on one that lets them in as guests; an account that is disabled; and an
# account the server locks out for wrong passwords.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# Like the smb.conf Debian and Ubuntu install, the image sets "map to guest =
# Bad User": a name Samba does not know gets a guest session whatever the
# password. The first server has that switched off.
start_container strict 445 dperson/samba -u 'admin;12345678' -u 'default;iloveyou' \
	-s 'share;/share;yes;no;no;admin' -g 'map to guest = Never'
start_container guests 445 dperson/samba -u 'admin;12345678' -s 'share;/share;yes;no;no;admin'
start_container lockout 445 dperson/samba -u 'visitor;12345678' -s 'share;/share;yes;no;no;visitor' -g 'map to guest = Never'
wait_exec strict smbclient -L 127.0.0.1 -U admin%12345678
wait_exec guests smbclient -L 127.0.0.1 -U admin%12345678
wait_exec lockout smbclient -L 127.0.0.1 -U visitor%12345678
strict="$(container_addr strict)" guests="$(container_addr guests)" lockout="$(container_addr lockout)"

# The account default is disabled. The server looks at the password before
# it looks at that: a wrong one is a logon failure as for any account, and
# only the right one is told that the account is disabled.
container_exec strict smbpasswd -d default

# A guest session is not a login, so admin is the only account to report on
# the second server. On the first there is default as well, whose password
# is as right as it is of no use at the moment.
run_bruter smb -t "$strict,$guests" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[smb] $strict [admin] [12345678]" "[smb] $strict [default] [iloveyou]" "[smb] $guests [admin] [12345678]"
expect_said "default password is correct, but the account is disabled or has expired"

# It is a finding of its own, though: the second server lets anybody in.
run_bruter smb --vulns -t "$strict,$guests"
expect_only "[null-session] $guests [Guest] []"

# Three wrong passwords lock an account on the third server, and a locked
# account is turned down before its password is looked at, the right one as
# much as any. Those passwords were not refused, and bruter has to say that
# they were not tested. One at a time, so that the order is the list's.
container_exec lockout pdbedit -P "bad lockout attempt" -C 3
container_exec lockout pdbedit -P "lockout duration" -C 30
run_bruter smb -t "$lockout" -u visitor -p "$PASSWORDS" -c 1
expect_only
expect_said "account visitor is locked out" \
	"$lockout: 8 credential(s) were not tested: the server turned the account down before it looked at a password"
expect_not_said "got no answer"
