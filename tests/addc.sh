#!/usr/bin/env bash
# The modules for Active Directory on a domain controller: Samba's, set up
# for the domain CORP.TEST. kerberos-enum, kerberos, ldap and smb are each
# put to the same four accounts: admin / 12345678; default / iloveyou, which
# is disabled; visitor / princess, who has to change the password at the next
# logon; and a name the domain does not have. Then to accounts that the
# domain locks out after three wrong passwords.
#
# Samba is not Windows. It keeps to the same answers where the two were
# compared, and where it does not, this script is the wrong witness.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

build_image bruter-test-addc <<'DOCKERFILE'
FROM alpine:3.20
RUN apk add --no-cache samba-dc openldap-clients
DOCKERFILE

# Provisioning writes access control lists to the system volume, which a
# container may only do with this capability. The password policy goes, so
# that the accounts can have the passwords of the wordlist.
setup="$(
	cat <<'SH'
rm -f /etc/samba/smb.conf
samba-tool domain provision --realm=CORP.TEST --domain=CORP --server-role=dc \
	--dns-backend=SAMBA_INTERNAL --adminpass='Bruter12345678!' --host-name=dc1 >/tmp/provision.log 2>&1 || { cat /tmp/provision.log; exit 1; }
samba-tool domain passwordsettings set --complexity=off --min-pwd-length=1 --min-pwd-age=0 --max-pwd-age=0 \
	--history-length=0 --account-lockout-threshold=0 >/dev/null
exec samba -i
SH
)"
start_container dc 88 --cap-add SYS_ADMIN --hostname dc1 -e SETUP="$setup" bruter-test-addc sh -c 'eval "$SETUP"'
# The ports are open before the server has made the key it speaks TLS with,
# so LDAPS is asked a question and not just knocked at.
READY_TIMEOUT=240 wait_exec dc sh -c 'samba-tool user list >/dev/null 2>&1 && nc -z 127.0.0.1 88 && nc -z 127.0.0.1 445 &&
	LDAPTLS_REQCERT=never ldapsearch -x -H ldaps://127.0.0.1 -b "" -s base namingContexts >/dev/null 2>&1'

container_exec dc sh -e <<'SH'
samba-tool user create admin 12345678 >/dev/null
samba-tool user create default iloveyou >/dev/null
samba-tool user disable default >/dev/null
samba-tool user create visitor princess --must-change-at-next-login >/dev/null
for name in locked1 locked2 locked3; do
	samba-tool user create "$name" 12345678 >/dev/null
done
SH

lists=""
temp_dir lists
printf '%s\n' admin default visitor nobody >"$lists/users.txt"
printf '%s\n' admin@corp.test default@corp.test visitor@corp.test nobody@corp.test >"$lists/upns.txt"

# bruter runs inside the container, where the domain controller's ports all
# are at 127.0.0.1.

# The KDC tells a name it has from one it has not, without a password. Of
# the disabled account, and of the one whose password is to be changed, it
# says as much, which is also to say that they are there.
run_bruter_inside dc kerberos-enum -t 127.0.0.1:88 --domain CORP.TEST -u "$lists/users.txt"
expect_only "[kerberos-enum] 127.0.0.1:88 [admin] []" "[kerberos-enum] 127.0.0.1:88 [default] []" "[kerberos-enum] 127.0.0.1:88 [visitor] []"

# The KDC turns the disabled account down before any password is sent, and,
# being of MIT's making and not Windows's, the account with the password to
# change as well. None of their passwords was tested, and bruter has to say
# so: 11 for each.
run_bruter_inside dc kerberos -t 127.0.0.1:88 --domain CORP.TEST -u "$lists/users.txt" -p "$PASSWORDS"
expect_only "[kerberos] 127.0.0.1:88 [admin] [12345678]"
expect_said "account default@CORP.TEST is locked out or disabled" \
	"the password of visitor@CORP.TEST has expired or must be changed, and the KDC says so before it is sent one" \
	"127.0.0.1:88: 22 credential(s) were not tested: the server turned the account down before it looked at a password"
expect_not_said "got no answer"

# NTLM, and a simple bind over LDAPS: the server looks at the password first
# and at the account after, so the disabled account's password is found too,
# and the console says what each of the two is worth.
run_bruter_inside dc smb -t 127.0.0.1:445 -u "$lists/users.txt" -p "$PASSWORDS"
expect_only "[smb] 127.0.0.1:445 [admin] [12345678]" "[smb] 127.0.0.1:445 [default] [iloveyou]" "[smb] 127.0.0.1:445 [visitor] [princess]"
expect_said "default password is correct, but the account is disabled or has expired" \
	"visitor password is correct but has expired or must be changed"
expect_not_said "got no answer"

run_bruter_inside dc ldap -t 127.0.0.1:636 -u "$lists/upns.txt" -p "$PASSWORDS"
expect_only "[ldap] 127.0.0.1:636 [admin@corp.test] [12345678]" "[ldap] 127.0.0.1:636 [default@corp.test] [iloveyou]" \
	"[ldap] 127.0.0.1:636 [visitor@corp.test] [princess]"
expect_said "default@corp.test password is correct, but the account is disabled or has expired" \
	"visitor@corp.test password is correct but has expired or must be changed"
expect_not_said "got no answer"

# Three wrong passwords lock an account from here on, and a locked account is
# turned down whatever the password, the right one as much as any. Each module
# gets an account of its own to lock, and has to say what it did not test.
# One at a time, so that the order is the list's.
container_exec dc samba-tool domain passwordsettings set --account-lockout-threshold=3 \
	--account-lockout-duration=30 --reset-account-lockout-after=30 >/dev/null

run_bruter_inside dc kerberos -t 127.0.0.1:88 --domain CORP.TEST -u locked1 -p "$PASSWORDS" -c 1
expect_only
expect_said "account locked1@CORP.TEST is locked out or disabled" \
	"127.0.0.1:88: 8 credential(s) were not tested: the server turned the account down before it looked at a password"

run_bruter_inside dc smb -t 127.0.0.1:445 -u locked2 -p "$PASSWORDS" -c 1
expect_only
expect_said "account locked2 is locked out" \
	"127.0.0.1:445: 8 credential(s) were not tested: the server turned the account down before it looked at a password"

run_bruter_inside dc ldap -t 127.0.0.1:636 -u locked3@corp.test -p "$PASSWORDS" -c 1
expect_only
expect_said "account locked3@corp.test is locked out" \
	"127.0.0.1:636: 8 credential(s) were not tested: the server turned the account down before it looked at a password"
