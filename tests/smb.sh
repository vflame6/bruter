#!/usr/bin/env bash
# SMB on Samba, twice: admin / 12345678 on a server that turns unknown names
# away and on one that lets them in as guests.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# Like the smb.conf Debian and Ubuntu install, the image sets "map to guest =
# Bad User": a name Samba does not know gets a guest session whatever the
# password. The first server has that switched off.
start_container strict 445 dperson/samba -u 'admin;12345678' -s 'share;/share;yes;no;no;admin' -g 'map to guest = Never'
start_container guests 445 dperson/samba -u 'admin;12345678' -s 'share;/share;yes;no;no;admin'
wait_exec strict smbclient -L 127.0.0.1 -U admin%12345678
wait_exec guests smbclient -L 127.0.0.1 -U admin%12345678
strict="$(container_addr strict)" guests="$(container_addr guests)"

# A guest session is not a login, so admin is the only account to report on
# either server.
run_bruter smb -t "$strict,$guests" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[smb] $strict [admin] [12345678]" "[smb] $guests [admin] [12345678]"

# It is a finding of its own, though: the second server lets anybody in.
run_bruter smb --vulns -t "$strict,$guests"
expect_only "[null-session] $guests [Guest] []"
