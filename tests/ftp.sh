#!/usr/bin/env bash
# FTP on vsftpd, twice: one server with the account anonymous / anonymous and
# one with admin / 12345678.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The image is built for amd64 only.
start_container anon 21 --platform linux/amd64 -e FTP_USER=anonymous -e FTP_PASS=anonymous fauria/vsftpd
start_container auth 21 --platform linux/amd64 -e FTP_USER=admin -e FTP_PASS=12345678 fauria/vsftpd
wait_banner anon '^220 '
wait_banner auth '^220 '
anon="$(container_addr anon)" auth="$(container_addr auth)"

run_bruter ftp -t "$anon,$auth" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[ftp] $anon [anonymous] [anonymous]" "[ftp] $auth [admin] [12345678]"
