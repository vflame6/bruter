#!/usr/bin/env bash
# FTP on vsftpd, three times: one server with the account anonymous /
# anonymous, one with admin / 12345678, and one with the same account that
# takes a logon inside TLS only.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The image is built for amd64 only.
start_container anon 21 --platform linux/amd64 -e FTP_USER=anonymous -e FTP_PASS=anonymous fauria/vsftpd
start_container auth 21 --platform linux/amd64 -e FTP_USER=admin -e FTP_PASS=12345678 fauria/vsftpd

# The third server turns a plaintext logon down before it looks at the
# password ("530 Non-anonymous sessions must use encryption"), so its account
# is only found by a client that switches the connection to TLS first.
build_image bruter-test-ftps <<'DOCKERFILE'
FROM ubuntu:22.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends vsftpd openssl \
 && rm -rf /var/lib/apt/lists/* \
 && openssl req -x509 -nodes -newkey rsa:2048 -days 30 -subj /CN=localhost \
      -keyout /etc/vsftpd.key -out /etc/vsftpd.crt \
 && useradd -m admin && echo 'admin:12345678' | chpasswd \
 && mkdir -p /var/run/vsftpd/empty \
 && printf '%s\n' listen=YES background=NO local_enable=YES anonymous_enable=NO \
      seccomp_sandbox=NO allow_writeable_chroot=YES secure_chroot_dir=/var/run/vsftpd/empty \
      ssl_enable=YES force_local_logins_ssl=YES force_local_data_ssl=YES \
      rsa_cert_file=/etc/vsftpd.crt rsa_private_key_file=/etc/vsftpd.key \
      >/etc/vsftpd-tls.conf
CMD ["vsftpd", "/etc/vsftpd-tls.conf"]
DOCKERFILE
# With an init process: as process 1 of a container vsftpd crashes after a few
# sessions.
start_container tls 21 --init bruter-test-ftps

wait_banner anon '^220 '
wait_banner auth '^220 '
wait_banner tls '^220 '
anon="$(container_addr anon)" auth="$(container_addr auth)" tls="$(container_addr tls)"

run_bruter ftp -t "$anon,$auth,$tls" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[ftp] $anon [anonymous] [anonymous]" "[ftp] $auth [admin] [12345678]" "[ftp] $tls [admin] [12345678]"
