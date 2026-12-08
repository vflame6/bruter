#!/usr/bin/env bash
# SMTP AUTH, twice: admin / 12345678 on GreenMail, which offers the PLAIN and
# LOGIN mechanisms, and on a server that offers LOGIN alone, as Exchange does.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# GreenMail listens on the loopback interface only unless told otherwise.
options='-Dgreenmail.setup.test.smtp -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.users=admin:12345678'
start_container mail 3025 -e GREENMAIL_OPTS="$options" greenmail/standalone:2.1.2

# The second server is aiosmtpd with PLAIN taken off its list. A client that
# only knows PLAIN, or reads the refusal of PLAIN as one of the password,
# finds nothing on it.
build_image bruter-test-smtp-login <<'DOCKERFILE'
FROM python:3.12-alpine
RUN pip install --no-cache-dir aiosmtpd==1.4.6
RUN cat >/server.py <<'PY'
import time
from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult, LoginPassword


def authenticate(server, session, envelope, mechanism, auth_data):
    valid = isinstance(auth_data, LoginPassword) and (auth_data.login, auth_data.password) == (b"admin", b"12345678")
    # Not handled: the library is to send the verdict itself.
    return AuthResult(success=valid, handled=False)


Controller(object(), hostname="0.0.0.0", port=25, authenticator=authenticate,
           auth_require_tls=False, auth_exclude_mechanism=["PLAIN"]).start()
while True:
    time.sleep(3600)
PY
CMD ["python", "/server.py"]
DOCKERFILE
start_container login 25 --init bruter-test-smtp-login

wait_banner mail '^220 '
wait_banner login '^220 '
mail="$(container_addr mail)" login="$(container_addr login)"

run_bruter smtp -t "$mail,$login" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[smtp] $mail [admin] [12345678]" "[smtp] $login [admin] [12345678]"
expect_not_said "got no answer"
