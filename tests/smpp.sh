#!/usr/bin/env bash
# SMPP bind: smppclient1 / password on an SMSC that knows that one client.
#
# The SMSC is a dozen lines on node-smpp, a library that reads and writes
# SMPP for itself: what it makes of the module's binds, and the module of its
# answers, is two implementations agreeing. Whom it lets in is those lines.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

build_image bruter-test-smsc <<'DOCKERFILE'
FROM node:22-alpine
WORKDIR /srv
RUN npm install --omit=dev smpp@0.6.0-rc.4
RUN cat >/srv/smsc.js <<'JS'
// An SMSC that knows one ESME, on node-smpp's own PDU codec.
const smpp = require('smpp');
const server = smpp.createServer({}, (session) => {
  const bind = (pdu) => {
    const ok = pdu.system_id === 'smppclient1' && pdu.password === 'password';
    session.send(pdu.response(ok ? {} : { command_status: smpp.ESME_RINVPASWD }));
    if (!ok) session.close();
  };
  session.on('bind_transceiver', bind);
  session.on('bind_transmitter', bind);
  session.on('bind_receiver', bind);
  session.on('unbind', (pdu) => { session.send(pdu.response()); session.close(); });
  session.on('error', () => {});
});
server.listen(2775, '0.0.0.0', () => console.log('SMSC listening'));
JS
ENTRYPOINT ["node", "/srv/smsc.js"]
DOCKERFILE

start_container smsc 2775 --init bruter-test-smsc
wait_log smsc 'SMSC listening'
addr="$(container_addr smsc)"

lists=""
temp_dir lists
printf '%s\n' smppclient1 admin >"$lists/users.txt"
printf '%s\n' secret password 12345678 >"$lists/passwords.txt"

# The default credential of the module is this very pair, so the probe finds
# it; a bind the SMSC does not know is turned down, which is what tells it
# from one that lets every client in. The list finds the pair again.
run_bruter smpp -t "$addr" -u "$lists/users.txt" -p "$lists/passwords.txt"
expect_only "[smpp] $addr [smppclient1] [password]"
expect_not_said "got no answer"
