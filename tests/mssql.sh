#!/usr/bin/env bash
# Microsoft SQL Server 2022: sa / Bruter12345678!

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# SQL Server does not start with an sa password simpler than this. The image
# is built for amd64 only.
start_container db 1433 --platform linux/amd64 -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD='Bruter12345678!' \
	mcr.microsoft.com/mssql/server:2022-latest
wait_exec db /opt/mssql-tools18/bin/sqlcmd -C -S 127.0.0.1 -U sa -P 'Bruter12345678!' -Q 'SELECT 1'
addr="$(container_addr db)"

run_bruter mssql -t "$addr" -u sa -p "$PASSWORDS"
expect_only "[mssql] $addr [sa] [Bruter12345678!]"
