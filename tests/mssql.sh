#!/usr/bin/env bash
# Microsoft SQL Server 2022: sa / Bruter12345678!, and three logins whose
# right password the server does not answer with a logon.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# SQL Server does not start with an sa password simpler than this. The image
# is built for amd64 only.
start_container db 1433 --platform linux/amd64 -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD='Bruter12345678!' \
	mcr.microsoft.com/mssql/server:2022-latest
wait_exec db /opt/mssql-tools18/bin/sqlcmd -C -S 127.0.0.1 -U sa -P 'Bruter12345678!' -Q 'SELECT 1'
addr="$(container_addr db)"

run_bruter mssql -t "$addr" -u sa -p "$PASSWORDS"
expect_only "[mssql] $addr [sa] [Bruter12345678!]"

# A login that has to change its password, a disabled one, and one whose
# default database is gone. SQL Server checks the password first and gives
# these answers to the right one only; a wrong one gets "login failed".
container_exec db /opt/mssql-tools18/bin/sqlcmd -C -S 127.0.0.1 -U sa -P 'Bruter12345678!' -b <<'SQL'
CREATE LOGIN admin WITH PASSWORD = 'Bruter12345678!' MUST_CHANGE, CHECK_EXPIRATION = ON, CHECK_POLICY = ON;
CREATE LOGIN [default] WITH PASSWORD = 'iloveyou', CHECK_POLICY = OFF;
ALTER LOGIN [default] DISABLE;
CREATE DATABASE gone;
GO
CREATE LOGIN root WITH PASSWORD = 'princess', CHECK_POLICY = OFF, DEFAULT_DATABASE = gone;
GO
DROP DATABASE gone;
GO
SQL

run_bruter mssql -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[mssql] $addr [admin] [Bruter12345678!]" "[mssql] $addr [default] [iloveyou]" "[mssql] $addr [root] [princess]"
expect_said "admin's password is correct but must be changed" \
	"default's password is correct, but the login is disabled" \
	"root's password is correct, but the login's default database cannot be opened"
