#!/usr/bin/env bash
# PayCheck database bootstrap - runs ONCE, on an empty data directory, inside the official postgres image's
# entrypoint (as the postgres user, against a temporary server listening only on the Unix socket).
#
# 1. Creates the cluster roles from db/bootstrap_roles.sql (single source of truth, mounted read-only):
#    paycheck_owner (NOLOGIN, owns every object), paycheck_app (web application), paycheck_auditor (read-only).
# 2. Adds paycheck_migrator: a LOGIN role that may `SET ROLE paycheck_owner` to run migrations but inherits none of
#    its privileges, so neither the application nor a human ever logs in as the owner or as a superuser.
# 3. Sets passwords from Docker secrets. They are read inside psql with \set NAME `cat FILE`, so they never appear
#    on a command line (/proc/*/cmdline) or in the environment, and the session disables statement logging first
#    because log_statement = 'ddl' would otherwise write ALTER ROLE ... PASSWORD '<plaintext>' to the server log.
# 4. Creates the paycheck database owned by paycheck_owner and removes PUBLIC's default privileges on it.
#
# The entrypoint may source this file instead of executing it, so all work happens in a subshell: shell options
# set here cannot leak into the entrypoint, and a failure still aborts initialisation (the entrypoint runs with
# `set -e`). Re-running needs an empty volume: `docker compose down -v` (destroys all data).
(
  set -Eeuo pipefail
  for required in /opt/paycheck/db/bootstrap_roles.sql /run/secrets/db_app_password \
                  /run/secrets/db_auditor_password /run/secrets/db_migrator_password; do
    if [[ ! -r "$required" ]]; then
      echo "paycheck init: cannot read $required (run scripts/gen-dev-secrets.sh)" >&2
      exit 1
    fi
  done

  psql_admin=(psql -v ON_ERROR_STOP=1 --no-psqlrc --no-password --username "${POSTGRES_USER:-postgres}")

  echo "paycheck init: creating cluster roles from db/bootstrap_roles.sql"
  "${psql_admin[@]}" --dbname postgres --file /opt/paycheck/db/bootstrap_roles.sql

  echo "paycheck init: login role passwords, migrator role, per-role limits"
  "${psql_admin[@]}" --dbname postgres <<'SQL'
SET log_statement = 'none';
SET log_min_error_statement = 'panic';
\set app_password `cat /run/secrets/db_app_password`
\set auditor_password `cat /run/secrets/db_auditor_password`
\set migrator_password `cat /run/secrets/db_migrator_password`

SELECT 'CREATE ROLE paycheck_migrator LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'paycheck_migrator') \gexec
GRANT paycheck_owner TO paycheck_migrator WITH INHERIT FALSE, SET TRUE;

ALTER ROLE paycheck_app PASSWORD :'app_password';
ALTER ROLE paycheck_auditor PASSWORD :'auditor_password';
ALTER ROLE paycheck_migrator PASSWORD :'migrator_password';
\unset app_password
\unset auditor_password
\unset migrator_password

-- Resource limits (CWE-400): connection caps keep one role from starving the others; timeouts end runaway work
-- and abandoned transactions that would otherwise hold the audit-chain head lock (threat T32).
ALTER ROLE paycheck_app      CONNECTION LIMIT 40;
ALTER ROLE paycheck_auditor  CONNECTION LIMIT 5;
ALTER ROLE paycheck_migrator CONNECTION LIMIT 2;
ALTER ROLE paycheck_app SET statement_timeout = '30s';
ALTER ROLE paycheck_app SET lock_timeout = '10s';
ALTER ROLE paycheck_app SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE paycheck_auditor SET statement_timeout = '120s';
ALTER ROLE paycheck_auditor SET default_transaction_read_only = on;
-- pg_temp last: a role that can create temporary objects cannot shadow functions or tables of the paycheck schema
-- (the CVE-2018-1058 class of search_path attacks).
ALTER ROLE paycheck_app SET search_path = paycheck, pg_temp;
ALTER ROLE paycheck_auditor SET search_path = paycheck, pg_temp;

CREATE DATABASE paycheck OWNER paycheck_owner ENCODING 'UTF8' TEMPLATE template0;
SQL

  echo "paycheck init: database privileges"
  "${psql_admin[@]}" --dbname paycheck <<'SQL'
-- PUBLIC loses CONNECT, TEMPORARY and CREATE; only the three login roles may connect. Schema privileges are
-- granted by the migrations (db/migrations), which run as paycheck_owner via paycheck_migrator.
REVOKE ALL ON DATABASE paycheck FROM PUBLIC;
GRANT CONNECT ON DATABASE paycheck TO paycheck_app, paycheck_auditor, paycheck_migrator;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
SQL
  echo "paycheck init: done"
)
