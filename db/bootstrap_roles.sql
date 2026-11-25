-- Cluster-level roles (run once per PostgreSQL cluster by a superuser / platform administrator).
-- Least privilege:
--   paycheck_owner   NOLOGIN. Owns the schema and every object; used only by the migration tool via SET ROLE.
--   paycheck_app     LOGIN. The web application. DML only, column-restricted, no DDL, no UPDATE/DELETE on
--                    evidence tables (audit_event, audit_checkpoint), cannot write historical imports.
--   paycheck_auditor LOGIN. Read-only reporting for the security auditor / external assessor.
-- Passwords are set out of band (deploy/postgres/init or the test fixture), never in migrations.
-- Idempotent and safe to run concurrently.
DO $$
BEGIN
  BEGIN
    CREATE ROLE paycheck_owner NOLOGIN;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
  END;
  BEGIN
    CREATE ROLE paycheck_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
  END;
  BEGIN
    CREATE ROLE paycheck_auditor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
  END;
END
$$;
