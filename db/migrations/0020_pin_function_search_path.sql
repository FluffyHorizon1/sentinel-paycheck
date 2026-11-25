-- 0020: close the pg_temp shadowing attack on trigger and helper functions (security review finding F7).
--
-- PostgreSQL searches the session's temporary schema (pg_temp) *first* for relations unless pg_temp is listed
-- explicitly in search_path. Trigger functions run with the caller's search_path, so the app role could create a
-- temporary table named e.g. toxic_role_pair (empty) and make user_role_guard read it instead of the real one,
-- bypassing DB-7 (and likewise invoice_state_transition / approval / user_role inside invoice_guard and
-- mandate_guard). Two independent fixes:
--   1. pin search_path = paycheck, pg_temp on EVERY function in the schema (pg_temp explicitly last);
--   2. revoke TEMPORARY on this database from PUBLIC, so the application role cannot create temp tables at all.
-- Functions added by later migrations must declare SET search_path themselves (checked by
-- tests/db/test_function_hardening.py).
DO $$
DECLARE
  fn record;
BEGIN
  FOR fn IN
    SELECT p.oid::regprocedure AS signature
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'paycheck' AND p.prokind IN ('f', 'p')
  LOOP
    EXECUTE format('ALTER FUNCTION %s SET search_path = paycheck, pg_temp', fn.signature);
  END LOOP;
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END
$$;
