-- 0002: hardening found during security-core implementation.
SET search_path = paycheck, pg_temp;

-- DB-7 race fix: two concurrent transactions granting a toxic pair to the same user could each pass the
-- EXISTS check before either committed (TOCTOU). Locking the user row serialises role changes per user.
CREATE OR REPLACE FUNCTION user_role_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM 1 FROM app_user WHERE user_id = NEW.user_id FOR UPDATE;
  IF EXISTS (
    SELECT 1 FROM user_role ur JOIN toxic_role_pair t
      ON (t.role_a = ur.role_code AND t.role_b = NEW.role_code) OR (t.role_b = ur.role_code AND t.role_a = NEW.role_code)
    WHERE ur.user_id = NEW.user_id
  ) THEN
    RAISE EXCEPTION 'separation of duties: role % conflicts with an existing role', NEW.role_code
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;

-- Administrator-set initial passwords must be replaced by the user at first login (ASVS 2.1.x / 2.5.x).
ALTER TABLE app_user ADD COLUMN must_change_password boolean NOT NULL DEFAULT false;
GRANT UPDATE (must_change_password) ON app_user TO paycheck_app;
