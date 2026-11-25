-- 0010 (security core): forced change of administrator-set passwords, and an explicit MFA-completion marker.
--
-- A user whose app_user.must_change_password flag is set (account created by an administrator, or reset by one)
-- must choose a new password before the session becomes fully authenticated, in the stage
-- 'password_change_required' (only GET /auth/session, POST /auth/logout and POST /auth/password are allowed):
--   * no confirmed authenticator (new account, after an MFA reset): login -> password_change_required
--     -> (change) -> mfa_enrolment -> mfa_verified;
--   * confirmed authenticator (password reset): login -> password_verified -> (TOTP) -> password_change_required
--     -> (change) -> mfa_verified, so a holder of only the temporary password can never change it.
-- user_session.mfa_verified_at records when the second factor was completed *in this session*; the password change
-- grants mfa_verified only when it is set, and the CHECK below makes the database refuse an 'mfa_verified' session
-- without it (defence in depth against an application bug skipping MFA).
-- Numbered 0010 so it can never collide with the workflow migrations (0003 onwards).
SET search_path = paycheck, pg_temp;

-- The original column constraint is the PostgreSQL-generated user_session_stage_check (0001_core.sql).
ALTER TABLE user_session DROP CONSTRAINT user_session_stage_check;
ALTER TABLE user_session ADD CONSTRAINT user_session_stage_check
  CHECK (stage IN ('password_change_required', 'password_verified', 'mfa_enrolment', 'mfa_verified'));

ALTER TABLE user_session ADD COLUMN mfa_verified_at timestamptz;
ALTER TABLE user_session ADD CONSTRAINT user_session_mfa_before_verified
  CHECK (stage <> 'mfa_verified' OR mfa_verified_at IS NOT NULL);
GRANT UPDATE (mfa_verified_at) ON user_session TO paycheck_app;
