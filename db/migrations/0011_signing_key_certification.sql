-- 0011 (security core): server-certified approval signing keys (security review F2).
--
-- A signature used to verify against whatever public key a user_signing_key row held, and paycheck_app may INSERT
-- keys and UPDATE revoked_at: the application role's credentials alone were enough to plant a key for an approver,
-- sign a statement in their name and put the real key back. Now:
--   * every key carries a certificate - Ed25519 by keyring.signing_key('signing-key-certification', cert_key_id)
--     under domain 'PAYCHECK-SIGNING-KEY-CERT-V1' over the canonical JSON
--     {"v":1,"user":<owner public_id>,"public_key":<base64>,"created_at":<ISO-8601 UTC, microseconds>}.
--     The key ring never reaches the database, so a planted key cannot be certified.
--     ApprovalSigningService.verify_user_signature accepts a signature only from a certified key of the stated
--     user, made within [created_at, revoked_at);
--   * signing_key_guard: revoked_at is final once set, a key cannot be inserted already revoked, and user_id,
--     public_key, created_at, certificate and cert_key_id never change (paycheck_app has no UPDATE grant on them
--     either);
--   * a live key must be certified (CHECK). Live keys from before this migration have no certificate and are
--     revoked here; their owners get a new, certified key pair at their next password login.
SET search_path = paycheck, pg_temp;

ALTER TABLE user_signing_key
  ADD COLUMN certificate bytea CHECK (certificate IS NULL OR octet_length(certificate) = 64),
  ADD COLUMN cert_key_id text CHECK (cert_key_id IS NULL OR cert_key_id ~ '^[A-Za-z0-9]{1,16}$');

UPDATE user_signing_key SET revoked_at = now() WHERE revoked_at IS NULL;

ALTER TABLE user_signing_key ADD CONSTRAINT user_signing_key_live_is_certified
  CHECK (revoked_at IS NOT NULL OR (certificate IS NOT NULL AND cert_key_id IS NOT NULL));

CREATE FUNCTION signing_key_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.revoked_at IS NOT NULL THEN
      RAISE EXCEPTION 'a signing key cannot be inserted already revoked' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.user_id IS DISTINCT FROM OLD.user_id
     OR NEW.public_key IS DISTINCT FROM OLD.public_key
     OR NEW.created_at IS DISTINCT FROM OLD.created_at
     OR NEW.certificate IS DISTINCT FROM OLD.certificate
     OR NEW.cert_key_id IS DISTINCT FROM OLD.cert_key_id THEN
    RAISE EXCEPTION 'the owner, public key, creation time and certificate of a signing key are immutable'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
    RAISE EXCEPTION 'signing key revocation is final' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER signing_key_guard BEFORE INSERT OR UPDATE ON user_signing_key
  FOR EACH ROW EXECUTE FUNCTION signing_key_guard();
