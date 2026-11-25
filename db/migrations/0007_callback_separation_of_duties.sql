-- 0007: independent call-backs and checker separation (security review findings F3, F4, F5; threats T03, T41).
--
-- F4: one clerk could upload an invoice with new (mule) bank details, record a CONFIRMED call-back and give the
-- stage-1 approval; the honest checker had no way to tell the call never happened. Now, for every payee-changing
-- hold - the payee is a PROPOSED mandate (policy P-1) or an ACTIVE mandate that has never been paid (policy P-2,
-- reason UNPROVEN_MANDATE) - two CONFIRMED call-backs by two different users are required, neither of them the
-- uploader, and the checker may not be either confirmer. Any other hold keeps one call-back, by someone other
-- than the uploader. The workflow checks all of this first with precise errors; these triggers are the
-- independent backstop and derive "payee-changing" from facts (mandate status, paid history, the assessment's
-- reasons) rather than trusting a flag the application could clear.
-- F5: whoever corrected a field that decides the supplier, the payee or the amount cannot give stage 2 (DB-2).
-- Every function pins search_path (finding F7).
SET search_path = paycheck, pg_temp;

-- Distinct performers of the live, fully checked CONFIRMED call-backs for (invoice, mandate, amount, supplier).
CREATE FUNCTION confirmed_callback_users(p_invoice bigint, p_mandate bigint, p_amount bigint, p_supplier bigint)
RETURNS bigint[] LANGUAGE sql STABLE SET search_path = paycheck, pg_temp AS $$
  SELECT coalesce(array_agg(DISTINCT cv.performed_by), '{}'::bigint[])
  FROM callback_verification cv
  JOIN supplier_contact sc ON sc.contact_id = cv.contact_id
  WHERE cv.invoice_id = p_invoice
    AND cv.mandate_id = p_mandate
    AND cv.outcome = 'CONFIRMED'
    AND cv.invalidated_at IS NULL
    AND cv.amount_pence = p_amount
    AND sc.supplier_id = p_supplier
    AND sc.is_callback_number
    AND sc.retired_at IS NULL
    AND (SELECT count(*) FROM callback_check cc WHERE cc.callback_id = cv.callback_id AND cc.passed) = 6
$$;

-- P-1 / P-2: does paying this invoice change who is paid? A PROPOSED payee, an ACTIVE payee never paid before
-- (no other BATCHED invoice or batch item for it - historical imports count as paid), or an assessment that
-- recorded UNPROVEN_MANDATE when the invoice was analysed.
CREATE FUNCTION payee_changing(p_invoice bigint, p_mandate bigint, p_assessment bigint)
RETURNS boolean LANGUAGE sql STABLE SET search_path = paycheck, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM bank_mandate m WHERE m.mandate_id = p_mandate AND m.status = 'PROPOSED')
      OR (NOT EXISTS (SELECT 1 FROM invoice i WHERE i.payee_mandate_id = p_mandate AND i.state = 'BATCHED'
                        AND i.invoice_id <> p_invoice)
          AND NOT EXISTS (SELECT 1 FROM payment_batch_item b WHERE b.mandate_id = p_mandate AND b.invoice_id <> p_invoice))
      OR EXISTS (SELECT 1 FROM assessment_reason r WHERE r.assessment_id = p_assessment
                   AND r.reason_code = 'UNPROVEN_MANDATE')
$$;

CREATE FUNCTION invoice_callback_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
DECLARE
  required integer;
  confirmers bigint[];
  checker bigint;
BEGIN
  IF NEW.state = OLD.state OR NEW.state NOT IN ('VERIFIED', 'STAGE1_APPROVED', 'AUTHORISED') THEN
    RETURN NEW;
  END IF;
  IF NEW.payee_mandate_id IS NOT NULL AND payee_changing(NEW.invoice_id, NEW.payee_mandate_id, NEW.current_assessment_id) THEN
    required := 2;
  ELSIF NEW.hold_required OR NEW.state = 'VERIFIED' THEN
    required := 1;
  ELSE
    RETURN NEW;
  END IF;
  confirmers := confirmed_callback_users(NEW.invoice_id, NEW.payee_mandate_id, NEW.amount_pence, NEW.supplier_id);
  IF cardinality(array_remove(confirmers, NEW.uploaded_by)) < required THEN
    RAISE EXCEPTION '% requires % confirmed call-back(s) by different users other than the uploader', NEW.state, required
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.state = 'AUTHORISED' THEN
    SELECT a.approver_id INTO checker FROM approval a
      WHERE a.invoice_id = NEW.invoice_id AND a.stage = 2 AND a.decision = 'APPROVE' AND a.invalidated_at IS NULL;
    IF checker = ANY (confirmers) THEN
      RAISE EXCEPTION 'separation of duties: the checker cannot be a call-back confirmer' USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER invoice_callback_guard BEFORE UPDATE ON invoice FOR EACH ROW EXECUTE FUNCTION invoice_callback_guard();

-- Call-backs: the uploader cannot confirm their own invoice, and nobody can confirm the same payee twice.
CREATE FUNCTION callback_sod_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
BEGIN
  IF NEW.outcome = 'CONFIRMED' THEN
    IF EXISTS (SELECT 1 FROM invoice i WHERE i.invoice_id = NEW.invoice_id AND i.uploaded_by = NEW.performed_by) THEN
      RAISE EXCEPTION 'separation of duties: the uploader cannot confirm the call-back' USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM callback_verification cv WHERE cv.invoice_id = NEW.invoice_id
                 AND cv.mandate_id = NEW.mandate_id AND cv.performed_by = NEW.performed_by
                 AND cv.outcome = 'CONFIRMED' AND cv.invalidated_at IS NULL) THEN
      RAISE EXCEPTION 'separation of duties: a second confirmation must come from another user'
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER callback_sod_guard BEFORE INSERT ON callback_verification FOR EACH ROW EXECUTE FUNCTION callback_sod_guard();

-- DB-2 additions for a stage-2 APPROVE: not a confirmer of the invoice's call-backs (F4), and not the corrector of a
-- field that decides supplier, payee or amount (F5).
CREATE FUNCTION approval_sod_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = paycheck, pg_temp AS $$
BEGIN
  IF NEW.stage <> 2 OR NEW.decision <> 'APPROVE' THEN
    RETURN NEW;
  END IF;
  IF EXISTS (SELECT 1 FROM field_correction fc WHERE fc.invoice_id = NEW.invoice_id AND fc.corrected_by = NEW.approver_id
               AND fc.field_name IN ('sort_code', 'account_number', 'iban', 'account_name', 'total_amount', 'currency',
                                     'supplier_name', 'vat_number', 'company_number')) THEN
    RAISE EXCEPTION 'separation of duties: whoever corrected the payment terms cannot give stage-2 approval'
      USING ERRCODE = 'check_violation';
  END IF;
  IF EXISTS (SELECT 1 FROM callback_verification cv WHERE cv.invoice_id = NEW.invoice_id
               AND cv.performed_by = NEW.approver_id AND cv.outcome = 'CONFIRMED' AND cv.invalidated_at IS NULL) THEN
    RAISE EXCEPTION 'separation of duties: a call-back confirmer cannot give stage-2 approval'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER approval_sod_guard BEFORE INSERT ON approval FOR EACH ROW EXECUTE FUNCTION approval_sod_guard();
