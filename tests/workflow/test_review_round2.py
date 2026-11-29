"""Regression tests for security review round 2 (phase 1): the confirmed PoCs replayed - each must fail to exploit.

* **N1** (``/tmp/review/test_r2_forged_callbacks.py``) - call-back rows were plain inserts, so the application's
  database credentials alone could "confirm" a mule account twice in the names of two real finance users; honest
  colleagues then signed and the export paid. Every call-back is now its performer's signed attestation
  (``PAYCHECK-CALLBACK-V1``) and counts only if signature and rebuilt statement verify:

  - the PoC's raw rows are refused by the database (migration 0013);
  - the stronger forgery - rows whose statement describes them perfectly and names the performer's real key, with only
    the signature made up, which every database guard accepts - counts for nothing: 0 confirmed and
    ``signature_valid: false`` in the view, stage 1 refused with ``409`` (``StateConflict``: the required verified
    call-backs are missing), the export refused, activation evidence unaffected;
  - a genuine call-back altered afterwards (outcome, amount, contact, a check, performer, time, free text) stops
    counting; a genuine call-back added - or one invalidated - after stage 2 breaks export verification (approval
    statement version 2 commits to the call-backs relied on);
  - the database refuses a call-back signed with another user's key, a statement that does not describe its row, a
    check that contradicts the statement, and any later change except invalidation and the retention purge.
* **Variant A** (P-2 trusted unauthenticated rows) - an AUTHORISED -> BATCHED invoice with forged approvals and a
  fabricated payment batch made the mule mandate "paid", so its invoices went READY without call-backs. Only a
  historical import (owner-only, DB-9) or a batch whose manifest signature verifies counts now; a genuine export does.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import timedelta

import psycopg
import pytest
from psycopg.rows import dict_row

from paycheck.api.schemas import CallbackChecklist, MandateProposalRequest
from paycheck.contracts import ApprovalDecision, CallbackOutcome, InvoiceState, ReasonCode, Role
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.errors import IntegrityFailure, StateConflict
from paycheck.export.manifest import build_manifest
from paycheck.export.service import create_batch
from paycheck.ingest.service import ingest_invoice
from paycheck.ledger import repository as repo
from paycheck.policy import activation, approvals, callbacks, suppliers
from paycheck.policy.assessment import required_acknowledgements
from paycheck.policy.callback_statement import (
    CALLBACK_DOMAIN,
    CHECK_CODES,
    CallbackTerms,
    build_callback_statement,
    ciphertext_digest,
)
from paycheck.policy.invoice_state import get_invoice, get_invoice_by_id
from paycheck.policy.records import approvals_for, callbacks_for, confirming_users, live_approval
from paycheck.policy.signatures import sign_as_user
from paycheck.policy.statement import build_statement, committed_callbacks, new_nonce
from paycheck.policy.verification import payment_problems, statement_terms
from paycheck.policy.views import invoice_detail
from tests.workflow.workflow_kit import (
    FRAUD_BANK,
    NEW_BANK,
    add_verified_number,
    create_user,
    invoice_pdf,
    monthly_history,
    seed_supplier,
)

pytestmark = [pytest.mark.db, pytest.mark.security]

ALL = CallbackChecklist(used_number_on_file=True, ignored_invoice_contact_details=True, confirmed_sort_code=True,
                        confirmed_account_number=True, confirmed_account_name=True, confirmed_amount=True)
NONE_CONFIRMED = CallbackChecklist(used_number_on_file=True, ignored_invoice_contact_details=True,
                                   confirmed_sort_code=False, confirmed_account_number=False,
                                   confirmed_account_name=False, confirmed_amount=False)


@pytest.fixture
def ledger(db, owner_conn, keyring, clock):
    return seed_supplier(db, owner_conn, keyring, history=monthly_history(clock.now(), 6))


@pytest.fixture
def clerk3(core):
    return create_user(core, "clerk.cleo", Role.FINANCE_CLERK)


# ------------------------------------------------------------------------------------------------------------ helpers
def _inv(workflow, public_id):
    with workflow.database.connection() as conn:
        return get_invoice(conn, public_id)


def _events(workflow, action):
    with workflow.database.connection() as conn:
        return [r["d"] for r in fetch_all(conn, "SELECT convert_from(payload, 'UTF8')::jsonb -> 'details' AS d "
                                                "FROM audit_event WHERE action = %s ORDER BY seq", (action,))]


def _app(database):
    """The application role's credentials - all the attacker holds. Autocommit: each ``transaction()`` block is real."""
    conn = psycopg.connect(database.app_dsn, row_factory=dict_row, autocommit=True)
    conn.execute("SET search_path = paycheck, pg_temp")
    return conn


def _superuser(database):
    """Beyond the application role: a superuser who can switch every trigger off (``session_replication_role``)."""
    conn = psycopg.connect(database.admin_dsn, row_factory=dict_row, autocommit=True)
    conn.execute("SET search_path = paycheck, pg_temp")
    return conn


def _live_key(conn, user_id):
    return conn.execute("SELECT signing_key_id FROM user_signing_key WHERE user_id = %s AND revoked_at IS NULL",
                        (user_id,)).fetchone()["signing_key_id"]


def _call_back(workflow, user, invoice_id, contact_id, clock, *, outcome=CallbackOutcome.CONFIRMED, checklist=ALL,
               notes=None):
    callbacks.record_callback(workflow, user.principal(), invoice_id, contact_public_id=contact_id, outcome=outcome,
                              spoke_to="Jo Example", checklist=checklist, notes=notes,
                              state_version=_inv(workflow, invoice_id).state_version, password=user.password,
                              totp_code=user.next_totp(clock))


def _sign(workflow, user, invoice_id, clock, stage):
    invoice = _inv(workflow, invoice_id)
    with workflow.database.connection() as conn:
        acknowledged = required_acknowledgements(conn, invoice.current_assessment_id) if stage == 2 else []
    approvals.approve(workflow, user.principal(), invoice_id, stage=stage, decision=ApprovalDecision.APPROVE,
                      password=user.password, totp_code=user.next_totp(clock), acknowledged=acknowledged, comment=None,
                      state_version=invoice.state_version)


def _pay_all(workflow, user, clock):
    return create_batch(workflow, user.principal(), invoice_ids=[], payment_date=clock.now().date() + timedelta(days=1),
                        password=user.password, totp_code=user.next_totp(clock))


def _forge_callback(conn, invoice_id, performer, at, *, outcome="CONFIRMED", stated_outcome=None, key_id=None,
                    checks=None, check_rows=None):
    """What the application role alone can write: a call-back row and a canonical statement that describe each other
    exactly, naming the performer's real, live, certified key - everything except a signature made with that key."""
    facts = conn.execute(
        "SELECT i.public_id::text AS invoice, i.amount_pence, i.currency, m.mandate_id, m.public_id::text AS mandate, "
        "encode(m.account_bidx, 'hex') AS mac, s.public_id::text AS supplier, sc.contact_id, "
        "sc.public_id::text AS contact, encode(sc.phone_bidx, 'hex') AS phone, u.public_id::text AS performer "
        "FROM invoice i JOIN bank_mandate m ON m.mandate_id = i.payee_mandate_id "
        "JOIN supplier s ON s.supplier_id = m.supplier_id "
        "JOIN supplier_contact sc ON sc.supplier_id = s.supplier_id AND sc.is_callback_number AND sc.retired_at IS NULL "
        "JOIN app_user u ON u.user_id = %s WHERE i.invoice_id = %s ORDER BY sc.contact_id LIMIT 1",
        (performer.user_id, invoice_id)).fetchone()
    public_id, spoke_to_ct = str(uuid.uuid4()), os.urandom(48)
    checks = checks if checks is not None else dict.fromkeys(CHECK_CODES, outcome == "CONFIRMED")
    statement = build_callback_statement(CallbackTerms(
        callback_public_id=public_id, invoice_public_id=facts["invoice"], outcome=stated_outcome or outcome,
        supplier_public_id=facts["supplier"], payee_mandate_public_id=facts["mandate"], payee_account_mac=facts["mac"],
        amount_pence=int(facts["amount_pence"]), currency=str(facts["currency"]).strip(), contact_public_id=facts["contact"],
        contact_phone_mac=facts["phone"], checks=checks, spoke_to_sha256=ciphertext_digest(spoke_to_ct),
        notes_sha256=None, performer_public_id=facts["performer"], performed_at=at, nonce=new_nonce()))
    callback_id = conn.execute(
        "INSERT INTO callback_verification (public_id, invoice_id, mandate_id, contact_id, amount_pence, currency, "
        "performed_by, performed_at, outcome, spoke_to_ct, statement, statement_sha256, signature, signing_key_id) "
        "VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING callback_id",
        (public_id, invoice_id, facts["mandate_id"], facts["contact_id"], facts["amount_pence"], facts["currency"],
         performer.user_id, at, outcome, spoke_to_ct, statement, hashlib.sha256(statement).digest(), os.urandom(64),
         key_id or _live_key(conn, performer.user_id))).fetchone()["callback_id"]
    for code, passed in (check_rows or checks).items():
        conn.execute("INSERT INTO callback_check (callback_id, check_code, passed) VALUES (%s, %s, %s)",
                     (callback_id, code, passed))
    return public_id, hashlib.sha256(statement).hexdigest()


def _forge_approval(conn, invoice_id, approver, stage, at, *, callbacks_relied=()):
    """A well-formed version-2 approval statement and row with a made-up signature (application role only)."""
    invoice = get_invoice_by_id(conn, invoice_id)
    acknowledged = tuple(sorted(c.value for c in required_acknowledgements(conn, invoice.current_assessment_id))) \
        if stage == 2 else ()
    statement = build_statement(statement_terms(conn, invoice, stage=stage, decision="APPROVE",
                                                assessment_id=invoice.current_assessment_id, acknowledged=acknowledged,
                                                callbacks=callbacks_relied, approver_id=approver.user_id, signed_at=at,
                                                nonce=new_nonce()))
    approval_id = conn.execute(
        "INSERT INTO approval (invoice_id, stage, decision, approver_id, signing_key_id, assessment_id, statement, "
        "statement_sha256, signature, signed_at) VALUES (%s, %s, 'APPROVE', %s, %s, %s, %s, %s, %s, %s) "
        "RETURNING approval_id",
        (invoice_id, stage, approver.user_id, _live_key(conn, approver.user_id), invoice.current_assessment_id,
         statement, hashlib.sha256(statement).digest(), os.urandom(64), at)).fetchone()["approval_id"]
    for code in acknowledged:
        conn.execute("INSERT INTO approval_acknowledgement (approval_id, reason_code) VALUES (%s, %s)", (approval_id, code))


def _advance(conn, invoice_id, state):
    conn.execute("UPDATE invoice SET state = %s, state_version = state_version + 1 WHERE invoice_id = %s",
                 (state, invoice_id))


def _bank_change(workflow, clerk, clock, *, invoice_number="ASH-7777", bank=FRAUD_BANK, seed=0):
    clock.advance(hours=1)
    up = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=bank["sort_code"], account_number=bank["account_number"], account_name=bank["account_name"],
        invoice_number=invoice_number, seed=seed))
    assert up.state is InvoiceState.HELD
    return up.invoice_public_id


def _authorised_bank_change(workflow, ledger, clock, clerk, clerk2, approver, approver2, **kwargs):
    """A genuine payee change, done right: two signed call-backs, maker, checker (who also signs the activation)."""
    invoice_id = _bank_change(workflow, clerk, clock, **kwargs)
    _call_back(workflow, clerk2, invoice_id, ledger.contact_public_id, clock)
    _call_back(workflow, approver2, invoice_id, ledger.contact_public_id, clock)
    assert _inv(workflow, invoice_id).state is InvoiceState.VERIFIED
    _sign(workflow, clerk, invoice_id, clock, 1)
    _sign(workflow, approver, invoice_id, clock, 2)
    assert _inv(workflow, invoice_id).state is InvoiceState.AUTHORISED
    return invoice_id


# ------------------------------------------------------------------------------------------------------------ N1
def test_n1_the_pocs_unsigned_callback_rows_are_refused_by_the_database(workflow, database, clerk, clerk2, approver,
                                                                        clock, ledger):
    invoice = _inv(workflow, _bank_change(workflow, clerk, clock))
    with _app(database) as app:
        for who in (clerk2, approver):  # the PoC's INSERT, verbatim
            with pytest.raises(psycopg.errors.CheckViolation, match="signed statement"), app.transaction():
                app.execute("INSERT INTO callback_verification (invoice_id, mandate_id, contact_id, amount_pence, "
                            "performed_by, performed_at, outcome, spoke_to_ct) SELECT %s, %s, contact_id, %s, %s, %s, "
                            "'CONFIRMED', %s FROM supplier_contact WHERE supplier_id = %s LIMIT 1",
                            (invoice.invoice_id, invoice.payee_mandate_id, invoice.amount_pence, who.user_id,
                             clock.now() + timedelta(minutes=3), os.urandom(48), invoice.supplier_id))
        with pytest.raises(psycopg.errors.CheckViolation, match="call-back"), app.transaction():
            _advance(app, invoice.invoice_id, "VERIFIED")
    assert _inv(workflow, invoice.public_id).state is InvoiceState.HELD


def test_n1_well_formed_forged_callbacks_count_for_nothing_anywhere(workflow, db, database, clerk, clerk2, approver,
                                                                    approver2, clock, ledger):
    invoice_id = _bank_change(workflow, clerk, clock)
    invoice = _inv(workflow, invoice_id)
    when = clock.now() + timedelta(minutes=3)
    with _app(database) as app, app.transaction():  # every database guard accepts this - it cannot check Ed25519
        forged = [_forge_callback(app, invoice.invoice_id, who, when) for who in (clerk2, approver)]
        _advance(app, invoice.invoice_id, "VERIFIED")
    invoice = _inv(workflow, invoice_id)
    assert invoice.state is InvoiceState.VERIFIED and _events(workflow, "callback.recorded") == []

    # The honest checker's screen: nothing confirmed, both rows flagged.
    with db.connection() as conn:
        shown = invoice_detail(conn, workflow, approver2.principal(), invoice)
    assert (shown.callbacks_required, shown.callbacks_confirmed) == (2, 0)
    assert [(c.signature_valid, c.outcome) for c in shown.callbacks] == [(False, "CONFIRMED"), (False, "CONFIRMED")]
    # The honest maker: refused before any step-up or signature (409 STATE_CONFLICT; no TOTP step consumed).
    with pytest.raises(StateConflict, match="verified call-back"):
        _sign(workflow, clerk, invoice_id, clock, 1)
    assert _events(workflow, "approval.signed") == []

    # The attacker goes all the way with the database role: forged sign-offs committing to the forged call-backs.
    with _app(database) as app, app.transaction():
        _forge_approval(app, invoice.invoice_id, clerk, 1, when + timedelta(minutes=1),
                        callbacks_relied=sorted(d for _, d in forged))
        _advance(app, invoice.invoice_id, "STAGE1_APPROVED")
        _forge_approval(app, invoice.invoice_id, approver2, 2, when + timedelta(minutes=2),
                        callbacks_relied=sorted(d for _, d in forged))
        _advance(app, invoice.invoice_id, "AUTHORISED")
    assert _inv(workflow, invoice_id).state is InvoiceState.AUTHORISED
    with pytest.raises(IntegrityFailure):  # the honest approver's routine payment run
        _pay_all(workflow, approver, clock)
    refused = _events(workflow, "security.signature_invalid")[-1]
    assert refused["stage"] == "export"
    assert {"signature_invalid", "callback_invalid", "callback_missing"} <= set(refused["problems"])
    assert _inv(workflow, invoice_id).state is InvoiceState.AUTHORISED  # nothing was paid
    with db.connection() as conn:
        mule = repo.get_mandate(conn, invoice.payee_mandate_id)
    assert mule.status == "PROPOSED"  # never activated: no stage-2 signature by a real checker exists


@pytest.mark.parametrize("alteration", ["outcome", "check", "amount", "contact", "performer", "time", "free_text"])
def test_n1_a_genuine_callback_altered_afterwards_stops_counting(alteration, workflow, db, database, keyring, clerk,
                                                                 clerk2, clerk3, approver, approver2, clock, ledger):
    # A second, independently verified number on file for the same supplier (proposed by clerk3, verified by the two
    # approvers - neither confirms through it below).
    other_id = add_verified_number(workflow, ledger.public_id, clerk3, (approver, approver2), clock,
                                   phone="+441632960202", label="Finance director")
    with db.connection() as conn:
        other = repo.contact_by_public_id(conn, other_id)
    invoice_id = _bank_change(workflow, clerk, clock)
    _call_back(workflow, clerk3, invoice_id, ledger.contact_public_id, clock, outcome=CallbackOutcome.NO_ANSWER,
               checklist=NONE_CONFIRMED, notes="Left a message")
    _call_back(workflow, clerk2, invoice_id, ledger.contact_public_id, clock)
    _call_back(workflow, approver2, invoice_id, ledger.contact_public_id, clock)
    invoice = _inv(workflow, invoice_id)
    with db.connection() as conn:
        rows = callbacks_for(conn, workflow, invoice.invoice_id)
    assert [c.signature_valid for c in rows] == [True, True, True] and invoice.state is InvoiceState.VERIFIED
    no_answer, target = rows[0].callback_id, rows[1].callback_id  # clerk3's NO_ANSWER, clerk2's CONFIRMED
    both, second = {clerk2.user_id, approver2.user_id}, {approver2.user_id}
    # Each change would make (or keep) the row count if rows were trusted; (statements, altered row, confirmers after).
    statements = {
        "outcome": (["UPDATE callback_verification SET outcome = 'CONFIRMED' WHERE callback_id = %(n)s",  # 3rd confirmer?
                     "UPDATE callback_check SET passed = true WHERE callback_id = %(n)s"], no_answer, both),
        "check": (["UPDATE callback_check SET passed = true WHERE callback_id = %(n)s "
                   "AND check_code = 'CONFIRMED_AMOUNT'"], no_answer, both),
        "amount": (["UPDATE invoice SET amount_pence = amount_pence + 100 WHERE invoice_id = %(i)s",  # in step
                    "UPDATE callback_verification SET amount_pence = amount_pence + 100 WHERE invoice_id = %(i)s"],
                   target, set()),
        "contact": (["UPDATE callback_verification SET contact_id = %(c)s WHERE callback_id = %(t)s"], target, second),
        "performer": (["UPDATE callback_verification SET performed_by = %(u)s WHERE callback_id = %(t)s"], target, second),
        "time": (["UPDATE callback_verification SET performed_at = performed_at - interval '1 second' "
                  "WHERE callback_id = %(t)s"], target, second),
        "free_text": (["UPDATE callback_verification SET spoke_to_ct = %(x)s WHERE callback_id = %(t)s"], target, second),
    }
    changes, altered, expected = statements[alteration]
    params = {"n": no_answer, "t": target, "i": invoice.invoice_id, "c": other.contact_id, "u": clerk3.user_id,
              "x": os.urandom(48)}
    with _superuser(database) as su, su.transaction():
        su.execute("SET LOCAL session_replication_role = replica")  # every trigger off
        for change in changes:
            su.execute(change, params)
        now = get_invoice_by_id(su, invoice.invoice_id)
        after = {c.callback_id: c for c in callbacks_for(su, workflow, invoice.invoice_id)}
        assert after[altered].signature_valid is False  # the attestation no longer describes the row ...
        assert confirming_users(after.values(), now) == expected  # ... so it counts for nothing
        raise psycopg.Rollback()
    with db.connection() as conn:  # rolled back: the genuine record verifies again and the payment proceeds
        assert all(c.signature_valid for c in callbacks_for(conn, workflow, invoice.invoice_id))


def test_n1_a_genuine_callback_added_after_stage2_breaks_export_verification(workflow, db, database, clerk, clerk2,
                                                                             clerk3, approver, approver2, clock, ledger):
    invoice_id = _authorised_bank_change(workflow, ledger, clock, clerk, clerk2, approver, approver2)
    invoice = _inv(workflow, invoice_id)
    with db.connection() as conn:
        approved = approvals_for(conn, invoice.invoice_id)
        committed = [committed_callbacks(a.statement) for a in approved]
        relied = sorted(c.statement_digest for c in callbacks_for(conn, workflow, invoice.invoice_id))
        assert committed == [tuple(relied), tuple(relied)] and len(relied) == 2  # version 2 binds the call-backs
        assert payment_problems(conn, workflow, invoice, approved, callbacks_for(conn, workflow, invoice.invoice_id)) == []
        # clerk3 really makes a call and really signs it (the real signing path) - after the sign-offs were given.
        facts = fetch_one(conn, "SELECT m.public_id::text AS mandate, encode(m.account_bidx, 'hex') AS mac, "
                                "s.public_id::text AS supplier, sc.contact_id, sc.public_id::text AS contact, "
                                "encode(sc.phone_bidx, 'hex') AS phone FROM bank_mandate m "
                                "JOIN supplier s ON s.supplier_id = m.supplier_id JOIN supplier_contact sc "
                                "ON sc.public_id = %s::uuid WHERE m.mandate_id = %s",
                          (ledger.contact_public_id, invoice.payee_mandate_id))
    clock.advance(minutes=30)
    public_id, spoke_to_ct = str(uuid.uuid4()), os.urandom(48)
    statement = build_callback_statement(CallbackTerms(
        callback_public_id=public_id, invoice_public_id=invoice.public_id, outcome="CONFIRMED",
        supplier_public_id=facts["supplier"], payee_mandate_public_id=facts["mandate"], payee_account_mac=facts["mac"],
        amount_pence=invoice.amount_pence, currency=invoice.currency, contact_public_id=facts["contact"],
        contact_phone_mac=facts["phone"], checks=dict.fromkeys(CHECK_CODES, True),
        spoke_to_sha256=ciphertext_digest(spoke_to_ct), notes_sha256=None, performer_public_id=clerk3.public_id,
        performed_at=clock.now(), nonce=new_nonce()))
    with db.connection() as conn:
        signed = sign_as_user(conn, workflow, clerk3.principal(), password=clerk3.password, statement=statement,
                              domain=CALLBACK_DOMAIN)
    with _superuser(database) as su, su.transaction():  # callback_guard would refuse it: the invoice is not HELD
        su.execute("SET LOCAL session_replication_role = replica")
        callback_id = su.execute(
            "INSERT INTO callback_verification (public_id, invoice_id, mandate_id, contact_id, amount_pence, currency, "
            "performed_by, performed_at, outcome, spoke_to_ct, statement, statement_sha256, signature, signing_key_id) "
            "VALUES (%s::uuid, %s, %s, %s, %s, %s, %s, %s, 'CONFIRMED', %s, %s, %s, %s, %s) RETURNING callback_id",
            (public_id, invoice.invoice_id, invoice.payee_mandate_id, facts["contact_id"], invoice.amount_pence,
             invoice.currency, clerk3.user_id, clock.now(), spoke_to_ct, statement, hashlib.sha256(statement).digest(),
             signed.signature, signed.signing_key_id)).fetchone()["callback_id"]
        for code in CHECK_CODES:
            su.execute("INSERT INTO callback_check (callback_id, check_code, passed) VALUES (%s, %s, true)",
                       (callback_id, code))
    with db.connection() as conn:
        loaded = callbacks_for(conn, workflow, invoice.invoice_id)
        assert [c.signature_valid for c in loaded] == [True, True, True]  # genuine - and still not what was signed off
        problems = payment_problems(conn, workflow, invoice, approvals_for(conn, invoice.invoice_id), loaded)
        shown = invoice_detail(conn, workflow, approver.principal(), invoice)
    assert problems == ["statement_mismatch"]
    assert [a.signature_valid for a in shown.approvals] == [False, False]
    with pytest.raises(IntegrityFailure):
        _pay_all(workflow, approver, clock)
    assert _events(workflow, "security.signature_invalid")[-1]["problems"] == ["statement_mismatch"]
    assert _inv(workflow, invoice_id).state is InvoiceState.AUTHORISED


def test_n1_a_callback_invalidated_after_sign_off_breaks_export_but_not_the_activation(workflow, db, database, clerk,
                                                                                       clerk2, approver, approver2,
                                                                                       clock, ledger):
    invoice_id = _authorised_bank_change(workflow, ledger, clock, clerk, clerk2, approver, approver2, seed=7)
    invoice = _inv(workflow, invoice_id)
    with _app(database) as app, app.transaction():  # the app role may set invalidated_at (its only call-back grant)
        app.execute("UPDATE callback_verification SET invalidated_at = now() WHERE invoice_id = %s AND performed_by = %s",
                    (invoice.invoice_id, clerk2.user_id))
    with db.connection() as conn:
        problems = payment_problems(conn, workflow, invoice, approvals_for(conn, invoice.invoice_id),
                                    callbacks_for(conn, workflow, invoice.invoice_id))
        mandate = repo.get_mandate(conn, invoice.payee_mandate_id)
        # The mandate's activation is not revocable by whoever can set invalidated_at (other invoices stay payable).
        assert mandate.status == "ACTIVE" and activation.activation_problems(conn, workflow, mandate) == []
    assert {"callback_invalid", "callback_missing", "statement_mismatch"} <= set(problems)
    with pytest.raises(IntegrityFailure):
        _pay_all(workflow, approver, clock)
    with _app(database) as app, pytest.raises(psycopg.errors.CheckViolation, match="revived"), app.transaction():
        app.execute("UPDATE callback_verification SET invalidated_at = invalidated_at + interval '1 minute' "
                    "WHERE invoice_id = %s AND performed_by = %s", (invoice.invoice_id, clerk2.user_id))


def test_n1_activation_evidence_counts_only_authentic_callbacks(workflow, db, database, clerk, clerk2, approver,
                                                                approver2, clock, ledger):
    # Invoice-sourced activation (stage 2): the evidence is the call-backs its stage-2 statement committed to.
    invoice_id = _authorised_bank_change(workflow, ledger, clock, clerk, clerk2, approver, approver2, seed=8)
    invoice = _inv(workflow, invoice_id)
    with db.connection() as conn:
        mandate = repo.get_mandate(conn, invoice.payee_mandate_id)
        assert activation.activation_problems(conn, workflow, mandate) == []
    with _superuser(database) as su:  # one committed call-back's record is rewritten afterwards
        su.execute("SET session_replication_role = replica")
        su.execute("UPDATE callback_verification SET spoke_to_ct = %s WHERE invoice_id = %s AND performed_by = %s",
                   (os.urandom(48), invoice.invoice_id, clerk2.user_id))
    with db.connection() as conn:
        assert activation.activation_problems(conn, workflow, mandate) == ["activation_callbacks"]

    # Supplier-page activation: forged call-backs recorded against the proposed mandate are never listed as evidence.
    suppliers.propose_mandate(workflow, clerk.principal(), ledger.public_id, MandateProposalRequest(
        sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"], account_name=NEW_BANK["account_name"],
        evidence="Change letter on headed paper"))
    held_id = _bank_change(workflow, clerk, clock, invoice_number="ASH-7801", bank=NEW_BANK, seed=9)
    held = _inv(workflow, held_id)
    with db.connection() as conn:
        proposed = repo.get_mandate(conn, held.payee_mandate_id)
    assert proposed.status == "PROPOSED" and proposed.source == "MANUAL"
    with _app(database) as app, app.transaction():
        forged, _ = _forge_callback(app, held.invoice_id, clerk2, clock.now() + timedelta(minutes=2))
    _call_back(workflow, approver2, held_id, ledger.contact_public_id, clock)  # one genuine confirmation
    suppliers.activate_mandate(workflow, approver.principal(), ledger.public_id, proposed.public_id,
                               password=approver.password, totp_code=approver.next_totp(clock))
    with db.connection() as conn:
        genuine = [c.public_id for c in callbacks_for(conn, workflow, held.invoice_id) if c.signature_valid]
        record = activation.get_activation(conn, proposed.mandate_id)
        listed = json.loads(record.statement)["evidence"]["callbacks"]
        assert listed == genuine and forged not in listed
        assert activation.activation_problems(conn, workflow, repo.get_mandate(conn, proposed.mandate_id)) == []
    with _superuser(database) as su:  # the listed (genuine) call-back is altered later: the evidence no longer holds
        su.execute("SET session_replication_role = replica")
        su.execute("UPDATE callback_verification SET performed_at = performed_at + interval '1 second' "
                   "WHERE public_id = %s::uuid", (genuine[0],))
    with db.connection() as conn:
        assert activation.activation_problems(conn, workflow, repo.get_mandate(conn, proposed.mandate_id)) == [
            "activation_evidence"]


def test_n1_the_database_binds_each_callback_to_its_performers_key_and_keeps_it_immutable(workflow, db, database,
                                                                                          owner_conn, clerk, clerk2,
                                                                                          approver, clock, ledger):
    invoice = _inv(workflow, _bank_change(workflow, clerk, clock))
    when = clock.now() + timedelta(minutes=3)
    with _app(database) as app:
        with pytest.raises(psycopg.errors.CheckViolation, match="does not belong"), app.transaction():
            _forge_callback(app, invoice.invoice_id, clerk2, when, key_id=_live_key(app, approver.user_id))
        with pytest.raises(psycopg.errors.CheckViolation, match="does not describe"), app.transaction():
            _forge_callback(app, invoice.invoice_id, clerk2, when, stated_outcome="NO_ANSWER")
        with pytest.raises(psycopg.errors.CheckViolation, match="does not match the signed statement"), app.transaction():
            _forge_callback(app, invoice.invoice_id, clerk2, when,
                            check_rows={**dict.fromkeys(CHECK_CODES, True), "CONFIRMED_AMOUNT": False})
        with pytest.raises(psycopg.errors.CheckViolation, match="hash mismatch"), app.transaction():
            app.execute("INSERT INTO callback_verification (invoice_id, mandate_id, contact_id, amount_pence, currency, "
                        "performed_by, performed_at, outcome, spoke_to_ct, statement, statement_sha256, signature, "
                        "signing_key_id) SELECT %s, %s, contact_id, %s, 'GBP', %s, %s, 'CONFIRMED', '\\x00', %s, %s, %s, %s "
                        "FROM supplier_contact WHERE supplier_id = %s LIMIT 1",
                        (invoice.invoice_id, invoice.payee_mandate_id, invoice.amount_pence, clerk2.user_id, when,
                         b"x" * 32, b"\0" * 32, os.urandom(64), _live_key(app, clerk2.user_id), invoice.supplier_id))
    _call_back(workflow, clerk2, invoice.public_id, ledger.contact_public_id, clock, notes="Spoke to accounts")
    with db.connection() as conn:
        genuine = callbacks_for(conn, workflow, invoice.invoice_id)[0]
    assert genuine.signature_valid
    with _app(database) as app:  # column grants: the app role cannot touch the attested facts at all
        for statement in ("UPDATE callback_verification SET outcome = 'DENIED' WHERE callback_id = %s",
                          "UPDATE callback_check SET passed = false WHERE callback_id = %s",
                          "DELETE FROM callback_check WHERE callback_id = %s"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege), app.transaction():
                app.execute(statement, (genuine.callback_id,))
        with pytest.raises(psycopg.errors.CheckViolation, match="purged by retention"), app.transaction():
            app.execute("UPDATE callback_verification SET spoke_to_ct = %s WHERE callback_id = %s",
                        (os.urandom(48), genuine.callback_id))
    for statement in ("UPDATE callback_verification SET signature = %s WHERE callback_id = %s",  # even the owner
                      "UPDATE callback_verification SET statement_sha256 = %s WHERE callback_id = %s"):
        with pytest.raises(psycopg.errors.CheckViolation, match="immutable"):
            owner_conn.execute(statement, (os.urandom(64 if "signature" in statement else 32), genuine.callback_id))
    for statement in ("UPDATE callback_check SET passed = NOT passed WHERE callback_id = %s",
                      "DELETE FROM callback_check WHERE callback_id = %s",
                      "DELETE FROM callback_verification WHERE callback_id = %s"):
        with pytest.raises(psycopg.errors.CheckViolation):
            owner_conn.execute(statement, (genuine.callback_id,))

    # The retention purge (callback_notes) stays possible, is final, and leaves the attestation verifiable.
    with _app(database) as app, app.transaction():
        app.execute("UPDATE callback_verification SET spoke_to_ct = NULL, notes_ct = NULL, pii_purged_at = now() "
                    "WHERE callback_id = %s", (genuine.callback_id,))
    with db.connection() as conn:
        assert callbacks_for(conn, workflow, invoice.invoice_id)[0].signature_valid
    with _app(database) as app, pytest.raises(psycopg.errors.CheckViolation, match="final"), app.transaction():
        app.execute("UPDATE callback_verification SET pii_purged_at = pii_purged_at + interval '1 day' "
                    "WHERE callback_id = %s", (genuine.callback_id,))

    # A row from before migration 0013 (unsigned) is readable but counts nowhere - neither in Python nor in SQL.
    with _superuser(database) as su:
        su.execute("SET session_replication_role = replica")
        legacy = su.execute(
            "INSERT INTO callback_verification (invoice_id, mandate_id, contact_id, amount_pence, performed_by, "
            "performed_at, outcome, spoke_to_ct) SELECT %s, %s, contact_id, %s, %s, %s, 'CONFIRMED', '\\x00' "
            "FROM supplier_contact WHERE supplier_id = %s LIMIT 1 RETURNING callback_id",
            (invoice.invoice_id, invoice.payee_mandate_id, invoice.amount_pence, approver.user_id, when,
             invoice.supplier_id)).fetchone()["callback_id"]
        for code in CHECK_CODES:
            su.execute("INSERT INTO callback_check (callback_id, check_code, passed) VALUES (%s, %s, true)", (legacy, code))
    with db.connection() as conn:
        rows = {c.callback_id: c for c in callbacks_for(conn, workflow, invoice.invoice_id)}
        sql_confirmers = fetch_one(conn, "SELECT confirmed_callback_users(%s, %s, %s, %s) AS u",
                                   (invoice.invoice_id, invoice.payee_mandate_id, invoice.amount_pence,
                                    invoice.supplier_id))["u"]
    assert rows[legacy].signature_valid is False and approver.user_id not in sql_confirmers
    assert confirming_users(rows.values(), _inv(workflow, invoice.public_id)) == {clerk2.user_id}


def test_n1_callback_requires_step_up_and_signs_every_outcome(workflow, db, clerk, clerk2, clock, ledger):
    invoice_id = _bank_change(workflow, clerk, clock)
    version = _inv(workflow, invoice_id).state_version
    from paycheck.errors import InvalidCredentials

    with pytest.raises(InvalidCredentials):
        callbacks.record_callback(workflow, clerk2.principal(), invoice_id, contact_public_id=ledger.contact_public_id,
                                  outcome=CallbackOutcome.NO_ANSWER, spoke_to="Reception", checklist=NONE_CONFIRMED,
                                  notes=None, state_version=version, password="not-the-password",
                                  totp_code=clerk2.next_totp(clock))
    assert _events(workflow, "auth.stepup.failed") and _events(workflow, "callback.recorded") == []
    _call_back(workflow, clerk, invoice_id, ledger.contact_public_id, clock, outcome=CallbackOutcome.NO_ANSWER,
               checklist=NONE_CONFIRMED)  # the uploader may record a non-confirmation - signed all the same
    _call_back(workflow, clerk2, invoice_id, ledger.contact_public_id, clock, outcome=CallbackOutcome.DENIED,
               checklist=NONE_CONFIRMED)
    with db.connection() as conn:
        rows = callbacks_for(conn, workflow, _inv(workflow, invoice_id).invoice_id)
        keys = {r["user_id"]: r["signing_key_id"] for r in fetch_all(
            conn, "SELECT user_id, signing_key_id FROM user_signing_key WHERE revoked_at IS NULL")}
    assert [(c.outcome, c.signature_valid) for c in rows] == [("NO_ANSWER", True), ("DENIED", True)]
    assert [c.signing_key_id for c in rows] == [keys[clerk.user_id], keys[clerk2.user_id]]
    recorded = _events(workflow, "callback.recorded")
    assert [len(e["statement_sha256"]) for e in recorded] == [64, 64] and all(e["key_fingerprint"] for e in recorded)
    assert _inv(workflow, invoice_id).state is InvoiceState.REJECTED


# ------------------------------------------------------------------------------------------------------- variant A
def _fabricate_paid_invoice(app, *, supplier_id, mandate_id, uploader, maker, checker, confirmers, at, keyring_key_id):
    """The application role alone fakes "this mandate was paid": an uploaded invoice taken through HELD -> VERIFIED
    (forged call-backs) -> STAGE1_APPROVED -> AUTHORISED (forged approvals) -> BATCHED with a fabricated batch whose
    manifest is well-formed and lists the item - only its signature is made up. Every database guard accepts it."""
    file_id = app.execute("INSERT INTO stored_file (sha256, media_type, size_bytes, storage_name, uploaded_by) "
                          "VALUES (%s, 'application/pdf', 1000, %s, %s) RETURNING file_id",
                          (os.urandom(32), os.urandom(32).hex(), uploader.user_id)).fetchone()["file_id"]
    invoice = app.execute("INSERT INTO invoice (source, file_id, uploaded_by, submitted_at, state) "
                          "VALUES ('UPLOAD', %s, %s, %s, 'RECEIVED') RETURNING invoice_id, public_id::text AS public_id",
                          (file_id, uploader.user_id, at)).fetchone()
    assessment = app.execute("INSERT INTO risk_assessment (invoice_id, score, band, rule_floor, hold_required, scorer, "
                             "feature_schema_hash, assessed_at) VALUES (%s, 10, 'LOW', 0, true, 'rules-only', %s, %s) "
                             "RETURNING assessment_id", (invoice["invoice_id"], "0" * 64, at)).fetchone()["assessment_id"]
    app.execute("UPDATE invoice SET supplier_id = %s, amount_pence = 50000, payee_mandate_id = %s, "
                "current_assessment_id = %s, state = 'HELD', state_version = 1, hold_required = true WHERE invoice_id = %s",
                (supplier_id, mandate_id, assessment, invoice["invoice_id"]))
    digests = sorted(_forge_callback(app, invoice["invoice_id"], who, at + timedelta(minutes=1))[1] for who in confirmers)
    _advance(app, invoice["invoice_id"], "VERIFIED")
    _forge_approval(app, invoice["invoice_id"], maker, 1, at + timedelta(minutes=2), callbacks_relied=digests)
    _advance(app, invoice["invoice_id"], "STAGE1_APPROVED")
    _forge_approval(app, invoice["invoice_id"], checker, 2, at + timedelta(minutes=3), callbacks_relied=digests)
    _advance(app, invoice["invoice_id"], "AUTHORISED")
    mandate = app.execute("SELECT public_id::text AS id, encode(account_bidx, 'hex') AS mac FROM bank_mandate "
                          "WHERE mandate_id = %s", (mandate_id,)).fetchone()
    batch_public_id = str(uuid.uuid4())
    manifest = build_manifest({"batch_id": batch_public_id, "created_at": at.isoformat(), "created_by": checker.public_id,
                               "payment_date": at.date().isoformat(), "currency": "GBP", "file_format": "uk-bulk-csv-v1",
                               "file_sha256": "0" * 64, "item_count": 1, "total_pence": 50000,
                               "signing_key_id": keyring_key_id,
                               "items": [{"invoice": invoice["public_id"], "mandate": mandate["id"], "amount_pence": 50000,
                                          "payee_mac": mandate["mac"], "approval_statements_sha256": ["", ""]}]})
    batch = app.execute("INSERT INTO payment_batch (public_id, created_by, created_at, payment_date, item_count, total_pence, "
                        "file_sha256, manifest, signature, signing_key_id, storage_name) "
                        "VALUES (%s::uuid, %s, %s, %s, 1, 50000, %s, %s, %s, %s, %s) RETURNING batch_id",
                        (batch_public_id, checker.user_id, at, at.date(), os.urandom(32), manifest, os.urandom(64),
                         keyring_key_id, os.urandom(32).hex())).fetchone()["batch_id"]
    app.execute("INSERT INTO payment_batch_item (batch_id, invoice_id, mandate_id, amount_pence) VALUES (%s, %s, %s, 50000)",
                (batch, invoice["invoice_id"], mandate_id))
    _advance(app, invoice["invoice_id"], "BATCHED")
    return invoice["invoice_id"]


def test_variant_a_a_fabricated_batch_never_proves_a_payment_a_genuine_export_does(workflow, db, database, keyring,
                                                                                    clerk, clerk2, approver, approver2,
                                                                                    clock, ledger):
    # A supplier-page change of bank details, honestly activated: the new mandate is unproven until paid (P-2).
    suppliers.propose_mandate(workflow, clerk.principal(), ledger.public_id, MandateProposalRequest(
        sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"], account_name=NEW_BANK["account_name"],
        evidence="Change letter on headed paper"))
    with db.connection() as conn:
        mandate_id = int(fetch_one(conn, "SELECT mandate_id FROM bank_mandate WHERE status = 'PROPOSED'")["mandate_id"])
        changed = repo.get_mandate(conn, mandate_id)
    suppliers.activate_mandate(workflow, approver.principal(), ledger.public_id, changed.public_id,
                               password=approver.password, totp_code=approver.next_totp(clock))
    with _app(database) as app, app.transaction():
        fake = _fabricate_paid_invoice(app, supplier_id=ledger.supplier_id, mandate_id=mandate_id, uploader=clerk,
                                       maker=clerk, checker=approver2, confirmers=(clerk2, approver),
                                       at=clock.now() + timedelta(minutes=5), keyring_key_id=keyring.active_key_id)
    with db.connection() as conn:
        assert get_invoice_by_id(conn, fake).state is InvoiceState.BATCHED
        # The SQL mirror cannot verify a manifest and is fooled; the Python rule - the authoritative one - is not.
        assert fetch_one(conn, "SELECT payee_changing(0, %s, NULL) AS c", (mandate_id,))["c"] is False
        assert repo.mandate_paid_before(conn, keyring, mandate_id, excluding_invoice_id=None) is False

    clock.advance(hours=1)
    first = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"], invoice_number="ASH-9301", seed=31))
    held = _inv(workflow, first.invoice_public_id)
    assert first.state is InvoiceState.HELD and held.payee_mandate_id == mandate_id and not held.bank_details_changed
    with db.connection() as conn:
        assert ReasonCode.UNPROVEN_MANDATE in required_acknowledgements(conn, held.current_assessment_id)
        assert invoice_detail(conn, workflow, clerk2.principal(), held).callbacks_required == 2

    # The genuine first payment: two signed call-backs, maker, checker, signed export - now the mandate is proven.
    _call_back(workflow, clerk2, first.invoice_public_id, ledger.contact_public_id, clock)
    _call_back(workflow, approver2, first.invoice_public_id, ledger.contact_public_id, clock)
    _sign(workflow, clerk, first.invoice_public_id, clock, 1)
    _sign(workflow, approver, first.invoice_public_id, clock, 2)
    _pay_all(workflow, approver, clock)
    with db.connection() as conn:
        assert repo.mandate_paid_before(conn, keyring, mandate_id, excluding_invoice_id=None) is True
        # The paid invoice does not prove itself; the fabricated one proves nothing.
        assert repo.mandate_paid_before(conn, keyring, mandate_id, excluding_invoice_id=held.invoice_id) is False
    clock.advance(days=1)
    second = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(
        sort_code=NEW_BANK["sort_code"], account_number=NEW_BANK["account_number"], invoice_number="ASH-9302", seed=32,
        total_pence=128_000))
    with db.connection() as conn:
        assessment = _inv(workflow, second.invoice_public_id).current_assessment_id
        assert ReasonCode.UNPROVEN_MANDATE not in required_acknowledgements(conn, assessment)
    assert second.state is InvoiceState.READY


def test_variant_a_the_app_role_can_neither_write_nor_relabel_a_historical_import(workflow, database, clerk, clock,
                                                                                  ledger):
    up = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-9401", seed=41))
    with _app(database) as app:
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="owner role"), app.transaction():
            app.execute("INSERT INTO invoice (source, supplier_id, amount_pence, payee_mandate_id, state, submitted_at) "
                        "VALUES ('HISTORICAL_IMPORT', %s, 1000, %s, 'BATCHED', now())",
                        (ledger.supplier_id, ledger.mandate_id))
        with pytest.raises(psycopg.errors.InsufficientPrivilege), app.transaction():  # no column grant on source
            app.execute("UPDATE invoice SET source = 'HISTORICAL_IMPORT' WHERE public_id = %s::uuid",
                        (up.invoice_public_id,))


def test_round2_phase1_approval_statements_are_version_2(workflow, db, clerk, approver, clock, ledger):
    up = ingest_invoice(workflow, clerk.principal(), document=invoice_pdf(invoice_number="ASH-9501", seed=51))
    assert up.state is InvoiceState.READY
    _sign(workflow, clerk, up.invoice_public_id, clock, 1)
    with db.connection() as conn:
        stage1 = live_approval(approvals_for(conn, _inv(workflow, up.invoice_public_id).invoice_id), 1)
    body = json.loads(stage1.statement)
    assert body["v"] == 2 and body["callbacks"] == []  # nothing was held, so nothing was relied on
    assert _events(workflow, "approval.signed")[-1]["callbacks"] == 0
