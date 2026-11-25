"""Traceability: each database backstop refuses on its own (docs/TRACEABILITY.md §3-§4; invariants DB-1 to DB-10).

The workflow checks every rule in Python first, with a precise error, so in the rest of the suite most trigger refusal
branches are never reached. These tests send - as the least-privilege application role ``paycheck_app`` or, where
stated, the schema owner - exactly the statements the application never sends, and assert the SQLSTATE and the
message of the branch under test. The state each statement meets is arranged by the superuser with
``session_replication_role = replica`` (triggers and foreign-key checks off), so that one test reaches one branch.
Where a positive control is possible it stands beside the refusals, to show that a refusal is caused by the
condition under test and not by the arrangement; the call-back tests have none, because a new call-back row must
carry its performer's signed statement (migration 0013, security review round 2, N1), which only the workflow can
produce. Their refusals do not depend on it: each is raised by a guard that sorts before `callback_statement_guard`,
or by a count to which an unsigned row can only contribute less. The signed path itself is tested in
`tests/workflow/test_review_round2.py`.

What these tests cannot show: the database cannot verify an Ed25519 signature, so it accepts well-formed rows whose
signatures are garbage (approvals, mandate activations, call-backs, audit events). Those are caught in Python - C20,
C58, C59, C60, C69 - and are tested there.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from itertools import count
from typing import Any

import psycopg
import pytest
from psycopg import sql
from psycopg.rows import dict_row

from paycheck.canonical import canonical_json

pytestmark = [pytest.mark.db, pytest.mark.security]

T0 = datetime(2026, 11, 3, 10, 0, tzinfo=UTC)
AMOUNT = 131_250
# The six call-back checklist codes, exactly as the CHECK constraint of callback_check (0001_core.sql) lists them.
CHECKS = ("USED_NUMBER_ON_FILE", "IGNORED_INVOICE_CONTACT_DETAILS", "CONFIRMED_SORT_CODE", "CONFIRMED_ACCOUNT_NUMBER",
          "CONFIRMED_ACCOUNT_NAME", "CONFIRMED_AMOUNT")
MOVE = sql.SQL("UPDATE invoice SET state = {}, state_version = state_version + 1 WHERE invoice_id = %s")


def _connect(dsn: str) -> psycopg.Connection[Any]:
    conn = psycopg.connect(dsn, autocommit=True, row_factory=dict_row)
    conn.execute("SET search_path = paycheck, pg_temp")
    return conn


def move(conn: psycopg.Connection[Any], invoice_id: int, state: str) -> None:
    """A state transition exactly as the workflow writes it (``state_version`` + 1)."""
    conn.execute(MOVE.format(sql.Literal(state)), (invoice_id,))


def statement_for(invoice_id: int, stage: int, who: str) -> bytes:
    return canonical_json({"invoice": invoice_id, "stage": stage, "approver": who, "nonce": os.urandom(16).hex()})


class Scene:
    """A small ledger arranged with triggers off: six users with live key rows, a supplier with call-back numbers (one
    current, one of another supplier, one retired, one that is not a call-back number), an ACTIVE mandate that has
    been paid (a BATCHED historical import), and builders for invoices in any state."""

    ROLES = (("uploader", "FINANCE_CLERK"), ("clerk1", "FINANCE_CLERK"), ("clerk2", "FINANCE_CLERK"),
             ("approver1", "FINANCE_APPROVER"), ("approver2", "FINANCE_APPROVER"), ("auditor", "SECURITY_AUDITOR"))

    def __init__(self, database: Any) -> None:
        self.database = database
        self.su = _connect(database.admin_dsn)
        self.su.execute("SET session_replication_role = replica")  # arrangement only
        self._version = count(1)
        self.user: dict[str, int] = {}
        self.key: dict[str, int] = {}
        for name, role in self.ROLES:
            uid = self.one("INSERT INTO app_user (username, display_name, password_hash) "
                           "VALUES (%s, %s, '$argon2id$x') RETURNING user_id", (name, name.title()))["user_id"]
            self.su.execute("INSERT INTO user_role (user_id, role_code) VALUES (%s, %s)", (uid, role))
            self.user[name] = uid
            self.key[name] = self.signing_key(uid)
        self.supplier = self.one("INSERT INTO supplier (legal_name) VALUES ('Ashcombe Office Supplies Ltd') "
                                 "RETURNING supplier_id")["supplier_id"]
        self.other_supplier = self.one("INSERT INTO supplier (legal_name) VALUES ('Kestrel Print Ltd') "
                                       "RETURNING supplier_id")["supplier_id"]
        self.contact = self._contact(self.supplier)
        self.foreign_contact = self._contact(self.other_supplier)
        self.retired_contact = self._contact(self.supplier, retired_at=T0 - timedelta(days=1))
        self.office_line = self._contact(self.supplier, callback=False)
        self.active = self.mandate("ACTIVE", "HISTORICAL_IMPORT")
        self.one("INSERT INTO invoice (source, supplier_id, amount_pence, payee_mandate_id, state, submitted_at) "
                 "VALUES ('HISTORICAL_IMPORT', %s, 50000, %s, 'BATCHED', %s) RETURNING invoice_id",
                 (self.supplier, self.active, T0 - timedelta(days=30)))
        digest = os.urandom(32)
        self.file = self.one("INSERT INTO stored_file (sha256, media_type, size_bytes, storage_name, uploaded_by) "
                             "VALUES (%s, 'application/pdf', 1000, %s, %s) RETURNING file_id",
                             (digest, digest.hex(), self.user["uploader"]))["file_id"]

    # ------------------------------------------------------------------------------------------ arrangement
    def one(self, query: str, params: Any = ()) -> dict[str, Any]:
        row = self.su.execute(query, params).fetchone()  # type: ignore[arg-type]
        assert row is not None
        return row

    def signing_key(self, user_id: int, *, revoked: bool = False) -> int:
        return self.one(
            "INSERT INTO user_signing_key (user_id, public_key, wrapped_private_key, kdf_salt, kdf_params, wrap_key_id, "
            "certificate, cert_key_id, revoked_at) VALUES (%s, %s, %s, %s, 'argon2id$v=19$m=8,t=1,p=1', 'k1', %s, 'k1', %s) "
            "RETURNING signing_key_id",
            (user_id, os.urandom(32), os.urandom(60), os.urandom(16), os.urandom(64), T0 if revoked else None),
        )["signing_key_id"]

    def _contact(self, supplier: int, *, callback: bool = True, retired_at: datetime | None = None) -> int:
        return self.one(
            "INSERT INTO supplier_contact (supplier_id, label, phone_ct, phone_bidx, is_callback_number, retired_at) "
            "VALUES (%s, 'Accounts', %s, %s, %s, %s) RETURNING contact_id",
            (supplier, os.urandom(40), os.urandom(32), callback, retired_at),
        )["contact_id"]

    def mandate(self, status: str, source: str, *, proposed_by: int | None = None, activated_by: int | None = None,
                supplier: int | None = None) -> int:
        activated_at = T0 - timedelta(days=400) if status in ("ACTIVE", "SUPERSEDED") else None
        return self.one(
            "INSERT INTO bank_mandate (supplier_id, version, sort_code_ct, account_number_ct, account_bidx, status, source, "
            "proposed_by, activated_at, activated_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING mandate_id",
            (supplier or self.supplier, next(self._version), os.urandom(40), os.urandom(40), os.urandom(32), status,
             source, proposed_by, activated_at, activated_by),
        )["mandate_id"]

    def invoice(self, state: str, *, mandate: int | None = None, hold: bool = False, amount: int = AMOUNT,
                acknowledge: tuple[str, ...] = (), reasons: tuple[str, ...] = ()) -> tuple[int, int]:
        """An uploaded invoice in ``state`` with a current assessment: ``(invoice_id, assessment_id)``."""
        invoice_id = self.one(
            "INSERT INTO invoice (source, supplier_id, file_id, amount_pence, payee_mandate_id, state, state_version, "
            "hold_required, uploaded_by, submitted_at) VALUES ('UPLOAD', %s, %s, %s, %s, %s, 4, %s, %s, %s) "
            "RETURNING invoice_id",
            (self.supplier, self.file, amount, self.active if mandate is None else mandate, state, hold,
             self.user["uploader"], T0),
        )["invoice_id"]
        return invoice_id, self.assessment(invoice_id, hold=hold, acknowledge=acknowledge, reasons=reasons)

    def assessment(self, invoice_id: int, *, hold: bool = False, acknowledge: tuple[str, ...] = (),
                   reasons: tuple[str, ...] = (), current: bool = True) -> int:
        assessment_id = self.one(
            "INSERT INTO risk_assessment (invoice_id, score, band, rule_floor, hold_required, scorer, feature_schema_hash) "
            "VALUES (%s, 10, 'LOW', 0, %s, 'rules-only', %s) RETURNING assessment_id", (invoice_id, hold, "0" * 64),
        )["assessment_id"]
        for rank, code in enumerate(reasons, start=1):
            self.su.execute("INSERT INTO assessment_reason (assessment_id, reason_code, source, contribution, rank) "
                            "VALUES (%s, %s, 'rule', 1.0, %s)", (assessment_id, code, rank))
        for code in acknowledge:
            self.su.execute("INSERT INTO assessment_acknowledgement (assessment_id, reason_code) VALUES (%s, %s)",
                            (assessment_id, code))
        if current:
            self.su.execute("UPDATE invoice SET current_assessment_id = %s WHERE invoice_id = %s",
                            (assessment_id, invoice_id))
        return assessment_id

    def approval(self, invoice_id: int, assessment_id: int, stage: int, who: str, *, invalidated: bool = False) -> int:
        statement = statement_for(invoice_id, stage, who)
        return self.one(
            "INSERT INTO approval (invoice_id, stage, decision, approver_id, signing_key_id, assessment_id, statement, "
            "statement_sha256, signature, invalidated_at) VALUES (%s, %s, 'APPROVE', %s, %s, %s, %s, %s, %s, %s) "
            "RETURNING approval_id",
            (invoice_id, stage, self.user[who], self.key[who], assessment_id, statement,
             hashlib.sha256(statement).digest(), os.urandom(64), T0 if invalidated else None),
        )["approval_id"]

    def callback(self, invoice_id: int, who: str, *, mandate: int, outcome: str = "CONFIRMED", amount: int = AMOUNT,
                 passed: int = 6, invalidated: bool = False) -> int:
        callback_id = self.one(
            "INSERT INTO callback_verification (invoice_id, mandate_id, contact_id, amount_pence, performed_by, outcome, "
            "spoke_to_ct, invalidated_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING callback_id",
            (invoice_id, mandate, self.contact, amount, self.user[who], outcome, os.urandom(40),
             T0 if invalidated else None),
        )["callback_id"]
        for index, code in enumerate(CHECKS):
            self.su.execute("INSERT INTO callback_check (callback_id, check_code, passed) VALUES (%s, %s, %s)",
                            (callback_id, code, index < passed))
        return callback_id

    # ------------------------------------------------------------------------------------------ inspection
    @contextmanager
    def app(self) -> Iterator[psycopg.Connection[Any]]:
        """A connection with only the application role's credentials (autocommit: one statement, one transaction)."""
        conn = _connect(self.database.app_dsn)
        try:
            yield conn
        finally:
            conn.close()

    def state(self, invoice_id: int) -> str:
        return str(self.one("SELECT state FROM invoice WHERE invoice_id = %s", (invoice_id,))["state"])


@pytest.fixture
def scene(database: Any) -> Iterator[Scene]:
    built = Scene(database)
    try:
        yield built
    finally:
        built.su.close()


def insert_approval(conn: psycopg.Connection[Any], scene: Scene, invoice_id: int, assessment_id: int, stage: int,
                    who: str, *, key: str | None = None, signing_key_id: int | None = None,
                    digest: bytes | None = None) -> int:
    statement = statement_for(invoice_id, stage, who)
    row = conn.execute(
        "INSERT INTO approval (invoice_id, stage, decision, approver_id, signing_key_id, assessment_id, statement, "
        "statement_sha256, signature) VALUES (%s, %s, 'APPROVE', %s, %s, %s, %s, %s, %s) RETURNING approval_id",
        (invoice_id, stage, scene.user[who], signing_key_id or scene.key[key or who], assessment_id, statement,
         digest or hashlib.sha256(statement).digest(), os.urandom(64)),
    ).fetchone()
    assert row is not None
    return int(row["approval_id"])


def insert_callback(conn: psycopg.Connection[Any], scene: Scene, invoice_id: int, who: str, *, mandate: int,
                    contact: int | None = None, amount: int = AMOUNT) -> None:
    conn.execute(
        "INSERT INTO callback_verification (invoice_id, mandate_id, contact_id, amount_pence, performed_by, outcome, "
        "spoke_to_ct) VALUES (%s, %s, %s, %s, %s, 'CONFIRMED', %s)",
        (invoice_id, mandate, contact or scene.contact, amount, scene.user[who], os.urandom(40)),
    )


# =====================================================================================================================
# DB-1 legal state transitions, state_version + 1
# =====================================================================================================================
def test_db1_invoice_guard_refuses_illegal_transitions_version_jumps_and_silent_hold_changes(scene, owner_conn):
    ready, _ = scene.invoice("READY")
    batched, _ = scene.invoice("BATCHED")
    with scene.app() as app:
        with pytest.raises(psycopg.errors.CheckViolation, match="illegal invoice transition READY -> AUTHORISED"):
            move(app, ready, "AUTHORISED")
        with pytest.raises(psycopg.errors.SerializationFailure, match="state_version must increase by exactly one"):
            app.execute("UPDATE invoice SET state = 'HELD', state_version = state_version + 2 WHERE invoice_id = %s",
                        (ready,))
        with pytest.raises(psycopg.errors.CheckViolation, match="hold status can only change together with a state"):
            app.execute("UPDATE invoice SET hold_required = true WHERE invoice_id = %s", (ready,))
        with pytest.raises(psycopg.errors.CheckViolation, match="terminal state BATCHED"):
            move(app, batched, "REJECTED")
        with pytest.raises(psycopg.errors.CheckViolation, match="uploaded invoices must start in RECEIVED"):
            app.execute("INSERT INTO invoice (source, supplier_id, file_id, state, uploaded_by, submitted_at) "
                        "VALUES ('UPLOAD', %s, %s, 'READY', %s, now())",
                        (scene.supplier, scene.file, scene.user["uploader"]))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):  # no column grant on the uploader
            app.execute("UPDATE invoice SET uploaded_by = %s WHERE invoice_id = %s", (scene.user["clerk1"], ready))
        # Positive control: the legal transition READY -> HELD, with the hold flag, is accepted.
        app.execute("UPDATE invoice SET state = 'HELD', state_version = state_version + 1, hold_required = true "
                    "WHERE invoice_id = %s", (ready,))
    assert scene.state(ready) == "HELD"
    # The schema owner, which has every privilege, is held to the same trigger rules.
    with pytest.raises(psycopg.errors.CheckViolation, match="immutable invoice columns cannot change"):
        owner_conn.execute("UPDATE invoice SET uploaded_by = %s WHERE invoice_id = %s", (scene.user["clerk1"], ready))
    with pytest.raises(psycopg.errors.CheckViolation, match="historical invoices are recorded as already paid"):
        owner_conn.execute("INSERT INTO invoice (source, supplier_id, state, submitted_at) "
                           "VALUES ('HISTORICAL_IMPORT', %s, 'READY', now())", (scene.supplier,))


# =====================================================================================================================
# DB-2 dual control: approval_guard, invoice_guard (AUTHORISED), approval_sod_guard (0007)
# =====================================================================================================================
def test_db2_approval_guard_refuses_every_illegal_sign_off(scene):
    signed, signed_ra = scene.invoice("STAGE1_APPROVED")
    scene.approval(signed, signed_ra, 1, "clerk1")
    stale = scene.assessment(signed, current=False)
    held, held_ra = scene.invoice("HELD", hold=True)
    ready, ready_ra = scene.invoice("READY")
    revoked = scene.signing_key(scene.user["clerk2"], revoked=True)
    confirmed, confirmed_ra = scene.invoice("STAGE1_APPROVED")
    scene.approval(confirmed, confirmed_ra, 1, "clerk1")
    scene.callback(confirmed, "approver2", mandate=scene.active)  # approver2 confirmed this invoice's call-back
    old = scene.approval(ready, ready_ra, 1, "clerk1", invalidated=True)
    with scene.app() as app:
        for kwargs, message in (
            ({"who": "clerk1"}, "stage 2 needs a different approver from stage 1"),
            ({"who": "uploader"}, "the uploader cannot give stage-2 approval"),
            ({"who": "clerk2"}, "stage-2 approver lacks FINANCE_APPROVER"),
            ({"who": "approver2", "key": "approver1"}, "signing key does not belong to the approver or is revoked"),
            ({"who": "approver2", "digest": bytes(32)}, "statement hash mismatch"),
            ({"who": "approver2", "assessment": stale}, "approval must reference the current risk assessment"),
        ):
            with pytest.raises(psycopg.errors.CheckViolation, match=message):
                insert_approval(app, scene, signed, kwargs.get("assessment", signed_ra), 2, kwargs["who"],
                                key=kwargs.get("key"), digest=kwargs.get("digest"))
        with pytest.raises(psycopg.errors.CheckViolation, match="stage-2 decision not allowed in state READY"):
            insert_approval(app, scene, ready, ready_ra, 2, "approver2")
        with pytest.raises(psycopg.errors.CheckViolation, match="a held invoice must be verified before stage-1 approval"):
            insert_approval(app, scene, held, held_ra, 1, "clerk1")
        with pytest.raises(psycopg.errors.CheckViolation, match="stage-1 approver lacks a finance role"):
            insert_approval(app, scene, ready, ready_ra, 1, "auditor")
        with pytest.raises(psycopg.errors.CheckViolation, match="signing key does not belong to the approver or is revoked"):
            insert_approval(app, scene, ready, ready_ra, 1, "clerk2", signing_key_id=revoked)
        with pytest.raises(psycopg.errors.CheckViolation, match="a call-back confirmer cannot give stage-2 approval"):
            insert_approval(app, scene, confirmed, confirmed_ra, 2, "approver2")  # approval_sod_guard (0007, F4)
        with pytest.raises(psycopg.errors.CheckViolation, match="an invalidated approval cannot be revived"):
            app.execute("UPDATE approval SET invalidated_at = NULL WHERE approval_id = %s", (old,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):  # signed columns have no UPDATE grant
            app.execute("UPDATE approval SET signature = %s WHERE approval_id = %s", (os.urandom(64), old))
        # Positive control: an independent approver's stage-2 row is accepted (its signature is checked in Python, C20).
        insert_approval(app, scene, signed, signed_ra, 2, "approver2")


@pytest.mark.parametrize(
    ("maker", "checker", "message"),
    [
        ("approver1", "approver1", "maker and checker must differ"),
        ("clerk1", "uploader", "the checker cannot be the uploader"),
        ("clerk1", "clerk2", "checker lacks FINANCE_APPROVER"),
        (None, "approver2", "AUTHORISED requires a live stage-1 approval"),
        ("clerk1", None, "AUTHORISED requires a live stage-2 approval"),
        ("clerk1", "approver2", None),  # positive control
    ],
)
def test_db2_invoice_guard_refuses_authorisation_without_two_independent_signers(scene, maker, checker, message):
    """Approvals arranged as if ``approval_guard`` had been bypassed: ``invoice_guard`` still refuses AUTHORISED."""
    invoice_id, assessment_id = scene.invoice("STAGE1_APPROVED")
    if maker:
        scene.approval(invoice_id, assessment_id, 1, maker)
    if checker:
        scene.approval(invoice_id, assessment_id, 2, checker)
    with scene.app() as app:
        if message is None:
            move(app, invoice_id, "AUTHORISED")
        else:
            with pytest.raises(psycopg.errors.CheckViolation, match=message):
                move(app, invoice_id, "AUTHORISED")
    assert scene.state(invoice_id) == ("AUTHORISED" if message is None else "STAGE1_APPROVED")


# =====================================================================================================================
# DB-3 call-back to a verified number for the exact payee mandate and amount (callback_guard, callback_sod_guard,
# invoice_callback_guard, confirmed_callback_by in invoice_guard)
# =====================================================================================================================
def test_db3_callback_guard_accepts_only_the_number_on_file_for_the_exact_payee_and_amount(scene):
    held, _ = scene.invoice("HELD", hold=True)
    ready, _ = scene.invoice("READY")
    other = scene.mandate("PROPOSED", "MANUAL", proposed_by=scene.user["clerk1"])
    revived = scene.callback(held, "clerk2", mandate=scene.active, invalidated=True)
    scene.callback(held, "approver1", mandate=scene.active)  # approver1 has confirmed this payee already
    with scene.app() as app:
        for kwargs, message in (
            ({"invoice": ready}, "callbacks are recorded only for held invoices"),
            ({"mandate": other}, "callback must verify the invoice payee mandate"),
            ({"amount": AMOUNT + 1}, "callback must confirm the invoice amount"),
            ({"contact": scene.foreign_contact}, "must use a verified callback number on file for this supplier"),
            ({"contact": scene.retired_contact}, "must use a verified callback number on file for this supplier"),
            ({"contact": scene.office_line}, "must use a verified callback number on file for this supplier"),
            ({"who": "auditor"}, "callback performer lacks a finance role"),
            ({"who": "approver1"}, "a second confirmation must come from another user"),  # callback_sod_guard (0007)
        ):
            with pytest.raises(psycopg.errors.CheckViolation, match=message):
                insert_callback(app, scene, kwargs.get("invoice", held), kwargs.get("who", "clerk1"),
                                mandate=kwargs.get("mandate", scene.active), contact=kwargs.get("contact"),
                                amount=kwargs.get("amount", AMOUNT))
        with pytest.raises(psycopg.errors.CheckViolation, match="an invalidated callback cannot be revived"):
            app.execute("UPDATE callback_verification SET invalidated_at = NULL WHERE callback_id = %s", (revived,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):  # outcome, performer, mandate, amount: no grant
            app.execute("UPDATE callback_verification SET outcome = 'CONFIRMED' WHERE callback_id = %s", (revived,))


def test_db3_no_verification_or_held_sign_off_without_a_counted_confirmation(scene, owner_conn):
    # Held for a non-payee-changing reason: one confirmation needed. None of these counts: no answer, a checklist item
    # not passed, a different amount confirmed (the amount changed since the call), an invalidated confirmation.
    weak, _ = scene.invoice("HELD", hold=True)
    scene.callback(weak, "clerk1", mandate=scene.active, outcome="NO_ANSWER")
    scene.callback(weak, "clerk2", mandate=scene.active, passed=5)
    scene.callback(weak, "approver1", mandate=scene.active, amount=AMOUNT - 100)
    scene.callback(weak, "approver2", mandate=scene.active, invalidated=True)
    own, _ = scene.invoice("HELD", hold=True)
    scene.callback(own, "uploader", mandate=scene.active)  # the uploader's own confirmation never counts (0007, F4)
    signed, signed_ra = scene.invoice("VERIFIED", hold=True)
    scene.approval(signed, signed_ra, 1, "clerk1")
    proposed = scene.mandate("PROPOSED", "INVOICE", proposed_by=scene.user["uploader"])
    new_payee, _ = scene.invoice("HELD", hold=True, mandate=proposed)  # P-1: payee-changing, two needed
    scene.callback(new_payee, "clerk1", mandate=proposed)
    unproven, _ = scene.invoice("HELD", hold=True, reasons=("UNPROVEN_MANDATE",))  # P-2 recorded at analysis
    scene.callback(unproven, "clerk1", mandate=scene.active)
    with scene.app() as app:
        for invoice_id, state, message in (
            (weak, "VERIFIED", r"VERIFIED requires 1 confirmed call-back\(s\)"),
            (own, "VERIFIED", r"VERIFIED requires 1 confirmed call-back\(s\)"),
            (signed, "STAGE1_APPROVED", r"STAGE1_APPROVED requires 1 confirmed call-back\(s\)"),
            (new_payee, "VERIFIED", r"VERIFIED requires 2 confirmed call-back\(s\)"),
            (unproven, "VERIFIED", r"VERIFIED requires 2 confirmed call-back\(s\)"),
        ):
            with pytest.raises(psycopg.errors.CheckViolation, match=message):
                move(app, invoice_id, state)
    # Defence in depth inside the database: with the 0007 guard switched off by the owner, invoice_guard's own
    # DB-3 check (confirmed_callback_by, 0001) still refuses.
    owner_conn.execute("ALTER TABLE invoice DISABLE TRIGGER invoice_callback_guard")
    try:
        with scene.app() as app:
            with pytest.raises(psycopg.errors.CheckViolation, match="VERIFIED requires a confirmed out-of-band callback"):
                move(app, weak, "VERIFIED")
            with pytest.raises(psycopg.errors.CheckViolation, match="held invoice requires a confirmed callback before"):
                move(app, signed, "STAGE1_APPROVED")
    finally:
        owner_conn.execute("ALTER TABLE invoice ENABLE TRIGGER invoice_callback_guard")
    assert {scene.state(i) for i in (weak, own, new_payee, unproven)} == {"HELD"}


# =====================================================================================================================
# DB-4 payment terms frozen while approvals are live and once AUTHORISED
# =====================================================================================================================
def test_db4_payment_terms_are_frozen_under_live_approvals_and_once_authorised(scene):
    signed, signed_ra = scene.invoice("STAGE1_APPROVED")
    maker = scene.approval(signed, signed_ra, 1, "clerk1")
    authorised, _ = scene.invoice("AUTHORISED")
    other = scene.mandate("PROPOSED", "MANUAL", proposed_by=scene.user["clerk1"])
    change = sql.SQL("UPDATE invoice SET {} = %s WHERE invoice_id = %s")
    with scene.app() as app:
        for column, value in (("amount_pence", AMOUNT + 1), ("payee_mandate_id", other),
                              ("supplier_id", scene.other_supplier), ("currency", "EUR")):
            statement = change.format(sql.Identifier(column))
            with pytest.raises(psycopg.errors.CheckViolation, match="live approvals must be invalidated before"):
                app.execute(statement, (value, signed))
            with pytest.raises(psycopg.errors.CheckViolation, match="payment terms are frozen once authorised"):
                app.execute(statement, (value, authorised))
        # Positive control: once the approval is invalidated - what a field correction does first - the change is allowed.
        app.execute("UPDATE approval SET invalidated_at = now(), invalidation_reason = 'field_corrected' "
                    "WHERE approval_id = %s", (maker,))
        app.execute("UPDATE invoice SET amount_pence = %s WHERE invoice_id = %s", (AMOUNT + 1, signed))
    assert scene.one("SELECT amount_pence FROM invoice WHERE invoice_id = %s", (signed,))["amount_pence"] == AMOUNT + 1


# =====================================================================================================================
# DB-5 one payment per invoice, at exactly the authorised terms, to the supplier's ACTIVE mandate
# =====================================================================================================================
def _batch(conn: psycopg.Connection[Any], scene: Scene) -> int:
    digest = os.urandom(32)
    row = conn.execute(
        "INSERT INTO payment_batch (created_by, payment_date, item_count, total_pence, file_sha256, manifest, signature, "
        "signing_key_id, storage_name) VALUES (%s, %s, 1, %s, %s, %s, %s, 'k1', %s) RETURNING batch_id",
        (scene.user["approver1"], date(2026, 11, 4), AMOUNT, digest, b"{}", os.urandom(64), digest.hex()),
    ).fetchone()
    assert row is not None
    return int(row["batch_id"])


def _item(conn: psycopg.Connection[Any], batch: int, invoice_id: int, mandate: int, amount: int) -> None:
    conn.execute("INSERT INTO payment_batch_item (batch_id, invoice_id, mandate_id, amount_pence) VALUES (%s, %s, %s, %s)",
                 (batch, invoice_id, mandate, amount))


def test_db5_one_payment_per_invoice_at_exactly_the_authorised_terms(scene):
    authorised, _ = scene.invoice("AUTHORISED")
    ready, _ = scene.invoice("READY")
    proposed = scene.mandate("PROPOSED", "INVOICE", proposed_by=scene.user["uploader"])
    unverified, _ = scene.invoice("AUTHORISED", mandate=proposed)
    with scene.app() as app:
        batch = _batch(app, scene)
        for invoice_id, mandate, amount, message in (
            (ready, scene.active, AMOUNT, "only AUTHORISED invoices can be batched"),
            (authorised, scene.active, AMOUNT - 1, "batch item does not match the authorised payment terms"),
            (unverified, proposed, AMOUNT, "payee mandate is not the active mandate of the supplier"),
        ):
            with pytest.raises(psycopg.errors.CheckViolation, match=message):
                _item(app, batch, invoice_id, mandate, amount)
        with pytest.raises(psycopg.errors.CheckViolation, match="BATCHED requires a matching payment batch item"):
            move(app, authorised, "BATCHED")
        _item(app, batch, authorised, scene.active, AMOUNT)  # positive control
        with pytest.raises(psycopg.errors.UniqueViolation):  # a second batch for the same (still AUTHORISED) invoice
            _item(app, _batch(app, scene), authorised, scene.active, AMOUNT)
        move(app, authorised, "BATCHED")  # positive control: the matching item exists
        for statement in ("UPDATE payment_batch_item SET amount_pence = 1 WHERE invoice_id = %s",
                          "DELETE FROM payment_batch_item WHERE invoice_id = %s"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                app.execute(statement, (authorised,))
    assert scene.state(authorised) == "BATCHED"


# =====================================================================================================================
# DB-6 audit append-only, gapless, every link checked by the database (C22, C23)
# =====================================================================================================================
def _payload(seq: int, action: str) -> bytes:
    return canonical_json({"seq": seq, "occurred_at": T0.isoformat(timespec="microseconds"), "actor_user_id": None,
                           "action": action, "object_type": None, "object_id": None, "details": {}})


def event_hash(prev: bytes, payload: bytes) -> bytes:
    """The link the trigger recomputes: ``SHA-256('PCAUDIT1' || prev_hash || payload)`` (0001_core.sql)."""
    return hashlib.sha256(b"PCAUDIT1" + prev + payload).digest()


AUDIT_INSERT = ("INSERT INTO audit_event (seq, occurred_at, actor_user_id, action, object_type, object_id, payload, "
                "prev_hash, hash) VALUES (%s, %s, NULL, %s, NULL, NULL, %s, %s, %s)")


def test_db6_audit_rows_are_append_only_even_for_the_owner_and_every_link_is_checked(scene, database, owner_conn):
    """Arranged through the trigger contract alone (no application code), so the test is about the database."""
    with _connect(database.app_dsn) as app:
        prev = bytes(32)
        for seq in (1, 2, 3):
            app.execute(AUDIT_INSERT, (seq, T0, "test.event", _payload(seq, "test.event"), prev,
                                       event_hash(prev, _payload(seq, "test.event"))))
            prev = event_hash(prev, _payload(seq, "test.event"))
    scene.su.execute("INSERT INTO audit_checkpoint (seq, head_hash, key_id, public_key, signature) "
                     "VALUES (3, %s, 'k1', %s, %s)", (prev, os.urandom(32), os.urandom(64)))
    # forbid_mutation: the owner role owns the tables and has every privilege, yet cannot edit or remove evidence.
    for statement, table, operation in (
        ("UPDATE audit_event SET action = 'x.y.z' WHERE seq = 1", "audit_event", "UPDATE"),
        ("DELETE FROM audit_event WHERE seq = 3", "audit_event", "DELETE"),
        ("TRUNCATE audit_event, audit_checkpoint", "audit_(event|checkpoint)", "TRUNCATE"),
        ("UPDATE audit_checkpoint SET created_at = created_at", "audit_checkpoint", "UPDATE"),
        ("DELETE FROM audit_checkpoint", "audit_checkpoint", "DELETE"),
        ("TRUNCATE audit_checkpoint", "audit_checkpoint", "TRUNCATE"),
        ("DELETE FROM audit_chain_head", "audit_chain_head", "DELETE"),
        ("TRUNCATE audit_chain_head", "audit_chain_head", "TRUNCATE"),
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match=rf"{table} is append-only \({operation} rejected\)"):
            owner_conn.execute(statement)
    # audit_append_guard: sequence, link, hash and indexed columns are checked against the head (SECURITY DEFINER).
    insert = AUDIT_INSERT
    with _connect(database.app_dsn) as app:
        head = app.execute("SELECT last_seq, last_hash FROM audit_chain_head").fetchone()
        seq, prev = int(head["last_seq"]) + 1, bytes(head["last_hash"])
        good = _payload(seq, "test.forged")
        for row, error, message in (
            ((seq + 1, T0, "test.forged", _payload(seq + 1, "test.forged"), prev,
              event_hash(prev, _payload(seq + 1, "test.forged"))), psycopg.errors.SerializationFailure, "expected seq"),
            ((seq, T0, "test.forged", good, os.urandom(32), event_hash(prev, good)), psycopg.errors.SerializationFailure,
             "prev_hash does not match chain head"),
            ((seq, T0, "test.forged", good, prev, os.urandom(32)), psycopg.errors.CheckViolation,
             "hash does not match payload"),
            ((seq, T0, "test.other", good, prev, event_hash(prev, good)), psycopg.errors.CheckViolation,
             "indexed columns disagree with the hashed payload"),
        ):
            with pytest.raises(error, match=message):
                app.execute(insert, row)
        # Positive control: a consistent row is accepted - the database cannot tell who wrote it; the payload MAC
        # (C60, security review F6) is what marks it as forged (tests/audit/test_audit_authenticity.py).
        app.execute(insert, (seq, T0, "test.forged", good, prev, event_hash(prev, good)))
        with pytest.raises(psycopg.errors.CheckViolation, match="checkpoint does not match the audit event at seq 1"):
            app.execute("INSERT INTO audit_checkpoint (seq, head_hash, key_id, public_key, signature) "
                        "VALUES (1, %s, 'k1', %s, %s)", (os.urandom(32), os.urandom(32), os.urandom(64)))


# =====================================================================================================================
# DB-8 a mandate becomes ACTIVE only through dual control, with its activation record (mandate_guard, 0006 guards)
# =====================================================================================================================
ACTIVATE = "UPDATE bank_mandate SET status = 'ACTIVE', activated_at = %s, activated_by = %s WHERE mandate_id = %s"
SUPERSEDE = "UPDATE bank_mandate SET status = 'SUPERSEDED', superseded_at = %s WHERE mandate_id = %s"


def _activation(conn: psycopg.Connection[Any], mandate: int, activator: int, key: int, at: datetime, *,
                digest: bytes | None = None) -> None:
    statement = canonical_json({"mandate": mandate, "activator": activator, "nonce": os.urandom(16).hex()})
    conn.execute("INSERT INTO mandate_activation (mandate_id, activator_id, signing_key_id, statement, statement_sha256, "
                 "signature, activated_at) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                 (mandate, activator, key, statement, digest or hashlib.sha256(statement).digest(), os.urandom(64), at))


def test_db8_mandate_guard_needs_an_approver_other_than_the_proposer_and_one_active_mandate(scene, owner_conn):
    by_clerk = scene.mandate("PROPOSED", "MANUAL", proposed_by=scene.user["clerk1"])
    by_approver = scene.mandate("PROPOSED", "MANUAL", proposed_by=scene.user["approver1"])
    from_invoice = scene.mandate("PROPOSED", "INVOICE", proposed_by=scene.user["uploader"])
    old = scene.mandate("SUPERSEDED", "MANUAL", proposed_by=scene.user["clerk1"], activated_by=scene.user["approver1"])
    with scene.app() as app:
        for mandate, activator, message in (
            (by_clerk, "clerk2", "mandate activation requires a FINANCE_APPROVER"),
            (by_approver, "approver1", "a mandate must be proposed and activated by different users"),
            (from_invoice, "approver2", "an invoice-sourced mandate activates only with its authorised, callback-verified"),
            (old, "approver2", "a superseded or rejected mandate cannot be reactivated"),
        ):
            with pytest.raises(psycopg.errors.CheckViolation, match=message):
                app.execute(ACTIVATE, (T0, scene.user[activator], mandate))
        with pytest.raises(psycopg.errors.UniqueViolation, match="bank_mandate_one_active"):
            app.execute(ACTIVATE, (T0, scene.user["approver2"], by_clerk))  # the supplier already has one
        with pytest.raises(psycopg.errors.InsufficientPrivilege):  # no column grant on bank details
            app.execute("UPDATE bank_mandate SET account_number_ct = %s WHERE mandate_id = %s",
                        (os.urandom(40), scene.active))
    with pytest.raises(psycopg.errors.CheckViolation, match="mandate bank details are immutable"):
        owner_conn.execute("UPDATE bank_mandate SET account_bidx = %s WHERE mandate_id = %s",
                           (os.urandom(32), scene.active))


def test_db8_an_activation_record_must_be_the_activators_own_consistent_and_immutable(scene, owner_conn):
    manual = scene.mandate("PROPOSED", "MANUAL", proposed_by=scene.user["clerk1"])
    own = scene.mandate("PROPOSED", "MANUAL", proposed_by=scene.user["approver1"])
    rejected = scene.mandate("REJECTED", "MANUAL", proposed_by=scene.user["clerk1"])
    revoked = scene.signing_key(scene.user["approver2"], revoked=True)
    a2, k2 = scene.user["approver2"], scene.key["approver2"]
    with scene.app() as app:
        for args, message in (
            ((manual, a2, scene.key["approver1"]), "signing key does not belong to the activator or is revoked"),
            ((manual, a2, revoked), "signing key does not belong to the activator or is revoked"),
            ((manual, scene.user["clerk2"], scene.key["clerk2"]), "mandate activation requires a FINANCE_APPROVER"),
            ((own, scene.user["approver1"], scene.key["approver1"]), "must be proposed and activated by different users"),
            ((rejected, a2, k2), "only a proposed or active mandate can be activated"),
            ((scene.active, a2, k2), "an imported mandate is activated by its import"),
        ):
            with pytest.raises(psycopg.errors.CheckViolation, match=message):
                _activation(app, *args, at=T0)
        with pytest.raises(psycopg.errors.CheckViolation, match="activation statement hash mismatch"):
            _activation(app, manual, a2, k2, at=T0, digest=bytes(32))
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="only be written by the owner role"):
            app.execute("INSERT INTO mandate_activation (mandate_id, import_key_id, statement, statement_sha256, "
                        "signature, activated_at) VALUES (%s, 'k1', %s, %s, %s, %s)",
                        (scene.active, b'{"import":"forged"}', hashlib.sha256(b'{"import":"forged"}').digest(),
                         os.urandom(64), T0))
        # mandate_activation_required (deferred to commit): the record must name the same activator and time.
        with pytest.raises(psycopg.errors.CheckViolation, match="only with its signed activation record"), app.transaction():
            _activation(app, manual, a2, k2, at=T0)
            app.execute(SUPERSEDE, (T0, scene.active))
            app.execute(ACTIVATE, (T0 + timedelta(seconds=1), a2, manual))
        # Positive control: activator and time match, so the database accepts it. It cannot check the Ed25519
        # signature; ingestion, the views and the export re-verify it in Python (C58, test_review_regressions.py).
        with app.transaction():
            _activation(app, manual, a2, k2, at=T0)
            app.execute(SUPERSEDE, (T0, scene.active))
            app.execute(ACTIVATE, (T0, a2, manual))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):  # no UPDATE/DELETE grant for the application
            app.execute("UPDATE mandate_activation SET signature = %s WHERE mandate_id = %s", (os.urandom(64), manual))
    # The owner is held to immutability by the trigger itself.
    for statement in ("UPDATE mandate_activation SET signature = signature WHERE mandate_id = %s",
                      "DELETE FROM mandate_activation WHERE mandate_id = %s"):
        with pytest.raises(psycopg.errors.CheckViolation, match="mandate activations are immutable"):
            owner_conn.execute(statement, (manual,))
    assert scene.one("SELECT status FROM bank_mandate WHERE mandate_id = %s", (manual,))["status"] == "ACTIVE"


# =====================================================================================================================
# DB-9 historical imports by the owner role only
# =====================================================================================================================
def test_db9_the_application_role_cannot_write_historical_imports(scene):
    with scene.app() as app:
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="historical imports may only be written by the owner"):
            app.execute("INSERT INTO invoice (source, supplier_id, state, submitted_at) "
                        "VALUES ('HISTORICAL_IMPORT', %s, 'BATCHED', now())", (scene.supplier,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="historical imports may only be written by the owner"):
            app.execute("INSERT INTO bank_mandate (supplier_id, version, sort_code_ct, account_number_ct, account_bidx, "
                        "status, source, activated_at) VALUES (%s, 900, %s, %s, %s, 'ACTIVE', 'HISTORICAL_IMPORT', now())",
                        (scene.other_supplier, os.urandom(40), os.urandom(40), os.urandom(32)))


# =====================================================================================================================
# DB-10 a stage-2 APPROVE acknowledges every reason its assessment requires (deferred constraint trigger)
# =====================================================================================================================
def test_db10_stage2_approval_without_every_required_acknowledgement_fails_at_commit(scene):
    required = ("BANK_DETAILS_CHANGED", "UNPROVEN_MANDATE")
    invoice_id, assessment_id = scene.invoice("STAGE1_APPROVED", acknowledge=required)
    scene.approval(invoice_id, assessment_id, 1, "clerk1")
    acknowledge = "INSERT INTO approval_acknowledgement (approval_id, reason_code) VALUES (%s, %s)"
    with scene.app() as app:
        with (pytest.raises(psycopg.errors.CheckViolation, match="does not acknowledge every required reason"),
              app.transaction()):
            approval = insert_approval(app, scene, invoice_id, assessment_id, 2, "approver2")
            app.execute(acknowledge, (approval, required[0]))  # one of the two
        with app.transaction():  # positive control: both acknowledged
            approval = insert_approval(app, scene, invoice_id, assessment_id, 2, "approver2")
            for code in required:
                app.execute(acknowledge, (approval, code))
    assert scene.one("SELECT count(*) AS n FROM approval WHERE invoice_id = %s AND stage = 2", (invoice_id,))["n"] == 1


# =====================================================================================================================
# C29 one live approval per stage (partial unique index) - the row lock normally decides first
# =====================================================================================================================
def test_c29_a_second_live_approval_for_the_same_stage_is_a_unique_violation(scene):
    invoice_id, assessment_id = scene.invoice("READY")
    scene.approval(invoice_id, assessment_id, 1, "clerk1")
    with scene.app() as app, pytest.raises(psycopg.errors.UniqueViolation, match="approval_one_live_per_stage"):
        insert_approval(app, scene, invoice_id, assessment_id, 1, "clerk2")


# =====================================================================================================================
# C43 statement and idle-in-transaction time-outs on every pooled connection
# =====================================================================================================================
def test_c43_every_pooled_connection_carries_the_time_outs_and_the_pinned_search_path(db):
    with db.connection() as conn:
        shown = {name: conn.execute(sql.SQL("SHOW {}").format(sql.Identifier(name))).fetchone()[name]
                 for name in ("statement_timeout", "idle_in_transaction_session_timeout", "search_path")}
    assert shown["statement_timeout"] == "15s"
    assert shown["idle_in_transaction_session_timeout"] == "30s"
    assert shown["search_path"].replace(" ", "") == "paycheck,pg_temp"
