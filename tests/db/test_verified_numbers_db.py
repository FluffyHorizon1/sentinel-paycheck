"""Migrations 0014/0016 in the database alone: call-back numbers, their verification records (two independent
verifiers since round 3, R3-1), the call-back counts and the N5 mandate rejection (security review round 2, N3/N5).
The arrangement is written by the superuser with triggers off (``session_replication_role = replica``); every
statement under test runs as the application role or the owner.

The database cannot verify an Ed25519 signature, so the rows here carry garbage signatures: what is tested is what
SQL can enforce on its own - record presence, consistency, immutability, separation of duties and the counting rule
mirrored from ``paycheck.policy.records.counts_towards``. The cryptographic checks are tested in tests/workflow.
"""

from __future__ import annotations

import hashlib
import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from itertools import count
from typing import Any, ClassVar

import psycopg
import pytest
from psycopg.rows import dict_row

from paycheck.canonical import canonical_json

pytestmark = [pytest.mark.db, pytest.mark.security]

T0 = datetime(2026, 11, 3, 10, 0, tzinfo=UTC)
AMOUNT = 131_250
CHECKS = ("USED_NUMBER_ON_FILE", "IGNORED_INVOICE_CONTACT_DETAILS", "CONFIRMED_SORT_CODE", "CONFIRMED_ACCOUNT_NUMBER",
          "CONFIRMED_ACCOUNT_NAME", "CONFIRMED_AMOUNT")


def _connect(dsn: str) -> psycopg.Connection[Any]:
    conn = psycopg.connect(dsn, autocommit=True, row_factory=dict_row)
    conn.execute("SET search_path = paycheck, pg_temp")
    return conn


def _ts(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


class Scene:
    """Users, a supplier created by ``creator``, an ACTIVE never-paid mandate proposed by ``mandate_proposer``, a
    HELD invoice uploaded by ``uploader`` and call-back numbers in every state."""

    NAMES = ("uploader", "creator", "proposer", "verifier", "verifier2", "mandate_proposer", "caller1", "caller2",
             "revoked")
    ROLES: ClassVar[dict[str, str]] = {"verifier": "FINANCE_APPROVER", "verifier2": "FINANCE_APPROVER",
                                       "caller2": "FINANCE_APPROVER"}

    def __init__(self, database: Any) -> None:
        self.su = _connect(database.admin_dsn)
        self.su.execute("SET session_replication_role = replica")
        self.app_dsn = database.app_dsn
        self._n = count(1)
        self.user: dict[str, int] = {}
        self.key: dict[str, int] = {}
        for name in self.NAMES:
            uid = self.one("INSERT INTO app_user (username, display_name, password_hash) VALUES (%s, %s, '$argon2id$x') "
                           "RETURNING user_id", (name, name.title()))["user_id"]
            self.su.execute("INSERT INTO user_role (user_id, role_code) VALUES (%s, %s)",
                            (uid, self.ROLES.get(name, "FINANCE_CLERK")))
            self.user[name] = uid
            self.key[name] = self.one(
                "INSERT INTO user_signing_key (user_id, public_key, wrapped_private_key, kdf_salt, kdf_params, "
                "wrap_key_id, certificate, cert_key_id, created_at, revoked_at) VALUES (%s, %s, %s, %s, "
                "'argon2id$v=19$m=8,t=1,p=1', 'k1', %s, 'k1', %s, %s) RETURNING signing_key_id",
                (uid, os.urandom(32), os.urandom(60), os.urandom(16), os.urandom(64), T0 - timedelta(days=30),
                 T0 if name == "revoked" else None))["signing_key_id"]
        self.supplier = self.one("INSERT INTO supplier (legal_name, created_by) VALUES ('Kestrel Print Ltd', %s) "
                                 "RETURNING supplier_id, public_id::text AS public_id", (self.user["creator"],))
        self.mandate = self.one(
            "INSERT INTO bank_mandate (supplier_id, version, sort_code_ct, account_number_ct, account_bidx, status, "
            "source, proposed_by, activated_at, activated_by) VALUES (%s, 1, %s, %s, %s, 'ACTIVE', 'MANUAL', %s, %s, %s) "
            "RETURNING mandate_id", (self.supplier["supplier_id"], os.urandom(40), os.urandom(40), os.urandom(32),
                                     self.user["mandate_proposer"], T0 - timedelta(days=10), self.user["verifier"]),
        )["mandate_id"]
        digest = os.urandom(32)
        self.file = self.one("INSERT INTO stored_file (sha256, media_type, size_bytes, storage_name, uploaded_by) "
                             "VALUES (%s, 'application/pdf', 1000, %s, %s) RETURNING file_id",
                             (digest, digest.hex(), self.user["uploader"]))["file_id"]
        self.invoice = self.one(
            "INSERT INTO invoice (source, supplier_id, file_id, amount_pence, payee_mandate_id, state, state_version, "
            "hold_required, uploaded_by, submitted_at) VALUES ('UPLOAD', %s, %s, %s, %s, 'HELD', 2, true, %s, %s) "
            "RETURNING invoice_id",
            (self.supplier["supplier_id"], self.file, AMOUNT, self.mandate, self.user["uploader"], T0),
        )["invoice_id"]

    def one(self, query: str, params: Any = ()) -> dict[str, Any]:
        row = self.su.execute(query, params).fetchone()  # type: ignore[arg-type]
        assert row is not None
        return row

    def app(self) -> psycopg.Connection[Any]:
        return _connect(self.app_dsn)

    def contact(self, *, verified_at: datetime | None = T0 - timedelta(days=5), retired_at: datetime | None = None,
                record: bool = True, verifiers: tuple[str, ...] = ("verifier", "verifier2")) -> int:
        """A number verified at ``verified_at`` by the last of ``verifiers`` (the others an hour earlier each)."""
        contact_id = self.one(
            "INSERT INTO supplier_contact (supplier_id, label, phone_ct, phone_bidx, source, source_note_ct, proposed_by, "
            "proposed_at, verified_at, verified_by, retired_at) VALUES (%s, 'Accounts', %s, %s, 'OFFICIAL_WEBSITE', %s, "
            "%s, %s, %s, %s, %s) RETURNING contact_id",
            (self.supplier["supplier_id"], os.urandom(40), os.urandom(32), os.urandom(40), self.user["proposer"],
             T0 - timedelta(days=6), verified_at, self.user[verifiers[-1]] if verified_at else None, retired_at),
        )["contact_id"]
        if record and verified_at is not None:
            for back, who in enumerate(reversed(verifiers)):
                self.verification(contact_id, who, verified_at - timedelta(hours=back))
        return contact_id

    def verification(self, contact_id: int, who: str, at: datetime) -> None:
        statement = canonical_json({"arranged": "contact-verification", "n": next(self._n)})
        self.su.execute(
            "INSERT INTO contact_verification (contact_id, verifier_id, signing_key_id, source, source_note_ct, "
            "statement, statement_sha256, signature, verified_at) VALUES (%s, %s, %s, 'PUBLIC_DIRECTORY', %s, %s, "
            "%s, %s, %s)", (contact_id, self.user[who], self.key[who], os.urandom(40), statement,
                            hashlib.sha256(statement).digest(), os.urandom(64), at))

    def callback(self, who: str, contact_id: int, *, at: datetime = T0, outcome: str = "CONFIRMED") -> int:
        statement = canonical_json({"arranged": "callback-statement", "n": next(self._n)})
        callback_id = self.one(
            "INSERT INTO callback_verification (invoice_id, mandate_id, contact_id, amount_pence, currency, performed_by, "
            "performed_at, outcome, spoke_to_ct, statement, statement_sha256, signature, signing_key_id) "
            "VALUES (%s, %s, %s, %s, 'GBP', %s, %s, %s, %s, %s, %s, %s, %s) RETURNING callback_id",
            (self.invoice, self.mandate, contact_id, AMOUNT, self.user[who], at, outcome, os.urandom(40), statement,
             hashlib.sha256(statement).digest(), os.urandom(64), self.key[who]),
        )["callback_id"]
        for code in CHECKS:
            self.su.execute("INSERT INTO callback_check (callback_id, check_code, passed) VALUES (%s, %s, true)",
                            (callback_id, code))
        return callback_id

    def counted(self) -> tuple[set[int], int | None]:
        users = self.one("SELECT confirmed_callback_users(%s, %s, %s, %s) AS u",
                         (self.invoice, self.mandate, AMOUNT, self.supplier["supplier_id"]))["u"]
        by = self.one("SELECT confirmed_callback_by(%s, %s) AS u", (self.invoice, self.mandate))["u"]
        return set(users), by


@pytest.fixture
def scene(database: Any) -> Iterator[Scene]:
    built = Scene(database)
    try:
        yield built
    finally:
        built.su.close()


def test_sql_counts_mirror_counts_towards(scene):
    """Coordinator round-2 audit: 0001's confirmed_callback_by counted the uploader. Now both SQL counts exclude
    exactly the performers counts_towards excludes - and count only through numbers verified before the call."""
    verified = scene.contact()
    for who in ("uploader", "creator", "proposer", "verifier", "verifier2", "mandate_proposer", "revoked"):
        scene.callback(who, verified)  # "verifier" is the first verifier, not the one recorded as verified_by
    assert scene.counted() == (set(), None)
    scene.callback("caller1", verified)
    assert scene.counted() == ({scene.user["caller1"]}, scene.user["caller1"])


@pytest.mark.parametrize(("number", "counts"), [
    ({"verified_at": None}, False),                                       # pending: never dialable
    ({"verifiers": ("verifier",)}, False),                               # one verification of the two required
    ({"record": False}, False),                                          # verified_at without its record
    ({"verified_at": T0 + timedelta(minutes=5)}, False),                 # verified only after the call
    ({"retired_at": T0 - timedelta(minutes=1)}, False),                  # retired before the call
    ({"retired_at": T0 + timedelta(days=1)}, True),                      # retired since: the confirmation stands
    ({}, True),
])
def test_sql_counts_only_numbers_verified_and_unretired_when_dialled(scene, number, counts):
    scene.callback("caller1", scene.contact(**number))
    assert scene.counted() == (({scene.user["caller1"]}, scene.user["caller1"]) if counts else (set(), None))


def test_supplier_contact_guard(scene, owner_conn):
    pending = scene.contact(verified_at=None)
    verified = scene.contact()
    sid = scene.supplier["supplier_id"]
    insert = ("INSERT INTO supplier_contact (supplier_id, label, phone_ct, phone_bidx, source, source_note_ct, "
              "proposed_by, verified_at, verified_by) VALUES (%s, 'X', %s, %s, %s, %s, %s, %s, %s)")
    with scene.app() as app:
        for params, error, message in (
            (("OTHER", os.urandom(40), scene.user["proposer"], T0, scene.user["verifier"]), psycopg.errors.CheckViolation,
             "created pending verification"),
            (("OTHER", None, scene.user["proposer"], None, None), psycopg.errors.CheckViolation,
             "records its proposer and where it was found"),
            (("OTHER", os.urandom(40), None, None, None), psycopg.errors.CheckViolation,
             "records its proposer and where it was found"),
            (("HISTORICAL_IMPORT", None, None, None, None), psycopg.errors.InsufficientPrivilege,
             "only be written by the owner role"),
        ):
            with pytest.raises(error, match=message):
                app.execute(insert, (sid, os.urandom(40), os.urandom(32), *params))
        for statement, message in (
            ("UPDATE supplier_contact SET verified_at = now(), verified_by = %(v)s WHERE contact_id = %(c)s",
             "verified only with its last signed verification record"),
            ("UPDATE supplier_contact SET retired_at = now() WHERE contact_id = %(c)s", "when, by whom and why"),
        ):
            with pytest.raises(psycopg.errors.CheckViolation, match=message):
                app.execute(statement, {"v": scene.user["verifier"], "c": pending})
        with pytest.raises(psycopg.errors.CheckViolation, match="verification is final"):
            app.execute("UPDATE supplier_contact SET verified_at = now() WHERE contact_id = %s", (verified,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):  # no grant on the number itself
            app.execute("UPDATE supplier_contact SET phone_bidx = %s WHERE contact_id = %s", (os.urandom(32), verified))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app.execute("DELETE FROM supplier_contact WHERE contact_id = %s", (pending,))
        # Positive control: retirement with who and why is accepted - once.
        app.execute("UPDATE supplier_contact SET retired_at = now(), retired_by = %s, retire_reason_ct = %s "
                    "WHERE contact_id = %s", (scene.user["proposer"], os.urandom(40), verified))
        with pytest.raises(psycopg.errors.CheckViolation, match="stays retired"):
            app.execute("UPDATE supplier_contact SET retired_at = NULL WHERE contact_id = %s", (verified,))
    with pytest.raises(psycopg.errors.CheckViolation, match="immutable; propose a new number"):
        owner_conn.execute("UPDATE supplier_contact SET phone_bidx = %s WHERE contact_id = %s", (os.urandom(32), pending))
    with pytest.raises(psycopg.errors.CheckViolation, match="cannot be deleted"):
        owner_conn.execute("DELETE FROM supplier_contact WHERE contact_id = %s", (pending,))


def _statement(scene: Scene, contact_id: int, *, verifier: str, at: datetime, **override: Any) -> bytes:
    row = scene.one("SELECT c.public_id::text AS id, encode(c.phone_bidx, 'hex') AS mac, c.label, c.source, c.proposed_at, "
                    "u.public_id::text AS proposer FROM supplier_contact c LEFT JOIN app_user u ON u.user_id = c.proposed_by "
                    "WHERE c.contact_id = %s", (contact_id,))
    verifier_id = scene.one("SELECT public_id::text AS id FROM app_user WHERE user_id = %s", (scene.user[verifier],))["id"]
    body = {"v": 1, "type": "paycheck.contact-verification", "supplier": scene.supplier["public_id"], "contact": row["id"],
            "contact_phone_mac": row["mac"], "label": row["label"], "proposed_source": row["source"],
            "proposed_note_sha256": None, "proposer": row["proposer"], "proposed_at": _ts(row["proposed_at"]),
            "verified_source": "PUBLIC_DIRECTORY", "verified_note_sha256": None, "verifier": verifier_id,
            "verified_at": _ts(at), "nonce": os.urandom(16).hex()}
    return canonical_json({**body, **override})


def test_contact_verification_guard(scene, owner_conn):
    pending = scene.contact(verified_at=None)
    record = ("INSERT INTO contact_verification (contact_id, verifier_id, signing_key_id, source, source_note_ct, "
              "statement, statement_sha256, signature, verified_at) VALUES (%s, %s, %s, 'PUBLIC_DIRECTORY', %s, %s, %s, "
              "%s, %s)")

    def attempt(app: Any, who: str, *, key: str | None = None, digest: bytes | None = None, **override: Any) -> None:
        statement = _statement(scene, pending, verifier=who, at=T0, **override)
        app.execute(record, (pending, scene.user[who], scene.key[key or who], os.urandom(40), statement,
                             digest or hashlib.sha256(statement).digest(), os.urandom(64), T0))

    with scene.app() as app:
        for kwargs, error, message in (
            ({"who": "verifier", "digest": bytes(32)}, psycopg.errors.CheckViolation, "statement hash mismatch"),
            ({"who": "verifier", "key": "caller2"}, psycopg.errors.CheckViolation, "does not belong to the verifier"),
            ({"who": "caller1"}, psycopg.errors.CheckViolation, "requires a FINANCE_APPROVER"),
            ({"who": "verifier", "label": "Somebody else"}, psycopg.errors.CheckViolation, "does not describe this number"),
            ({"who": "verifier", "contact_phone_mac": "00" * 32}, psycopg.errors.CheckViolation,
             "does not describe this number"),
        ):
            with pytest.raises(error, match=message):
                attempt(app, **kwargs)
        scene.su.execute("UPDATE supplier_contact SET proposed_by = %s WHERE contact_id = %s",
                         (scene.user["verifier"], pending))
        with pytest.raises(psycopg.errors.CheckViolation, match="proposed and verified by different users"):
            attempt(app, "verifier")
        scene.su.execute("UPDATE supplier_contact SET proposed_by = %s WHERE contact_id = %s",
                         (scene.user["proposer"], pending))
        attempt(app, "verifier")  # positive control: consistent, by an approver other than the proposer
        with pytest.raises(psycopg.errors.CheckViolation, match="must come from another user"):
            attempt(app, "verifier")  # the same approver cannot give the second verification
        with pytest.raises(psycopg.errors.CheckViolation, match="verified only by 2 different users"):
            app.execute("UPDATE supplier_contact SET verified_at = %s, verified_by = %s WHERE contact_id = %s",
                        (T0, scene.user["verifier"], pending))
        statement = _statement(scene, pending, verifier="verifier2", at=T0 + timedelta(minutes=5))
        app.execute(record, (pending, scene.user["verifier2"], scene.key["verifier2"], os.urandom(40), statement,
                             hashlib.sha256(statement).digest(), os.urandom(64), T0 + timedelta(minutes=5)))
        with pytest.raises(psycopg.errors.CheckViolation, match="last signed verification record"):
            app.execute("UPDATE supplier_contact SET verified_at = %s, verified_by = %s WHERE contact_id = %s",
                        (T0, scene.user["verifier"], pending))  # not with the earlier one
        app.execute("UPDATE supplier_contact SET verified_at = %s, verified_by = %s WHERE contact_id = %s",
                    (T0 + timedelta(minutes=5), scene.user["verifier2"], pending))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app.execute("UPDATE contact_verification SET signature = %s WHERE contact_id = %s", (os.urandom(64), pending))
    with pytest.raises(psycopg.errors.CheckViolation, match="verifications are immutable"):
        owner_conn.execute("UPDATE contact_verification SET verified_at = now() WHERE contact_id = %s", (pending,))


def test_a_call_back_may_only_dial_a_verified_unretired_number(scene):
    """callback_verified_number_guard - reached with a well-formed signed-looking row (it runs after 0013's guards)."""
    statement_cols = ("INSERT INTO callback_verification (public_id, invoice_id, mandate_id, contact_id, amount_pence, "
                      "currency, performed_by, performed_at, outcome, spoke_to_ct, statement, statement_sha256, signature, "
                      "signing_key_id) VALUES (%s::uuid, %s, %s, %s, %s, 'GBP', %s, %s, 'NO_ANSWER', %s, %s, %s, %s, %s)")

    def insert(app: Any, contact_id: int) -> None:
        public_id = str(uuid.uuid4())
        meta = scene.one("SELECT i.public_id::text AS inv, m.public_id::text AS man, encode(m.account_bidx, 'hex') AS mac, "
                         "c.public_id::text AS con, encode(c.phone_bidx, 'hex') AS pmac, u.public_id::text AS who "
                         "FROM invoice i JOIN bank_mandate m ON m.mandate_id = i.payee_mandate_id, supplier_contact c, "
                         "app_user u WHERE i.invoice_id = %s AND c.contact_id = %s AND u.user_id = %s",
                         (scene.invoice, contact_id, scene.user["caller1"]))
        statement = canonical_json({
            "v": 1, "type": "paycheck.callback", "callback": public_id, "invoice": meta["inv"], "outcome": "NO_ANSWER",
            "supplier": scene.supplier["public_id"], "payee_mandate": meta["man"], "payee_account_mac": meta["mac"],
            "amount_pence": AMOUNT, "currency": "GBP", "contact": meta["con"], "contact_phone_mac": meta["pmac"],
            "checks": dict.fromkeys(CHECKS, False), "spoke_to_sha256": "ab" * 32, "notes_sha256": None,
            "performer": meta["who"], "performed_at": _ts(T0), "nonce": os.urandom(16).hex()})
        app.execute(statement_cols, (public_id, scene.invoice, scene.mandate, contact_id, AMOUNT, scene.user["caller1"],
                                     T0, os.urandom(40), statement, hashlib.sha256(statement).digest(), os.urandom(64),
                                     scene.key["caller1"]))

    with scene.app() as app:
        for number in (scene.contact(verified_at=None), scene.contact(record=False),
                       scene.contact(verified_at=T0 + timedelta(hours=1))):
            with pytest.raises(psycopg.errors.CheckViolation, match="only dial an independently verified number"):
                insert(app, number)
        insert(app, scene.contact())  # positive control: the guards accept it (its signature is checked in Python)


@pytest.mark.parametrize("payment", ["historical", "batch_item", "no_denial", None])
def test_n5_an_active_mandate_is_rejected_only_never_paid_and_with_a_signed_denial(scene, payment):
    number = scene.contact()
    if payment != "no_denial":
        scene.callback("caller1", number, outcome="DENIED")
    if payment == "historical":
        scene.su.execute("INSERT INTO invoice (source, supplier_id, amount_pence, payee_mandate_id, state, submitted_at) "
                         "VALUES ('HISTORICAL_IMPORT', %s, 100, %s, 'BATCHED', %s)",
                         (scene.supplier["supplier_id"], scene.mandate, T0 - timedelta(days=40)))
    elif payment == "batch_item":
        batch = scene.one("INSERT INTO payment_batch (created_by, created_at, payment_date, item_count, total_pence, "
                          "file_sha256, manifest, signature, signing_key_id, storage_name) VALUES (%s, %s, %s, 1, 1, %s, "
                          "%s, %s, 'k1', %s) RETURNING batch_id",
                          (scene.user["caller2"], T0, T0.date(), os.urandom(32), b"{}", os.urandom(64),
                           os.urandom(32).hex()))["batch_id"]
        other = scene.one("INSERT INTO invoice (source, supplier_id, file_id, amount_pence, payee_mandate_id, state, "
                          "uploaded_by, submitted_at) VALUES ('UPLOAD', %s, %s, 1, %s, 'BATCHED', %s, %s) "
                          "RETURNING invoice_id",
                          (scene.supplier["supplier_id"], scene.file, scene.mandate, scene.user["uploader"],
                           T0))["invoice_id"]
        scene.su.execute("INSERT INTO payment_batch_item (batch_id, invoice_id, mandate_id, amount_pence) "
                         "VALUES (%s, %s, %s, 1)", (batch, other, scene.mandate))
    with scene.app() as app:
        reject = "UPDATE bank_mandate SET status = 'REJECTED' WHERE mandate_id = %s"
        if payment is None:
            app.execute(reject, (scene.mandate,))  # never paid, signed DENIED call-back: accepted
            return
        message = "only with a signed DENIED call-back" if payment == "no_denial" else "has been paid cannot be rejected"
        with pytest.raises(psycopg.errors.CheckViolation, match=message):
            app.execute(reject, (scene.mandate,))
