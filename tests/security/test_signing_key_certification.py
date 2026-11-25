"""Server-certified signing keys (security review F2) - regression tests ported from
``/tmp/review/test_planted_signing_key.py``.

The review's PoC used only the ``paycheck_app`` credentials: revoke an approver's real key, plant an own key in
their name, sign a stage-2 statement, forge the matching audit event and un-revoke the real key, after which the
forged approval verified and a mule payment was exported. Each step must now fail or be detected.
"""

from __future__ import annotations

import base64
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg import sql
from psycopg.rows import dict_row

from paycheck.audit.chain import AUDIT_CHAIN_LOCK_KEY, ChainedAuditLog, event_hash
from paycheck.audit.verify import verify_chain
from paycheck.auth.signing import (
    APPROVAL_DOMAIN,
    CERTIFICATE_DOMAIN,
    MANDATE_ACTIVATION_DOMAIN,
    ApprovalSigningService,
    certificate_message,
)
from paycheck.canonical import canonical_json
from paycheck.crypto import signing as crypto_signing
from paycheck.db.repositories import signing_keys as keys_repo
from paycheck.errors import IntegrityFailure

pytestmark = [pytest.mark.db, pytest.mark.security]

PASSWORD = "tangerine oyster violin"  # gitleaks:allow - fictional test password
OWN_PASSWORD = "Saffron-Glacier-Harp-31"  # gitleaks:allow - fictional test password
STATEMENT = canonical_json({"decision": "APPROVE", "invoice": "5f0f6a0e-0000-4000-8000-000000000001", "stage": 2})
T0 = datetime(2026, 11, 25, 9, 0, tzinfo=UTC)


@pytest.fixture
def service(settings, keyring) -> ApprovalSigningService:
    return ApprovalSigningService(keyring, settings.signing_key_kdf)


@contextmanager
def app_role(database) -> Iterator[psycopg.Connection]:
    """What the attacker holds: the application role's credentials, nothing from the key ring."""
    conn = psycopg.connect(database.app_dsn, autocommit=True, row_factory=dict_row)
    try:
        conn.execute("SET search_path = paycheck, pg_temp")
        assert conn.execute("SELECT current_user AS u").fetchone()["u"] == "paycheck_app"
        yield conn
    finally:
        conn.close()


def _user(owner_conn, name: str) -> tuple[int, str]:
    owner_conn.execute("INSERT INTO app_user (username, display_name, password_hash) VALUES (%s, 'U', '$argon2id$x')",
                       (name,))
    row = owner_conn.execute("SELECT user_id, public_id::text AS pid FROM app_user WHERE username = %s", (name,)).fetchone()
    return row["user_id"], row["pid"]


def _provision(db, service, user_id: int, public_id: str, *, now: datetime = T0) -> int:
    wrapped = service.prepare_new_key(user_public_id=public_id, password=PASSWORD)
    with db.transaction() as conn:
        key_id = service.store_new_key(conn, user_id, wrapped, now=now)
    assert key_id is not None
    return key_id


def _set(column: str) -> sql.Composed:
    return sql.SQL("UPDATE user_signing_key SET {} = %s WHERE signing_key_id = %s").format(sql.Identifier(column))


def _plant(app, user_id: int, public_key: bytes, *, certificate: bytes | None, cert_key_id: str | None) -> int:
    """Insert a key row as the attacker would - backdated to ``T0`` so only the certificate can give it away."""
    return app.execute(
        "INSERT INTO user_signing_key (user_id, public_key, wrapped_private_key, kdf_salt, kdf_params, wrap_key_id, "
        "certificate, cert_key_id, created_at) VALUES (%s, %s, %s, %s, 'argon2id$v=19$m=8,t=1,p=1', 'x', %s, %s, %s) "
        "RETURNING signing_key_id",
        (user_id, public_key, b"\0" * 60, b"\0" * 16, certificate, cert_key_id, T0),
    ).fetchone()["signing_key_id"]


def test_planted_key_signature_never_verifies_and_the_real_key_cannot_be_revived(database, db, owner_conn, service,
                                                                                   settings, keyring):
    victim, victim_pid = _user(owner_conn, "victim.approver")
    real = _provision(db, service, victim, victim_pid)
    with db.connection() as conn:
        genuine_row = keys_repo.get(conn, real)
    attacker_key = Ed25519PrivateKey.generate()
    attacker_public = crypto_signing.public_key_bytes(attacker_key)
    signed_at = T0 + timedelta(minutes=7)

    with app_role(database) as app:
        # Step 1 of the PoC (revoking the victim's key) is still possible - it is a denial of service, nothing more.
        assert app.execute("UPDATE user_signing_key SET revoked_at = %s WHERE signing_key_id = %s RETURNING 1",
                           (T0 + timedelta(minutes=5), real)).fetchone()
        # Step 2: a planted key without a certificate is refused outright ...
        with pytest.raises(psycopg.errors.CheckViolation):
            _plant(app, victim, attacker_public, certificate=None, cert_key_id=None)
        # ... and one with a made-up certificate, or the victim's real certificate copied over, is stored but useless.
        made_up = _plant(app, victim, attacker_public, certificate=bytes(64), cert_key_id=keyring.active_key_id)
        # Step 3: sign the stage-2 statement in the victim's name.
        forged = crypto_signing.sign(attacker_key, APPROVAL_DOMAIN, STATEMENT)
        # Step 5: put the real key back - revocation is final now.
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app.execute("UPDATE user_signing_key SET revoked_at = NULL WHERE signing_key_id = %s", (real,))
        app.execute("UPDATE user_signing_key SET revoked_at = %s WHERE signing_key_id = %s",
                    (signed_at + timedelta(hours=1), made_up))  # make room for the next plant (one live key per user)
        copied = _plant(app, victim, crypto_signing.public_key_bytes(Ed25519PrivateKey.generate()),
                        certificate=genuine_row.certificate, cert_key_id=genuine_row.cert_key_id)

    with db.connection() as conn:
        for planted in (made_up, copied):
            assert not service.verify_user_signature(conn, user_id=victim, signing_key_id=planted, signed_at=signed_at,
                                                     domain=APPROVAL_DOMAIN, statement=STATEMENT, signature=forged)
            assert service.public_key(conn, planted) is None  # what the export's re-verification looks up today
        assert service.public_key(conn, real) == genuine_row.public_key  # the genuine (revoked) key stays verifiable
        assert keys_repo.get(conn, real).revoked_at is not None
    # The live planted key cannot be used to sign either (its signatures could never verify).
    with db.transaction() as conn, pytest.raises(IntegrityFailure):
        service.sign_approval(conn, user_id=victim, user_public_id=victim_pid, password=PASSWORD, statement=STATEMENT)


def test_forged_approval_audit_event_is_reported(database, db, settings, keyring):
    """Step 4 of the PoC: the matching ``approval.signed`` event, inserted through the SECURITY DEFINER trigger
    with a correct seq, link and hash - but without the key ring, so without a valid MAC."""
    log = ChainedAuditLog(settings, keyring)
    with db.transaction() as conn:
        log.append(conn, action="test.event", actor_user_id=None, details={"n": 1})
    with app_role(database) as app, app.transaction():
        app.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_CHAIN_LOCK_KEY,))
        head = app.execute("SELECT last_seq, last_hash FROM audit_chain_head").fetchone()
        seq, prev = int(head["last_seq"]) + 1, bytes(head["last_hash"])
        body = {"seq": seq, "occurred_at": T0.isoformat(timespec="microseconds"), "actor_user_id": None,
                "action": "approval.signed", "object_type": "invoice", "object_id": "inv-forged",
                "details": {"stage": 2, "decision": "APPROVE"}}
        for mac in (None, "0" * 64):  # no MAC at all, then a guessed one
            payload = canonical_json(body if mac is None else {**body, "mac": mac})
            app.execute("INSERT INTO audit_event (seq, occurred_at, actor_user_id, action, object_type, object_id, "
                        "payload, prev_hash, hash) VALUES (%s, %s, NULL, 'approval.signed', 'invoice', 'inv-forged', "
                        "%s, %s, %s)", (seq, T0, payload, prev, event_hash(prev, payload)))
            seq, prev = seq + 1, event_hash(prev, payload)
            body = {**body, "seq": seq}
    with db.connection() as conn:
        report = verify_chain(conn, keyring)
    forged = [p for p in report.problems if p.kind == "mac_invalid"]
    assert not report.ok and [p.seq for p in forged] == [2, 3]
    assert {p.kind for p in report.problems} == {"mac_invalid"}  # links and hashes were consistent: only the MAC tells


def test_key_identity_is_immutable_and_keys_cannot_be_inserted_revoked(database, db, owner_conn, service):
    user, pid = _user(owner_conn, "immutable.keys")
    key_id = _provision(db, service, user, pid)
    other, _ = _user(owner_conn, "someone.else")
    fresh = crypto_signing.public_key_bytes(Ed25519PrivateKey.generate())
    with app_role(database) as app:
        for column, value in (("public_key", fresh), ("certificate", bytes(64)), ("cert_key_id", "k9"),
                              ("user_id", other), ("created_at", T0 - timedelta(days=1))):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):  # no column grant for the application role
                app.execute(_set(column), (value, key_id))
        with pytest.raises(psycopg.errors.CheckViolation):
            app.execute("INSERT INTO user_signing_key (user_id, public_key, wrapped_private_key, kdf_salt, kdf_params, "
                        "wrap_key_id, certificate, cert_key_id, revoked_at) VALUES (%s, %s, %s, %s, "
                        "'argon2id$v=19$m=8,t=1,p=1', 'x', %s, 'k1', now())", (other, fresh, b"\0" * 60, b"\0" * 16, bytes(64)))
    # The schema owner is held to the same rules by the signing_key_guard trigger.
    for column, value in (("public_key", fresh), ("certificate", bytes(64)), ("user_id", other),
                          ("created_at", T0 - timedelta(days=1))):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            owner_conn.execute(_set(column), (value, key_id))
    revoke = "UPDATE user_signing_key SET revoked_at = %s WHERE signing_key_id = %s"
    owner_conn.execute(revoke, (T0 + timedelta(hours=1), key_id))
    with pytest.raises(psycopg.errors.InsufficientPrivilege):  # revocation is final: not moved, not undone
        owner_conn.execute(revoke, (T0 + timedelta(days=9), key_id))
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        owner_conn.execute(revoke, (None, key_id))


def test_verifier_checks_owner_period_domain_and_certificate(db, owner_conn, service, keyring):
    alice, alice_pid = _user(owner_conn, "alice.signer")
    bob, _ = _user(owner_conn, "bob.signer")
    key_id = _provision(db, service, alice, alice_pid, now=T0)
    with db.transaction() as conn:
        signed = service.sign_approval(conn, user_id=alice, user_public_id=alice_pid, password=PASSWORD, statement=STATEMENT)
        activation = service.sign_statement(conn, user_id=alice, user_public_id=alice_pid, password=PASSWORD,
                                            domain=MANDATE_ACTIVATION_DOMAIN, statement=STATEMENT)
        for domain in (CERTIFICATE_DOMAIN, b"PAYCHECK-AUDIT-CHECKPOINT-V1", b"PAYCHECK-PAYMENT-BATCH-V1"):
            with pytest.raises(ValueError):
                service.sign_statement(conn, user_id=alice, user_public_id=alice_pid, password=PASSWORD, domain=domain,
                                       statement=STATEMENT)
        service.revoke(conn, alice, now=T0 + timedelta(hours=2))

    def ok(conn, *, user=alice, key=key_id, at=T0 + timedelta(hours=1), domain=APPROVAL_DOMAIN, statement=STATEMENT,
           signature=signed.signature) -> bool:
        return service.verify_user_signature(conn, user_id=user, signing_key_id=key, signed_at=at, domain=domain,
                                             statement=statement, signature=signature)

    with db.connection() as conn:
        assert ok(conn) and ok(conn, at=T0)  # created_at <= signed_at < revoked_at
        assert ok(conn, domain=MANDATE_ACTIVATION_DOMAIN, signature=activation.signature)
        assert not ok(conn, at=T0 - timedelta(microseconds=1))  # before the key existed
        assert not ok(conn, at=T0 + timedelta(hours=2))  # at / after revocation
        assert not ok(conn, user=bob)  # someone else's key
        assert not ok(conn, key=key_id + 1000)  # unknown key
        assert not ok(conn, domain=MANDATE_ACTIVATION_DOMAIN)  # the approval signature is not an activation
        assert not ok(conn, signature=activation.signature)  # nor the other way round
        assert not ok(conn, domain=CERTIFICATE_DOMAIN)  # never a user-signature domain
        assert not ok(conn, statement=STATEMENT + b" ")
        assert not ok(conn, at=datetime(2026, 11, 25, 10, 0))  # naive timestamps are refused, not guessed
        row = keys_repo.get(conn, key_id)
    # The certificate is the server's signature over owner, public key and creation time - change any and it fails.
    authority = crypto_signing.public_key_bytes(keyring.signing_key("signing-key-certification", row.cert_key_id))
    message = certificate_message(user_public_id=alice_pid, public_key=row.public_key, created_at=T0)
    assert message == canonical_json({"v": 1, "user": alice_pid, "public_key": base64.b64encode(row.public_key).decode(),
                                      "created_at": "2026-11-25T09:00:00.000000+00:00"})
    assert crypto_signing.verify(authority, CERTIFICATE_DOMAIN, message, row.certificate)
    assert service.certificate_valid(row)
    for changed in ({"owner_public_id": "00000000-0000-4000-8000-000000000000"}, {"created_at": T0 - timedelta(days=1)},
                    {"public_key": bytes(32)}, {"cert_key_id": "unknown"}):
        assert not service.certificate_valid(replace(row, **changed))


def test_next_login_replaces_an_uncertified_live_key(database, db, settings, keyring):
    """A planted live key (or one from before migration 0011) is revoked and replaced at the owner's next login,
    so the owner can sign again and the audit trail shows why."""
    from paycheck.auth.core import SecurityCore
    from paycheck.contracts import Role

    core = SecurityCore.build(settings, db)
    with db.transaction() as conn:
        user = core.users.create_user(conn, actor_user_id=None, username="replaced.key", display_name="Replaced Key",
                                      password=OWN_PASSWORD, roles=[Role.FINANCE_APPROVER], via="test",
                                      must_change_password=False)
    with app_role(database) as app:
        planted = _plant(app, user.user_id, crypto_signing.public_key_bytes(Ed25519PrivateKey.generate()),
                         certificate=bytes(64), cert_key_id=keyring.active_key_id)
    core.authenticator.login(username="replaced.key", password=OWN_PASSWORD, user_agent="pytest", presented_token=None)
    with db.connection() as conn:
        live = core.signing.active_key(conn, user.user_id)
        reasons = [r["reason"] for r in conn.execute(
            "SELECT convert_from(payload, 'UTF8')::jsonb #>> '{details,reason}' AS reason FROM audit_event "
            "WHERE action = 'auth.signing_key.revoked' ORDER BY seq")]
        assert keys_repo.get(conn, planted).revoked_at is not None
    assert live is not None and live.signing_key_id != planted and core.signing.certificate_valid(live)
    assert reasons == ["certificate_invalid"]
    with db.transaction() as conn:
        signed = core.signing.sign_approval(conn, user_id=user.user_id, user_public_id=user.public_id,
                                            password=OWN_PASSWORD, statement=STATEMENT)
        assert core.signing.verify_user_signature(conn, user_id=user.user_id, signing_key_id=signed.signing_key_id,
                                                  signed_at=core.clock.now(), domain=APPROVAL_DOMAIN,
                                                  statement=STATEMENT, signature=signed.signature)
