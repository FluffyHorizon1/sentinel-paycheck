"""Per-user approval signing keys."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from paycheck.auth.signing import APPROVAL_DOMAIN, ApprovalSigningService, kdf_params_text
from paycheck.config import Argon2Params
from paycheck.crypto import signing as crypto_signing
from paycheck.crypto.keys import Keyring
from paycheck.errors import IntegrityFailure, InvalidCredentials

pytestmark = pytest.mark.db

PASSWORD = "tangerine oyster violin"
STATEMENT = b'{"decision":"APPROVE","invoice":"5f0f6a0e","stage":2}'


@pytest.fixture
def service(settings, keyring) -> ApprovalSigningService:
    return ApprovalSigningService(keyring, settings.signing_key_kdf)


def _user(owner_conn, name: str) -> tuple[int, str]:
    owner_conn.execute("INSERT INTO app_user (username, display_name, password_hash) VALUES (%s, 'U', '$argon2id$x')", (name,))
    row = owner_conn.execute("SELECT user_id, public_id::text AS pid FROM app_user WHERE username = %s", (name,)).fetchone()
    return row["user_id"], row["pid"]


def _provision(db, service, user_id: int, public_id: str, password: str = PASSWORD) -> int:
    wrapped = service.prepare_new_key(user_public_id=public_id, password=password)
    with db.transaction() as conn:
        key_id = service.store_new_key(conn, user_id, wrapped)
    assert key_id is not None
    return key_id


def test_signature_verifies_and_is_domain_separated(db, owner_conn, service):
    user_id, public_id = _user(owner_conn, "signer.one")
    key_id = _provision(db, service, user_id, public_id)
    with db.transaction() as conn:
        signed = service.sign_approval(conn, user_id=user_id, user_public_id=public_id, password=PASSWORD,
                                       statement=STATEMENT)
    assert signed.signing_key_id == key_id and len(signed.signature) == 64
    assert service.verify_approval(public_key=signed.public_key, statement=STATEMENT, signature=signed.signature)
    assert not service.verify_approval(public_key=signed.public_key, statement=STATEMENT + b" ", signature=signed.signature)
    assert crypto_signing.verify(signed.public_key, APPROVAL_DOMAIN, STATEMENT, signed.signature)
    assert not crypto_signing.verify(signed.public_key, b"PAYCHECK-PAYMENT-BATCH-V1", STATEMENT, signed.signature)


def test_wrong_password_is_invalid_credentials(db, owner_conn, service):
    user_id, public_id = _user(owner_conn, "signer.two")
    _provision(db, service, user_id, public_id)
    with db.transaction() as conn, pytest.raises(InvalidCredentials):
        service.sign_approval(conn, user_id=user_id, user_public_id=public_id, password="not the password",
                              statement=STATEMENT)


def test_envelope_copied_to_another_user_fails(db, owner_conn, service):
    alice, alice_pid = _user(owner_conn, "signer.alice")
    mallory, mallory_pid = _user(owner_conn, "signer.mallory")
    _provision(db, service, alice, alice_pid)
    _provision(db, service, mallory, mallory_pid, password="mallory's own password")
    owner_conn.execute(
        """UPDATE user_signing_key m SET wrapped_private_key = a.wrapped_private_key, kdf_salt = a.kdf_salt,
                  kdf_params = a.kdf_params, wrap_key_id = a.wrap_key_id
             FROM user_signing_key a WHERE a.user_id = %s AND m.user_id = %s""",
        (alice, mallory),
    )
    with db.transaction() as conn, pytest.raises(IntegrityFailure):
        # Mallory knows Alice's password and now holds Alice's envelope - the AEAD binding still refuses it.
        service.sign_approval(conn, user_id=mallory, user_public_id=mallory_pid, password=PASSWORD, statement=STATEMENT)
    with db.transaction() as conn, pytest.raises(IntegrityFailure):
        service.sign_approval(conn, user_id=mallory, user_public_id=alice_pid, password=PASSWORD, statement=STATEMENT)


def test_rewrap_keeps_the_key_pair_and_revocation_keeps_verifiability(db, owner_conn, service):
    user_id, public_id = _user(owner_conn, "signer.three")
    _provision(db, service, user_id, public_id)
    with db.transaction() as conn:
        before = service.sign_approval(conn, user_id=user_id, user_public_id=public_id, password=PASSWORD, statement=STATEMENT)
        row = service.active_key(conn, user_id)
    rewrapped = service.rewrap(row, user_public_id=public_id, old_password=PASSWORD, new_password="a brand new passphrase")
    with db.transaction() as conn:
        assert service.store_rewrap(conn, row, rewrapped)
        after = service.sign_approval(conn, user_id=user_id, user_public_id=public_id,
                                      password="a brand new passphrase", statement=STATEMENT)
        with pytest.raises(InvalidCredentials):
            service.sign_approval(conn, user_id=user_id, user_public_id=public_id, password=PASSWORD, statement=STATEMENT)
    assert after.public_key == before.public_key
    with db.transaction() as conn:
        revoked = service.revoke(conn, user_id, now=datetime.now(UTC))
        assert revoked == before.signing_key_id
        assert service.public_key(conn, revoked) == before.public_key  # still available for verification
        with pytest.raises(InvalidCredentials):
            service.sign_approval(conn, user_id=user_id, user_public_id=public_id, password="a brand new passphrase",
                                  statement=STATEMENT)
    assert service.verify_approval(public_key=before.public_key, statement=STATEMENT, signature=before.signature)


def test_only_one_live_key_and_rewrap_detection(db, owner_conn, service, settings):
    user_id, public_id = _user(owner_conn, "signer.four")
    _provision(db, service, user_id, public_id)
    second = service.prepare_new_key(user_public_id=public_id, password=PASSWORD)
    with db.transaction() as conn:
        assert service.store_new_key(conn, user_id, second) is None  # unique partial index, savepoint-safe
        row = service.active_key(conn, user_id)
    assert row.kdf_params == kdf_params_text(settings.signing_key_kdf) and not service.needs_rewrap(row)
    stronger_params = Argon2Params(time_cost=2, memory_cost_kib=8, parallelism=1)
    stronger = ApprovalSigningService(Keyring.from_settings(settings), stronger_params)
    assert stronger.needs_rewrap(row)


def test_statement_size_is_bounded(db, owner_conn, service):
    user_id, public_id = _user(owner_conn, "signer.five")
    with db.transaction() as conn:
        for statement in (b"short", b"x" * 8193):
            with pytest.raises(ValueError):
                service.sign_approval(conn, user_id=user_id, user_public_id=public_id, password=PASSWORD,
                                      statement=statement)
        with pytest.raises(InvalidCredentials):  # no live key at all
            service.sign_approval(conn, user_id=user_id, user_public_id=public_id, password=PASSWORD, statement=STATEMENT)
