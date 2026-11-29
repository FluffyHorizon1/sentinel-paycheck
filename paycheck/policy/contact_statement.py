"""Independently verified call-back numbers: the contact-verification statement and its re-verification (security
review round 2, N3 "ghost supplier", and round 3, R3-1 "lone verifier"; threats T45 and T58, with T03, T07, T41;
migrations 0014 and 0016).

A call-back is only as independent as the number it dials. A number typed in by one person - the clerk who onboards
a supplier, or adds a "new accounts line" - may ring a phone that person controls, and every honest colleague who
then makes the call-back reaches the fraudster. So a number is **proposed** (``PENDING_VERIFICATION``, with its
proposer, time, stated :data:`~paycheck.api.schemas.ContactSource` and an encrypted note of where it was found) and
can be dialled only once it is **verified** - since round 3 (R3-1) by **two** people: ``verifications_required``
(``Settings.callback_number_verifiers_required``, default 2, production >= 2) distinct FINANCE_APPROVERs other than
the proposer each look it up in an independent source of their own and, after step-up, each sign this statement with
their own certified key under the domain ``b"PAYCHECK-CONTACT-VERIFICATION-V1"``; the number becomes VERIFIED with the
last of them (one approver alone - who could also retire the genuine number - was enough for a mule payment).
Numbers of the owner-run ledger import are attested with the key ring's ``ledger-import-signing`` key instead
(:func:`import_contact`, owner role only, as for imported mandates).

The statement is canonical JSON (:func:`paycheck.canonical.canonical_json`):

=========================  ===========================================================================================
``v`` / ``type``           ``1`` / ``"paycheck.contact-verification"``
``supplier``               supplier public id
``contact``                public id of the number (``supplier_contact.public_id``)
``contact_phone_mac``      hex HMAC blind index of the number (``supplier_contact.phone_bidx``)
``label``                  the number's label
``proposed_source``        the proposer's stated source (``HISTORICAL_IMPORT`` for the ledger import)
``proposed_note_sha256``   hex SHA-256 of the proposer's encrypted note (``source_note_ct``), ``null`` without one
``proposer``               proposer public id; ``null`` for the import (and numbers from before migration 0014)
``proposed_at``            ISO-8601 UTC with microseconds
``verified_source``        the verifier's own source (``HISTORICAL_IMPORT`` for the import)
``verified_note_sha256``   hex SHA-256 of the verifier's encrypted note; ``null`` for the import
``verifier``               verifier public id, or ``"ledger-import"``
``verified_at``            ISO-8601 UTC with microseconds: when this verification was signed (the last one's
                           equals ``supplier_contact.verified_at``)
``nonce``                  128 random bits
=========================  ===========================================================================================

:func:`contact_problems` re-verifies a number the way :mod:`paycheck.policy.activation` re-verifies a mandate, for
**every** verification record: the stored hash, the statement **rebuilt from the current rows** (only the nonce is
taken from the stored bytes) and byte-compared in constant time, the signature (the verifier's certified key, valid
at that verification's ``verified_at``; or the import key) and the rules (verifier is not the proposer; an import
attests only an imported number); then that there are enough distinct verifiers, that the number's
``verified_at``/``verified_by`` are its last verification's, and that the stored ciphertext still decrypts to the
number its blind index names. A row planted with the application's database credentials - a contact, its verification record
and ``verified_at`` - therefore never verifies: the database cannot check an Ed25519 signature, the workflow does, on
every call-back, every view and every reveal.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Final

import psycopg

from paycheck.auth.signing import CONTACT_VERIFICATION_DOMAIN as _CONTACT_VERIFICATION_DOMAIN
from paycheck.canonical import canonical_json
from paycheck.crypto import signing as crypto_signing
from paycheck.crypto.blind_index import phone_index
from paycheck.crypto.keys import Keyring
from paycheck.db.repositories import execute, fetch_all, fetch_one
from paycheck.errors import ConfigurationError, IntegrityFailure
from paycheck.ledger import repository as repo
from paycheck.policy.signatures import user_signature_valid
from paycheck.policy.statement import DIGEST_RE, NONCE_RE, format_timestamp, new_nonce

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.policy.context import WorkflowContext

CONTACT_VERIFICATION_DOMAIN: Final = _CONTACT_VERIFICATION_DOMAIN  # b"PAYCHECK-CONTACT-VERIFICATION-V1" (security core)
CONTACT_STATEMENT_VERSION: Final = 1
CONTACT_STATEMENT_TYPE: Final = "paycheck.contact-verification"
IMPORT_VERIFIER: Final = "ledger-import"
IMPORT_SIGNING_PURPOSE: Final = "ledger-import-signing"  # the key ring key that also signs imported activations
_SOURCES: Final = repo.CONTACT_SOURCES | {repo.IMPORT_SOURCE}


@dataclass(frozen=True)
class ContactTerms:
    supplier_public_id: str
    contact_public_id: str
    contact_phone_mac: str
    label: str
    proposed_source: str
    proposed_note_sha256: str | None
    proposer_public_id: str | None
    proposed_at: datetime
    verified_source: str
    verified_note_sha256: str | None
    verifier: str  # verifier public id or IMPORT_VERIFIER
    verified_at: datetime
    nonce: str


@dataclass(frozen=True)
class ContactVerificationRow:
    verification_id: int
    contact_id: int
    verifier_id: int | None
    signing_key_id: int | None
    import_key_id: str | None
    source: str
    source_note_ct: bytes | None
    statement: bytes
    statement_sha256: bytes
    signature: bytes
    verified_at: datetime


def note_digest(blob: bytes | None) -> str | None:
    """Hex SHA-256 of an encrypted note (``None`` without one) - the statement binds the ciphertext, never the text."""
    return hashlib.sha256(bytes(blob)).hexdigest() if blob is not None else None


def build_contact_statement(terms: ContactTerms) -> bytes:
    if not NONCE_RE.fullmatch(terms.nonce):
        raise ValueError("contact statement nonce must be 32 lower-case hex characters")
    if terms.proposed_source not in _SOURCES or terms.verified_source not in _SOURCES:
        raise ValueError("unknown contact source")
    for digest in (terms.proposed_note_sha256, terms.verified_note_sha256):
        if digest is not None and not DIGEST_RE.fullmatch(digest):
            raise ValueError("note digests must be lower-case hex SHA-256")
    if not DIGEST_RE.fullmatch(terms.contact_phone_mac):
        raise ValueError("the phone MAC must be lower-case hex")
    return canonical_json({
        "v": CONTACT_STATEMENT_VERSION,
        "type": CONTACT_STATEMENT_TYPE,
        "supplier": terms.supplier_public_id,
        "contact": terms.contact_public_id,
        "contact_phone_mac": terms.contact_phone_mac,
        "label": terms.label,
        "proposed_source": terms.proposed_source,
        "proposed_note_sha256": terms.proposed_note_sha256,
        "proposer": terms.proposer_public_id,
        "proposed_at": format_timestamp(terms.proposed_at),
        "verified_source": terms.verified_source,
        "verified_note_sha256": terms.verified_note_sha256,
        "verifier": terms.verifier,
        "verified_at": format_timestamp(terms.verified_at),
        "nonce": terms.nonce,
    })


def parse_contact_statement(statement: bytes) -> dict[str, Any] | None:
    """The statement's body if it is a well-formed version-1 contact-verification statement, else ``None``."""
    try:
        body = json.loads(bytes(statement).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if (not isinstance(body, dict) or body.get("v") != CONTACT_STATEMENT_VERSION
            or body.get("type") != CONTACT_STATEMENT_TYPE or not isinstance(body.get("nonce"), str)
            or not NONCE_RE.fullmatch(body["nonce"])):
        return None
    return body


def get_contact_verifications(conn: psycopg.Connection[Any], contact_id: int) -> list[ContactVerificationRow]:
    """Every verification record of the number, oldest first."""
    rows = fetch_all(conn, "SELECT verification_id, contact_id, verifier_id, signing_key_id, import_key_id, source, "
                           "source_note_ct, statement, statement_sha256, signature, verified_at FROM contact_verification "
                           "WHERE contact_id = %s ORDER BY verified_at, verification_id", (contact_id,))
    return [ContactVerificationRow(
        verification_id=int(row["verification_id"]), contact_id=int(row["contact_id"]), verifier_id=row["verifier_id"],
        signing_key_id=row["signing_key_id"], import_key_id=row["import_key_id"], source=str(row["source"]),
        source_note_ct=bytes(row["source_note_ct"]) if row["source_note_ct"] is not None else None,
        statement=bytes(row["statement"]), statement_sha256=bytes(row["statement_sha256"]),
        signature=bytes(row["signature"]), verified_at=row["verified_at"]) for row in rows]


def record_contact_verification(conn: psycopg.Connection[Any], *, contact: repo.ContactRow, verifier_id: int | None,
                                signing_key_id: int | None, import_key_id: str | None, source: str,
                                source_note_ct: bytes | None, statement: bytes, signature: bytes,
                                verified_at: datetime) -> None:
    """Store one verification (migration 0016 checks it against the number and the other verifications)."""
    execute(conn, "INSERT INTO contact_verification (contact_id, verifier_id, signing_key_id, import_key_id, source, "
                  "source_note_ct, statement, statement_sha256, signature, verified_at) "
                  "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (contact.contact_id, verifier_id, signing_key_id, import_key_id, source, source_note_ct, statement,
             hashlib.sha256(statement).digest(), signature, verified_at))


def complete_contact_verification(conn: psycopg.Connection[Any], contact: repo.ContactRow, *, verified_by: int | None,
                                  verified_at: datetime) -> None:
    """Mark the number VERIFIED with its last required verification (``supplier_contact_guard`` re-checks)."""
    if not repo.mark_contact_verified(conn, contact.contact_id, verified_by=verified_by, verified_at=verified_at):
        raise IntegrityFailure(detail="contact changed concurrently while being verified")


def required_verifiers(context: WorkflowContext, contact: repo.ContactRow) -> int:
    """Distinct approver verifications the number needs (0 for a ledger import): the configured minimum, or more if
    its proposal said so."""
    if contact.source == repo.IMPORT_SOURCE:
        return 0
    return max(context.settings.callback_number_verifiers_required, contact.verifications_required)


def _public_id(conn: psycopg.Connection[Any], user_id: int | None) -> str | None:
    if user_id is None:
        return None
    row = fetch_one(conn, "SELECT public_id::text AS id FROM app_user WHERE user_id = %s", (user_id,))
    return str(row["id"]) if row else None


def _supplier_public_id(conn: psycopg.Connection[Any], supplier_id: int) -> str:
    supplier = repo.get_supplier(conn, supplier_id)
    if supplier is None:  # pragma: no cover - FK
        raise IntegrityFailure(detail="contact without supplier")
    return supplier.public_id


def contact_terms(conn: psycopg.Connection[Any], contact: repo.ContactRow, *, verified_source: str,
                  verified_note_ct: bytes | None, verifier: str, verified_at: datetime, nonce: str) -> ContactTerms:
    """The statement terms from the current rows (signing and re-verification use the same function)."""
    if contact.proposed_at is None:  # pragma: no cover - NOT NULL since migration 0014
        raise ValueError("a call-back number without proposal time")
    return ContactTerms(
        supplier_public_id=_supplier_public_id(conn, contact.supplier_id), contact_public_id=contact.public_id,
        contact_phone_mac=contact.phone_bidx.hex(), label=contact.label, proposed_source=contact.source,
        proposed_note_sha256=note_digest(contact.source_note_ct),
        proposer_public_id=_public_id(conn, contact.proposed_by), proposed_at=contact.proposed_at,
        verified_source=verified_source, verified_note_sha256=note_digest(verified_note_ct), verifier=verifier,
        verified_at=verified_at, nonce=nonce)


# ------------------------------------------------------------------------------------------------------ signing
def import_contact(owner_conn: psycopg.Connection[Any], keyring: Keyring, *, supplier_id: int, label: str, phone: str,
                   contact_name: str | None, imported_at: datetime) -> repo.ContactRow:
    """Owner-run ledger import of a call-back number: inserted with source ``HISTORICAL_IMPORT`` and attested with
    the key ring's import key (migration 0014 accepts both only from the owner role)."""
    contact = repo.insert_contact(owner_conn, keyring, supplier_id=supplier_id, label=label, phone=phone,
                                  contact_name=contact_name, source=repo.IMPORT_SOURCE, source_note=None,
                                  proposed_by=None, proposed_at=imported_at)
    statement = build_contact_statement(contact_terms(
        owner_conn, contact, verified_source=repo.IMPORT_SOURCE, verified_note_ct=None, verifier=IMPORT_VERIFIER,
        verified_at=imported_at, nonce=new_nonce()))
    key = keyring.signing_key(IMPORT_SIGNING_PURPOSE)
    signature = crypto_signing.sign(key, CONTACT_VERIFICATION_DOMAIN, statement)
    if not crypto_signing.verify(crypto_signing.public_key_bytes(key), CONTACT_VERIFICATION_DOMAIN, statement,
                                 signature):  # pragma: no cover
        raise IntegrityFailure(detail="import contact attestation failed self-verification")
    record_contact_verification(owner_conn, contact=contact, verifier_id=None, signing_key_id=None,
                                import_key_id=keyring.active_key_id, source=repo.IMPORT_SOURCE, source_note_ct=None,
                                statement=statement, signature=signature, verified_at=imported_at)
    complete_contact_verification(owner_conn, contact, verified_by=None, verified_at=imported_at)
    verified = repo.contact_by_id(owner_conn, contact.contact_id)
    if verified is None:  # pragma: no cover
        raise IntegrityFailure(detail="imported contact vanished")
    return verified


# ------------------------------------------------------------------------------------------------- verification
def _import_signature_valid(keyring: Keyring, key_id: str, statement: bytes, signature: bytes) -> bool:
    try:
        public_key = crypto_signing.public_key_bytes(keyring.signing_key(IMPORT_SIGNING_PURPOSE, key_id))
    except ConfigurationError:  # key id no longer in the key ring
        return False
    return crypto_signing.verify(public_key, CONTACT_VERIFICATION_DOMAIN, statement, signature)


def _phone_consistent(keyring: Keyring, contact: repo.ContactRow) -> bool:
    try:
        bidx = phone_index(keyring, repo.decrypt_phone(keyring, contact))
    except (IntegrityFailure, ConfigurationError, ValueError):  # UnicodeDecodeError is a ValueError
        return False
    return bidx is not None and hmac.compare_digest(bidx, contact.phone_bidx)


def verification_problems(conn: psycopg.Connection[Any], context: WorkflowContext, contact: repo.ContactRow,
                          record: ContactVerificationRow) -> list[str]:
    """Why one verification record does not verify (hash, form, signature, rebuilt statement, rules); empty = it does."""
    if not hmac.compare_digest(hashlib.sha256(record.statement).digest(), record.statement_sha256):
        return ["contact_hash"]
    body = parse_contact_statement(record.statement)
    if body is None:
        return ["contact_malformed"]
    problems: list[str] = []
    if record.import_key_id is not None:
        verifier = IMPORT_VERIFIER
        signed = _import_signature_valid(context.keyring, record.import_key_id, record.statement, record.signature)
        if (contact.source != repo.IMPORT_SOURCE or record.source != repo.IMPORT_SOURCE
                or record.verifier_id is not None or contact.verified_by is not None or contact.proposed_by is not None):
            problems.append("contact_rules")
    else:
        verifier = _public_id(conn, record.verifier_id) or ""
        signed = (record.verifier_id is not None and record.signing_key_id is not None
                  and user_signature_valid(conn, context, user_id=record.verifier_id,
                                           signing_key_id=record.signing_key_id, statement=record.statement,
                                           signature=record.signature, signed_at=record.verified_at,
                                           domain=CONTACT_VERIFICATION_DOMAIN))
        if (contact.source == repo.IMPORT_SOURCE or record.source == repo.IMPORT_SOURCE
                or record.verifier_id is None or record.verifier_id == contact.proposed_by):
            problems.append("contact_rules")
    if not signed:
        problems.append("contact_signature")
    try:
        expected = build_contact_statement(contact_terms(
            conn, contact, verified_source=record.source, verified_note_ct=record.source_note_ct, verifier=verifier,
            verified_at=record.verified_at, nonce=str(body["nonce"])))
    except (ValueError, TypeError):  # CanonicalEncodingError is a TypeError
        expected = b""
    if not hmac.compare_digest(expected, record.statement):
        problems.append("contact_mismatch")
    return problems


def contact_problems(conn: psycopg.Connection[Any], context: WorkflowContext, contact: repo.ContactRow) -> list[str]:
    """Why ``contact``'s verification does not verify; empty list = an authentic, completely and independently verified
    number (retirement is a separate question: see :attr:`paycheck.ledger.repository.ContactRow.status`).

    Problem codes (PII-free): ``contact_unverified`` (pending - possibly with some verifications - or no record),
    ``contact_verifications_missing`` (fewer distinct verifiers than required), ``contact_hash``, ``contact_malformed``,
    ``contact_signature``, ``contact_mismatch``, ``contact_rules``, ``contact_phone``."""
    records = get_contact_verifications(conn, contact.contact_id)
    if not records or contact.verified_at is None:
        return ["contact_unverified"]
    problems: list[str] = []
    for record in records:
        problems += verification_problems(conn, context, contact, record)
    imports = [r for r in records if r.import_key_id is not None]
    users = [r for r in records if r.import_key_id is None]
    if contact.source == repo.IMPORT_SOURCE:
        if len(imports) != 1 or users:
            problems.append("contact_rules")
    else:
        distinct = {r.verifier_id for r in users if r.verifier_id is not None and r.verifier_id != contact.proposed_by}
        if imports or len(distinct) != len(users):
            problems.append("contact_rules")
        if len(distinct) < required_verifiers(context, contact):
            problems.append("contact_verifications_missing")
    last = max(records, key=lambda r: (r.verified_at, r.verification_id))
    if contact.verified_at != last.verified_at or contact.verified_by != last.verifier_id:
        problems.append("contact_mismatch")  # VERIFIED with its last verification, by its signer
    if not _phone_consistent(context.keyring, contact):
        problems.append("contact_phone")
    return sorted(set(problems))


def contact_attested(conn: psycopg.Connection[Any], context: WorkflowContext, contact: repo.ContactRow) -> bool:
    """The number's verification attestation verifies (``CallbackContactView.signature_valid``)."""
    return not contact_problems(conn, context, contact)


def contact_dialable(conn: psycopg.Connection[Any], context: WorkflowContext, contact: repo.ContactRow | None,
                     supplier_id: int | None) -> bool:
    """A call-back may dial ``contact`` now: a call-back number of ``supplier_id`` on file, VERIFIED (not retired) and
    its attestation verifies."""
    return (contact is not None and supplier_id is not None and contact.supplier_id == supplier_id
            and contact.is_callback_number and contact.status == "VERIFIED" and contact_attested(conn, context, contact))
