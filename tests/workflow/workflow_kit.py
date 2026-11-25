"""Shared helpers for the workflow, API and end-to-end tests (import as ``tests.workflow.workflow_kit``).

Everything is synthetic and fictional: organisations are invented, phone numbers come from Ofcom's drama ranges,
sort codes/accounts are arbitrary digits with correctly computed IBAN check digits, VAT numbers carry valid HMRC
check digits. Invoices are rendered in memory with reportlab; nothing binary is committed.

* :func:`invoice_pdf` - a clean text-layer invoice whose fields the sandboxed parser extracts reliably;
* :class:`CachedAnalyser` - wraps the real ``analyse_document`` and memoises by content hash, so a test suite that
  uploads the same synthetic PDF many times pays for the sandbox once (results are deterministic per bytes);
* :func:`seed_supplier` - a ledger supplier with a verified domain, a callback number and an ACTIVE mandate
  (owner-role historical import with signed attestations, exactly as ``paycheck seed`` does);
* :class:`StubModel` - a ``LoadedModel`` with a fixed probability (exercises the ML hold/acknowledgement paths
  without training a model).
"""

from __future__ import annotations

import hashlib
import io
import threading
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from types import MappingProxyType
from typing import Any

from paycheck.banking import BankDetails, build_gb_iban
from paycheck.contracts import FEATURE_NAMES
from paycheck.crypto.keys import Keyring
from paycheck.interfaces import ModelOutput

ACME = {
    "legal_name": "Ashcombe Office Supplies Ltd",
    "trading_name": "Ashcombe Office",
    "vat_number": "GB980780684",
    "company_number": "08123456",
    "domain": "ashcombe-office.co.uk",
    "phone": "+441632960101",
    "sort_code": "601613",
    "account_number": "31926819",
    "account_name": "ASHCOMBE OFFICE SUPPLIES LTD",
}
NEW_BANK = {"sort_code": "209876", "account_number": "55667788", "account_name": "ASHCOMBE OFFICE SUPPLIES LTD"}
FRAUD_BANK = {"sort_code": "404455", "account_number": "11223344", "account_name": "ASHCOMBE SUPPLIES ACCOUNTS"}


def gbp(pence: int) -> str:
    pounds, rem = divmod(pence, 100)
    return f"£{pounds:,}.{rem:02d}"


def invoice_pdf(
    *,
    supplier_name: str = ACME["legal_name"],
    invoice_number: str = "ASH-1043",
    invoice_date: date | None = None,
    total_pence: int = 131_250,
    vat_number: str | None = ACME["vat_number"],
    company_number: str | None = ACME["company_number"],
    phone: str | None = "01632 960101",
    sort_code: str | None = ACME["sort_code"],
    account_number: str | None = ACME["account_number"],
    account_name: str | None = ACME["account_name"],
    iban: str | None = None,
    producer: str = "Ashcombe Billing 4.2",
    seed: int = 0,
) -> bytes:
    """A one-page A4 text-layer invoice ("Label: value" lines; FIXTURES.md label vocabulary)."""
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    issued = invoice_date or date(2026, 11, 2)
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4, invariant=1)
    pdf.setProducer(producer)
    pdf.setCreator(producer)
    pdf.setTitle(f"Invoice {invoice_number}")
    _, height = A4
    pdf.setFont("Helvetica-Bold", 20)
    pdf.drawString(50, height - 70, supplier_name)
    pdf.setFont("Helvetica", 11)
    y = height - 120
    lines: list[tuple[str, str]] = [("Invoice No:", invoice_number), ("Invoice Date:", issued.strftime("%d/%m/%Y")),
                                    ("Due Date:", (issued + timedelta(days=30)).strftime("%d/%m/%Y"))]
    if vat_number:
        lines.append(("VAT Reg No:", vat_number))
    if company_number:
        lines.append(("Company No:", company_number))
    if phone:
        lines.append(("Tel:", phone))
    for label, value in lines:
        pdf.drawString(50, y, label)
        pdf.drawString(190, y, value)
        y -= 18
    y -= 20
    pdf.setFont("Helvetica-Bold", 11)
    pdf.drawString(50, y, "Description")
    pdf.drawString(430, y, "Amount")
    pdf.setFont("Helvetica", 11)
    y -= 18
    pdf.drawString(50, y, f"Office supplies and services, order {1000 + seed}")
    pdf.drawString(430, y, gbp(total_pence))
    y -= 36
    pdf.setFont("Helvetica-Bold", 12)
    pdf.drawString(300, y, "Total Due:")
    pdf.drawString(430, y, gbp(total_pence))
    pdf.setFont("Helvetica", 11)
    y -= 50
    pdf.drawString(50, y, "Payment details")
    y -= 20
    bank: list[tuple[str, str]] = []
    if sort_code:
        bank.append(("Sort Code:", f"{sort_code[:2]}-{sort_code[2:4]}-{sort_code[4:]}"))
    if account_number:
        bank.append(("Account Number:", account_number))
    if account_name:
        bank.append(("Account Name:", account_name))
    if iban:
        bank.append(("IBAN:", " ".join(iban[i:i + 4] for i in range(0, len(iban), 4))))
    for label, value in bank:
        pdf.drawString(50, y, label)
        pdf.drawString(190, y, value)
        y -= 18
    pdf.showPage()
    pdf.save()
    return buffer.getvalue()


def plain_email(*, from_address: str, subject: str = "Invoice", body: str = "Please find our invoice attached.",
                sent: datetime | None = None, boundary_ip: str = "192.0.2.77") -> bytes:
    """An unsigned RFC 5322 message with a boundary ``Received`` header (SPF evaluates against fixture DNS)."""
    moment = (sent or datetime(2026, 11, 2, 10, 0, tzinfo=UTC)).strftime("%a, %d %b %Y %H:%M:%S +0000")
    domain = from_address.rpartition("@")[2]
    return (
        f"Return-Path: <{from_address}>\r\n"
        f"Received: from mail.{domain} (mail.{domain} [{boundary_ip}])\r\n"
        "\tby mx.harbourside-accounts.example (Postfix) with ESMTPS id 4XyZ1\r\n"
        f"\tfor <accounts.payable@harbourside-accounts.example>; {moment}\r\n"
        f"From: Accounts <{from_address}>\r\n"
        "To: accounts.payable@harbourside-accounts.example\r\n"
        f"Subject: {subject}\r\n"
        f"Date: {moment}\r\n"
        f"Message-ID: <inv-{hashlib.sha256(body.encode()).hexdigest()[:12]}@{domain}>\r\n"
        "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
        f"{body}\r\n"
    ).encode()


class CachedAnalyser:
    """Memoising wrapper around the real sandboxed ``analyse_document`` (thread-safe; counts real runs)."""

    def __init__(self) -> None:
        from paycheck.document import analyse_document

        self._analyse = analyse_document
        self._cache: dict[str, Any] = {}
        self._lock = threading.Lock()
        self.runs = 0

    def __call__(self, data: bytes, *, settings: Any) -> Any:
        key = hashlib.sha256(data).hexdigest()
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        result = self._analyse(data, settings=settings)
        with self._lock:
            self.runs += 1
            self._cache[key] = result
        return result


SHARED_ANALYSER = CachedAnalyser()


@dataclass
class StubModel:
    """A ``LoadedModel`` returning a fixed calibrated probability (no anomaly model)."""

    probability: float
    model_id: str = "stub-model-1"
    sha256: str = "0" * 64
    hold_threshold: int = 60
    anomaly_threshold: float | None = None
    scorer_kind: str = "python"
    manifest: Any = None
    calls: list[int] = field(default_factory=list)

    def predict(self, features: Any) -> ModelOutput:
        self.calls.append(1)
        contributions = dict.fromkeys(FEATURE_NAMES, 0.0)
        contributions["bank_details_changed"] = 0.25
        return ModelOutput(probability=self.probability, anomaly_score=None, contributions=MappingProxyType(contributions))


@dataclass(frozen=True)
class SeededSupplier:
    supplier_id: int
    public_id: str
    mandate_id: int
    mandate_public_id: str
    contact_public_id: str


def seed_supplier(
    db: Any,
    owner_conn: Any,
    keyring: Keyring,
    *,
    legal_name: str = ACME["legal_name"],
    trading_name: str | None = ACME["trading_name"],
    vat_number: str | None = ACME["vat_number"],
    company_number: str | None = ACME["company_number"],
    domain: str | None = ACME["domain"],
    phone: str = ACME["phone"],
    sort_code: str = ACME["sort_code"],
    account_number: str = ACME["account_number"],
    account_name: str = ACME["account_name"],
    activated_at: datetime | None = None,
    history: list[tuple[str, int, datetime]] | None = None,
) -> SeededSupplier:
    """Supplier + domain (application role) and its call-back number, an ACTIVE historical mandate with its signed
    import activation and optional paid history (owner role, as ``paycheck seed`` does: DB-9 and migration 0014 allow
    HISTORICAL_IMPORT only for the owner; the number is attested with the import key, so it is VERIFIED). Without
    ``history`` the mandate has never been paid, so its first invoice is held for two call-backs (policy P-2)."""
    from paycheck.ledger import repository as repo
    from paycheck.ledger.repository import new_public_id
    from paycheck.policy.contact_statement import import_contact

    created = (activated_at or datetime(2024, 1, 2, 9, 0, tzinfo=UTC)) - timedelta(days=1)
    with db.transaction() as conn:
        supplier = repo.insert_supplier(conn, legal_name=legal_name, trading_name=trading_name,
                                        companies_house_number=company_number, vat_number=vat_number,
                                        is_sole_trader=False, created_by=None, created_at=created)
        if domain:
            repo.add_domain(conn, supplier_id=supplier.supplier_id, domain=domain, verified_by=None, verified_at=created)
    details = BankDetails.from_raw(sort_code=sort_code, account_number=account_number, account_name=account_name)
    from paycheck.policy.activation import sign_import_activation

    with owner_conn.transaction():  # the activation record is required at commit (migration 0006)
        contact = import_contact(owner_conn, keyring, supplier_id=supplier.supplier_id, label="Accounts office",
                                 phone=phone, contact_name="Jo Example", imported_at=created)
        mandate = repo.insert_mandate(owner_conn, keyring, supplier_id=supplier.supplier_id, details=details,
                                      status="ACTIVE", source="HISTORICAL_IMPORT", proposed_by=None,
                                      proposed_at=created, activated_at=created + timedelta(hours=1))
        sign_import_activation(owner_conn, keyring, mandate, evidence={"import": "test-kit"})
    for number, amount, submitted in history or []:
        owner_conn.execute(
            "INSERT INTO invoice (public_id, source, supplier_id, invoice_number, invoice_date, amount_pence, "
            "payee_mandate_id, document_producer, state, submitted_at, created_at) "
            "VALUES (%s::uuid, 'HISTORICAL_IMPORT', %s, %s, %s, %s, %s, %s, 'BATCHED', %s, %s)",
            (new_public_id(), supplier.supplier_id, number, submitted.date(), amount, mandate.mandate_id,
             "Ashcombe Billing 4.1", submitted, submitted),
        )
    return SeededSupplier(supplier.supplier_id, supplier.public_id, mandate.mandate_id, mandate.public_id,
                          contact.public_id)


def gb_iban(sort_code: str, account_number: str, bank: str = "NWBK") -> str:
    return build_gb_iban(bank, sort_code, account_number)


def monthly_history(start: datetime, count: int, *, prefix: str = "ASH-", first: int = 1030,
                    amount: int = 125_000) -> list[tuple[str, int, datetime]]:
    """``count`` monthly paid invoices before ``start`` (oldest first) - a behavioural baseline."""
    rows = []
    for k in range(count):
        submitted = start - timedelta(days=30 * (count - k))
        rows.append((f"{prefix}{first + k}", amount + 1_000 * (k % 5), submitted))
    return rows


# ------------------------------------------------------------------------------------------- users (service level)
KIT_PASSWORD = "Tangerine-Oyster-Violin-42"  # gitleaks:allow - fictional test password


@dataclass
class KitUser:
    user_id: int
    public_id: str
    username: str
    display_name: str
    roles: frozenset[Any]
    password: str
    totp_secret: str
    last_step: int = 1

    def principal(self) -> Any:
        from paycheck.interfaces import Principal

        return Principal(user_id=self.user_id, public_id=self.public_id, username=self.username,
                         display_name=self.display_name, roles=frozenset(self.roles), session_id=0)

    def next_totp(self, clock: Any) -> str:
        """A code for a time-step this user has not used yet (advances the shared ManualClock if needed)."""
        from paycheck.auth.totp import TOTP_PERIOD_SECONDS, code_for_step, time_step

        step = time_step(clock.now())
        if step <= self.last_step:
            clock.advance(seconds=(self.last_step + 1 - step) * TOTP_PERIOD_SECONDS)
            step = time_step(clock.now())
        self.last_step = step
        return code_for_step(self.totp_secret, step)


def create_user(core: Any, username: str, *roles: Any, password: str = KIT_PASSWORD) -> KitUser:
    """User with confirmed TOTP and an approval signing key, created directly through the security core."""
    from paycheck.auth.totp import new_secret
    from paycheck.crypto.aead import FieldContext, encrypt_field
    from paycheck.db.repositories import mfa as mfa_repo

    secret = new_secret()
    display = username.replace(".", " ").title()
    with core.database.transaction() as conn:
        record = core.users.create_user(conn, actor_user_id=None, username=username, display_name=display,
                                        password=password, roles=roles, via="test", must_change_password=False)
        ciphertext = encrypt_field(core.keyring, secret, FieldContext("mfa_totp", "secret_ct", record.public_id))
        mfa_repo.insert_unconfirmed(conn, record.user_id, ciphertext, now=core.clock.now())
        mfa_repo.confirm_with_step(conn, record.user_id, 1, now=core.clock.now())
        wrapped = core.signing.prepare_new_key(user_public_id=record.public_id, password=password)
        core.signing.store_new_key(conn, record.user_id, wrapped)
    return KitUser(record.user_id, record.public_id, username, display, frozenset(roles), password, secret)


def add_verified_number(workflow: Any, supplier_public_id: str, proposer: KitUser, verifiers: Any, clock: Any, *,
                        phone: str, label: str = "Finance office", source: str = "OFFICIAL_WEBSITE") -> str:
    """A call-back number proposed by ``proposer`` and independently verified (each signed, after step-up) by every
    user in ``verifiers`` - two finance approvers by default policy (security review round 2, N3; round 3, R3-1) -
    through the services the console uses. Returns the number's public id."""
    from paycheck.api.schemas import ContactProposalRequest
    from paycheck.policy import contacts

    proposed = contacts.propose_contact(workflow, proposer.principal(), supplier_public_id, ContactProposalRequest(
        label=label, phone=phone, source=source, source_note="Looked up on the supplier's own website"))  # type: ignore[arg-type]
    for verifier in verifiers:
        contacts.verify_contact(workflow, verifier.principal(), supplier_public_id, proposed.public_id,
                                source="PUBLIC_DIRECTORY", source_note="Matched in the business directory",
                                password=verifier.password, totp_code=verifier.next_totp(clock))
    return proposed.public_id
