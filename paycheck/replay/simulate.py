"""``paycheck replay`` - run the synthetic corpus through the real workflow on a simulated timeline.

Each manifest row (``data/corpus/manifest.jsonl``, ordered by ``submitted_at``) is ingested with its own
``submitted_at`` through :func:`paycheck.ingest.service.ingest_invoice` - the same sandbox, provenance analysis,
leakage-free history, features and risk engine as a live upload. The humans are then simulated with **oracle
decisions** taken from the manifest so that the ledger evolves realistically (genuine bank changes become the
supplier's mandate one working day later; fraudulent proposals are rejected):

* a HELD invoice is called back by a finance clerk other than the uploader on a number **on file** with the
  manifest's ``callback_outcome`` (what the genuine supplier would say), signed after step-up like every real
  call-back (finding N1): ``CONFIRMED`` -> VERIFIED - after a second,
  independent call-back by another clerk when the payee changes (PROPOSED or never-paid mandate, findings F3/F4) -
  ``DENIED`` -> REJECTED with
  the proposed mandate rejected; an invoice that cannot be called back (no supplier, payee or number on file) is
  rejected by the clerk;
* stage 1 by the uploading clerk; stage 2 on the next working day by a *different* person, a finance approver, who
  acknowledges every required reason - except for fraud that reached sign-off unheld, which the approver rejects;
* every Friday at 14:00 an approver creates a signed payment batch of everything AUTHORISED and payable. An
  AUTHORISED invoice whose payee mandate was superseded by a later, genuine bank change before the batch is not
  payable (export pays ACTIVE mandates only) and stays AUTHORISED (handoff limitation 9); a Friday on which
  nothing else is ready creates no batch (it used to attempt one and record ``batch:STATE_CONFLICT``).

Every workflow step runs through the real services (step-up with the seeded users' passwords and TOTP secrets,
Ed25519 signatures, all triggers) at a simulated time on a monotonic :class:`~paycheck.auth.clock.ManualClock`;
events are processed in time order, so an invoice's history only ever contains what had happened before it
arrived - exactly as in production.

**Evaluation must use only the system's own decision at analysis time** (``invoice.analysed``: the first
assessment's ``hold_required``, recorded in ``replay_summary.json`` as ``decisions_at_analysis``) - never the
oracle-driven outcomes (call-back results, rejections), which encode the ground truth. Outputs in ``--out``:
``replay_invoice_map.csv`` (``manifest_id,invoice_id``), ``features.csv`` (the training dataset, labels joined by
invoice id via :func:`paycheck.ml.datasets.labels_for_invoices` - document hashes are not unique: corpus class F5
re-submits byte-identical PDFs) and ``replay_summary.json``.
"""

from __future__ import annotations

import csv
import hashlib
import heapq
import json
import logging
import re
import statistics
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from paycheck.api.schemas import CallbackChecklist
from paycheck.auth.clock import ManualClock
from paycheck.auth.totp import TOTP_PERIOD_SECONDS, code_for_step, time_step
from paycheck.contracts import ApprovalDecision, CallbackOutcome, InvoiceState, Role
from paycheck.db.repositories import fetch_all, fetch_one
from paycheck.db.repositories import users as users_repo
from paycheck.errors import PayCheckError
from paycheck.export.service import create_batch
from paycheck.ingest.service import ingest_invoice
from paycheck.interfaces import Principal
from paycheck.ledger import repository as repo
from paycheck.policy import approvals, callbacks
from paycheck.policy.acknowledgements import stage2_acknowledgements
from paycheck.policy.contact_statement import contact_dialable
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import get_invoice
from paycheck.policy.records import callbacks_for, confirmer_exclusions

logger = logging.getLogger("paycheck.replay")

_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
ORACLE_NOTE = ("Evaluate only decisions_at_analysis (the system's own hold decision when the invoice was analysed); "
               "callback outcomes and rejections are oracle-driven and encode the ground truth.")


@dataclass(frozen=True)
class ManifestRow:
    manifest_id: str
    submitted_at: datetime
    label: str
    fraud_class: str
    document: Path
    document_sha256: str
    email: Path | None
    email_sha256: str | None
    callback_outcome: str


def _inside(root: Path, relative: str) -> Path:
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        raise ValueError("manifest path escapes the corpus directory or does not exist")
    return path


def load_manifest(corpus_dir: Path, *, limit: int | None = None) -> list[ManifestRow]:
    rows: list[ManifestRow] = []
    with (corpus_dir / "manifest.jsonl").open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            entry = json.loads(line)
            manifest_id = str(entry.get("id", ""))
            submitted = datetime.fromisoformat(str(entry["submitted_at"]))
            if not _ID.fullmatch(manifest_id) or submitted.tzinfo is None:
                raise ValueError(f"manifest line {line_no}: invalid id or naive submitted_at")
            if not _SHA.fullmatch(str(entry.get("document_sha256", ""))):
                raise ValueError(f"manifest line {line_no}: invalid document_sha256")
            outcome = str(entry.get("callback_outcome", "CONFIRMED"))
            if outcome not in ("CONFIRMED", "DENIED"):
                raise ValueError(f"manifest line {line_no}: invalid callback_outcome")
            email = entry.get("email")
            rows.append(ManifestRow(
                manifest_id=manifest_id, submitted_at=submitted, label=str(entry["label"]),
                fraud_class=str(entry["fraud_class"]), document=_inside(corpus_dir, str(entry["document"])),
                document_sha256=str(entry["document_sha256"]),
                email=_inside(corpus_dir, str(email)) if email else None,
                email_sha256=str(entry.get("email_sha256")) if email else None, callback_outcome=outcome))
    rows.sort(key=lambda r: r.submitted_at)
    return rows[:limit] if limit is not None else rows


@dataclass
class SimUser:
    username: str
    user_id: int
    public_id: str
    display_name: str
    roles: frozenset[Role]
    password: str
    totp_secret: str
    last_step: int = 1

    def principal(self) -> Principal:
        return Principal(user_id=self.user_id, public_id=self.public_id, username=self.username,
                         display_name=self.display_name, roles=self.roles, session_id=0)

    def next_totp(self, clock: ManualClock) -> str:
        step = time_step(clock.now())
        if step <= self.last_step:
            clock.advance(seconds=(self.last_step + 1 - step) * TOTP_PERIOD_SECONDS)
            step = time_step(clock.now())
        self.last_step = step
        return code_for_step(self.totp_secret, step)


def rekey_users(context: WorkflowContext, users: list[SimUser]) -> None:
    """Give every finance user a fresh certified signing key dated at the simulated start.

    ``verify_user_signature`` accepts a signature only from a key valid *when it was made* (finding F2), and the
    keys ``paycheck seed`` created are dated at real time - after every simulated sign-off of a historical corpus. So
    each simulated signer's live key is revoked and replaced, at the simulated clock's time, before the replay starts
    (development databases only; the users' passwords come from the seed's credentials file).
    """
    for user in users:
        if not user.roles & {Role.FINANCE_CLERK, Role.FINANCE_APPROVER}:
            continue
        wrapped = context.signing.prepare_new_key(user_public_id=user.public_id, password=user.password)
        with context.database.transaction() as conn:
            # A routine re-key, none of the specific causes of paycheck.auth.hooks.REVOCATION_REASONS. The workflow's
            # revocation listener runs too; before the replay nothing has been signed, so it invalidates nothing.
            context.signing.revoke(conn, user.user_id, now=context.clock.now(), reason="unspecified")
            context.signing.store_new_key(conn, user.user_id, wrapped)


def load_users(context: WorkflowContext, path: Path) -> list[SimUser]:
    if path.stat().st_mode & 0o077:
        logger.warning("the users file is readable by group/others; restrict it with chmod 600")
    document = json.loads(path.read_text(encoding="utf-8"))
    users = []
    with context.database.connection() as conn:
        for entry in document.get("users", []):
            record = users_repo.get_by_username(conn, str(entry["username"]))
            if record is None:
                raise ValueError("a user in the users file does not exist in this database")
            users.append(SimUser(username=record.username, user_id=record.user_id, public_id=record.public_id,
                                 display_name=record.display_name, roles=record.roles, password=str(entry["password"]),
                                 totp_secret=str(entry["totp_secret"])))
    return users


def _digest_int(*parts: str) -> int:
    return int.from_bytes(hashlib.sha256("|".join(parts).encode()).digest()[:4], "big")


@dataclass
class ReplaySummary:
    invoices: int = 0
    invoice_map: dict[str, str] = field(default_factory=dict)
    decisions_at_analysis: dict[str, dict[str, Any]] = field(default_factory=dict)
    final_states: Counter[str] = field(default_factory=Counter)
    errors: Counter[str] = field(default_factory=Counter)
    batches: int = 0
    latencies_ms: list[int] = field(default_factory=list)

    def confusion(self) -> dict[str, int]:
        cells = Counter()  # type: Counter[str]
        for decision in self.decisions_at_analysis.values():
            if decision["state"] == "ANALYSIS_FAILED":
                cells["analysis_failed"] += 1
                continue
            fraud = decision["label"] == "FRAUD"
            held = bool(decision["hold_required"])
            cells["tp" if fraud and held else "fn" if fraud else "fp" if held else "tn"] += 1
        return {key: cells.get(key, 0) for key in ("tp", "fn", "fp", "tn", "analysis_failed")}

    def as_dict(self) -> dict[str, Any]:
        latencies = sorted(self.latencies_ms)
        return {
            "invoices": self.invoices,
            "confusion_at_analysis": self.confusion(),
            "final_states": dict(sorted(self.final_states.items())),
            "errors": dict(sorted(self.errors.items())),
            "payment_batches": self.batches,
            "latency_ms": {
                "median": int(statistics.median(latencies)) if latencies else None,
                "p95": latencies[min(len(latencies) - 1, int(0.95 * len(latencies)))] if latencies else None,
                "max": latencies[-1] if latencies else None,
            },
            "note": ORACLE_NOTE,
            "decisions_at_analysis": self.decisions_at_analysis,
        }


class Simulator:
    """Discrete-event simulation of the finance team over the corpus timeline (see the module docstring)."""

    def __init__(self, context: WorkflowContext, clock: ManualClock, users: list[SimUser], rows: list[ManifestRow]) -> None:
        self.context = context
        self.clock = clock
        self.rows = rows
        self.tz = ZoneInfo(context.settings.timezone)
        self.clerks = [u for u in users if u.roles == frozenset({Role.FINANCE_CLERK})]
        self.approvers = [u for u in users if u.roles == frozenset({Role.FINANCE_APPROVER})]
        if len(self.clerks) < 2 or len(self.approvers) < 1:
            raise ValueError("the replay needs at least two finance clerks and one finance approver")
        # Who may make a call-back: the clerks first, then anyone else who holds the clerk role (the seeded finance
        # manager, who never uploads or approves here). Separation of duties bars the uploader, the proposer of the
        # payee mandate and anyone who already confirmed, and a payee change needs two confirmers - so when a second
        # invoice to a newly proposed mandate is uploaded by a different clerk, three clerks are one person short
        # (seen on the 1,000-invoice corpus: three invoices stayed HELD with `callback:no_independent_clerk`).
        self.callers = self.clerks + [u for u in users if Role.FINANCE_CLERK in u.roles and u not in self.clerks]
        self.summary = ReplaySummary()
        self._queue: list[tuple[datetime, int, str, Any]] = []
        self._seq = 0
        self._uploader: dict[str, SimUser] = {}

    # --------------------------------------------------------------------------------------- scheduling
    def _push(self, when: datetime, kind: str, payload: Any) -> None:
        self._seq += 1
        heapq.heappush(self._queue, (when, self._seq, kind, payload))

    def business_slot(self, moment: datetime) -> datetime:
        local = moment.astimezone(self.tz)
        for _ in range(14):
            if local.weekday() >= 5:
                local = (local + timedelta(days=7 - local.weekday())).replace(hour=9, minute=30, second=0, microsecond=0)
                continue
            if local.hour < 9:
                local = local.replace(hour=9, minute=30, second=0, microsecond=0)
            if local.hour > 17 or (local.hour == 17 and local.minute > 30):
                local = (local + timedelta(days=1)).replace(hour=9, minute=30, second=0, microsecond=0)
                continue
            break
        return local.astimezone(UTC)

    def _later(self, moment: datetime, minutes: int, key: str) -> datetime:
        return self.business_slot(moment + timedelta(minutes=minutes + _digest_int(key) % 50))

    def _next_working_day(self, moment: datetime, key: str) -> datetime:
        local = moment.astimezone(self.tz) + timedelta(days=1)
        local = local.replace(hour=10, minute=_digest_int(key) % 50, second=0, microsecond=0)
        return self.business_slot(local.astimezone(UTC))

    def _fridays(self) -> list[datetime]:
        if not self.rows:
            return []
        start = self.rows[0].submitted_at.astimezone(self.tz)
        end = self.rows[-1].submitted_at.astimezone(self.tz) + timedelta(days=14)
        day = (start + timedelta(days=(4 - start.weekday()) % 7)).replace(hour=14, minute=0, second=0, microsecond=0)
        fridays = []
        while day <= end:
            fridays.append(day.astimezone(UTC))
            day += timedelta(days=7)
        return fridays

    # --------------------------------------------------------------------------------------- actions
    def _attempt(self, name: str, action: Callable[[], Any]) -> Any:
        try:
            return action()
        except PayCheckError as exc:
            self.summary.errors[f"{name}:{exc.code}"] += 1
            logger.warning("replay step %s refused: %s (%s)", name, exc.code, exc.detail or "-")
            return None

    def _state(self, invoice_id: str) -> Any:
        with self.context.database.connection() as conn:
            return get_invoice(conn, invoice_id)

    def _ingest(self, row: ManifestRow) -> None:
        document = row.document.read_bytes()
        email = row.email.read_bytes() if row.email else None
        if hashlib.sha256(document).hexdigest() != row.document_sha256 or (
                email is not None and hashlib.sha256(email).hexdigest() != row.email_sha256):
            raise ValueError("a corpus file does not match its manifest digest")
        uploader = self.clerks[_digest_int(row.manifest_id, "upload") % len(self.clerks)]
        result = self._attempt("ingest", lambda: ingest_invoice(self.context, uploader.principal(), document=document,
                                                                email=email, replay_submitted_at=row.submitted_at))
        if result is None:
            return
        self.summary.invoices += 1
        self.summary.invoice_map[row.manifest_id] = result.invoice_public_id
        self.summary.latencies_ms.append(result.latency_ms)
        self._uploader[result.invoice_public_id] = uploader
        invoice = self._state(result.invoice_public_id)
        self.summary.decisions_at_analysis[row.manifest_id] = {
            "invoice_id": result.invoice_public_id, "state": invoice.state.value, "hold_required": invoice.hold_required,
            "risk_score": invoice.risk_score, "label": row.label, "fraud_class": row.fraud_class}
        if invoice.state is InvoiceState.HELD:
            self._push(self._later(row.submitted_at, 45, row.manifest_id + "cb"), "callback", (result.invoice_public_id, row))
        elif invoice.state is InvoiceState.READY:
            self._push(self._later(row.submitted_at, 90, row.manifest_id + "s1"), "stage1", (result.invoice_public_id, row))

    def _callback(self, invoice_id: str, row: ManifestRow) -> None:
        invoice = self._state(invoice_id)
        if invoice.state is not InvoiceState.HELD:
            return
        uploader = self._uploader[invoice_id]
        contacts: list[repo.ContactRow] = []
        with self.context.database.connection() as conn:
            confirmed_by = {c.performed_by for c in callbacks_for(conn, self.context, invoice.invoice_id)
                            if c.live and c.outcome == "CONFIRMED"}
            excluded = confirmer_exclusions(conn, invoice_id=invoice.invoice_id, uploaded_by=invoice.uploaded_by)
            if invoice.supplier_id is not None:  # verified numbers on file whose attestation verifies (N3)
                contacts = [c for c in repo.contacts_for(conn, invoice.supplier_id, callback_only=True)
                            if contact_dialable(conn, self.context, c, invoice.supplier_id)]
        callers = [c for c in self.callers if c.user_id != uploader.user_id and c.user_id not in confirmed_by
                   and c.user_id not in excluded
                   and not any(c.user_id in (n.proposed_by, n.verified_by) for n in contacts[:1])]
        if not callers:
            self.summary.errors["callback:no_independent_clerk"] += 1
            return
        caller = callers[0]
        if not contacts or invoice.payee_mandate_id is None or invoice.amount_pence is None:
            self._attempt("reject_unverifiable", lambda: approvals.reject(
                self.context, caller.principal(), invoice_id,
                reason="Could not be verified by telephone: no supplier, payee or number on file.",
                state_version=invoice.state_version))
            return
        confirmed = row.callback_outcome == "CONFIRMED"
        checklist = CallbackChecklist(used_number_on_file=True, ignored_invoice_contact_details=True,
                                      confirmed_sort_code=confirmed, confirmed_account_number=confirmed,
                                      confirmed_account_name=confirmed, confirmed_amount=confirmed)
        outcome = CallbackOutcome.CONFIRMED if confirmed else CallbackOutcome.DENIED
        # Every outcome is a signed attestation (round 2, N1): step-up with the caller's own password and a TOTP
        # time-step they have not used yet (next_totp advances the simulated clock when needed - deterministic).
        self._attempt("callback", lambda: callbacks.record_callback(
            self.context, caller.principal(), invoice_id, contact_public_id=contacts[0].public_id, outcome=outcome,
            spoke_to="Accounts team (simulated)", checklist=checklist, notes=None, state_version=invoice.state_version,
            password=caller.password, totp_code=caller.next_totp(self.clock)))
        if confirmed:
            after = self._state(invoice_id).state
            if after is InvoiceState.HELD:  # payee-changing: a second, independent call-back is required (F4)
                self._push(self._later(self.clock.now(), 20, row.manifest_id + "cb2"), "callback", (invoice_id, row))
            elif after is InvoiceState.VERIFIED:
                self._push(self._later(self.clock.now(), 30, row.manifest_id + "s1"), "stage1", (invoice_id, row))

    def _sign(self, user: SimUser, invoice_id: str, *, stage: int, decision: ApprovalDecision) -> Any:
        invoice = self._state(invoice_id)
        with self.context.database.connection() as conn:
            acknowledged = stage2_acknowledgements(conn, self.context, invoice) if stage == 2 else []
        return self._attempt(f"stage{stage}", lambda: approvals.approve(
            self.context, user.principal(), invoice_id, stage=stage, decision=decision, password=user.password,
            totp_code=user.next_totp(self.clock), acknowledged=acknowledged, comment=None,
            state_version=invoice.state_version))

    def _stage1(self, invoice_id: str, row: ManifestRow) -> None:
        if self._state(invoice_id).state not in (InvoiceState.READY, InvoiceState.VERIFIED):
            return
        self._sign(self._uploader[invoice_id], invoice_id, stage=1, decision=ApprovalDecision.APPROVE)
        if self._state(invoice_id).state is InvoiceState.STAGE1_APPROVED:
            self._push(self._next_working_day(self.clock.now(), row.manifest_id + "s2"), "stage2", (invoice_id, row))

    def _stage2(self, invoice_id: str, row: ManifestRow) -> None:
        if self._state(invoice_id).state is not InvoiceState.STAGE1_APPROVED:
            return
        approver = self.approvers[_digest_int(row.manifest_id, "s2") % len(self.approvers)]
        decision = ApprovalDecision.REJECT if row.label == "FRAUD" else ApprovalDecision.APPROVE
        self._sign(approver, invoice_id, stage=2, decision=decision)

    def _batch(self, week: int) -> None:
        # Payable only: export pays an AUTHORISED invoice whose payee is the supplier's ACTIVE mandate. One whose payee
        # was superseded by a later genuine bank change can never be paid and must not trigger an empty batch.
        with self.context.database.connection() as conn:
            pending = fetch_one(conn, "SELECT count(*) AS n FROM invoice i JOIN bank_mandate m "
                                      "ON m.mandate_id = i.payee_mandate_id AND m.supplier_id = i.supplier_id "
                                      "WHERE i.state = 'AUTHORISED' AND i.source = 'UPLOAD' AND m.status = 'ACTIVE' "
                                      "AND i.currency = 'GBP'")
        if not pending or int(pending["n"]) == 0:
            return
        approver = self.approvers[week % len(self.approvers)]
        payment_date = (self.clock.now().astimezone(self.tz) + timedelta(days=3)).date()
        created = self._attempt("batch", lambda: create_batch(self.context, approver.principal(), invoice_ids=[],
                                                              payment_date=payment_date, password=approver.password,
                                                              totp_code=approver.next_totp(self.clock)))
        if created is not None:
            self.summary.batches += 1

    # --------------------------------------------------------------------------------------- loop
    def run(self) -> ReplaySummary:
        for row in self.rows:
            self._push(row.submitted_at, "ingest", row)
        for week, friday in enumerate(self._fridays()):
            self._push(friday, "batch", week)
        handlers: dict[str, Callable[[Any], None]] = {
            "ingest": self._ingest,
            "callback": lambda payload: self._callback(*payload),
            "stage1": lambda payload: self._stage1(*payload),
            "stage2": lambda payload: self._stage2(*payload),
            "batch": self._batch,
        }
        while self._queue:
            when, _, kind, payload = heapq.heappop(self._queue)
            if when > self.clock.now():
                self.clock.set(when)
            handlers[kind](payload)
        with self.context.database.connection() as conn:
            for counted in fetch_all(conn, "SELECT state, count(*) AS n FROM invoice WHERE public_id = ANY(%s::uuid[]) "
                                           "GROUP BY state", (list(self.summary.invoice_map.values()),)):
                self.summary.final_states[str(counted["state"])] = int(counted["n"])
        return self.summary


def write_outputs(context: WorkflowContext, summary: ReplaySummary, corpus_dir: Path, out_dir: Path) -> dict[str, str]:
    """Invoice map CSV, training dataset CSV (labels by invoice id) and the summary JSON."""
    from paycheck.ml.datasets import FeatureDataset, labels_for_invoices

    out_dir.mkdir(parents=True, exist_ok=True)
    map_path = out_dir / "replay_invoice_map.csv"
    with map_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["manifest_id", "invoice_id"])
        for manifest_id, invoice_id in sorted(summary.invoice_map.items()):
            writer.writerow([manifest_id, invoice_id])
    outputs = {"invoice_map": str(map_path)}
    labels = labels_for_invoices(corpus_dir / "manifest.jsonl", summary.invoice_map)
    with context.database.connection() as conn:
        dataset = FeatureDataset.from_database(conn, labels, key="invoice_id")
    features_path = out_dir / "features.csv"
    dataset.to_csv(features_path)
    outputs["features"] = str(features_path)
    summary_path = out_dir / "replay_summary.json"
    summary_path.write_text(json.dumps(summary.as_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    outputs["summary"] = str(summary_path)
    return outputs
