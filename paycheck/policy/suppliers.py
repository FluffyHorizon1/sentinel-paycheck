"""Supplier onboarding and dual-control bank-mandate changes from the supplier page.

* ``create_supplier`` - legal identity, verified domains, the first callback number. Domains are normalised to
  A-labels; free-webmail domains are refused (a shared consumer domain can never identify one supplier), and so is
  a domain that closely imitates another supplier's verified domain (onboarding a lookalike "new supplier" is a
  known fraud pattern - T02). VAT/company numbers must be unique on the ledger (unambiguous matching). The first
  call-back number is created ``PENDING_VERIFICATION`` with the creator as its proposer and their stated source
  (security review round 2, N3 - :mod:`paycheck.policy.contacts`): no call-back can use it until another user has
  verified it independently, and the creator can never confirm a call-back for this supplier.
* ``propose_mandate`` - a PROPOSED mandate (source ONBOARDING for the first, MANUAL afterwards) with the
  proposer's encrypted evidence of how the details were verified. Details already associated with another
  supplier (any status, including rejected fraud proposals) are refused: that is the mule-account signal (R7).
* ``activate_mandate`` - step-up first, then a different FINANCE_APPROVER activates (DB-8: proposer != activator;
  checked here first with an audited ``403 SEPARATION_OF_DUTIES``). The supplier row is locked, the activator signs
  the **activation statement** with their own key (evidence: the live, authentic CONFIRMED call-backs recorded
  against the mandate, usually none; :mod:`paycheck.policy.activation`, findings F1/N1), the ACTIVE mandate is superseded and the
  proposal activated. Such a mandate is still *unproven*: its first payment is held for two independent call-backs
  (policy P-2, ``UNPROVEN_MANDATE``). Invoice-sourced proposals can only be activated by their invoice's stage-2
  approval, never here.
"""

from __future__ import annotations

from paycheck.api.schemas import MandateProposalRequest, SupplierCreateRequest
from paycheck.banking import (
    BankDetails,
    gb_vat_checksum_valid,
    normalise_account_number,
    normalise_iban,
    normalise_sort_code,
    normalise_vat_number,
)
from paycheck.crypto.blind_index import bank_account_index
from paycheck.errors import NotFound, SeparationOfDutiesViolation, StateConflict, ValidationFailed
from paycheck.interfaces import Principal
from paycheck.ledger import repository as repo
from paycheck.phone import normalise_phone
from paycheck.policy.activation import sign_user_activation
from paycheck.policy.audit_events import AuditEvents
from paycheck.policy.contacts import first_contact
from paycheck.policy.context import WorkflowContext
from paycheck.policy.invoice_state import valid_public_id
from paycheck.policy.records import callbacks_for_mandate
from paycheck.provenance.domains import normalise_domain, org_domain
from paycheck.provenance.headers import FREE_WEBMAIL_DOMAINS
from paycheck.provenance.lookalike import HOLD_THRESHOLD, find_lookalike


def _normalise_domains(context: WorkflowContext, raw_domains: list[str], existing: dict[str, int]) -> list[str]:
    domains: list[str] = []
    for raw in raw_domains:
        domain = normalise_domain(raw.strip())
        if domain is None:
            raise ValidationFailed("A domain is not a valid host name.")
        if org_domain(domain) in FREE_WEBMAIL_DOMAINS:
            raise ValidationFailed("Free webmail domains cannot identify a supplier.")
        if domain in existing or org_domain(domain) in {org_domain(d) for d in existing}:
            # Same organisational domain as another supplier's: provenance matching would become ambiguous.
            raise StateConflict("A domain of this organisation is already registered to a supplier.")
        lookalike = find_lookalike(domain, existing) if existing else None
        if lookalike is not None and lookalike.score >= HOLD_THRESHOLD:
            raise ValidationFailed("A domain closely resembles another supplier's verified domain.")
        if domain not in domains:
            domains.append(domain)
    return domains


def create_supplier(context: WorkflowContext, principal: Principal, body: SupplierCreateRequest) -> repo.SupplierRow:
    vat = None
    if body.vat_number:
        vat = normalise_vat_number(body.vat_number)
        if vat is None or not gb_vat_checksum_valid(vat):
            raise ValidationFailed("The VAT registration number is not valid.")
    if normalise_phone(body.callback_phone) is None:
        raise ValidationFailed("The callback number is not a valid phone number.")
    now = context.clock.now()
    with context.database.transaction() as conn:
        events = AuditEvents()
        domains = _normalise_domains(context, list(body.domains), repo.all_domains(conn))
        if repo.suppliers_with_identifier(conn, vat_number=vat, companies_house_number=body.companies_house_number):
            raise StateConflict("A supplier with this VAT or company number is already on the ledger.")
        supplier = repo.insert_supplier(conn, legal_name=body.legal_name, trading_name=body.trading_name,
                                        companies_house_number=body.companies_house_number, vat_number=vat,
                                        is_sole_trader=body.is_sole_trader, created_by=principal.user_id, created_at=now)
        for domain in domains:
            repo.add_domain(conn, supplier_id=supplier.supplier_id, domain=domain, verified_by=principal.user_id,
                            verified_at=now)
        contact = first_contact(conn, context, principal, supplier, label=body.callback_label,
                                phone=body.callback_phone, source=body.callback_source,
                                source_note=body.callback_source_note, at=now)
        events.add("supplier.created", actor_user_id=principal.user_id, object_type="supplier",
                   object_id=supplier.public_id,
                   details={"domains": len(domains), "contact_id": contact.public_id, "contact_source": body.callback_source,
                            "vat_present": vat is not None,
                            "company_number_present": body.companies_house_number is not None,
                            "sole_trader": body.is_sole_trader})
        events.flush(conn, context.audit)
    return supplier


def _supplier(conn: object, public_id: str) -> repo.SupplierRow:
    if not valid_public_id(public_id):
        raise NotFound()
    supplier = repo.get_supplier_by_public_id(conn, public_id)  # type: ignore[arg-type]
    if supplier is None:
        raise NotFound()
    return supplier


def _proposal_details(body: MandateProposalRequest) -> BankDetails:
    if body.sort_code and normalise_sort_code(body.sort_code) is None:
        raise ValidationFailed("The sort code must have 6 digits.")
    if body.account_number and normalise_account_number(body.account_number) is None:
        raise ValidationFailed("The account number must have 6 to 8 digits.")
    if body.iban and normalise_iban(body.iban) is None:
        raise ValidationFailed("The IBAN is not valid (check digits).")
    details = BankDetails.from_raw(sort_code=body.sort_code, account_number=body.account_number, iban=body.iban,
                                   account_name=body.account_name)
    if details.is_empty():
        raise ValidationFailed("Enter a sort code and account number, or an IBAN.")
    if details.iban_consistent_with_domestic() is False:
        raise ValidationFailed("The IBAN does not contain this sort code and account number.")
    return details


def propose_mandate(context: WorkflowContext, principal: Principal, supplier_public_id: str,
                    body: MandateProposalRequest) -> None:
    details = _proposal_details(body)
    bidx = bank_account_index(context.keyring, details)
    now = context.clock.now()
    with context.database.transaction() as conn:
        events = AuditEvents()
        supplier = _supplier(conn, supplier_public_id)
        repo.get_supplier(conn, supplier.supplier_id, for_update=True)
        if bidx is None:  # pragma: no cover - _proposal_details guarantees an account identity
            raise ValidationFailed("Enter a sort code and account number, or an IBAN.")
        if repo.account_used_by_other_supplier(conn, bidx, supplier.supplier_id):
            raise ValidationFailed("These bank details are already associated with another supplier; investigate first.")
        if repo.proposed_mandate_with_account(conn, supplier.supplier_id, bidx) is not None:
            raise StateConflict("These bank details are already awaiting activation.")
        active = repo.active_mandate(conn, supplier.supplier_id)
        if active is not None and active.account_bidx == bidx:
            raise StateConflict("These bank details are already the supplier's active mandate.")
        source = "MANUAL" if repo.mandates_for(conn, supplier.supplier_id) else "ONBOARDING"
        mandate = repo.insert_mandate(conn, context.keyring, supplier_id=supplier.supplier_id, details=details,
                                      status="PROPOSED", source=source, proposed_by=principal.user_id, proposed_at=now,
                                      evidence=body.evidence)
        events.add("mandate.proposed", actor_user_id=principal.user_id, object_type="mandate", object_id=mandate.public_id,
                   details={"supplier_id": supplier.public_id, "version": mandate.version, "source": source})
        events.flush(conn, context.audit)


def activate_mandate(context: WorkflowContext, principal: Principal, supplier_public_id: str, mandate_public_id: str, *,
                     password: str, totp_code: str) -> None:
    def check(conn: object, *, lock: bool) -> tuple[repo.SupplierRow, repo.MandateRow]:
        supplier = _supplier(conn, supplier_public_id)
        if lock:
            repo.get_supplier(conn, supplier.supplier_id, for_update=True)  # type: ignore[arg-type]
        if not valid_public_id(mandate_public_id):
            raise NotFound()
        mandate = repo.get_mandate_by_public_id(conn, supplier.supplier_id, mandate_public_id, for_update=lock)  # type: ignore[arg-type]
        if mandate is None:
            raise NotFound()
        if mandate.status != "PROPOSED":
            raise StateConflict("Only proposed bank details can be activated.")
        if mandate.source not in ("ONBOARDING", "MANUAL"):
            raise StateConflict("Bank details taken from an invoice are activated by that invoice's stage-2 approval.")
        if mandate.proposed_by is None or mandate.proposed_by == principal.user_id:
            raise SeparationOfDutiesViolation("You proposed these bank details; a different approver must activate them.",
                                              detail="mandate SoD: proposer")
        return supplier, mandate

    try:
        with context.database.connection() as conn:
            check(conn, lock=False)
    except SeparationOfDutiesViolation:
        with context.database.transaction() as conn:
            context.audit.append(conn, action="mandate.activation_denied", actor_user_id=principal.user_id,
                                 object_type="mandate", object_id=mandate_public_id, details={"reason": "proposer"})
        raise
    now = context.clock.now()
    with context.database.connection() as conn:
        context.step_up(conn, principal, password=password, totp_code=totp_code)
        with conn.transaction():
            events = AuditEvents()
            supplier, mandate = check(conn, lock=True)
            # Evidence: only call-backs that are their performers' authentic attestations (round 2, N1).
            confirmed = sorted(c.public_id for c in callbacks_for_mandate(conn, context, mandate.mandate_id)
                               if c.live and c.outcome == "CONFIRMED" and c.signature_valid)
            activation_sha256 = sign_user_activation(conn, context, principal, password=password, mandate=mandate,
                                                     evidence={"callbacks": confirmed}, at=now)
            current = repo.active_mandate(conn, supplier.supplier_id)
            if current is not None:
                repo.supersede_mandate(conn, current.mandate_id, at=now)
                events.add("mandate.superseded", actor_user_id=principal.user_id, object_type="mandate",
                           object_id=current.public_id, details={"superseded_by": mandate.public_id})
            if not repo.activate_mandate(conn, mandate.mandate_id, activated_by=principal.user_id, at=now):
                raise StateConflict(detail="mandate changed concurrently")
            events.add("mandate.activated", actor_user_id=principal.user_id, object_type="mandate",
                       object_id=mandate.public_id,
                       details={"supplier_id": supplier.public_id, "version": mandate.version, "source": mandate.source,
                                "activation_sha256": activation_sha256})
            events.flush(conn, context.audit)
