"""How far the boundary trace of an uploaded message can be trusted (threat T43) - PayCheck policy over ARC.

An ``.eml`` uploaded by a user can carry a forged boundary ``Received`` field and Return-Path, i.e. the
SPF inputs. ARC (RFC 8617, validated by :mod:`.arc`) lets our boundary MTA vouch for what it saw, but a
valid seal alone is **not** enough: the ARC-Seal covers only the ARC header fields, and the
ARC-Message-Signature covers the fields its ``h=`` names - in practice never the boundary ``Received`` (DKIM
selects repeated fields bottom-up, RFC 6376 s5.4.2, so it could only cover the topmost Received by signing
every Received field). An insider who receives a fraudulent message through our MX - the seal then records
``spf=fail`` for the fraudster's address - can rewrite the boundary Received to an address that the spoofed
supplier's SPF record authorises: the seal still verifies, a recomputed SPF passes and DMARC passes through
SPF alignment. The seal therefore vouches for the trace only through the sealed ARC-Authentication-Results
(AAR) record of it:

* ``sealed``: (1) the chain validates (RFC 8617 s5.2); (2) the most recent ARC-Seal's ``d=`` is in
  ``settings.arc_trusted_sealers``; (3) the AAR's authserv-id is in ``settings.trusted_authserv_ids``; (4) the
  AAR records the SMTP client address - ``policy.iprev`` (RFC 8601 s2.7.3; Appendix B.4 shows the client
  address as its value) or ``smtp.remote-ip`` (unregistered, but used by some MTAs) - and it
  equals the address in the boundary Received field. SPF is then computed from the sealed address and the
  sealed ``smtp.mailfrom`` / ``smtp.helo`` (RFC 8601 s2.7.2), never from the unsealed Return-Path;
* ``uploaded``: a boundary Received field exists but is not sealed in that sense. When the seal is valid
  but the Received address *differs* from the sealed one, the trace was edited: ``contradiction`` is set
  (a header anomaly, and SPF is not evaluated in either trust mode). A sealed address that is internal
  (loopback, RFC 1918, ...) means the seal was applied after a content-filter re-injection rather than at
  the boundary: unbound, but not evidence of tampering;
* ``absent``: no boundary Received field.

Deployment requirement (see ``docs/handoff/provenance.md``): the boundary MTA must ARC-seal inbound mail
once, on the internet-facing listener, with a key under a domain listed in ``arc_trusted_sealers``, and
record ``iprev ... policy.iprev=<client address>`` and ``spf ... smtp.mailfrom=<MAIL FROM>`` in its
Authentication-Results; without the address, messages are reported ``uploaded`` and, in ``arc-required``
mode, authenticate through DKIM alone.

DNS: the chain is validated only when the most recent seal *claims* a trusted sealer, so unsealed mail and
mail sealed by others cost no lookups, and a forged seal costs at most the lookups under our own domain.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Literal

from paycheck.provenance.arc import claimed_sealer, verify_arc
from paycheck.provenance.authres import AuthResultsField
from paycheck.provenance.domains import normalise_domain
from paycheck.provenance.message import ParsedMessage
from paycheck.provenance.received import Boundary, IPAddress, is_internal

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.config import Settings
    from paycheck.interfaces import DnsResolver

IP_PROPERTIES = ("policy.iprev", "smtp.remote-ip")
BoundaryTrust = Literal["sealed", "uploaded", "absent"]


@dataclass(frozen=True, slots=True)
class SealedEvidence:
    """What our boundary MTA recorded at SMTP time, authenticated by its ARC seal."""

    sealer: str
    aar: AuthResultsField  # trusted=True
    client_ip: IPAddress
    envelope_from: str | None  # MAIL FROM ("" = null reverse-path), None when not recorded
    helo: str | None
    sealed_at: datetime | None  # t= of the most recent ARC-Seal


@dataclass(frozen=True, slots=True)
class BoundaryAssessment:
    trust: BoundaryTrust
    evidence: SealedEvidence | None = None  # only when trust == "sealed"
    contradiction: bool = False  # a valid trusted seal records a different client address
    reason: str = ""  # fixed, PII-free text


def _address(value: str) -> IPAddress | None:
    text = value.strip().strip("[]")
    if text.lower().startswith("ipv6:"):
        text = text[5:]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _client_ip(aar: AuthResultsField) -> IPAddress | None:
    """The single client address recorded in the AAR; none or several distinct ones -> None (not bound)."""
    found = {_address(value) for result in aar.results for key, value in result.properties if key in IP_PROPERTIES}
    found.discard(None)
    return found.pop() if len(found) == 1 else None


def _identities(aar: AuthResultsField) -> tuple[str | None, str | None]:
    """(MAIL FROM, HELO) from the sealed SPF result (RFC 8601 s2.7.2: smtp.mailfrom, smtp.helo)."""
    spf = aar.first("spf")
    if spf is None:
        return None, None
    props = dict(spf.properties)
    helo = props.get("smtp.helo") or None
    mail_from = props.get("smtp.mailfrom")
    if mail_from is not None:
        return ("" if mail_from in ("", "<>", '""') else mail_from), helo
    # MAIL FROM was null: SPF checked the HELO identity (RFC 7208 s2.3), which is all the AAR records
    return ("" if helo else None), helo


def _sealed_at(stamp: int | None) -> datetime | None:
    if stamp is None:
        return None
    try:
        return datetime.fromtimestamp(stamp, UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _same(sealed: IPAddress, received: IPAddress) -> bool:
    if isinstance(received, ipaddress.IPv6Address) and received.ipv4_mapped is not None:
        received = received.ipv4_mapped
    return sealed == received


def assess_boundary(
    raw: bytes, parsed: ParsedMessage, boundary: Boundary, settings: Settings, resolver: DnsResolver, *, now: datetime
) -> BoundaryAssessment:
    """Classify the boundary trace (module docstring). Never raises for hostile input."""
    if boundary.hop is None or boundary.trusted_index is None:
        return BoundaryAssessment("absent", reason="no boundary Received field")
    sealers = {d for d in (normalise_domain(s) for s in settings.arc_trusted_sealers) if d}
    claimed = claimed_sealer(parsed.headers)
    if claimed is None:
        return BoundaryAssessment("uploaded", reason="no ARC seal")
    if claimed not in sealers:
        return BoundaryAssessment("uploaded", reason="most recent ARC-Seal is not from a trusted sealer")
    verdict = verify_arc(raw, resolver, now=now)
    if verdict.status != "pass" or verdict.aar is None:
        return BoundaryAssessment("uploaded", reason=f"ARC chain {verdict.status}: {verdict.reason}"[:256])
    if verdict.sealer not in sealers:
        return BoundaryAssessment("uploaded", reason="most recent ARC-Seal is not from a trusted sealer")
    ids = {i.strip().lower().rstrip(".") for i in settings.trusted_authserv_ids if i.strip()}
    if verdict.aar.authserv_id not in ids:
        return BoundaryAssessment("uploaded", reason="sealed ARC-Authentication-Results has an untrusted authserv-id")
    address = _client_ip(verdict.aar)
    if address is None:
        return BoundaryAssessment("uploaded", reason="sealed ARC-Authentication-Results does not record the client address")
    if boundary.hop.client_ip is None:
        return BoundaryAssessment("uploaded", reason="boundary Received field records no client address")
    if is_internal(address):  # sealed after an internal re-injection, not at the boundary: unbound, not tampered
        return BoundaryAssessment("uploaded", reason="sealed client address is internal (seal at the boundary MTA)")
    if not _same(address, boundary.hop.client_ip):
        return BoundaryAssessment(
            "uploaded", contradiction=True, reason="boundary Received address contradicts the sealed client address"
        )
    mail_from, helo = _identities(verdict.aar)
    evidence = SealedEvidence(
        sealer=verdict.sealer or claimed,
        aar=AuthResultsField(verdict.aar.index, verdict.aar.authserv_id, verdict.aar.results, trusted=True),
        client_ip=address,
        envelope_from=mail_from,
        helo=helo,
        sealed_at=_sealed_at(verdict.sealed_at),
    )
    return BoundaryAssessment("sealed", evidence=evidence, reason="boundary trace sealed by a trusted ARC sealer")
