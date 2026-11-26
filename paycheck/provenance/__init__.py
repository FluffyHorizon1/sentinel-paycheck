"""Email provenance verification: :func:`analyse_message` (implements ``paycheck.interfaces.AnalyseMessage``).

Pipeline (every stage bounded; attacker input never decides what is trusted):

1. size check (``PayloadTooLarge`` - the only exception raised for any input) and hardened parsing
   (:mod:`.message`);
2. trust boundary (:mod:`.received`): walking ``Received`` from the top past ``settings.internal_mta_hosts``, the
   first other field must be written by ``settings.boundary_mta_hosts`` - otherwise there is no boundary, SPF is
   ``none`` and a header anomaly is reported (finding B4: every MX and front-end must be listed). A boundary field
   whose client is in ``settings.reinjection_clients`` leads down to the same host's field below (anomaly); any
   other internal-looking client means no boundary (finding B3-2). The boundary field
   yields the SMTP client address, HELO and arrival time; only fields *above* it are trusted (Return-Path,
   Authentication-Results from ``settings.trusted_authserv_ids`` - :mod:`.authres`);
3. boundary trust (threat T43, :mod:`.trust` over :mod:`.arc`): ``sealed`` when our own ARC seal vouches
   for the boundary trace, then SPF uses the sealed client address and MAIL FROM. With
   ``settings.provenance_trust_mode == "arc-required"`` an unsealed trace is not used at all: SPF is
   ``none`` ("boundary headers not sealed"), boundary Authentication-Results are ignored, and DMARC can
   pass only through aligned DKIM. ``"uploaded-headers"`` trusts the unsealed trace as in version 1;
4. SPF (:mod:`.spf`), DKIM (:mod:`.dkim`) and DMARC (:mod:`.dmarc`) computed by PayCheck itself through a
   per-message :class:`~.dns.CountingResolver` capped at ``settings.dns_max_queries_per_message``. Each
   stage gets a view that keeps the lookups of the later stages in reserve (5 DKIM keys, 2 DMARC records),
   so an expensive SPF record chosen by the sender cannot starve DMARC; trusted Authentication-Results are
   corroboration only;
5. header impersonation findings (:mod:`.headers`), social-engineering language (:mod:`.language`),
   lookalike detection against verified supplier domains (:mod:`.lookalike`) and domain age (:mod:`.registry`);
6. supplier match: an exact verified sender address (``SupplierDirectory.addresses``, the only way to match a
   sole trader on webmail) or a verified domain sharing the From Organizational Domain (never webmail);
7. mapping to :class:`~paycheck.contracts.ReasonCode` values.

Failure policy: each stage runs under a guard that converts an *unexpected* exception (a bug, not an
attacker-reachable outcome - the fuzz tests assert none occur) into its fail-closed fallback (``permerror``
/ unknown) and logs only the stage name and exception type, never message content.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from paycheck.contracts import (
    AuthResult,
    DkimSignatureOutcome,
    DmarcOutcome,
    DmarcPolicy,
    DomainIntel,
    HeaderFindings,
    LookalikeMatch,
    ProvenanceReport,
    ReasonCode,
    SpfOutcome,
)
from paycheck.errors import PayloadTooLarge
from paycheck.provenance.arc import MAX_ARC_DNS_QUERIES
from paycheck.provenance.authres import AuthResultsField, evaluate_trust
from paycheck.provenance.dkim import MAX_SIGNATURES, verify_dkim
from paycheck.provenance.dmarc import DmarcEvaluation, aligned, evaluate_dmarc
from paycheck.provenance.dns import DMARC_QUERIES, CountingResolver, stage_time_budget
from paycheck.provenance.domains import normalise_domain, org_domain
from paycheck.provenance.headers import FREE_WEBMAIL_DOMAINS, HeaderContext, analyse_headers, envelope_sender
from paycheck.provenance.language import URGENCY_REASON_THRESHOLD, LanguageFindings, analyse_language
from paycheck.provenance.lookalike import HOLD_THRESHOLD, find_lookalike
from paycheck.provenance.message import Mailbox, ParsedMessage, check_size, parse_message
from paycheck.provenance.received import Boundary, IPAddress, find_boundary
from paycheck.provenance.spf import SpfEvaluation, check_spf
from paycheck.provenance.trust import BoundaryAssessment, assess_boundary

if TYPE_CHECKING:  # pragma: no cover
    from paycheck.config import Settings
    from paycheck.interfaces import DnsResolver, DomainRegistry, SupplierDirectory

__all__ = ["ANALYSER_VERSION", "NEW_DOMAIN_DAYS", "analyse_message"]

# 1.1: ARC (T43), address match, DNS stages; 1.2: attachment digests (F9); 1.3: strict boundary walk with
# internal_mta_hosts (B4), full UTS #39 skeleton (B10), DMARC_TEMPERROR; 1.4: descent only for reinjection_clients
# (B3-2), Unicode 16/17 confusables as domain prototypes (B3-8)
ANALYSER_VERSION = "paycheck-provenance/1.4.0"
NEW_DOMAIN_DAYS = 90
_FAILING_DKIM = frozenset({AuthResult.FAIL, AuthResult.PERMERROR, AuthResult.TEMPERROR, AuthResult.NEUTRAL, AuthResult.POLICY})

logger = logging.getLogger(__name__)


def _guard[T](stage: str, action: Callable[[], T], fallback: Callable[[], T]) -> T:
    try:
        return action()
    except PayloadTooLarge:
        raise
    except Exception as exc:  # defensive: a bug must degrade to "not authenticated", never crash intake
        logger.warning("provenance stage %s failed (%s); using fail-closed fallback", stage, type(exc).__name__)
        return fallback()


def _address_keys(mailbox: Mailbox) -> tuple[str, ...]:
    """Lookup keys for ``SupplierDirectory.addresses`` (lower-case addresses; A-label and U-label domain forms)."""
    local = mailbox.local_part.lower()
    return tuple(dict.fromkeys((f"{local}@{mailbox.domain}", f"{local}@{mailbox.domain_unicode.lower()}")))


@dataclass(frozen=True, slots=True)
class _SpfInputs:
    client_ip: IPAddress | None
    mail_from: str | None  # "" = null reverse-path, None = unknown
    helo: str | None
    unavailable: str | None = None  # SPF is not evaluated: the explanation to report


def _spf_inputs(
    parsed: ParsedMessage,
    boundary: Boundary,
    assessment: BoundaryAssessment,
    trusted_auth: tuple[AuthResultsField, ...],
    *,
    strict: bool,
) -> _SpfInputs:
    """Where the SPF inputs come from, by boundary trust and ``provenance_trust_mode`` (threat T43).

    ============  ==================================================  ==========================================
    trust         ``uploaded-headers``                                ``arc-required``
    ============  ==================================================  ==========================================
    sealed        sealed address; sealed MAIL FROM and HELO, else     sealed address, MAIL FROM and HELO only
                  the trusted Return-Path / boundary Received
    uploaded      boundary Received and Return-Path (version 1)       not evaluated: "boundary headers not sealed"
    contradicted  not evaluated: the trace was edited after sealing   not evaluated: "boundary headers not sealed"
    absent        ``none``: no client address                         ``none``: no client address
    ============  ==================================================  ==========================================

    An absent boundary although ``Received`` fields exist (:attr:`Boundary.anomaly`, finding B4) is reported as
    "trust boundary unknown: <anomaly>", in both modes.
    """
    hop = boundary.hop
    if hop is None and boundary.anomaly is not None:
        return _SpfInputs(None, None, None, f"trust boundary unknown: {boundary.anomaly}")
    sealed = assessment.evidence if assessment.trust == "sealed" else None
    if sealed is not None:
        mail_from = sealed.envelope_from
        if mail_from is None and not strict:
            mail_from = envelope_sender(parsed, boundary, trusted_auth)
        helo = sealed.helo if sealed.helo is not None or strict or hop is None else hop.helo
        return _SpfInputs(sealed.client_ip, mail_from, helo)
    if hop is not None and (strict or assessment.contradiction):
        return _SpfInputs(
            None, None, None, "boundary headers not sealed" if strict else "boundary Received contradicts the ARC seal"
        )
    envelope = envelope_sender(parsed, boundary, trusted_auth)
    return _SpfInputs(hop.client_ip if hop else None, envelope, hop.helo if hop else None)


def _supplier_for(mailbox: Mailbox | None, directory: SupplierDirectory) -> int | None:
    """Supplier identified by the (single) From mailbox; ``None`` when unknown or ambiguous (fail closed).

    1. An exact verified sender address (``directory.addresses``). This is the only way a sole trader on a
       free webmail domain can be matched: anyone can open another mailbox there, so for webmail the full
       address *is* the identity. Matching is exact (local part case-insensitive, as mailbox providers
       treat it): no provider-specific folding of dots or ``+tags``, which would be wrong for other domains.
    2. Otherwise a verified domain sharing the From Organizational Domain - never a webmail domain.

    An address that names a supplier other than the one(s) its domain is verified for is a directory
    conflict and yields no match. Whether the From address is *authentic* is DMARC's business, not this match.
    """
    if mailbox is None:
        return None
    addresses = getattr(directory, "addresses", None) or {}
    by_address = {addresses[key] for key in _address_keys(mailbox) if key in addresses}
    target = org_domain(mailbox.domain)
    by_domain: set[int] = set()
    if target not in FREE_WEBMAIL_DOMAINS:  # a shared consumer domain can never identify one supplier
        for verified, supplier_id in directory.domains.items():
            name = normalise_domain(verified) if isinstance(verified, str) else None
            if name is not None and org_domain(name) == target:
                by_domain.add(supplier_id)
    if by_address:
        if len(by_address) != 1 or (by_domain and not by_address <= by_domain):
            return None
        return next(iter(by_address))
    return by_domain.pop() if len(by_domain) == 1 else None


def _reason_codes(
    parsed: ParsedMessage,
    spf: SpfOutcome,
    dkim: tuple[DkimSignatureOutcome, ...],
    dmarc: DmarcEvaluation,
    headers: HeaderFindings,
    lookalike: LookalikeMatch | None,
    intel: DomainIntel | None,
    matched_supplier_id: int | None,
    language: LanguageFindings,
) -> tuple[ReasonCode, ...]:
    codes: set[ReasonCode] = set()
    from_domain = headers.from_domain
    if spf.result in (AuthResult.FAIL, AuthResult.SOFTFAIL):
        codes.add(ReasonCode.SPF_FAIL)
    if not dkim:
        codes.add(ReasonCode.DKIM_MISSING)
    else:
        aligned_pass = from_domain is not None and any(
            s.result is AuthResult.PASS and aligned(s.domain, from_domain, "r") for s in dkim
        )
        if not aligned_pass and any(s.result in _FAILING_DKIM for s in dkim):
            codes.add(ReasonCode.DKIM_FAIL)
    if dmarc.outcome.result in (AuthResult.FAIL, AuthResult.PERMERROR):
        codes.add(ReasonCode.DMARC_FAIL)
    if dmarc.outcome.result is AuthResult.TEMPERROR:  # not authenticated: the From domain's policy was unreachable
        codes.add(ReasonCode.DMARC_TEMPERROR)
    if from_domain is not None and (dmarc.outcome.result is AuthResult.NONE or dmarc.effective_policy is DmarcPolicy.NONE):
        codes.add(ReasonCode.DMARC_WEAK_POLICY)
    if matched_supplier_id is None:
        codes.add(ReasonCode.SENDER_DOMAIN_UNKNOWN)
    if lookalike is not None and lookalike.score >= HOLD_THRESHOLD:
        codes.add(ReasonCode.LOOKALIKE_DOMAIN)
    if intel is not None and intel.age_days is not None and intel.age_days < NEW_DOMAIN_DAYS:
        codes.add(ReasonCode.NEW_DOMAIN)
    if headers.from_reply_to_mismatch:
        codes.add(ReasonCode.REPLY_TO_MISMATCH)
    if headers.return_path_mismatch:
        codes.add(ReasonCode.RETURN_PATH_MISMATCH)
    if headers.display_name_spoof:
        codes.add(ReasonCode.DISPLAY_NAME_SPOOF)
    if headers.free_webmail_sender:
        codes.add(ReasonCode.FREE_WEBMAIL)
    if headers.anomaly_count > 0:
        codes.add(ReasonCode.HEADER_ANOMALY)
    if language.urgency_score >= URGENCY_REASON_THRESHOLD:
        codes.add(ReasonCode.URGENCY_LANGUAGE)
    if language.bank_change:
        codes.add(ReasonCode.BANK_CHANGE_LANGUAGE)
    return tuple(code for code in ReasonCode if code in codes)


def _best_lookalike(parsed: ParsedMessage, directory: SupplierDirectory) -> LookalikeMatch | None:
    best: LookalikeMatch | None = None
    for domain in dict.fromkeys(mb.domain for mb in parsed.from_mailboxes):
        match = find_lookalike(domain, directory.domains)
        if match is not None and (best is None or match.score > best.score):
            best = match
    return best


def analyse_message(
    raw: bytes,
    *,
    directory: SupplierDirectory,
    resolver: DnsResolver,
    registry: DomainRegistry,
    settings: Settings,
    now: datetime,
) -> ProvenanceReport:
    """Analyse one untrusted ``.eml``. Raises only :class:`PayloadTooLarge` (and ``TypeError`` for non-bytes).

    ``now`` is the message arrival time (timezone-aware; naive values are taken as UTC). It drives DKIM
    ``t=``/``x=`` checks, the SPF ``%{t}`` macro, domain age and the Date-skew fallback, so replaying a
    historical corpus is deterministic.
    """
    if not isinstance(raw, bytes | bytearray | memoryview):
        raise TypeError("raw must be bytes")
    raw = bytes(raw)
    check_size(raw, settings)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    digest = hashlib.sha256(raw).hexdigest()
    strict = settings.provenance_trust_mode == "arc-required"
    dns = CountingResolver(resolver, max_queries=settings.dns_max_queries_per_message, time_budget_s=None)
    stage_s = stage_time_budget(settings)

    parsed = parse_message(raw, settings)
    boundary = _guard(
        "received",
        lambda: find_boundary(
            parsed.headers, settings.boundary_mta_hosts, settings.internal_mta_hosts, settings.reinjection_clients
        ),
        lambda: Boundary(None, None, 0, 0, anomaly="internal error"),
    )
    trusted_auth, ignored_auth = _guard(
        "authres",
        lambda: evaluate_trust(parsed.headers, settings.trusted_authserv_ids, boundary.trusted_index),
        lambda: ((), ()),
    )
    assessment = _guard(
        "arc",
        lambda: assess_boundary(
            raw,
            parsed,
            boundary,
            settings,
            dns.stage(reserve=MAX_SIGNATURES + DMARC_QUERIES, max_queries=MAX_ARC_DNS_QUERIES, time_budget_s=stage_s),
            now=now,
        ),
        lambda: BoundaryAssessment("uploaded" if boundary.hop else "absent", reason="internal error"),
    )
    sealed = assessment.evidence if assessment.trust == "sealed" else None
    hop = boundary.hop
    demoted: tuple[AuthResultsField, ...] = ()
    if strict:  # only sealed evidence counts; boundary A-R fields are unverifiable copies of it
        demoted, trusted_auth = trusted_auth, ((sealed.aar,) if sealed else ())
    elif sealed is not None:
        trusted_auth = (sealed.aar, *trusted_auth)
    inputs = _guard(
        "envelope",
        lambda: _spf_inputs(parsed, boundary, assessment, trusted_auth, strict=strict),
        lambda: _SpfInputs(None, None, None, "internal error"),
    )
    envelope = inputs.mail_from
    if inputs.unavailable is not None:
        spf_eval = SpfEvaluation(AuthResult.NONE, None, None, explanation=inputs.unavailable)  # no address, no identity
    else:
        spf_eval = _guard(
            "spf",
            lambda: check_spf(
                inputs.client_ip,
                inputs.mail_from,
                inputs.helo,
                dns.stage(reserve=MAX_SIGNATURES + DMARC_QUERIES, time_budget_s=stage_time_budget(settings, spf=True)),
                now=now,
                receiver=(hop.by_host if hop and hop.by_host else "unknown"),
            ),
            lambda: SpfEvaluation(AuthResult.PERMERROR, None, None, explanation="internal error"),
        )
    spf = spf_eval.outcome()
    corroboration = next((ar.first("spf") for ar in trusted_auth if ar.first("spf") is not None), None)
    if corroboration is not None:
        spf = spf.model_copy(update={"explanation": f"{spf.explanation}; boundary A-R spf={corroboration.result}"[:512]})
    if hop is not None and boundary.anomaly is not None:  # the boundary was reached through re-injection hops (B3-2)
        spf = spf.model_copy(update={"explanation": f"{spf.explanation}; {boundary.anomaly}"[:512]})

    primary = parsed.from_mailboxes[0] if parsed.from_mailboxes else None
    dkim = _guard(
        "dkim",
        lambda: verify_dkim(
            raw,
            dns.stage(reserve=DMARC_QUERIES, time_budget_s=stage_s),
            now=now,
            from_domain=primary.domain if primary else None,
        ),
        lambda: (),
    )
    ambiguous = parsed.from_header_count != 1 or len(parsed.from_mailboxes) != 1
    dmarc = _guard(
        "dmarc",
        lambda: evaluate_dmarc(
            primary.domain if primary else None,
            from_ambiguous=ambiguous,
            spf=spf,
            dkim=dkim,
            resolver=dns.stage(time_budget_s=stage_s),
        ),
        lambda: DmarcEvaluation(DmarcOutcome(result=AuthResult.PERMERROR), None, None),
    )
    matched = None if ambiguous else _guard("directory", lambda: _supplier_for(primary, directory), lambda: None)
    language = _guard(
        "language", lambda: analyse_language(parsed.subject, parsed.text), lambda: LanguageFindings(0.0, (), False, ())
    )
    passing = frozenset(s.domain for s in dkim if s.result is AuthResult.PASS and s.domain)
    # Header *heuristics* (Message-ID corroboration, Date skew) may read the unsealed trace in every mode: their
    # other input (Message-ID, Date) is written by the sender, so a forged trace can only suppress an anomaly
    # that the forger could avoid more simply, while ignoring it would flag every genuine upload. The seal's
    # own HELO and timestamp take precedence when present.
    heuristic_helo = (sealed.helo if sealed else None) or (hop.helo if hop else None)
    arrival = (sealed.sealed_at if sealed else None) or (hop.timestamp if hop else None)
    context = HeaderContext(
        boundary,
        trusted_auth,
        ignored_auth,
        envelope,
        matched,
        now,
        passing,
        trusted_helo=heuristic_helo,
        arrival=arrival,
        boundary_trust=assessment.trust,
        demoted_auth=len(demoted),
        seal_contradiction=assessment.contradiction,
    )
    headers = _guard(
        "headers",
        lambda: analyse_headers(parsed, context, directory, language),
        lambda: HeaderFindings(anomaly_count=1, boundary_trust=assessment.trust),
    )
    lookalike = _guard("lookalike", lambda: _best_lookalike(parsed, directory), lambda: None)
    if matched is not None and lookalike is not None and lookalike.candidate_domain == (primary.domain if primary else None):
        lookalike = None
    intel: DomainIntel | None = None
    if primary is not None:
        target = primary.domain
        intel = _guard(
            "registry",
            lambda: registry.lookup(org_domain(target), now=now),
            lambda: DomainIntel(domain=target, source="unknown"),
        )
        if not isinstance(intel, DomainIntel):  # a non-conforming registry implementation
            intel = DomainIntel(domain=target, source="unknown")

    reasons = _guard(
        "reasons",
        lambda: _reason_codes(parsed, spf, dkim, dmarc, headers, lookalike, intel, matched, language),
        lambda: (ReasonCode.HEADER_ANOMALY,),
    )
    return ProvenanceReport(
        message_sha256=digest,
        spf=spf,
        dkim=dkim,
        dmarc=dmarc.outcome,
        headers=headers,
        lookalike=lookalike,
        domain_intel=intel,
        matched_supplier_id=matched,
        attachment_sha256=parsed.attachment_sha256,
        reason_codes=reasons,
        analysed_at=now,
        analyser_version=ANALYSER_VERSION,
    )
