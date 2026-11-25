"""DMARC evaluation (RFC 7489): policy discovery, tag parsing and identifier alignment.

* Discovery (s6.6.3): ``_dmarc.<From domain>``; only if *no* DMARC record exists there, ``_dmarc.<Organizational
  Domain>``. Records not starting with a ``v=DMARC1`` tag are discarded; if more than one record (or none)
  remains, no policy applies (result ``none``). A transient DNS failure at either step is ``temperror``.
* Tags (s6.3): ``p``/``sp`` must be ``none|quarantine|reject``. A missing/invalid ``p`` or an invalid ``sp``
  makes the record count as ``p=none`` when it carries a syntactically valid ``rua`` URI, otherwise the record
  is ignored (s6.6.3 step 6). Invalid ``pct``/``adkim``/``aspf`` fall back to their defaults (s6.3: "syntax
  errors in the remainder of the record SHOULD be discarded in favor of default values"). The version value is
  matched case-insensitively and ``p`` may appear anywhere after ``v`` - more lenient than the s6.4 ABNF, which
  only ever *adds* enforcement (a supplier's ``v=dmarc1; ... p=reject`` is honoured rather than ignored).
* Alignment (s3.1): relaxed = same Organizational Domain, strict = identical FQDN. SPF is aligned when SPF
  passed for an identity (MAIL FROM, or HELO for a null reverse-path) aligned with the From domain; DKIM is
  aligned when any signature with ``result=pass`` has an aligned ``d=``. DMARC passes if either is aligned.
* The From field must contain exactly one mailbox (s6.6.1). PayCheck evaluates a message with several From
  fields or mailboxes, or none, as ``permerror``: its visible author cannot be authenticated unambiguously. That
  outcome does not depend on DNS, so it takes precedence over a ``temperror`` (a sender could otherwise pick a
  first mailbox whose ``_dmarc`` lookup fails and have a permanent failure reported as a temporary one); the
  policy is still looked up, so the reported record and policy are unchanged.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from paycheck.contracts import AuthResult, DkimSignatureOutcome, DmarcOutcome, DmarcPolicy, SpfOutcome
from paycheck.interfaces import DnsResolver
from paycheck.provenance.domains import normalise_domain, org_domain

_POLICIES = {"none": DmarcPolicy.NONE, "quarantine": DmarcPolicy.QUARANTINE, "reject": DmarcPolicy.REJECT}
_URI_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:[^\s,!]+(?:![0-9]+[kmgtKMGT]?)?")
MAX_RECORD_CHARS = 4096


@dataclass(frozen=True, slots=True)
class DmarcRecord:
    policy: DmarcPolicy
    subdomain_policy: DmarcPolicy | None
    pct: int
    adkim: Literal["r", "s"]
    aspf: Literal["r", "s"]


@dataclass(frozen=True, slots=True)
class DmarcEvaluation:
    """Evaluation result; ``record_domain`` and ``effective_policy`` mirror the same fields of ``outcome``."""

    outcome: DmarcOutcome
    record_domain: str | None  # where the applied record was found
    effective_policy: DmarcPolicy | None  # sp for a subdomain covered by the org record, else p


def _tags(record: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        if not sep:
            if part.strip():
                out.append((part.strip().lower(), "\x00"))  # tag without "=": a syntax error
            continue
        out.append((key.strip().lower(), value.strip()))
    return out


def _is_dmarc(record: str) -> bool:
    tags = _tags(record[:MAX_RECORD_CHARS])
    return bool(tags) and tags[0][0] == "v" and tags[0][1].upper() == "DMARC1"


def parse_record(record: str) -> DmarcRecord | None:
    """Parse a selected DMARC record per s6.3 / s6.6.3 step 6; ``None`` means "ignore the record"."""
    values: dict[str, str] = {}
    for key, value in _tags(record[:MAX_RECORD_CHARS])[1:]:
        values.setdefault(key, value)
    policy = _POLICIES.get(values.get("p", "").lower())
    sp_raw = values.get("sp")
    sub = _POLICIES.get(sp_raw.lower()) if sp_raw is not None else None
    if policy is None or (sp_raw is not None and sub is None):
        rua = values.get("rua", "")
        if any(_URI_RE.fullmatch(u.strip()) for u in rua.split(",") if u.strip()):
            return DmarcRecord(DmarcPolicy.NONE, None, 100, "r", "r")
        return None
    pct_raw = values.get("pct", "100")
    pct = int(pct_raw) if pct_raw.isdigit() and int(pct_raw) <= 100 else 100
    adkim = values.get("adkim", "r").lower()
    aspf = values.get("aspf", "r").lower()
    return DmarcRecord(
        policy=policy,
        subdomain_policy=sub,
        pct=pct,
        adkim="s" if adkim == "s" else "r",
        aspf="s" if aspf == "s" else "r",
    )


def aligned(identifier: str | None, from_domain: str, mode: Literal["r", "s"]) -> bool:
    """RFC 7489 s3.1.1 / s3.1.2 identifier alignment of normalised domains."""
    ident = normalise_domain(identifier) if identifier else None
    if ident is None:
        return False
    if mode == "s":
        return ident == from_domain
    return org_domain(ident) == org_domain(from_domain)


def _discover(resolver: DnsResolver, from_domain: str, org: str) -> tuple[str, list[str], str]:
    """Return (status, candidate records, domain they were found at); status is ok|temperror."""
    first = resolver.query(f"_dmarc.{from_domain}", "TXT")
    if first.status == "servfail":
        return "temperror", [], from_domain
    records = [r for r in first.records if _is_dmarc(r)] if first.status == "ok" else []
    if records or org == from_domain:
        return "ok", records, from_domain
    second = resolver.query(f"_dmarc.{org}", "TXT")
    if second.status == "servfail":
        return "temperror", [], org
    return "ok", ([r for r in second.records if _is_dmarc(r)] if second.status == "ok" else []), org


def evaluate_dmarc(
    from_domain: str | None,
    *,
    from_ambiguous: bool,
    spf: SpfOutcome,
    dkim: Sequence[DkimSignatureOutcome],
    resolver: DnsResolver,
) -> DmarcEvaluation:
    """Evaluate DMARC for the (single) RFC5322.From domain. Never raises."""
    if from_domain is None:
        return DmarcEvaluation(DmarcOutcome(result=AuthResult.PERMERROR), None, None)
    org = org_domain(from_domain)
    status, records, found_at = _discover(resolver, from_domain, org)
    record = parse_record(records[0]) if status == "ok" and len(records) == 1 else None
    aspf: Literal["r", "s"] = record.aspf if record else "r"
    adkim: Literal["r", "s"] = record.adkim if record else "r"
    spf_aligned = spf.result is AuthResult.PASS and aligned(spf.domain, from_domain, aspf)
    dkim_aligned = any(sig.result is AuthResult.PASS and aligned(sig.domain, from_domain, adkim) for sig in dkim)
    if from_ambiguous:  # decided without DNS: permanent, whatever the lookup returned (module docstring)
        result = AuthResult.PERMERROR
    elif status == "temperror":
        result = AuthResult.TEMPERROR
    elif record is None:
        result = AuthResult.NONE
    else:
        result = AuthResult.PASS if (spf_aligned or dkim_aligned) else AuthResult.FAIL
    effective: DmarcPolicy | None = None
    record_domain = found_at if record is not None else None
    if record is not None:
        # RFC 7489 s6.3 / s6.6.3: a record found at the Organizational Domain governs a subdomain From with
        # sp= (falling back to p= when sp= is absent); a record at the From domain itself applies p=.
        effective = (record.subdomain_policy or record.policy) if found_at != from_domain else record.policy
    outcome = DmarcOutcome(
        result=result,
        from_domain=from_domain,
        org_domain=org,
        record_found=record is not None,
        record_domain=record_domain,
        policy=record.policy if record else None,
        subdomain_policy=record.subdomain_policy if record else None,
        effective_policy=effective,
        pct=record.pct if record else 100,
        spf_alignment=aspf,
        dkim_alignment=adkim,
        spf_aligned=spf_aligned,
        dkim_aligned=dkim_aligned,
    )
    return DmarcEvaluation(outcome, record_domain, effective)
