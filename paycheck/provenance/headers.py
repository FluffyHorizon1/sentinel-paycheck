"""Header-level impersonation and anomaly findings (:class:`paycheck.contracts.HeaderFindings`).

* **Organisation mismatches** - Reply-To and the envelope sender (Return-Path) are compared with the From
  domain by Organizational Domain (:func:`paycheck.provenance.domains.org_domain`, the same PSL function DMARC
  uses), so ``billing.acme.co.uk`` vs ``acme.co.uk`` is not a mismatch but ``acme.co.uk`` vs ``gmail.com``
  is. The envelope sender is the *trusted* one (see :func:`envelope_sender`); without a trustworthy value the
  topmost Return-Path is used for this comparison only (it never feeds SPF).
* **Display-name spoofing** - the display name contains a known supplier name (``SupplierDirectory.names``,
  legal-form words such as "Ltd" ignored, compared both literally and by confusable skeleton) while the
  address is not that supplier's; or the display name (or the RFC 2047-decoded From value, which catches
  "Mailsploit"-style encoded-word tricks) embeds an address different from the real one.
* **Free webmail** - curated list of consumer mailbox providers, matched on the Organizational Domain.
* **Message-ID** - RFC 5322 s3.6.4 makes the msg-id right-hand side the *generating host*, which for SME mail
  is usually the provider (``*.prod.outlook.com``, ``mail.gmail.com``). A mismatch is therefore only counted
  when the msg-id is malformed or host-local, or its domain is corroborated neither by the From organisation,
  a known platform, nor infrastructure that handled the message (see :func:`message_id_mismatch`).
* **anomaly_count** counts: multiple From fields; multiple From mailboxes; Message-ID domain mismatch;
  ``|Date - trusted arrival time| > 24 h``; missing/invalid Date; missing Message-ID; an ignored
  Authentication-Results field claiming ``pass``; plus four PayCheck extensions: no parseable From mailbox
  (RFC 5322 s3.6 requires one), a parser safety limit hit (header count, MIME depth or part count), a
  boundary Received field contradicting our own ARC seal (:mod:`.trust`, threat T43), and ``Received`` fields
  whose topmost non-internal one is not written by a boundary MTA (:attr:`.received.Boundary.anomaly`, finding B4).
* **boundary_trust**, the HELO identity and the arrival time come from the orchestrator (:mod:`.trust`); the
  sealed values take precedence. The two heuristics above read the boundary Received field even when it is
  unsealed (``arc-required`` mode): their other input is sender-written, so a forged trace could only hide
  an anomaly the forger can avoid anyway. In ``arc-required`` mode the boundary Authentication-Results
  fields that would otherwise be trusted are counted in ``untrusted_auth_results_ignored`` without being
  treated as injection attempts (they sit where our MTA writes them; they are merely unverifiable).
"""

from __future__ import annotations

import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from paycheck.contracts import HeaderFindings
from paycheck.interfaces import SupplierDirectory
from paycheck.provenance.authres import AuthResultsField, received_spf_envelope
from paycheck.provenance.domains import is_idn, mixed_script_domain, normalise_domain, org_domain
from paycheck.provenance.language import LanguageFindings
from paycheck.provenance.lookalike import skeleton
from paycheck.provenance.message import (
    MAX_ADDRESS_FIELDS,
    Anomaly,
    Mailbox,
    ParsedMessage,
    decode_rfc2047,
    find_embedded_addresses,
    parse_address_list,
)
from paycheck.provenance.received import Boundary

FREE_WEBMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com", "googlemail.com", "outlook.com", "outlook.co.uk", "hotmail.com", "hotmail.co.uk", "live.com",
        "live.co.uk", "msn.com", "yahoo.com", "yahoo.co.uk", "ymail.com", "rocketmail.com", "aol.com", "aol.co.uk",
        "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "protonmail.ch", "pm.me", "gmx.com",
        "gmx.co.uk", "gmx.net", "gmx.de", "mail.com", "zoho.com", "zohomail.com", "zohomail.eu", "yandex.com",
        "yandex.ru", "btinternet.com", "sky.com", "virginmedia.com", "talktalk.net", "ntlworld.com",
        "blueyonder.co.uk", "tiscali.co.uk", "fastmail.com", "tutanota.com", "tuta.io", "hushmail.com", "mail.ru",
    }
)  # fmt: skip

# Organizational Domains of platforms that generate Message-IDs on behalf of their customers.
MESSAGE_ID_PLATFORMS: frozenset[str] = frozenset(
    {
        "outlook.com", "office365.com", "microsoft.com", "exchangelabs.com", "hotmail.com", "live.com", "gmail.com",
        "google.com", "googlemail.com", "yahoo.com", "icloud.com", "me.com", "apple.com", "zoho.com", "zohomail.eu",
        "protonmail.com", "proton.me", "amazonses.com", "sendgrid.net", "mailgun.org", "mailgun.net",
        "mandrillapp.com", "mcsv.net", "mailchimp.com", "sparkpostmail.com", "postmarkapp.com", "mimecast.com",
        "messagelabs.com", "xero.com", "intuit.com", "quickbooks.com", "sage.com", "freeagent.com",
        "freshdesk.com", "zendesk.com", "hubspot.com", "salesforce.com", "smtp.com",
    }
)  # fmt: skip

# Special-use / host-local suffixes that never name a public mail platform (RFC 6761, RFC 6762, RFC 8375).
NON_PUBLIC_TLDS: frozenset[str] = frozenset(
    {"local", "localhost", "localdomain", "internal", "intranet", "lan", "home", "corp", "invalid", "arpa", "private"}
)
_LEGAL_WORDS = frozenset({"ltd", "limited", "plc", "llp", "lp", "inc", "incorporated", "co", "company", "the"})
DATE_SKEW_LIMIT_HOURS = 24.0


@dataclass(frozen=True, slots=True)
class HeaderContext:
    """Inputs derived by the orchestrator (all from trusted positions where it matters)."""

    boundary: Boundary
    trusted_auth: Sequence[AuthResultsField]
    ignored_auth: Sequence[AuthResultsField]
    envelope_from: str | None  # trusted envelope sender ("" = null reverse-path, None = unknown)
    matched_supplier_id: int | None
    now: datetime
    dkim_pass_domains: frozenset[str] = frozenset()  # d= of signatures that verified
    trusted_helo: str | None = None  # HELO identity: sealed AAR smtp.helo, else the boundary Received field
    arrival: datetime | None = None  # arrival time: sealed ARC-Seal t=, else the boundary Received date
    boundary_trust: Literal["sealed", "uploaded", "absent"] = "uploaded"
    demoted_auth: int = 0  # boundary A-R fields left unused because the boundary is unsealed (arc-required)
    seal_contradiction: bool = False  # the boundary Received address differs from the sealed one


def message_id_mismatch(parsed: ParsedMessage, from_org: str | None, context: HeaderContext) -> bool:
    """RFC 5322 s3.6.4: the msg-id right-hand side names the *generating host*, often the sender's platform.

    Anomalous when the msg-id is malformed or names a host-local domain (``.local``, ``localhost``... - typical
    of phishing kits and ad-hoc VPS mailers), or when its Organizational Domain is corroborated by none of: the
    From organisation, a known mail platform, or infrastructure that demonstrably handled this message (the
    HELO identity (sealed AAR or boundary Received field), a verifying DKIM ``d=``, the trusted envelope
    sender).
    """
    if not parsed.message_id_present:
        return False
    domain = parsed.message_id_domain
    if domain is None or domain.rsplit(".", 1)[-1] in NON_PUBLIC_TLDS:
        return True
    if from_org is None:
        return False
    mid_org = org_domain(domain)
    if mid_org == from_org or mid_org in MESSAGE_ID_PLATFORMS:
        return False
    corroborating = {org_domain(d) for d in context.dkim_pass_domains}
    if context.trusted_helo:
        corroborating.add(org_domain(context.trusted_helo))
    if context.envelope_from:
        envelope_domain = _domain_of(context.envelope_from)
        if envelope_domain:
            corroborating.add(org_domain(envelope_domain))
    return mid_org not in corroborating


def _normalise_name(text: str) -> str:
    folded = unicodedata.normalize("NFKC", text).casefold()
    cleaned = "".join(ch if ch.isalnum() else " " for ch in folded)
    return " ".join(cleaned.split())


def _supplier_name(name: str) -> str:
    tokens = [t for t in _normalise_name(name).split() if t not in _LEGAL_WORDS]
    return " ".join(tokens)


def display_name_findings(
    primary: Mailbox | None, raw_from_values: Sequence[str], directory: SupplierDirectory, matched_supplier_id: int | None
) -> tuple[bool, bool]:
    """Return (display_name_spoof, display_name_contains_address)."""
    if primary is None:
        return False, False
    embedded: set[str] = set(find_embedded_addresses(primary.display_name))
    for raw in raw_from_values:
        embedded.update(find_embedded_addresses(decode_rfc2047(raw)))
    contains_address = any(addr != primary.key for addr in embedded)
    name = _normalise_name(primary.display_name)
    spoof = contains_address
    if name:
        padded, padded_skeleton = f" {name} ", f" {skeleton(name)} "
        for supplier, supplier_id in directory.names.items():
            wanted = _supplier_name(supplier)
            if len(wanted.replace(" ", "")) < 5 or supplier_id == matched_supplier_id:
                continue
            if f" {wanted} " in padded or f" {skeleton(wanted)} " in padded_skeleton:
                spoof = True
                break
    return spoof, contains_address


def envelope_sender(parsed: ParsedMessage, boundary: Boundary, trusted_auth: Sequence[AuthResultsField]) -> str | None:
    """MAIL FROM as recorded *inside our trust boundary*; ``""`` = null reverse-path, ``None`` = unknown.

    Preference: Return-Path above the boundary (added at final delivery, RFC 5321 s4.4) > trusted A-R
    ``smtp.mailfrom`` > Received-SPF ``envelope-from`` above the boundary > Exim's ``envelope-from`` comment in
    the boundary Received field itself.
    """
    index = boundary.trusted_index
    if index is None:
        return None
    for field in parsed.fields("return-path"):
        if field.index < index:
            addresses = parse_address_list(field.value)
            if addresses.null_path:
                return ""
            if addresses.mailboxes:
                return addresses.mailboxes[0].address
            break
    for ar in trusted_auth:
        spf = ar.first("spf")
        if spf is not None:
            for key, value in spf.properties:
                if key == "smtp.mailfrom" and value:
                    return "" if value in ("<>", '""') else value
    spf_header = received_spf_envelope(parsed.headers, index)
    if spf_header is not None:
        return "" if spf_header in ("<>", "") else spf_header
    if boundary.hop is not None and boundary.hop.envelope_from is not None:
        value = boundary.hop.envelope_from
        return "" if value in ("<>", "") else value
    return None


def _domain_of(address: str) -> str | None:
    _, at, domain = address.rpartition("@")
    return normalise_domain(domain if at else address)


def analyse_headers(
    parsed: ParsedMessage, context: HeaderContext, directory: SupplierDirectory, language: LanguageFindings
) -> HeaderFindings:
    primary = parsed.from_mailboxes[0] if parsed.from_mailboxes else None
    from_org = org_domain(primary.domain) if primary else None

    reply_to: list[Mailbox] = []
    for field in parsed.fields("reply-to")[:MAX_ADDRESS_FIELDS]:
        reply_to.extend(parse_address_list(field.value).mailboxes)
    reply_to_domain = reply_to[0].domain if reply_to else None
    reply_mismatch = from_org is not None and any(org_domain(mb.domain) != from_org for mb in reply_to)

    if context.envelope_from is not None:
        return_path_domain = _domain_of(context.envelope_from) if context.envelope_from else None
    else:
        first = parsed.first("return-path")
        parsed_rp = parse_address_list(first.value) if first else None
        return_path_domain = parsed_rp.mailboxes[0].domain if parsed_rp and parsed_rp.mailboxes else None
    return_mismatch = from_org is not None and return_path_domain is not None and org_domain(return_path_domain) != from_org

    raw_from = [f.value for f in parsed.fields("from")]
    spoof, contains_address = display_name_findings(primary, raw_from, directory, context.matched_supplier_id)

    mid_mismatch = message_id_mismatch(parsed, from_org, context)

    skew: float | None = None
    if parsed.date is not None:
        reference = context.arrival or context.now
        try:
            skew = round((parsed.date - reference).total_seconds() / 3600.0, 3)
        except (TypeError, OverflowError):
            skew = None

    criteria = (
        parsed.from_header_count > 1,
        len(parsed.from_mailboxes) > 1,
        mid_mismatch,
        skew is not None and abs(skew) > DATE_SKEW_LIMIT_HOURS,
        parsed.date is None,
        not parsed.message_id_present,
        any(ar.claims_pass for ar in context.ignored_auth),
        primary is None,
        bool(parsed.anomalies & Anomaly.SEVERE),
        context.seal_contradiction,
        context.boundary.anomaly is not None,
    )
    return HeaderFindings(
        from_address=primary.address[:320] if primary else None,
        from_display_name=primary.display_name or None if primary else None,
        from_domain=primary.domain if primary else None,
        from_org_domain=from_org,
        reply_to_domain=reply_to_domain,
        return_path_domain=return_path_domain,
        multiple_from=parsed.from_header_count > 1,
        from_reply_to_mismatch=reply_mismatch,
        return_path_mismatch=return_mismatch,
        display_name_spoof=spoof,
        display_name_contains_address=contains_address,
        free_webmail_sender=from_org in FREE_WEBMAIL_DOMAINS if from_org else False,
        idn_from_domain=is_idn(primary.domain) if primary else False,
        mixed_script_from_domain=mixed_script_domain(primary.domain) if primary else False,
        message_id_domain_mismatch=mid_mismatch,
        date_skew_hours=skew,
        untrusted_auth_results_ignored=len(context.ignored_auth) + context.demoted_auth,
        received_hops=context.boundary.received_count,
        boundary_trust=context.boundary_trust,
        urgency_score=language.urgency_score,
        urgency_terms=language.urgency_terms,
        bank_change_language=language.bank_change,
        anomaly_count=sum(1 for c in criteria if c),
    )
