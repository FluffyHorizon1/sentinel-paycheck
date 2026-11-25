"""What an uploaded ``.eml`` *claims* about itself - stored in ``email_message`` before any analysis runs.

Ingestion records the evidence durably (transaction 1) before the provenance analyser decides what can be
trusted. This module extracts only the descriptive envelope - Message-ID, From address/display name/domain,
Reply-To and Return-Path domains, Subject, Date and the boundary MTA's arrival time - using the provenance
package's hardened, bounded parser (``paycheck.provenance.message``: total, size-checked, no recursion). No trust
decision is made here; SPF/DKIM/DMARC and impersonation findings come from ``analyse_message`` and are stored as
``email_authentication`` evidence in transaction 2.

Every value is control-character-free and truncated to its column's bound, so a hostile header can neither break
the insert nor smuggle terminal escapes into the console.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from paycheck.config import Settings
from paycheck.provenance.message import parse_address_list, parse_message, sanitise
from paycheck.provenance.received import find_boundary

MAX_ARRIVAL_LAG = timedelta(days=30)
_HEADER_LINE = re.compile(rb"^[\x21-\x39\x3b-\x7e]{1,76}[ \t]*:")


@dataclass(frozen=True)
class EmailMeta:
    rfc_message_id: str | None
    from_address: str | None
    from_display_name: str | None
    from_domain: str | None
    reply_to_domain: str | None
    return_path_domain: str | None
    subject: str | None
    sent_at: datetime | None
    received_at: datetime


def looks_like_rfc5322(data: bytes) -> bool:
    """Cheap structural check for an upload declared as e-mail: it must start with a header field."""
    head = data[:1024].lstrip(b"\r\n")
    return bool(_HEADER_LINE.match(head))


def _clip(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    cleaned = sanitise(value, limit)
    return cleaned or None


def _first_mailbox_domain(value: str | None) -> str | None:
    if not value:
        return None
    parsed = parse_address_list(value)
    return parsed.mailboxes[0].domain if parsed.mailboxes else None


def summarise_email(raw: bytes, settings: Settings, *, submitted_at: datetime) -> EmailMeta:
    """Descriptive header summary. ``received_at`` is the boundary MTA's timestamp when present and plausible
    (not after the upload, at most :data:`MAX_ARRIVAL_LAG` before it), otherwise the upload time."""
    parsed = parse_message(raw, settings)
    primary = parsed.from_mailboxes[0] if parsed.from_mailboxes else None
    reply_to = parsed.first("reply-to")
    return_path = parsed.first("return-path")
    message_id = parsed.first("message-id")
    boundary = find_boundary(parsed.headers, settings.boundary_mta_hosts)
    arrival = boundary.hop.timestamp if boundary.hop is not None else None
    received_at = submitted_at
    if arrival is not None and arrival.tzinfo is not None:
        arrival = arrival.astimezone(UTC)
        if submitted_at - MAX_ARRIVAL_LAG <= arrival <= submitted_at:
            received_at = arrival
    return EmailMeta(
        rfc_message_id=_clip(message_id.value if message_id else None, 998),
        from_address=_clip(primary.address if primary else None, 320),
        from_display_name=_clip(primary.display_name if primary else None, 256),
        from_domain=_clip(primary.domain if primary else None, 253),
        reply_to_domain=_clip(_first_mailbox_domain(reply_to.value if reply_to else None), 253),
        return_path_domain=_clip(_first_mailbox_domain(return_path.value if return_path else None), 253),
        subject=_clip(parsed.subject, 998),
        sent_at=parsed.date,
        received_at=received_at,
    )
