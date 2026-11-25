"""RFC 5322 / MIME message construction with deterministic bytes and DKIM signing as the last authoring step.

A message is assembled in the order real mail systems produce it:

1. the author's MUA writes the header block and MIME body (``multipart/mixed`` with a ``text/plain`` or
   ``multipart/alternative`` part and the invoice attachment);
2. the sending organisation's MSA stamps a submission ``Received:`` and its MTA DKIM-signs the message
   (``DKIM-Signature`` is prepended, so it sits above the submission hop);
3. intermediaries may *modify* it after signing (an outbound disclaimer gateway, a list that tags the subject),
   which is how the "DKIM broken" hard negatives arise;
4. relays/forwarders prepend their own ``Received:`` (and, for forwarders, their own Authentication-Results);
5. the client's boundary MTA ``mx.harbourside-accounts.example`` prepends the topmost ``Received:`` (showing
   the connecting IP and HELO) and, at final delivery, ``Return-Path:`` with the envelope sender.

The boundary MTA adds **no** Authentication-Results header: PayCheck evaluates SPF/DKIM/DMARC itself, so every
Authentication-Results field in a corpus message was written by someone else and must be ignored (RFC 8601
section 5). Boundaries, Message-IDs and queue ids are derived from the seed; all line endings are CRLF.
"""

from __future__ import annotations

import base64
import quopri
from dataclasses import dataclass, field
from datetime import datetime
from email.header import Header

from tools.corpus.common import AP_ADDRESS, BOUNDARY_MTA, rfc5322_date
from tools.corpus.dkim_support import DkimKey, sign_message
from tools.corpus.texts import Body

CRLF = "\r\n"


@dataclass(frozen=True)
class Attachment:
    filename: str
    media_type: str
    data: bytes


@dataclass(frozen=True)
class Signer:
    key: DkimKey
    headers: tuple[str, ...]
    canonicalization: tuple[str, str]
    body_length: bool = False


@dataclass
class MessageParts:
    """Everything needed to render one message; ``trace`` lists prepended fields top-first."""

    author_headers: list[tuple[str, str]]
    body: Body
    attachments: list[Attachment]
    boundary_seed: str
    submission_hop: str | None = None  # Received value added by the sender's MSA (below the signature)
    extra_top: list[tuple[str, str]] = field(default_factory=list)  # attacker-written fields above author headers


def encode_header(value: str) -> str:
    if value.isascii():
        return value
    return Header(value, "utf-8").encode(maxlinelen=998)


def address(display: str, addr: str) -> str:
    display = display.replace('"', "")
    needs_quotes = any(ch in display for ch in ',.;:<>@()[]\\')
    shown = f'"{display}"' if needs_quotes else display
    return f"{encode_header(shown) if not display.isascii() else shown} <{addr}>"


def fold(name: str, value: str) -> str:
    """Fold a header at spaces so physical lines stay under 78 characters (RFC 5322 section 2.2.3)."""
    line = f"{name}: {value}"
    if len(line) <= 78 or " " not in value:
        return line + CRLF
    out, current = [], f"{name}:"
    for word in value.split(" "):
        candidate = f"{current} {word}"
        if len(candidate) > 78 and current.strip() and not current.endswith(":"):
            out.append(current)
            current = f"\t{word}"
        else:
            current = candidate
    out.append(current)
    return CRLF.join(out) + CRLF


def _qp(text: str) -> str:
    encoded = quopri.encodestring(text.replace("\r\n", "\n").encode("utf-8"), quotetabs=False).decode("ascii")
    return encoded.replace("\n", CRLF)


def _b64(data: bytes) -> str:
    return base64.encodebytes(data).decode("ascii").replace("\n", CRLF)


def mime_body(parts: MessageParts, text_override: str | None = None, html_override: str | None = None) -> tuple[str, str]:
    """``(content-type header value, body)`` for the message; overrides model post-signature edits."""
    text = parts.body.text if text_override is None else text_override
    html = parts.body.html if html_override is None else html_override
    outer = f"----=_Part_{parts.boundary_seed}"
    inner = f"----=_Alt_{parts.boundary_seed[::-1]}"
    chunks = [f"This is a multi-part message in MIME format.{CRLF}{CRLF}", f"--{outer}{CRLF}"]
    if html is not None:
        chunks += [f'Content-Type: multipart/alternative; boundary="{inner}"{CRLF}{CRLF}',
                   f"--{inner}{CRLF}", f'Content-Type: text/plain; charset="utf-8"{CRLF}',
                   f"Content-Transfer-Encoding: quoted-printable{CRLF}{CRLF}", _qp(text), CRLF,
                   f"--{inner}{CRLF}", f'Content-Type: text/html; charset="utf-8"{CRLF}',
                   f"Content-Transfer-Encoding: quoted-printable{CRLF}{CRLF}", _qp(html), CRLF,
                   f"--{inner}--{CRLF}{CRLF}"]
    else:
        chunks += [f'Content-Type: text/plain; charset="utf-8"{CRLF}',
                   f"Content-Transfer-Encoding: quoted-printable{CRLF}{CRLF}", _qp(text), CRLF]
    for attachment in parts.attachments:
        chunks += [f"--{outer}{CRLF}",
                   f'Content-Type: {attachment.media_type}; name="{attachment.filename}"{CRLF}',
                   f'Content-Disposition: attachment; filename="{attachment.filename}"{CRLF}',
                   f"Content-Transfer-Encoding: base64{CRLF}{CRLF}", _b64(attachment.data)]
    chunks.append(f"--{outer}--{CRLF}")
    return f'multipart/mixed; boundary="{outer}"', "".join(chunks)


def render(parts: MessageParts, *, subject_override: str | None = None, text_override: str | None = None,
           html_override: str | None = None) -> bytes:
    """The message as its author's systems produce it (no trace fields above the submission hop)."""
    content_type, body = mime_body(parts, text_override, html_override)
    lines: list[str] = []
    for name, value in parts.extra_top:
        lines.append(fold(name, value))
    if parts.submission_hop:
        lines.append(fold("Received", parts.submission_hop))
    for name, value in parts.author_headers:
        if name == "Subject" and subject_override is not None:
            value = subject_override
        lines.append(fold(name, value))
    lines.append(f"Content-Type: {content_type}{CRLF}")
    return ("".join(lines) + CRLF + body).encode("ascii")


def dkim_header(message: bytes, signer: Signer, unix_time: int) -> bytes:
    return sign_message(message, signer.key, headers=list(signer.headers), canonicalization=signer.canonicalization,
                        unix_time=unix_time, body_length=signer.body_length)


def split_head(message: bytes) -> tuple[bytes, bytes]:
    head, _, body = message.partition(b"\r\n\r\n")
    return head + b"\r\n", body


def assemble(top_fields: list[str], dkim_fields: list[bytes], signed_or_modified: bytes) -> bytes:
    """Prepend trace fields (already folded, top-first) and DKIM signatures to an authored message."""
    return "".join(top_fields).encode("ascii") + b"".join(dkim_fields) + signed_or_modified


# ---------------------------------------------------------------------------------------------------
# Trace fields
# ---------------------------------------------------------------------------------------------------


def boundary_received(*, helo: str, rdns: str | None, ip: str, queue_id: str, received_at: datetime,
                      tls: bool = True) -> str:
    """Topmost Received field written by the client's boundary MTA (the only trusted trace field)."""
    literal = f"IPv6:{ip}" if ":" in ip else ip
    lines = [f"Received: from {helo} ({rdns or 'unknown'} [{literal}])",
             f"\tby {BOUNDARY_MTA} (Postfix) with {'ESMTPS' if tls else 'ESMTP'} id {queue_id}"]
    if tls:
        lines.append("\t(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)")
        lines.append("\t key-exchange X25519 server-signature RSA-PSS (2048 bits))")
        lines.append("\t(No client certificate requested)")
    lines.append(f"\tfor <{AP_ADDRESS}>; {rfc5322_date(received_at, zone_comment=True)}")
    return CRLF.join(lines) + CRLF


def relay_received(*, from_host: str, from_ip: str, by_host: str, queue_id: str, when: datetime, rcpt: str | None = None,
                   protocol: str = "ESMTPS", helo: str | None = None) -> str:
    literal = f"IPv6:{from_ip}" if ":" in from_ip else from_ip
    text = f"from {helo or from_host} ({from_host} [{literal}]) by {by_host} (Postfix) with {protocol} id {queue_id}"
    if rcpt:
        text += f" for <{rcpt}>"
    return f"{text}; {rfc5322_date(when)}"


def submission_received(*, client_name: str, client_ip: str, by_host: str, queue_id: str, when: datetime) -> str:
    literal = f"IPv6:{client_ip}" if ":" in client_ip else client_ip
    return f"from {client_name} (unknown [{literal}]) by {by_host} (Postfix) with ESMTPSA id {queue_id}; {rfc5322_date(when)}"


def fake_authentication_results(authserv_id: str, domain: str, rng_pick: int) -> str:
    """An attacker-written Authentication-Results claiming everything passed (must be ignored by verifiers)."""
    variants = (
        f"{authserv_id}; spf=pass smtp.mailfrom={domain}; dkim=pass header.d={domain}; dmarc=pass header.from={domain}",
        f"{authserv_id};\r\n\tdkim=pass (2048-bit key) header.d={domain} header.i=@{domain};"
        f"\r\n\tspf=pass smtp.mailfrom={domain};\r\n\tdmarc=pass (p=reject dis=none) header.from={domain}",
        f"{authserv_id}; dmarc=pass action=none header.from={domain}; spf=pass smtp.mailfrom={domain}",
    )
    return variants[rng_pick % len(variants)]


def header_line(name: str, value: str) -> str:
    """Pre-formatted field for :func:`assemble` (values containing CRLF are already folded)."""
    if CRLF in value:
        return f"{name}: {value}{CRLF}"
    return fold(name, value)
