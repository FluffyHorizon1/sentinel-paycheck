"""ARC (RFC 8617) chain validation - the protocol half of the T43 mitigation (policy: :mod:`.trust`).

Validator (RFC 8617 s5.2); every failure is permanent and yields ``fail``, DNS errors included (s5.2.1):

1. collect the ARC sets: none -> ``none``; an instance tag that is not the leading tag of the field (the ABNF
   of s4.1.1-s4.1.3 puts it first) or lies outside 1..50 (s4.2.1) -> ``fail``;
2. the highest-instance ARC-Seal (AS) reports ``cv=fail`` -> ``fail``;
3. structure: exactly one AAR, AMS and AS per instance, instances 1..N without gaps, ``cv=none`` for i=1 and
   ``cv=pass`` above; an AS carrying ``h=`` -> ``fail`` (s4.1.3), as does ``bh=`` (the AS has no body hash);
4. the most recent ARC-Message-Signature (AMS) must verify. It has DKIM-Signature semantics (s4.1.2): ``v=``
   is ignored, ``i=`` is the instance, ``c=`` defaults to ``simple/simple`` as in RFC 6376 s3.5; ARC fields
   must not be signed (s4.1.2), ``From`` must be (RFC 6376 s5.4), and unsigned content after ``l=`` is not
   accepted (RFC 6376 s8.2). Step 5 (``oldest-pass``) is optional and not needed here;
5. every AS from N down to 1 must verify over the AAR, AMS and AS of instances 1..i, in increasing instance
   order and AAR, AMS, AS within a set (s5.1.1), with relaxed header canonicalisation only (s4.1.3).

dkimpy 1.1.8's ``arc_verify`` was profiled first (``tests/provenance/test_arc.py::TestDkimpyArcAssumptions``)
and is not called at runtime: it checks ``t=``/``x=`` against the wall clock, rejects Ed25519 (its ARC
algorithm table only holds rsa-sha256, although RFC 8617 imports the RFC 6376 algorithm registry, which
includes RFC 8463), turns DNS and key errors into a bare ``False``, has no 50-set bound, verifies *every*
AMS (extra key lookups), reads the instance tag anywhere in the value, locates the AMS with a ``" i=N;"``
substring search (``IndexError`` otherwise), defaults a missing AMS ``c=`` to relaxed, and selects the fields
an AS covers by *position* (RFC 6376 bottom-up selection) instead of by instance number. The chain logic
therefore lives here, and each signature is checked the way :mod:`.dkim` checks DKIM: RSA through dkimpy's
``verify_sig`` fed by the DnsResolver-backed :class:`~.dkim.KeyFetcher` with a policy-checked key (RFC 8301:
rsa-sha1 and keys below 1024 bits fail), Ed25519 with ``cryptography`` over dkimpy's canonicalisation
(``dkim.hash_headers``). For an AS, dkimpy is handed the ARC fields ordered by instance, so that its
positional selection coincides with s5.1.1 ordering; the tests cross-check RSA chains against ``arc_verify``.

Bounds: at most :data:`MAX_ARC_DNS_QUERIES` key lookups and :data:`MAX_ARC_HEADER_BYTES` of ARC fields per
message, so a hostile chain of 50 sets cannot multiply work. Never raises.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

import dkim
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from dkim.canonicalization import CanonicalizationPolicy
from dkim.util import parse_tag_value

from paycheck.contracts import AuthResult
from paycheck.interfaces import DnsResolver
from paycheck.provenance.authres import AuthResultsField, parse_authentication_results
from paycheck.provenance.dkim import (
    _SILENT,
    MAX_SIGNED_HEADER_BYTES,
    MIN_RSA_BITS,
    SUPPORTED_ALGORITHMS,
    KeyFetcher,
    _check_times,
    _Key,
    _KeyTooSmall,
    _parse_key,
    _Verdict,
    _verify_ed25519,
    _verify_rsa,
)
from paycheck.provenance.dns import CountingResolver
from paycheck.provenance.domains import normalise_domain
from paycheck.provenance.message import HeaderField

AAR, AMS, AS = b"arc-authentication-results", b"arc-message-signature", b"arc-seal"
SET_ORDER = (AAR, AMS, AS)  # order within an ARC set when hashed for an AS (RFC 8617 s5.1.1)
MAX_INSTANCES = 50  # RFC 8617 s4.2.1
MAX_ARC_DNS_QUERIES = 5  # top AMS key + AS keys; real chains use 1-3 distinct keys
MAX_ARC_HEADER_BYTES = MAX_SIGNED_HEADER_BYTES
_INSTANCE_RE = re.compile(rb"\A\s*i\s*=\s*([0-9]{1,2})\s*;")  # 'instance' is the leading element (s4.1.1-s4.1.3)
_INSTANCE_TEXT_RE = re.compile(r"\A\s*i\s*=\s*([0-9]{1,2})\s*;")
_D_TAG_TEXT_RE = re.compile(r";\s*d\s*=\s*([^;\s]{1,253})")
_RELAXED = b"relaxed/relaxed"
_FAIL = AuthResult.FAIL  # any per-signature verdict ends the chain as "fail"; only the reason is kept


@dataclass(frozen=True, slots=True)
class ArcVerdict:
    """Chain Validation Status (RFC 8617 s4.4) and what the most recent ARC set asserts."""

    status: Literal["none", "pass", "fail"]
    instances: int = 0
    sealer: str | None = None  # normalised d= of the highest-instance ARC-Seal (only when status == "pass")
    sealed_at: int | None = None  # its t= (seconds since the epoch), when present
    aar: AuthResultsField | None = None  # its ARC-Authentication-Results, parsed as RFC 8601 (only on pass)
    reason: str = ""


def claimed_sealer(headers: Sequence[HeaderField]) -> str | None:
    """The *unverified* ``d=`` of the highest-instance ARC-Seal: a free pre-check before any DNS is spent."""
    best: tuple[int, str] | None = None
    for field in headers:
        if field.lname != "arc-seal":
            continue
        instance = _INSTANCE_TEXT_RE.match(field.value)
        domain = _D_TAG_TEXT_RE.search(field.value)
        if instance is None or domain is None:
            continue
        number = int(instance.group(1))
        if best is None or number > best[0]:
            best = (number, domain.group(1))
    return normalise_domain(best[1]) if best else None


def _tags(value: bytes, label: str) -> dict[bytes, bytes]:
    try:
        return parse_tag_value(value)
    except Exception as exc:
        raise _Verdict(_FAIL, f"{label}: malformed tag list") from exc


def _check_tags(sig: dict[bytes, bytes], required: Sequence[bytes], label: str, now: datetime) -> bytes:
    missing = [t.decode() for t in required if t not in sig]
    if missing:
        raise _Verdict(_FAIL, f"{label}: missing tag(s) " + ",".join(missing))
    algorithm = sig[b"a"].strip().lower()
    if algorithm not in SUPPORTED_ALGORITHMS:  # rsa-sha1 included (RFC 8301 s3.1)
        raise _Verdict(_FAIL, f"{label}: unacceptable signature algorithm")
    if normalise_domain(sig[b"d"].decode("latin-1").strip()) is None:
        raise _Verdict(_FAIL, f"{label}: invalid d=")
    _check_times(sig, now)  # against the arrival time, not the wall clock
    # dkimpy's remaining syntax checks (base64, q=, l=). Removed first: i= (an instance, not DKIM's AUID),
    # t=/x= (checked above), v= (ignored in an AMS, s4.1.2) and cv= (checked by the caller).
    unchecked = {k: v for k, v in sig.items() if k not in (b"i", b"t", b"x", b"v", b"cv")}
    try:
        dkim.validate_signature_fields(unchecked, [b"a", b"b", b"d", b"s"], False)
    except Exception as exc:
        raise _Verdict(_FAIL, f"{label}: failed syntax validation") from exc
    return algorithm


def _key(fetcher: KeyFetcher, sig: dict[bytes, bytes], algorithm: bytes, label: str) -> _Key:
    selector = sig[b"s"].decode("latin-1").strip()
    domain = normalise_domain(sig[b"d"].decode("latin-1").strip()) or ""
    status, records = fetcher.lookup(f"{selector}._domainkey.{domain}")
    if status != "ok" or not records:
        raise _Verdict(_FAIL, f"{label}: key lookup failed ({status})")  # permanent (s5.2.1)
    verdict = _Verdict(_FAIL, f"{label}: no usable key")
    for record in records[:3]:
        try:
            return _parse_key(record, algorithm)
        except _KeyTooSmall:
            verdict = _Verdict(_FAIL, f"{label}: RSA key below {MIN_RSA_BITS} bits (RFC 8301 s3.2)")
        except _Verdict as rejected:
            verdict = _Verdict(_FAIL, f"{label}: {rejected.reason}")
    raise verdict


def _verify(
    signer: dkim.ARC,
    headers: list[tuple[bytes, bytes]],
    sig: dict[bytes, bytes],
    include: list[bytes],
    sig_header: tuple[bytes, bytes],
    key: _Key,
    fetcher: KeyFetcher,
    label: str,
) -> None:
    if sum(len(k) + len(v) for k, v in headers) > MAX_ARC_HEADER_BYTES:
        raise _Verdict(_FAIL, f"{label}: covered header fields exceed the size bound")
    signer.headers = headers
    try:
        if key.kind != "ed25519":
            _verify_rsa(signer, sig, include, sig_header, fetcher, key)
        elif b"bh" in sig:  # AMS: body hash and header hash, exactly as for a DKIM-Signature
            _verify_ed25519(signer, sig, include, sig_header, key)
        else:  # AS: header hash only (s4.1.3)
            _verify_ed25519_seal(headers, sig, include, sig_header, key)
    except _Verdict as verdict:
        raise _Verdict(_FAIL, f"{label}: {verdict.reason}") from None


def _verify_ed25519_seal(
    headers: list[tuple[bytes, bytes]], sig: dict[bytes, bytes], include: list[bytes], sig_header: tuple[bytes, bytes], key: _Key
) -> None:
    """RFC 8463 s3 over the RFC 8617 s5.1.1 header hash (relaxed canonicalisation, no body)."""
    canon = CanonicalizationPolicy.from_c_value(_RELAXED)
    hasher = hashlib.sha256()
    dkim.hash_headers(hasher, canon, canon.canonicalize_headers(headers), list(include), sig_header, sig)
    try:
        signature = base64.b64decode(re.sub(rb"\s+", b"", sig[b"b"]), validate=True)
        Ed25519PublicKey.from_public_bytes(key.public).verify(signature, hasher.digest())
    except (InvalidSignature, ValueError, binascii.Error) as exc:
        raise _Verdict(_FAIL, "signature does not verify") from exc


def _verify_ams(
    signer: dkim.ARC, all_headers: list[tuple[bytes, bytes]], field: tuple[bytes, bytes], fetcher: KeyFetcher, now: datetime
) -> None:
    label = "ARC-Message-Signature"
    sig = _tags(field[1], label)
    algorithm = _check_tags(sig, (b"i", b"a", b"b", b"bh", b"d", b"h", b"s"), label, now)
    include = [h.strip().lower() for h in re.split(rb"\s*:\s*", sig[b"h"]) if h.strip()]
    if any(name in SET_ORDER for name in include):
        raise _Verdict(_FAIL, f"{label}: signs ARC header fields (RFC 8617 s4.1.2)")
    if b"from" not in include:
        raise _Verdict(_FAIL, f"{label}: From not signed (RFC 6376 s5.4)")
    if b"l" in sig:
        canon = CanonicalizationPolicy.from_c_value(sig.get(b"c", b"simple/simple"))
        if len(canon.canonicalize_body(signer.body)) > int(sig[b"l"]):
            raise _Verdict(_FAIL, f"{label}: unsigned content follows l= (RFC 6376 s8.2)")
    key = _key(fetcher, sig, algorithm, label)
    names = set(include)  # only fields named in h= can be hashed (bottom-up selection, RFC 6376 s5.4.2)
    covered = [h for h in all_headers if h[0].lower() in names]
    _verify(signer, covered, sig, include, field, key, fetcher, label)


def _verify_seal(
    signer: dkim.ARC,
    sets: dict[int, dict[bytes, tuple[bytes, bytes]]],
    instance: int,
    fetcher: KeyFetcher,
    now: datetime,
) -> None:
    label = f"ARC-Seal i={instance}"
    field = sets[instance][AS]
    sig = _tags(field[1], label)
    sig.pop(b"x", None)  # not an AS tag (s4.1.3: i, a, b, d, s, t, cv); ignored rather than enforced
    algorithm = _check_tags(sig, (b"i", b"a", b"b", b"cv", b"d", b"s"), label, now)
    key = _key(fetcher, sig, algorithm, label)
    sig[b"c"] = _RELAXED  # s4.1.3: only relaxed header canonicalisation; any c= in the AS is ignored
    # s5.1.1 order is AAR, AMS, AS of instance 1, then instance 2, ... up to the AAR and AMS of `instance`
    # (the AS being verified is the signature field itself). dkimpy selects same-name fields bottom-up, so
    # the fields are presented with the highest instance on top.
    ordered = [sets[j][name] for j in range(instance, 0, -1) for name in (AS, AMS, AAR)]
    include = [name for _ in range(instance) for name in SET_ORDER][:-1]
    _verify(signer, ordered, sig, include, field, key, fetcher, label)


def _parse_aar(value: bytes) -> AuthResultsField:
    text = value.decode("utf-8", errors="replace")
    payload = text.split(";", 1)[1] if ";" in text else ""  # drop the leading "i=N;"
    field = HeaderField(index=-1, name="ARC-Authentication-Results", lname="arc-authentication-results", value=payload)
    return parse_authentication_results(field)


def _collect(signer: dkim.ARC) -> tuple[dict[int, dict[bytes, list[tuple[bytes, bytes]]]], str | None]:
    sets: dict[int, dict[bytes, list[tuple[bytes, bytes]]]] = {}
    size = 0
    for name, value in signer.headers:
        lname = bytes(name).lower()
        if lname not in SET_ORDER:
            continue
        size += len(name) + len(value)
        if size > MAX_ARC_HEADER_BYTES:
            return sets, "ARC header fields exceed the size bound"
        match = _INSTANCE_RE.match(bytes(value))
        if match is None:
            return sets, "ARC header field without a leading instance tag (RFC 8617 s4.1)"
        instance = int(match.group(1))
        if not 1 <= instance <= MAX_INSTANCES:
            return sets, "ARC instance outside 1..50 (RFC 8617 s4.2.1)"
        sets.setdefault(instance, {}).setdefault(lname, []).append((bytes(name), bytes(value)))
    return sets, None


def verify_arc(raw: bytes, resolver: DnsResolver, *, now: datetime) -> ArcVerdict:
    """Validate the Authenticated Received Chain of ``raw`` (RFC 8617 s5.2) as of ``now``. Never raises."""
    try:
        signer = dkim.ARC(raw, logger=_SILENT, minkey=MIN_RSA_BITS, timeout=2)
    except Exception:
        has_arc = re.search(rb"(?im)^arc-(?:seal|message-signature|authentication-results)[ \t]*:", raw[: 1024 * 1024])
        return ArcVerdict(status="fail", reason="message not parseable") if has_arc else ArcVerdict(status="none")
    collected, problem = _collect(signer)
    count = max(collected, default=0)
    if problem is not None:
        return ArcVerdict(status="fail", instances=count, reason=problem)
    if not collected:
        return ArcVerdict(status="none")  # step 1
    if sorted(collected) != list(range(1, count + 1)):
        return ArcVerdict(status="fail", instances=count, reason="ARC instances are not continuous 1..N (s5.2 step 3)")
    sets: dict[int, dict[bytes, tuple[bytes, bytes]]] = {}
    for instance, fields in collected.items():
        if any(len(fields.get(name, ())) != 1 for name in SET_ORDER):
            return ArcVerdict(status="fail", instances=count, reason=f"ARC set i={instance} is not one AAR, AMS and AS (s4.2.1)")
        sets[instance] = {name: fields[name][0] for name in SET_ORDER}
    all_headers = [(bytes(k), bytes(v)) for k, v in signer.headers]
    try:
        seals = {i: _tags(sets[i][AS][1], f"ARC-Seal i={i}") for i in sets}
        if seals[count].get(b"cv", b"").strip().lower() == b"fail":
            return ArcVerdict(status="fail", instances=count, reason="most recent ARC-Seal reports cv=fail (s5.2 step 2)")
        for instance, seal in seals.items():
            if seal.get(b"cv", b"").strip().lower() != (b"none" if instance == 1 else b"pass"):
                return ArcVerdict(
                    status="fail", instances=count, reason=f"ARC-Seal i={instance} has an invalid cv= (s5.2 step 3)"
                )
            if b"h" in seal or b"bh" in seal:
                return ArcVerdict(status="fail", instances=count, reason=f"ARC-Seal i={instance} carries h= or bh= (s4.1.3)")
        fetcher = KeyFetcher(CountingResolver(resolver, max_queries=MAX_ARC_DNS_QUERIES, time_budget_s=None))
        _verify_ams(signer, all_headers, sets[count][AMS], fetcher, now)  # step 4
        for instance in range(count, 0, -1):  # step 6; the most recent seal first, so a forgery costs one lookup
            _verify_seal(signer, sets, instance, fetcher, now)
    except _Verdict as verdict:
        return ArcVerdict(status="fail", instances=count, reason=verdict.reason[:200])
    except Exception:  # any other dkimpy/crypto failure on hostile input is a chain failure (s5.2.1)
        return ArcVerdict(status="fail", instances=count, reason="ARC chain could not be processed")
    top = seals[count]
    stamp = top.get(b"t", b"").strip()
    return ArcVerdict(
        status="pass",
        instances=count,
        sealer=normalise_domain(top[b"d"].decode("latin-1").strip()),
        sealed_at=int(stamp) if stamp.isdigit() else None,
        aar=_parse_aar(sets[count][AAR][1]),
        reason="chain validated",
    )


__all__ = ["MAX_ARC_DNS_QUERIES", "MAX_INSTANCES", "ArcVerdict", "claimed_sealer", "verify_arc"]
