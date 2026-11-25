"""DKIM verification (RFC 6376) with RFC 8301 algorithm/key-size policy and RFC 8463 Ed25519 support.

dkimpy performs parsing, canonicalisation and RSA verification; this module wraps it with the policy and
robustness it lacks. Behaviour of dkimpy 1.1.8 was established empirically (see
``tests/provenance/test_dkim.py::TestDkimpyAssumptions``), not assumed:

* ``DKIM.verify()`` validates ``t=``/``x=`` against the **wall clock** (``time.time()`` with 10 h of slack).
  Replaying historical mail would then depend on when the replay runs, so we call the lower-level
  ``DKIM.verify_sig()`` after our own validation against the caller's ``now``: the verification time "should
  be the time that the message was first received" (RFC 6376 s3.5, ``x=``);
* dkimpy verifies ``rsa-sha1`` signatures and does **not** require ``From`` in ``h=`` on verification -
  both are enforced here (RFC 8301 s3.1 -> ``fail``; RFC 6376 s6.1.1 -> ``permerror``);
* ``verify_sig()`` turns DNS failures and key errors into a bare ``False``; our ``dnsfunc`` is backed by the
  :class:`DnsResolver` and records the DNS status, so servfail maps to ``temperror`` and missing keys to
  ``permerror`` rather than to an indistinguishable "fail";
* dkimpy's Ed25519 support needs PyNaCl, which is not a project dependency. Ed25519-SHA256 (RFC 8463) is
  verified with ``cryptography`` over the digest produced by dkimpy's own canonicalisation and header
  selection (``dkim.hash_headers``), mirroring ``verify_sig_process`` - checked against the RFC 8463
  Appendix A test vector and cross-checked against dkimpy on RSA signatures;
* malformed tags escape as ``IndexError`` (``i=`` equal to ``d=``), ``binascii.Error`` (bad ``b=``) and
  others besides ``DKIMException``; every exception is caught and mapped to ``permerror``;
* dkimpy canonicalises *every* header field for each signature; fields not named in any ``h=`` are dropped
  first (semantics-preserving) and the remaining signed set is capped at 256 KiB (``permerror`` beyond).

Additional policy (fail closed):

* RSA keys below 1024 bits -> ``fail`` (RFC 8301 s3.2); above 8192 bits or with an implausible public
  exponent -> ``permerror`` (bounds the pure-Python modular exponentiation an attacker's key can demand);
* ``x=`` in the past -> ``fail``; ``t=`` more than 15 minutes in the future -> ``fail``; ``x`` < ``t`` ->
  ``permerror`` (RFC 6376 s3.5);
* ``l=`` with unsigned content appended after the signed prefix -> ``policy`` (RFC 6376 s8.2: anyone can
  append text, e.g. new bank details, to a genuinely signed message);
* key record ``h=`` without sha256, ``s=`` without ``email``/``*`` or ``t=s`` with a subdomain ``i=`` make
  that key unusable (RFC 6376 s3.6.1). ``t=y`` (testing) is recorded in ``reason`` but does not change the
  cryptographic result - PayCheck records evidence, it does not make delivery decisions.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

import dkim
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from dkim.canonicalization import CanonicalizationPolicy
from dkim.crypto import parse_public_key
from dkim.util import parse_tag_value

from paycheck.contracts import AuthResult, DkimSignatureOutcome
from paycheck.interfaces import DnsResolver
from paycheck.provenance.domains import is_subdomain_or_equal, normalise_dns_name, normalise_domain, org_domain

MAX_SIGNATURES = 5
MAX_KEY_CANDIDATES = 3
MAX_SIGNED_HEADERS = 100
MIN_RSA_BITS = 1024
MAX_RSA_BITS = 8192
MAX_RSA_EXPONENT_BITS = 64
FUTURE_TOLERANCE_S = 900
MAX_SIGNED_HEADER_BYTES = 256 * 1024  # total size of fields any signature could hash
_H_TAG_RE = re.compile(rb"(?:^|;)\s*h\s*=([^;]*)")
_D_TAG_RE = re.compile(rb"(?:^|;)\s*d\s*=\s*([^;\s]{1,253})")
SUPPORTED_ALGORITHMS = frozenset({b"rsa-sha256", b"ed25519-sha256"})
_REQUIRED_TAGS = (b"v", b"a", b"b", b"bh", b"d", b"h", b"s")

_SILENT = logging.getLogger("paycheck.provenance.dkimpy")
_SILENT.addHandler(logging.NullHandler())
_SILENT.propagate = False  # dkimpy logs header and key material; never let it reach application logs
_SILENT.setLevel(logging.CRITICAL + 10)


class _Verdict(Exception):
    def __init__(self, result: AuthResult, reason: str) -> None:
        super().__init__(reason)
        self.result = result
        self.reason = reason


@dataclass(frozen=True, slots=True)
class _Key:
    kind: str  # "rsa" | "ed25519"
    bits: int
    record: bytes  # sanitised record handed to dkimpy ("v=DKIM1; k=rsa; p=...")
    public: bytes  # raw key bytes (Ed25519) or DER (RSA)
    testing: bool
    strict: bool


class KeyFetcher:
    """dkimpy ``dnsfunc`` backed by a :class:`DnsResolver`.

    dkimpy calls ``dnsfunc(name, timeout=...)`` with ``b"<s>._domainkey.<d>."``. The fetcher validates the
    attacker-supplied name, queries TXT through the per-message resolver and records the DNS status.
    ``selected`` pins the (already policy-checked) record that dkimpy will receive.
    """

    def __init__(self, resolver: DnsResolver) -> None:
        self._resolver = resolver
        self.status: str | None = None
        self.records: tuple[str, ...] = ()
        self.selected: bytes | None = None

    def lookup(self, name: str) -> tuple[str, tuple[str, ...]]:
        qname = normalise_dns_name(name)
        if qname is None:
            self.status = "invalid"
            return self.status, ()
        answer = self._resolver.query(qname, "TXT")
        self.status, self.records = answer.status, answer.records
        return self.status, self.records

    def __call__(self, name: bytes, timeout: int = 5) -> bytes | None:
        if self.selected is not None:
            return self.selected
        try:
            text = name.decode("ascii")
        except (UnicodeDecodeError, AttributeError):
            self.status = "invalid"
            return None
        status, records = self.lookup(text)
        return records[0].encode("ascii", "replace") if status == "ok" and records else None


def _text(value: bytes | None, limit: int) -> str | None:
    if value is None:
        return None
    return "".join(ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in value.decode("latin-1"))[:limit].strip()


def _parse_key(record: str, algorithm: bytes) -> _Key:
    """Parse and policy-check one key record (RFC 6376 s3.6.1, RFC 8301, RFC 8463)."""
    try:
        tags = parse_tag_value(record.encode("ascii"))
    except Exception as exc:
        raise _Verdict(AuthResult.PERMERROR, "malformed key record") from exc
    version = tags.get(b"v")
    if version is not None and version != b"DKIM1":
        raise _Verdict(AuthResult.PERMERROR, "key record version is not DKIM1")
    kind = tags.get(b"k", b"rsa").lower()
    hashes = tags.get(b"h")
    if hashes is not None and b"sha256" not in [h.strip().lower() for h in hashes.split(b":")]:
        raise _Verdict(AuthResult.PERMERROR, "key does not permit sha256 (key h= tag)")
    services = tags.get(b"s")
    if services is not None and not {s.strip() for s in services.split(b":")} & {b"email", b"*"}:
        raise _Verdict(AuthResult.PERMERROR, "key not valid for email (key s= tag)")
    flags = {f.strip().lower() for f in tags.get(b"t", b"").split(b":")}
    p = tags.get(b"p")
    if p is None:
        raise _Verdict(AuthResult.PERMERROR, "key record has no p= tag")
    p = re.sub(rb"\s+", b"", p)
    if not p:
        raise _Verdict(AuthResult.PERMERROR, "key revoked (empty p=, RFC 6376 s3.6.1)")
    try:
        raw = base64.b64decode(p)
    except (binascii.Error, ValueError) as exc:
        raise _Verdict(AuthResult.PERMERROR, "key p= is not base64") from exc
    expected = b"rsa" if algorithm == b"rsa-sha256" else b"ed25519"
    if kind != expected:
        raise _Verdict(AuthResult.PERMERROR, "key type does not match a= (RFC 6376 s6.1.3)")
    if kind == b"ed25519":
        if len(raw) != 32:
            raise _Verdict(AuthResult.PERMERROR, "Ed25519 key is not 32 octets (RFC 8463 s4)")
        return _Key("ed25519", 256, b"", raw, b"y" in flags, b"s" in flags)
    try:
        parsed = parse_public_key(raw)
        modulus, exponent = int(parsed["modulus"]), int(parsed["publicExponent"])
    except Exception as exc:
        raise _Verdict(AuthResult.PERMERROR, "unparseable RSA public key") from exc
    bits = modulus.bit_length()
    if bits > MAX_RSA_BITS:
        raise _Verdict(AuthResult.PERMERROR, f"RSA key larger than {MAX_RSA_BITS} bits not verified")
    if exponent < 3 or exponent % 2 == 0 or exponent.bit_length() > MAX_RSA_EXPONENT_BITS:
        raise _Verdict(AuthResult.PERMERROR, "implausible RSA public exponent")
    record_for_dkimpy = b"v=DKIM1; k=rsa; p=" + p
    key = _Key("rsa", bits, record_for_dkimpy, raw, b"y" in flags, b"s" in flags)
    if bits < MIN_RSA_BITS:
        raise _KeyTooSmall(key)
    return key


class _KeyTooSmall(Exception):
    def __init__(self, key: _Key) -> None:
        super().__init__("RSA key too small")
        self.key = key


def _check_times(sig: dict[bytes, bytes], now: datetime) -> None:
    now_s = int((now if now.tzinfo else now.replace(tzinfo=UTC)).timestamp())
    t_sign: int | None = None
    if b"t" in sig:
        if not re.fullmatch(rb"\d{1,12}", sig[b"t"]):
            raise _Verdict(AuthResult.PERMERROR, "t= is not a decimal timestamp")
        t_sign = int(sig[b"t"])
        if t_sign > now_s + FUTURE_TOLERANCE_S:
            raise _Verdict(AuthResult.FAIL, "signature timestamp t= is in the future")
    if b"x" in sig:
        if not re.fullmatch(rb"\d{1,12}", sig[b"x"]):
            raise _Verdict(AuthResult.PERMERROR, "x= is not a decimal timestamp")
        x_sign = int(sig[b"x"])
        if t_sign is not None and x_sign < t_sign:
            raise _Verdict(AuthResult.PERMERROR, "x= is earlier than t= (RFC 6376 s3.5)")
        if x_sign < now_s:
            raise _Verdict(AuthResult.FAIL, "signature expired (x=)")


def _digests(
    signer: dkim.DKIM, sig: dict[bytes, bytes], include: list[bytes], sig_header: tuple[bytes, bytes]
) -> tuple[bytes, bytes, int]:
    """(computed body hash, header-hash digest, canonical body length) exactly as dkimpy computes them."""
    canon = CanonicalizationPolicy.from_c_value(sig.get(b"c", b"simple/simple"))
    body = canon.canonicalize_body(signer.body)
    full_length = len(body)
    if b"l" in sig:
        body = body[: int(sig[b"l"])]
    body_hash = hashlib.sha256(body).digest()
    headers_to_hash = list(include)
    if b"from" in headers_to_hash:
        headers_to_hash.append(b"from")  # dkimpy's defence against From injection (bug#644046)
    hasher = hashlib.sha256()
    dkim.hash_headers(hasher, canon, canon.canonicalize_headers(signer.headers), headers_to_hash, sig_header, sig)
    return body_hash, hasher.digest(), full_length


def signed_digest(raw: bytes, index: int = 0) -> bytes:
    """Header-hash digest of signature ``index`` (test hook for the dkimpy cross-check)."""
    signer = dkim.DKIM(raw, logger=_SILENT)
    headers = [(k, v) for k, v in signer.headers if k.lower() == b"dkim-signature"]
    sig = parse_tag_value(headers[index][1])
    include = [h.lower() for h in re.split(rb"\s*:\s*", sig[b"h"])]
    return _digests(signer, sig, include, headers[index])[1]


def _verify_ed25519(
    signer: dkim.DKIM, sig: dict[bytes, bytes], include: list[bytes], sig_header: tuple[bytes, bytes], key: _Key
) -> None:
    body_hash, digest, _ = _digests(signer, sig, include, sig_header)
    if body_hash != base64.b64decode(re.sub(rb"\s+", b"", sig[b"bh"])):
        raise _Verdict(AuthResult.FAIL, "body hash mismatch")
    signature = base64.b64decode(re.sub(rb"\s+", b"", sig[b"b"]))
    try:
        Ed25519PublicKey.from_public_bytes(key.public).verify(signature, digest)  # RFC 8463 s3
    except (InvalidSignature, ValueError) as exc:
        raise _Verdict(AuthResult.FAIL, "signature does not verify") from exc


def _verify_rsa(
    signer: dkim.DKIM,
    sig: dict[bytes, bytes],
    include: list[bytes],
    sig_header: tuple[bytes, bytes],
    fetcher: KeyFetcher,
    key: _Key,
) -> None:
    fetcher.selected = key.record
    try:
        ok = signer.verify_sig(sig, list(include), sig_header, fetcher)
    except dkim.ValidationError as exc:
        if str(exc).startswith("body hash mismatch"):
            raise _Verdict(AuthResult.FAIL, "body hash mismatch") from exc
        raise _Verdict(AuthResult.PERMERROR, "signature failed validation") from exc
    finally:
        fetcher.selected = None
    if not ok:
        raise _Verdict(AuthResult.FAIL, "signature does not verify")


@dataclass
class _Meta:
    domain: str | None = None
    selector: str | None = None
    algorithm: str | None = None
    key_bits: int | None = None
    signed_headers: tuple[str, ...] = ()
    body_length_limited: bool = False
    from_signed: bool = False
    from_oversigned: bool = False

    def outcome(self, result: AuthResult, reason: str) -> DkimSignatureOutcome:
        return DkimSignatureOutcome(
            result=result,
            domain=self.domain,
            selector=self.selector,
            algorithm=self.algorithm,
            key_bits=self.key_bits,
            signed_headers=self.signed_headers,
            body_length_limited=self.body_length_limited,
            from_signed=self.from_signed,
            from_oversigned=self.from_oversigned,
            reason=reason[:256],
        )


def _verify_one(
    signer: dkim.DKIM, sig_header: tuple[bytes, bytes], resolver: DnsResolver, now: datetime, from_count: int
) -> DkimSignatureOutcome:
    meta = _Meta()
    notes: list[str] = []
    try:
        try:
            sig = parse_tag_value(sig_header[1])
        except Exception as exc:
            raise _Verdict(AuthResult.PERMERROR, "malformed DKIM-Signature tag list") from exc
        meta.algorithm = _text(sig.get(b"a"), 32)
        meta.selector = _text(sig.get(b"s"), 253)
        d_raw = _text(sig.get(b"d"), 253)
        meta.domain = normalise_domain(d_raw) if d_raw else None
        include = [h.strip().lower() for h in re.split(rb"\s*:\s*", sig.get(b"h", b"")) if h.strip()]
        meta.signed_headers = tuple(_text(h, 64) or "?" for h in include[:MAX_SIGNED_HEADERS])
        signed_from = include.count(b"from")
        meta.from_signed = signed_from > 0
        meta.from_oversigned = signed_from > from_count
        meta.body_length_limited = b"l" in sig

        missing = [t.decode() for t in _REQUIRED_TAGS if t not in sig]
        if missing:
            raise _Verdict(AuthResult.PERMERROR, "missing required tag(s): " + ",".join(missing))
        if sig[b"v"].strip() != b"1":
            raise _Verdict(AuthResult.PERMERROR, "unsupported DKIM-Signature version")
        algorithm = sig[b"a"].strip().lower()
        if algorithm == b"rsa-sha1":
            raise _Verdict(AuthResult.FAIL, "rsa-sha1 is not acceptable (RFC 8301 s3.1)")
        if algorithm not in SUPPORTED_ALGORITHMS:
            raise _Verdict(AuthResult.PERMERROR, "unsupported signature algorithm")
        if not meta.from_signed:
            raise _Verdict(AuthResult.PERMERROR, "From header field not signed (RFC 6376 s6.1.1)")
        if len(include) > MAX_SIGNED_HEADERS:
            raise _Verdict(AuthResult.PERMERROR, "too many signed header fields")
        if meta.domain is None:
            raise _Verdict(AuthResult.PERMERROR, "invalid d= domain")
        identity_domain = meta.domain
        if b"i" in sig:
            _local, at, i_domain = sig[b"i"].decode("latin-1").rpartition("@")
            i_norm = normalise_domain(i_domain) if at else None
            if i_norm is None or not is_subdomain_or_equal(i_norm, meta.domain):
                raise _Verdict(AuthResult.PERMERROR, "i= is not within d= (RFC 6376 s3.5)")
            identity_domain = i_norm
        _check_times(sig, now)
        unchecked = {k: v for k, v in sig.items() if k not in (b"t", b"x")}
        try:
            dkim.validate_signature_fields(unchecked)  # base64 syntax, q=, l=, v= (no wall-clock checks)
        except Exception as exc:
            raise _Verdict(AuthResult.PERMERROR, "signature failed syntax validation") from exc

        fetcher = KeyFetcher(resolver)
        status, records = fetcher.lookup(f"{meta.selector}._domainkey.{meta.domain}")
        if status == "servfail":
            raise _Verdict(AuthResult.TEMPERROR, "key lookup failed (DNS)")
        if status != "ok" or not records:
            raise _Verdict(AuthResult.PERMERROR, "no key record for selector")

        verdicts: list[_Verdict] = []
        for record in records[:MAX_KEY_CANDIDATES]:
            try:
                try:
                    key = _parse_key(record, algorithm)
                except _KeyTooSmall as small:
                    meta.key_bits = small.key.bits
                    raise _Verdict(AuthResult.FAIL, f"RSA key below {MIN_RSA_BITS} bits (RFC 8301 s3.2)") from None
                meta.key_bits = key.bits
                if key.strict and identity_domain != meta.domain:
                    raise _Verdict(AuthResult.PERMERROR, "key t=s forbids a subdomain i=")
                if key.kind == "ed25519":
                    _verify_ed25519(signer, sig, include, sig_header, key)
                else:
                    _verify_rsa(signer, sig, include, sig_header, fetcher, key)
                if key.testing:
                    notes.append("key in testing mode (t=y)")
                if key.kind == "rsa" and key.bits < 2048:
                    notes.append("RSA key below 2048 bits (RFC 8301 s3.2 SHOULD)")
                break
            except _Verdict as verdict:
                verdicts.append(verdict)
        else:
            # every candidate failed: report a cryptographic failure in preference to a key error
            failing = [v for v in verdicts if v.result is AuthResult.FAIL]
            raise (failing or verdicts or [_Verdict(AuthResult.PERMERROR, "no usable key")])[0]

        if meta.body_length_limited:
            canon = CanonicalizationPolicy.from_c_value(sig.get(b"c", b"simple/simple"))
            if len(canon.canonicalize_body(signer.body)) > int(sig[b"l"]):
                raise _Verdict(AuthResult.POLICY, "unsigned content follows the l= signed prefix (RFC 6376 s8.2)")
            notes.append("body length limit l= covers the whole body")
        return meta.outcome(AuthResult.PASS, "; ".join(["signature verified", *notes]))
    except _Verdict as verdict:
        return meta.outcome(verdict.result, verdict.reason)
    except Exception:  # any other dkimpy/crypto failure on hostile input
        return meta.outcome(AuthResult.PERMERROR, "signature could not be processed")


def _select(sig_headers: list[tuple[bytes, bytes]], from_domain: str | None) -> list[tuple[bytes, bytes]]:
    """Choose at most MAX_SIGNATURES fields, those whose d= shares the From Organizational Domain first.

    Output keeps header order. Without this, prepending junk signatures could push the one signature that
    matters for DMARC out of the verified set.
    """
    if len(sig_headers) <= MAX_SIGNATURES:
        return sig_headers
    target = org_domain(from_domain) if from_domain else None

    def aligned(value: bytes) -> bool:
        match = _D_TAG_RE.search(value)
        domain = normalise_domain(match.group(1).decode("latin-1").strip()) if match else None
        return target is not None and domain is not None and org_domain(domain) == target

    order = sorted(range(len(sig_headers)), key=lambda i: (not aligned(sig_headers[i][1]), i))
    return [sig_headers[i] for i in sorted(order[:MAX_SIGNATURES])]


def verify_dkim(
    raw: bytes, resolver: DnsResolver, *, now: datetime, from_domain: str | None = None
) -> tuple[DkimSignatureOutcome, ...]:
    """Verify up to :data:`MAX_SIGNATURES` DKIM-Signature fields (header order; see :func:`_select`). Never raises."""
    try:
        signer = dkim.DKIM(raw, logger=_SILENT, minkey=MIN_RSA_BITS, timeout=2)
    except Exception:
        count = len(re.findall(rb"(?im)^dkim-signature[ \t]*:", raw[: 1024 * 1024]))
        return tuple(
            DkimSignatureOutcome(result=AuthResult.PERMERROR, reason="message headers not parseable for DKIM")
            for _ in range(min(count, MAX_SIGNATURES))
        )
    sig_headers: Sequence[tuple[bytes, bytes]] = _select(
        [(bytes(k), bytes(v)) for k, v in signer.headers if k.lower() == b"dkim-signature"], from_domain
    )
    if not sig_headers:
        return ()
    from_count = sum(1 for k, _ in signer.headers if k.lower() == b"from")
    # Only fields named in some h= can ever be hashed, and dkimpy selects instances per name from the
    # bottom (RFC 6376 s5.4.2), so dropping every other field is semantics-preserving. It stops a flood of
    # unsigned fields (e.g. Received) from multiplying dkimpy's canonicalisation work.
    names = {b"dkim-signature"}
    for _, value in sig_headers:
        match = _H_TAG_RE.search(value)
        if match:
            names.update(n.strip().lower() for n in match.group(1).split(b":") if n.strip())
    signer.headers = [h for h in signer.headers if h[0].lower() in names]
    if sum(len(k) + len(v) for k, v in signer.headers) > MAX_SIGNED_HEADER_BYTES:
        return tuple(
            DkimSignatureOutcome(result=AuthResult.PERMERROR, reason="signed header fields exceed the size bound")
            for _ in sig_headers
        )
    return tuple(_verify_one(signer, header, resolver, now, from_count) for header in sig_headers)
