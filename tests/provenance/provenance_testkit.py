"""Shared builders for the provenance tests: deterministic keys, a DKIM signer, messages and DNS zones.

The DKIM signer here is deliberately *independent* of the verifier under test for the cryptographic step
(RSA via ``cryptography`` or textbook PKCS#1 v1.5 for sub-1024-bit keys, Ed25519 via ``cryptography``); it
shares only dkimpy's canonicalisation, and ``test_dkim.py`` cross-checks it against dkimpy's own signer and
verifier. It exists because dkimpy's ``sign()`` cannot emit ``x=``, a chosen ``t=``, an ``h=`` without From,
Ed25519 (no PyNaCl) or keys below 1024 bits - all needed for negative tests.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import random
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime

import dkim
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa, utils
from dkim.canonicalization import CanonicalizationPolicy

from paycheck.config import settings_for_tests
from paycheck.interfaces import SupplierDirectory
from paycheck.provenance import analyse_message
from paycheck.provenance.dns import FixtureResolver
from paycheck.provenance.registry import FixtureRegistry

BOUNDARY = "mx.harbourside-accounts.example"
NOW = datetime(2025, 4, 1, 8, 31, tzinfo=UTC)
SIGN_TIME = int(NOW.timestamp()) - 120
ACME = "acme-supplies.co.uk"
SELECTOR = "s2026"
DEFAULT_SIGNED = ("from", "to", "subject", "date", "message-id", "from")
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")

DIRECTORY = SupplierDirectory(
    domains={ACME: 1, "harbour-fresh-fish.co.uk": 2},
    names={"acme office supplies ltd": 1, "acme supplies": 1, "harbour fresh fish ltd": 2},
)
REGISTRY = FixtureRegistry({ACME: date(2011, 5, 3), "acme-suppiies.co.uk": date(2025, 3, 20)})


# Realistic, distinct UK SME domains. Several deliberately share words ("electrical", "scaffolding",
# "supplies", "harbour", "tamar", "it") because unrelated local businesses do.
SME_DOMAINS = [
    "harbourside-accounts.co.uk",
    "acme-supplies.co.uk",
    "penrose-bakery.co.uk",
    "tamar-valley-plumbing.co.uk",
    "plymouth-print-works.co.uk",
    "westcountry-electrical.co.uk",
    "greenleaf-landscaping.co.uk",
    "brightwater-cleaning.co.uk",
    "oakridge-joinery.co.uk",
    "kingfisher-catering.co.uk",
    "redbrick-builders.co.uk",
    "silverline-logistics.co.uk",
    "northgate-it.co.uk",
    "bluebell-florists.co.uk",
    "castle-hire.co.uk",
    "moorland-veterinary.co.uk",
    "seaview-dental.co.uk",
    "hawthorn-legal.co.uk",
    "riverside-motors.co.uk",
    "pinewood-furniture.co.uk",
    "cornerstone-surveyors.co.uk",
    "lighthouse-marketing.co.uk",
    "ashford-scaffolding.co.uk",
    "meadowsweet-dairy.co.uk",
    "stonebridge-roofing.co.uk",
    "drake-security.co.uk",
    "ironbridge-engineering.co.uk",
    "willow-tree-nurseries.co.uk",
    "foxglove-design.co.uk",
    "harbour-fresh-fish.co.uk",
    "tavistock-tyres.co.uk",
    "dartmoor-coffee.co.uk",
    "eddystone-electrical.co.uk",
    "quayside-office-supplies.co.uk",
    "primrose-payroll.co.uk",
    "summit-scaffolding.co.uk",
    "coastal-waste-management.co.uk",
    "sterling-recruitment.co.uk",
    "jubilee-taxis.co.uk",
    "marine-safety-supplies.co.uk",
    "mayflower-it-services.co.uk",
    "barbican-wine-merchants.co.uk",
    "sutton-harbour-marina.co.uk",
    "smeaton-accountancy.co.uk",
    "plympton-pharmacy.co.uk",
    "saltash-tiling.co.uk",
    "rame-head-gardening.co.uk",
    "bovey-pottery.com",
    "tamar-bridge-garage.co.uk",
    "crestline-consulting.com",
    "northstar-hr.uk",
    "cobalt-systems.ltd.uk",
    "tiko.co.uk",
    "lumo.co.uk",
    "elm-and-oak.co.uk",
    "keystone-glazing.co.uk",
    "hartley-haulage.co.uk",
    "brixham-boatyard.co.uk",
    "orchard-veterinary.co.uk",
    "copperleaf-interiors.co.uk",
    "thornbury-flooring.co.uk",
    "wavecrest-it.co.uk",
]


# ---------------------------------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------------------------------


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_int(v: int) -> bytes:
    raw = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")
    return b"\x02" + _der_len(len(raw)) + raw


def _is_probable_prime(n: int, rng: random.Random) -> bool:
    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(40):
        a = rng.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits: int, rng: random.Random) -> int:
    while True:
        candidate = rng.getrandbits(bits) | (3 << (bits - 2)) | 1
        if _is_probable_prime(candidate, rng):
            return candidate


@dataclass(frozen=True)
class RsaKey:
    n: int
    e: int
    d: int
    private: rsa.RSAPrivateKey | None = None

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    @property
    def public_b64(self) -> str:
        if self.private is not None:
            der = self.private.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        else:  # PKCS#1 RSAPublicKey (RFC 8017 A.1.1), which dkimpy also accepts
            body = _der_int(self.n) + _der_int(self.e)
            der = b"\x30" + _der_len(len(body)) + body
        return base64.b64encode(der).decode()

    @property
    def pem(self) -> bytes:
        assert self.private is not None
        return self.private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )

    def sign_digest(self, digest: bytes) -> bytes:
        if self.private is not None:
            return self.private.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        k = (self.bits + 7) // 8
        t = _SHA256_DIGEST_INFO + digest
        em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t  # EMSA-PKCS1-v1_5 (RFC 8017 s9.2)
        return pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(k, "big")


@functools.lru_cache(maxsize=8)
def rsa_key(bits: int, label: str = "supplier") -> RsaKey:
    if bits >= 1024:
        private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        numbers = private.private_numbers()
        return RsaKey(numbers.public_numbers.n, numbers.public_numbers.e, numbers.d, private)
    rng = random.Random(f"{bits}-{label}")  # deterministic weak test key: cryptography refuses < 1024 bits
    while True:
        p, q = _prime(bits // 2, rng), _prime(bits // 2, rng)
        phi = (p - 1) * (q - 1)
        if p != q and phi % 65537:
            return RsaKey(p * q, 65537, pow(65537, -1, phi))


ED25519_SECRET = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")  # RFC 8032 s7.1 test 1


@functools.lru_cache(maxsize=4)
def ed25519_key(secret: bytes = ED25519_SECRET) -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(secret)


def ed25519_public_b64(key: ed25519.Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def rsa_txt(key: RsaKey, extra: str = "") -> str:
    return f"v=DKIM1; k=rsa;{extra} p={key.public_b64}"


def ed25519_txt(key: ed25519.Ed25519PrivateKey) -> str:
    return f"v=DKIM1; k=ed25519; p={ed25519_public_b64(key)}"


# ---------------------------------------------------------------------------------------------------
# Messages
# ---------------------------------------------------------------------------------------------------


def build_message(
    *,
    from_: str = "Acme Supplies Accounts <accounts@acme-supplies.co.uk>",
    to: str = "Accounts Payable <ap@harbourside-accounts.example>",
    subject: str = "Invoice ACM-1043",
    date_: str | None = "Tue, 01 Apr 2025 09:30:00 +0100",
    message_id: str | None = "<20250401093000.1043@acme-supplies.co.uk>",
    extra_headers: Sequence[str] = (),
    body: str = (
        "Dear Accounts,\r\n\r\nPlease find attached invoice ACM-1043, due in 30 days.\r\n\r\nKind regards\r\nJo Bloggs\r\n"
    ),
    content_type: str = "text/plain; charset=utf-8",
) -> bytes:
    lines = [f"From: {from_}", f"To: {to}", f"Subject: {subject}"]
    if date_ is not None:
        lines.append(f"Date: {date_}")
    if message_id is not None:
        lines.append(f"Message-ID: {message_id}")
    lines += ["MIME-Version: 1.0", f"Content-Type: {content_type}", *extra_headers]
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode("utf-8")


def sign(
    message: bytes,
    *,
    key: RsaKey | ed25519.Ed25519PrivateKey,
    domain: str = ACME,
    selector: str = SELECTOR,
    signed: Iterable[str] = DEFAULT_SIGNED,
    algorithm: str | None = None,
    canonicalization: str = "relaxed/relaxed",
    t: int | None = SIGN_TIME,
    x: int | None = None,
    length: bool | int = False,
    identity: str | None = None,
    extra_tags: Mapping[str, str] | None = None,
) -> bytes:
    """Prepend a DKIM-Signature computed with dkimpy's canonicalisation and an independent signature step."""
    algorithm = algorithm or ("ed25519-sha256" if isinstance(key, ed25519.Ed25519PrivateKey) else "rsa-sha256")
    signer = dkim.DKIM(message)
    canon = CanonicalizationPolicy.from_c_value(canonicalization.encode())
    body = canon.canonicalize_body(signer.body)
    if length is not False:
        body = body[: (len(body) if length is True else int(length))]
    hasher = hashlib.sha1 if algorithm == "rsa-sha1" else hashlib.sha256
    include = [h.encode() for h in signed]
    tags: list[tuple[str, str]] = [("v", "1"), ("a", algorithm), ("c", canonicalization), ("d", domain), ("s", selector)]
    if identity is not None:
        tags.append(("i", identity))
    if t is not None:
        tags.append(("t", str(t)))
    if x is not None:
        tags.append(("x", str(x)))
    if length is not False:
        tags.append(("l", str(len(body))))
    tags += list((extra_tags or {}).items())
    tags += [("h", ":".join(signed)), ("bh", base64.b64encode(hasher(body).digest()).decode()), ("b", "")]
    value = "; ".join(f"{k}={v}" for k, v in tags)
    header_hash = hasher()
    dkim.hash_headers(
        header_hash, canon, canon.canonicalize_headers(signer.headers), include, (b"DKIM-Signature", b" " + value.encode()), {}
    )
    digest = header_hash.digest()
    if isinstance(key, ed25519.Ed25519PrivateKey):
        signature = key.sign(digest)
    elif algorithm == "rsa-sha1":
        assert key.private is not None
        signature = key.private.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA1()))
    else:
        signature = key.sign_digest(digest)
    return f"DKIM-Signature: {value}{base64.b64encode(signature).decode()}\r\n".encode() + message


SEALER = "harbourside-accounts.example"  # our boundary MTA's ARC signing domain
ARC_SELECTOR = "arc2026"
ARC_RESULTS = (
    "iprev=pass policy.iprev=192.0.2.10; spf=pass smtp.mailfrom=bounce@acme-supplies.co.uk;"
    " dkim=pass header.d=acme-supplies.co.uk header.s=s2026"
)
ARC_SIGNED = ("from", "to", "subject", "date", "message-id", "mime-version", "content-type", "dkim-signature")
ARC_FIELDS = (b"arc-authentication-results", b"arc-message-signature", b"arc-seal")  # RFC 8617 s5.1.1 order
_ARC_INSTANCE = re.compile(rb"\A\s*i\s*=\s*(\d+)\s*;")


def _sign_digest(key: RsaKey | ed25519.Ed25519PrivateKey, digest: bytes) -> str:
    signature = key.sign(digest) if isinstance(key, ed25519.Ed25519PrivateKey) else key.sign_digest(digest)
    return base64.b64encode(signature).decode()


def arc_seal(
    message: bytes,
    *,
    key: RsaKey | ed25519.Ed25519PrivateKey,
    domain: str = SEALER,
    selector: str = ARC_SELECTOR,
    authserv_id: str = BOUNDARY,
    results: str = ARC_RESULTS,
    cv: str | None = None,
    t: int | None = SIGN_TIME + 5,
    signed: Iterable[str] = ARC_SIGNED,
    ams_canonicalization: str | None = "relaxed/relaxed",
    algorithm: str | None = None,
    seal_extra: Mapping[str, str] | None = None,
) -> bytes:
    """Prepend the next ARC set (RFC 8617 s5.1), computed independently of the validator under test.

    The AMS is a DKIM signature over ``signed`` (s4.1.2; ``ams_canonicalization=None`` omits ``c=``, i.e. the
    DKIM default simple/simple). The AS hashes the ARC fields of every instance in increasing instance order,
    AAR, AMS, AS within a set (s5.1.1), with relaxed canonicalisation - assembled here by instance number,
    not with dkimpy's positional field selection. Only dkimpy's canonicalisation primitives are shared.
    """
    algorithm = algorithm or ("ed25519-sha256" if isinstance(key, ed25519.Ed25519PrivateKey) else "rsa-sha256")
    parsed = dkim.DKIM(message)
    existing: dict[int, dict[bytes, tuple[bytes, bytes]]] = {}
    for name, value in parsed.headers:
        if name.lower() in ARC_FIELDS:
            match = _ARC_INSTANCE.match(value)
            assert match is not None, "test messages carry well-formed ARC fields"
            existing.setdefault(int(match.group(1)), {})[name.lower()] = (name, value)
    instance = max(existing, default=0) + 1
    cv = cv or ("none" if instance == 1 else "pass")
    relaxed = CanonicalizationPolicy.from_c_value(b"relaxed/relaxed")
    aar_value = f" i={instance}; {authserv_id}; {results}"

    ams_canon = CanonicalizationPolicy.from_c_value((ams_canonicalization or "simple/simple").encode())
    body_hash = base64.b64encode(hashlib.sha256(ams_canon.canonicalize_body(parsed.body)).digest()).decode()
    ams_tags = [("i", str(instance)), ("a", algorithm)]
    if ams_canonicalization is not None:
        ams_tags.append(("c", ams_canonicalization))
    ams_tags += [("d", domain), ("s", selector)] + ([("t", str(t))] if t is not None else [])
    ams_tags += [("h", ":".join(signed)), ("bh", body_hash), ("b", "")]
    ams_value = " " + "; ".join(f"{k}={v}" for k, v in ams_tags)
    hasher = hashlib.sha256()
    dkim.hash_headers(
        hasher,
        ams_canon,
        ams_canon.canonicalize_headers(parsed.headers),
        [h.encode() for h in signed],
        (b"ARC-Message-Signature", ams_value.encode()),
        {},
    )
    ams_value += _sign_digest(key, hasher.digest())

    as_tags = [("i", str(instance)), ("cv", cv), ("a", algorithm), ("d", domain), ("s", selector)]
    as_tags += [("t", str(t))] if t is not None else []
    as_tags += [*(seal_extra or {}).items(), ("b", "")]
    as_value = " " + "; ".join(f"{k}={v}" for k, v in as_tags)
    chain = [existing[j][name] for j in range(1, instance) for name in ARC_FIELDS]
    chain += [(b"ARC-Authentication-Results", aar_value.encode()), (b"ARC-Message-Signature", ams_value.encode())]
    data = b"".join(k + b":" + v for k, v in relaxed.canonicalize_headers(chain))
    seal_name, seal_value = relaxed.canonicalize_headers([(b"ARC-Seal", as_value.encode())])[0]
    as_value += _sign_digest(key, hashlib.sha256(data + seal_name + b":" + seal_value.rstrip()).digest())
    fields = f"ARC-Seal:{as_value}\r\nARC-Message-Signature:{ams_value}\r\nARC-Authentication-Results:{aar_value}\r\n"
    return fields.encode() + message


def sealer_zone(key: RsaKey | ed25519.Ed25519PrivateKey, *, selector: str = ARC_SELECTOR, domain: str = SEALER) -> dict:
    txt = ed25519_txt(key) if isinstance(key, ed25519.Ed25519PrivateKey) else rsa_txt(key)
    return {f"{selector}._domainkey.{domain}": {"TXT": [txt]}}


def deliver(
    message: bytes,
    *,
    client_ip: str = "192.0.2.10",
    helo: str = "mail.acme-supplies.co.uk",
    rdns: str = "mail.acme-supplies.co.uk",
    mail_from: str | None = "bounce@acme-supplies.co.uk",
    received_at: str = "Tue, 01 Apr 2025 09:30:05 +0100",
    above: Sequence[str] = (),
    below: Sequence[str] = (),
    boundary: str = BOUNDARY,
) -> bytes:
    """Wrap ``message`` as delivered by the boundary MTA (Postfix-style Received)."""
    literal = f"IPv6:{client_ip}" if ":" in client_ip else client_ip
    lines: list[str] = []
    if mail_from is not None:
        lines.append(f"Return-Path: <{mail_from}>")
    lines += list(above)
    lines.append(
        f"Received: from {helo} ({rdns} [{literal}])\r\n\tby {boundary} (Postfix) with ESMTPS id 4XyZ12abc\r\n"
        f"\tfor <ap@harbourside-accounts.example>; {received_at}"
    )
    lines += list(below)
    return ("\r\n".join(lines) + "\r\n").encode() + message


def sealed_delivery(
    message: bytes,
    *,
    key: RsaKey | ed25519.Ed25519PrivateKey,
    mail_from: str | None = "bounce@acme-supplies.co.uk",
    seal: Mapping[str, object] | None = None,
    **deliver_kwargs: object,
) -> bytes:
    """Delivery through our boundary MTA, which ARC-seals the message; Return-Path is added at final delivery."""
    delivered = deliver(message, mail_from=None, **deliver_kwargs)  # type: ignore[arg-type]
    sealed = arc_seal(delivered, key=key, **(seal or {}))  # type: ignore[arg-type]
    return (f"Return-Path: <{mail_from}>\r\n".encode() if mail_from is not None else b"") + sealed


def acme_zone(
    key_txt: str | None,
    *,
    dmarc: str | None = "v=DMARC1; p=reject; adkim=r; aspf=r",
    extra: Mapping[str, Mapping[str, Sequence[str]]] | None = None,
) -> dict:
    records: dict[str, dict[str, list[str]]] = {
        ACME: {
            "TXT": ["v=spf1 ip4:192.0.2.10 include:_spf.mailhost.example -all"],
            "MX": ["10 mx.acme-supplies.co.uk"],
            "A": ["192.0.2.10"],
        },
        "mx.acme-supplies.co.uk": {"A": ["192.0.2.10"]},
        "_spf.mailhost.example": {"TXT": ["v=spf1 ip4:198.51.100.0/24 -all"]},
    }
    if key_txt is not None:
        records[f"{SELECTOR}._domainkey.{ACME}"] = {"TXT": [key_txt]}
    if dmarc is not None:
        records[f"_dmarc.{ACME}"] = {"TXT": [dmarc]}
    for name, rrsets in (extra or {}).items():
        records[name] = {k: list(v) for k, v in rrsets.items()}
    return records


def resolver(records: Mapping[str, Mapping[str, Sequence[str]]], servfail: Iterable[str] = ()) -> FixtureResolver:
    return FixtureResolver(records, servfail)


def analyse(
    raw: bytes,
    zone: FixtureResolver,
    *,
    directory: SupplierDirectory = DIRECTORY,
    now: datetime = NOW,
    registry=REGISTRY,
    **settings_overrides: object,
):
    settings = settings_for_tests(**settings_overrides)
    return analyse_message(raw, directory=directory, resolver=zone, registry=registry, settings=settings, now=now)


def genuine_message(**message_kwargs: object) -> tuple[bytes, FixtureResolver]:
    """A fully authenticated invoice email from the verified supplier plus its DNS zone."""
    key = rsa_key(2048)
    raw = deliver(sign(build_message(**message_kwargs), key=key))  # type: ignore[arg-type]
    return raw, resolver(acme_zone(rsa_txt(key)))
