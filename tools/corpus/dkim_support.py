"""DKIM key management, deterministic signing and a fixture-DNS resolver for dkimpy.

Three concerns live here:

1. **Ed25519 support without PyNaCl.** dkimpy (1.1.x) implements RFC 8463 ``ed25519-sha256`` through
   ``nacl.signing`` but PyNaCl is not a project dependency. :func:`install_ed25519_adapter` provides the four
   names dkimpy uses (``SigningKey``, ``VerifyKey``, ``Base64Encoder``, ``BadSignatureError``) backed by
   ``cryptography``'s Ed25519 (PureEdDSA, RFC 8032 section 5.1 - deterministic, so signatures are
   byte-identical to PyNaCl's). The adapter is attached to the ``dkim`` module namespace only (it is never
   registered in ``sys.modules``) and only when PyNaCl is absent. ``tests/corpus`` checks it against the
   RFC 8463 Appendix A test vector.
2. **Deterministic signatures.** dkimpy stamps ``t=`` from ``time.time()``; :func:`frozen_dkim_clock` pins it to
   the simulated sending time so regenerated messages are byte-identical (RSASSA-PKCS1-v1_5 and Ed25519 are
   both deterministic).
3. **Key cache.** Keys cannot be derived from the seed with ``cryptography`` (it draws from the OS CSPRNG), so
   they are generated once and cached under ``data/fixtures/keys/`` (TEST-ONLY) and reused on regeneration.
"""

from __future__ import annotations

import base64
import contextlib
import json
import types
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import dkim
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

# ---------------------------------------------------------------------------------------------------
# Ed25519 adapter for dkimpy
# ---------------------------------------------------------------------------------------------------


class _BadSignatureError(Exception):
    """Raised by :class:`_VerifyKey` when an Ed25519 signature does not verify (mirrors PyNaCl)."""


class _Base64Encoder:
    @staticmethod
    def decode(data: bytes | str) -> bytes:
        return base64.b64decode(data, validate=False)


class _RawEncoder:
    @staticmethod
    def decode(data: bytes) -> bytes:
        return bytes(data)


class _SignedMessage(bytes):
    """``bytes`` subclass carrying ``.signature`` like ``nacl.signing.SignedMessage``."""

    signature: bytes = b""


class _SigningKey:
    def __init__(self, seed: bytes | str, encoder: Any = _RawEncoder) -> None:
        raw = encoder.decode(seed)
        if len(raw) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        self._key = ed25519.Ed25519PrivateKey.from_private_bytes(raw)

    def sign(self, message: bytes) -> _SignedMessage:
        signature = self._key.sign(bytes(message))
        signed = _SignedMessage(signature + bytes(message))
        signed.signature = signature
        return signed


class _VerifyKey:
    def __init__(self, key: bytes | str, encoder: Any = _RawEncoder) -> None:
        raw = encoder.decode(key)
        if len(raw) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes")
        self._key = ed25519.Ed25519PublicKey.from_public_bytes(raw)

    def verify(self, smessage: bytes, signature: bytes | None = None) -> bytes:
        if signature is None:
            signature, smessage = smessage[:64], smessage[64:]
        try:
            self._key.verify(bytes(signature), bytes(smessage))
        except InvalidSignature as exc:
            raise _BadSignatureError("signature was forged or corrupt") from exc
        return bytes(smessage)


def install_ed25519_adapter() -> bool:
    """Make dkimpy's ``ed25519-sha256`` code paths work; returns ``True`` if the adapter was installed."""
    if getattr(dkim, "nacl", None) is not None:
        return False  # PyNaCl present (or adapter already installed)
    try:
        import nacl.signing  # noqa: F401

        return False
    except ImportError:
        pass
    adapter = types.SimpleNamespace(
        signing=types.SimpleNamespace(SigningKey=_SigningKey, VerifyKey=_VerifyKey),
        encoding=types.SimpleNamespace(Base64Encoder=_Base64Encoder, RawEncoder=_RawEncoder),
        exceptions=types.SimpleNamespace(ValueError=ValueError, BadSignatureError=_BadSignatureError),
    )
    setattr(dkim, "nacl", adapter)  # noqa: B010 - attaches to dkimpy's module namespace only
    return True


@contextlib.contextmanager
def frozen_dkim_clock(unix_time: int) -> Iterator[None]:
    """Pin dkimpy's ``time.time()`` (used for ``t=``) while signing. Single-threaded use only."""
    original = dkim.time
    setattr(dkim, "time", types.SimpleNamespace(time=lambda: float(unix_time)))  # noqa: B010
    try:
        yield
    finally:
        setattr(dkim, "time", original)  # noqa: B010


# ---------------------------------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------------------------------

RSA_SHA256 = "rsa-sha256"
ED25519_SHA256 = "ed25519-sha256"

_KEYS_README = """# TEST-ONLY fictional DKIM keys

These private keys sign the **synthetic** PayCheck corpus (`tools/corpus`). They belong to fictional domains,
protect nothing, and must never be used for real mail, real DNS or any production system. They are committed
only so that `python -m tools.corpus.generate` reproduces byte-identical messages on every machine
(RSA/Ed25519 key generation draws from the OS CSPRNG and cannot be seeded).

* One PEM file per `(selector, domain, algorithm, size)`; RSA keys are PKCS#1, Ed25519 keys are PKCS#8.
* Deleting a file makes the generator create a fresh key: documents stay identical, but DKIM signatures and
  the `p=` values in `dns_zone.json` change.
* Secret scanners will (correctly) notice private keys here; allow-list `data/fixtures/keys/` as test material.
"""


@dataclass(frozen=True)
class DkimKey:
    domain: str
    selector: str
    algorithm: str  # rsa-sha256 | ed25519-sha256
    bits: int
    private_for_dkimpy: bytes  # PKCS#1 PEM (RSA) or base64 seed (Ed25519)
    public_b64: str

    def dns_txt(self) -> str:
        kind = "ed25519" if self.algorithm == ED25519_SHA256 else "rsa"
        return f"v=DKIM1; k={kind}; p={self.public_b64}"

    @property
    def dns_name(self) -> str:
        return f"{self.selector}._domainkey.{self.domain}"


class KeyStore:
    """Load-or-create cache of DKIM keys in ``directory`` (one PEM per key)."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.created: list[str] = []

    def _path(self, domain: str, selector: str, algorithm: str, bits: int) -> Path:
        kind = "ed25519" if algorithm == ED25519_SHA256 else f"rsa{bits}"
        return self.directory / f"{selector}._domainkey.{domain}.{kind}.pem"

    def get(self, domain: str, selector: str, algorithm: str = RSA_SHA256, bits: int = 2048) -> DkimKey:
        self.directory.mkdir(parents=True, exist_ok=True)
        readme = self.directory / "README.md"
        if not readme.exists() or readme.read_text(encoding="utf-8") != _KEYS_README:
            readme.write_text(_KEYS_README, encoding="utf-8")
        path = self._path(domain, selector, algorithm, bits)
        if path.exists():
            pem = path.read_bytes()
        else:
            pem = self._generate(algorithm, bits)
            path.write_bytes(pem)
            self.created.append(path.name)
        return self._load(domain, selector, algorithm, bits, pem)

    @staticmethod
    def _generate(algorithm: str, bits: int) -> bytes:
        if algorithm == ED25519_SHA256:
            key = ed25519.Ed25519PrivateKey.generate()
            return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        return rsa_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                     serialization.NoEncryption())

    @staticmethod
    def _load(domain: str, selector: str, algorithm: str, bits: int, pem: bytes) -> DkimKey:
        key = serialization.load_pem_private_key(pem, password=None)
        if algorithm == ED25519_SHA256:
            if not isinstance(key, ed25519.Ed25519PrivateKey):
                raise ValueError(f"cached key for {selector}._domainkey.{domain} is not Ed25519")
            seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                     serialization.NoEncryption())
            public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            return DkimKey(domain, selector, algorithm, 256, base64.b64encode(seed), base64.b64encode(public).decode())
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != bits:
            raise ValueError(f"cached key for {selector}._domainkey.{domain} is not RSA-{bits}")
        spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return DkimKey(domain, selector, algorithm, bits, pem, base64.b64encode(spki).decode())


def sign_message(message: bytes, key: DkimKey, *, headers: list[str], canonicalization: tuple[str, str],
                 unix_time: int, identity: str | None = None, body_length: bool = False) -> bytes:
    """Return a ``DKIM-Signature:`` header (CRLF-terminated) for ``message`` signed at ``unix_time``."""
    install_ed25519_adapter()
    with frozen_dkim_clock(unix_time):
        return dkim.sign(
            message,
            key.selector.encode("ascii"),
            key.domain.encode("ascii"),
            key.private_for_dkimpy,
            identity=identity.encode("ascii") if identity else None,
            canonicalize=(canonicalization[0].encode("ascii"), canonicalization[1].encode("ascii")),
            signature_algorithm=key.algorithm.encode("ascii"),
            include_headers=[h.encode("ascii") for h in headers],
            length=body_length,
        )


# ---------------------------------------------------------------------------------------------------
# Fixture DNS (docs/specs/FIXTURES.md semantics)
# ---------------------------------------------------------------------------------------------------


class FixtureDns:
    """Read-only resolver over ``dns_zone.json``: case-insensitive names, trailing dot ignored."""

    def __init__(self, zone: dict[str, object]) -> None:
        records = zone.get("records", {})
        if not isinstance(records, dict):
            raise ValueError("dns zone: 'records' must be an object")
        self._records: dict[str, dict[str, list[str]]] = {
            str(name).lower().rstrip("."): {str(k).upper(): list(v) for k, v in rr.items()} for name, rr in records.items()
        }
        servfail = zone.get("servfail", [])
        if not isinstance(servfail, list):
            raise ValueError("dns zone: 'servfail' must be a list")
        self._servfail = {str(n).lower().rstrip(".") for n in servfail}

    @classmethod
    def from_file(cls, path: Path) -> FixtureDns:
        return cls(json.loads(path.read_text(encoding="utf-8")))

    def query(self, name: str, rdtype: str) -> tuple[str, tuple[str, ...]]:
        """``(status, records)`` with status ``ok`` | ``nxdomain`` | ``nodata`` | ``servfail``."""
        key = name.lower().rstrip(".")
        if key in self._servfail:
            return "servfail", ()
        rrsets = self._records.get(key)
        if rrsets is None:
            return "nxdomain", ()
        values = rrsets.get(rdtype.upper())
        if not values:
            return "nodata", ()
        return "ok", tuple(values)

    def dkim_dnsfunc(self) -> Callable[..., bytes | None]:
        """A ``dnsfunc`` for dkimpy: name (bytes, trailing dot) -> first ``v=DKIM1`` TXT string or ``None``."""

        def lookup(name: bytes | str, timeout: int = 5) -> bytes | None:
            del timeout
            text = name.decode("ascii") if isinstance(name, bytes) else name
            status, values = self.query(text, "TXT")
            if status != "ok":
                return None
            for value in values:
                if value.lower().startswith("v=dkim1"):
                    return value.encode("ascii")
            return values[0].encode("ascii")

        return lookup


def verify_signatures(message: bytes, dns: FixtureDns) -> list[bool]:
    """Verify every DKIM-Signature (topmost first); ``False`` for any signature that does not verify."""
    install_ed25519_adapter()
    dnsfunc = dns.dkim_dnsfunc()
    verifier = dkim.DKIM(message, minkey=1024)
    count = sum(1 for name, _ in verifier.headers if name.lower() == b"dkim-signature")
    results: list[bool] = []
    for idx in range(count):
        try:
            results.append(bool(dkim.DKIM(message, minkey=1024).verify(idx=idx, dnsfunc=dnsfunc)))
        except dkim.DKIMException:
            results.append(False)
    return results
