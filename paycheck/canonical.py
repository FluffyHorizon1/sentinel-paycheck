"""Canonical JSON encoding for every structure that is hashed or signed.

The audit hash chain, approval statements, payment-batch manifests and model manifests are all
serialised with :func:`canonical_json` before hashing or signing, so that a verifier recomputes
exactly the same bytes. The rules are a deliberately strict subset of RFC 8785 (JCS):

* permitted types: ``dict`` (keys: printable ASCII, 1-128 chars), ``list``/``tuple``, ``str``,
  ``int`` (signed 64-bit range), ``bool`` and ``None``;
* floats are rejected - their textual form is not canonical across languages (RFC 8785 needs the
  ECMAScript number-to-string algorithm to fix this). Money is integer pence, ratios are integer
  basis points, scores are integers 0-100;
* keys sorted by code point, no insignificant whitespace, UTF-8, no ASCII escaping;
* strings are NOT Unicode-normalised: the signer signs exactly the code points it holds.

Rejecting rather than coercing keeps the encoder injective on its domain: two different permitted
values can never produce the same bytes.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

_INT_MIN = -(2**63)
_INT_MAX = 2**63 - 1
_MAX_DEPTH = 32


class CanonicalEncodingError(TypeError):
    """Raised when a value is outside the canonical JSON domain."""


def _check(value: Any, depth: int) -> None:
    if depth > _MAX_DEPTH:
        raise CanonicalEncodingError("structure nested too deeply")
    if value is None or isinstance(value, bool | str):
        if isinstance(value, str):
            try:
                value.encode("utf-8")
            except UnicodeEncodeError as exc:  # lone surrogates
                raise CanonicalEncodingError("string is not valid Unicode") from exc
        return
    if isinstance(value, int):
        if not (_INT_MIN <= value <= _INT_MAX):
            raise CanonicalEncodingError("integer outside signed 64-bit range")
        return
    if isinstance(value, float):
        raise CanonicalEncodingError("floats are not permitted in canonical JSON")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalEncodingError("object keys must be strings")
            if not (1 <= len(key) <= 128) or not key.isascii() or not key.isprintable():
                raise CanonicalEncodingError(f"invalid object key {key!r}")
            _check(item, depth + 1)
        return
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray | memoryview):
        for item in value:
            _check(item, depth + 1)
        return
    raise CanonicalEncodingError(f"type {type(value).__name__} is not permitted in canonical JSON")


def canonical_json(value: Any) -> bytes:
    """Return the canonical UTF-8 JSON encoding of ``value`` (see module docstring)."""
    _check(value, 0)
    text = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return text.encode("utf-8")
