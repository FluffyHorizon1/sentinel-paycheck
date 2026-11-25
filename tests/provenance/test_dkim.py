"""DKIM: dkimpy behaviour assumptions, signing round trips, RFC 8301/8463 policy, tampering and malformed input."""

from __future__ import annotations

import base64
import importlib.util
import logging
from datetime import UTC, datetime

import dkim
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils
from provenance_testkit import (
    ACME,
    NOW,
    SELECTOR,
    SIGN_TIME,
    acme_zone,
    build_message,
    ed25519_key,
    ed25519_txt,
    resolver,
    rsa_key,
    rsa_txt,
    sign,
)

from paycheck.contracts import AuthResult
from paycheck.provenance.dkim import MAX_SIGNATURES, signed_digest, verify_dkim

P, F, PE, TE, POLICY = AuthResult.PASS, AuthResult.FAIL, AuthResult.PERMERROR, AuthResult.TEMPERROR, AuthResult.POLICY

RFC8463_MESSAGE = (
    b"DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r\n"
    b" d=football.example.com; i=@football.example.com;\r\n"
    b" q=dns/txt; s=brisbane; t=1528637909; h=from : to :\r\n"
    b" subject : date : message-id : from : subject : date;\r\n"
    b" bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n"
    b" b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus\r\n"
    b" Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==\r\n"
    b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\r\n"
    b" d=football.example.com; i=@football.example.com;\r\n"
    b" q=dns/txt; s=test; t=1528637909; h=from : to : subject :\r\n"
    b" date : message-id : from : subject : date;\r\n"
    b" bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n"
    b" b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3\r\n"
    b" DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz\r\n"
    b" dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=\r\n"
    b"From: Joe SixPack <joe@football.example.com>\r\n"
    b"To: Suzie Q <suzie@shopping.example.net>\r\n"
    b"Subject: Is dinner ready?\r\n"
    b"Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n"
    b"Message-ID: <20030712040037.46341.5F8J@football.example.com>\r\n"
    b"\r\n"
    b"Hi.\r\n"
    b"\r\n"
    b"We lost the game.  Are you hungry yet?\r\n"
    b"\r\n"
    b"Joe.\r\n"
)
RFC8463_ZONE = {
    "brisbane._domainkey.football.example.com": {"TXT": ["v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="]},
    "test._domainkey.football.example.com": {
        "TXT": [
            "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/"
            "J16JYi0Qvx/"
            "byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB"
        ]
    },
}
RFC8463_NOW = datetime.fromtimestamp(1528637909 + 3600, UTC)


def verify(raw: bytes, zone_txt: str | None, *, now: datetime = NOW, extra: dict | None = None, servfail: tuple[str, ...] = ()):
    return verify_dkim(raw, resolver(acme_zone(zone_txt, extra=extra), servfail), now=now)


class _FrozenTime:
    def __init__(self, value: float) -> None:
        self.value = value

    def time(self) -> float:
        return self.value


class TestDkimpyAssumptions:
    """Pin the dkimpy 1.1.8 behaviours that verify_dkim compensates for (fails loudly if dkimpy changes)."""

    def _signed(self, **kwargs: object) -> tuple[bytes, str]:
        key = rsa_key(2048)
        return sign(build_message(), key=key, **kwargs), rsa_txt(key)  # type: ignore[arg-type]

    def test_dkimpy_accepts_rsa_sha1(self) -> None:
        raw, txt = self._signed(algorithm="rsa-sha1")
        assert dkim.verify(raw, dnsfunc=lambda n, timeout=5: txt.encode())

    def test_dkimpy_accepts_signature_without_from(self) -> None:
        raw, txt = self._signed(signed=("subject", "date"))
        assert dkim.verify(raw, dnsfunc=lambda n, timeout=5: txt.encode())

    def test_dkimpy_checks_expiry_against_wall_clock(self, monkeypatch: pytest.MonkeyPatch) -> None:
        raw, txt = self._signed(t=SIGN_TIME, x=SIGN_TIME + 3600)
        assert not dkim.verify(raw, dnsfunc=lambda n, timeout=5: txt.encode())  # x= long past by wall clock
        monkeypatch.setattr(dkim, "time", _FrozenTime(SIGN_TIME + 60))
        assert dkim.verify(raw, dnsfunc=lambda n, timeout=5: txt.encode())

    def test_dkimpy_hides_dns_failure_as_false(self) -> None:
        raw, _ = self._signed()

        def failing(name: bytes, timeout: int = 5) -> bytes:
            raise dkim.DnsTimeoutError("timeout")

        assert dkim.verify(raw, dnsfunc=failing) is False

    def test_dkimpy_cannot_verify_ed25519_without_pynacl(self) -> None:
        """Environment-aware: PyNaCl, or the corpus tooling's adapter (``tools.corpus.dkim_support`` attaches a
        ``nacl`` shim to dkimpy's namespace for the rest of the process), gives dkimpy an Ed25519 backend."""
        if importlib.util.find_spec("nacl") is not None or getattr(dkim, "nacl", None) is not None:
            pytest.skip("dkimpy has an Ed25519 backend in this process (PyNaCl or the corpus adapter)")
        key_record = RFC8463_ZONE["brisbane._domainkey.football.example.com"]["TXT"][0].encode()
        with pytest.raises(dkim.DKIMException):
            dkim.DKIM(RFC8463_MESSAGE).verify(0, dnsfunc=lambda n, timeout=5: key_record)

    def test_paycheck_never_uses_dkimpys_ed25519_backend(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Whatever Ed25519 backend dkimpy has (none, PyNaCl, an adapter), PayCheck's verdicts are identical."""

        class Exploding:
            def __getattr__(self, name: str) -> object:
                raise AssertionError("PayCheck must not route Ed25519 through dkimpy")

        monkeypatch.setattr(dkim, "nacl", Exploding(), raising=False)
        ed, rsa = verify_dkim(RFC8463_MESSAGE, resolver(RFC8463_ZONE), now=RFC8463_NOW)
        assert (ed.result, rsa.result) == (P, P)

    def test_dkimpy_raises_non_dkim_exceptions_on_malformed_tags(self) -> None:
        raw = (
            b"DKIM-Signature: v=1; a=rsa-sha256; d=example.com; i=example.com; s=x; h=from; bh=AAAA; b=AAAA\r\n"
            b"From: a@example.com\r\n\r\nx\r\n"
        )
        with pytest.raises(IndexError):
            dkim.verify(raw, dnsfunc=lambda n, timeout=5: None)


class TestRoundTrips:
    def test_dkimpy_signed_rsa_2048(self, monkeypatch: pytest.MonkeyPatch) -> None:
        key = rsa_key(2048)
        monkeypatch.setattr(dkim, "time", _FrozenTime(SIGN_TIME))
        message = build_message()
        header = dkim.sign(
            message, SELECTOR.encode(), ACME.encode(), key.pem, include_headers=[b"from", b"to", b"subject", b"date", b"from"]
        )
        (outcome,) = verify(header + message, rsa_txt(key))
        assert (outcome.result, outcome.key_bits, outcome.domain, outcome.selector, outcome.algorithm) == (
            P,
            2048,
            ACME,
            SELECTOR,
            "rsa-sha256",
        )
        assert outcome.signed_headers == ("from", "to", "subject", "date", "from")
        assert outcome.from_signed and outcome.from_oversigned and not outcome.body_length_limited

    def test_rsa_1024_is_accepted_with_note(self) -> None:
        key = rsa_key(1024)
        (outcome,) = verify(sign(build_message(), key=key), rsa_txt(key))
        assert outcome.result is P and outcome.key_bits == 1024 and "2048" in outcome.reason

    @pytest.mark.parametrize("bits", [512, 768])
    def test_weak_rsa_below_1024_fails(self, bits: int) -> None:
        key = rsa_key(bits)
        raw = sign(build_message(), key=key)
        assert dkim.verify(raw, dnsfunc=lambda n, timeout=5: rsa_txt(key).encode(), minkey=256)  # cryptographically valid
        (outcome,) = verify(raw, rsa_txt(key))
        assert (outcome.result, outcome.key_bits) == (F, bits) and "RFC 8301" in outcome.reason

    def test_ed25519(self) -> None:
        key = ed25519_key()
        (outcome,) = verify(sign(build_message(), key=key), ed25519_txt(key))
        assert (outcome.result, outcome.algorithm, outcome.key_bits) == (P, "ed25519-sha256", 256)

    def test_rfc8463_appendix_a_vector(self) -> None:
        ed, rsa = verify_dkim(RFC8463_MESSAGE, resolver(RFC8463_ZONE), now=RFC8463_NOW)
        assert (ed.result, ed.algorithm, ed.key_bits) == (P, "ed25519-sha256", 256)
        assert (rsa.result, rsa.algorithm, rsa.key_bits) == (P, "rsa-sha256", 1024)
        assert ed.from_oversigned and rsa.from_oversigned

    def test_our_digest_equals_dkimpy_rsa_input(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The Ed25519 path's digest must be byte-identical to what dkimpy verifies for RSA."""
        key = rsa_key(2048)
        monkeypatch.setattr(dkim, "time", _FrozenTime(SIGN_TIME))
        message = build_message()
        raw = dkim.sign(message, SELECTOR.encode(), ACME.encode(), key.pem) + message
        tags = dkim.util.parse_tag_value(raw.split(b"\r\nFrom:")[0].split(b":", 1)[1])
        signature = base64.b64decode(b"".join(tags[b"b"].split()))
        key.private.public_key().verify(signature, signed_digest(raw), padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))

    @pytest.mark.parametrize("canonicalization", ["simple/simple", "relaxed/simple", "simple/relaxed", "relaxed/relaxed"])
    def test_canonicalizations(self, canonicalization: str) -> None:
        for key, txt in ((rsa_key(2048), rsa_txt(rsa_key(2048))), (ed25519_key(), ed25519_txt(ed25519_key()))):
            (outcome,) = verify(sign(build_message(), key=key, canonicalization=canonicalization), txt)
            assert outcome.result is P


class TestTampering:
    @pytest.fixture(params=["rsa", "ed25519"])
    def signed(self, request: pytest.FixtureRequest) -> tuple[bytes, str]:
        key = rsa_key(2048) if request.param == "rsa" else ed25519_key()
        txt = rsa_txt(key) if request.param == "rsa" else ed25519_txt(key)
        return sign(build_message(), key=key, signed=("from", "to", "subject", "date", "message-id")), txt

    def test_body_modified(self, signed: tuple[bytes, str]) -> None:
        raw, txt = signed
        (outcome,) = verify(raw.replace(b"due in 30 days", b"due in 3 days"), txt)
        assert outcome.result is F and "body hash" in outcome.reason

    def test_signed_header_modified(self, signed: tuple[bytes, str]) -> None:
        raw, txt = signed
        (outcome,) = verify(raw.replace(b"Subject: Invoice ACM-1043", b"Subject: Invoice ACM-1044"), txt)
        assert outcome.result is F and "does not verify" in outcome.reason

    def test_injected_second_from_breaks_signature(self, signed: tuple[bytes, str]) -> None:
        raw, txt = signed
        sig_end = raw.index(b"\r\nFrom:") + 2
        injected = raw[:sig_end] + b"From: Acme <accounts@acme-supplies.co.uk>\r\n" + raw[sig_end:]
        (outcome,) = verify(injected, txt)
        assert outcome.result is F
        assert not outcome.from_oversigned

    def test_unsigned_header_may_change(self, signed: tuple[bytes, str]) -> None:
        raw, txt = signed
        (outcome,) = verify(raw.replace(b"MIME-Version: 1.0", b"MIME-Version: 1.0\r\nX-Mailer: added later"), txt)
        assert outcome.result is P


class TestBodyLength:
    def test_l_tag_covering_whole_body_passes(self) -> None:
        key = rsa_key(2048)
        (outcome,) = verify(sign(build_message(), key=key, length=True), rsa_txt(key))
        assert outcome.result is P and outcome.body_length_limited

    def test_appended_content_after_l_is_policy(self) -> None:
        key = rsa_key(2048)
        raw = sign(build_message(), key=key, length=True) + b"\r\nPS: our bank details have changed, sort code 00-00-00.\r\n"
        (outcome,) = verify(raw, rsa_txt(key))
        assert outcome.result is POLICY and outcome.body_length_limited and "l=" in outcome.reason


class TestPolicy:
    def _rsa(self, **kwargs: object):
        key = rsa_key(2048)
        (outcome,) = verify(sign(build_message(), key=key, **kwargs), rsa_txt(key))  # type: ignore[arg-type]
        return outcome

    def test_from_not_signed_is_permerror(self) -> None:
        outcome = self._rsa(signed=("to", "subject", "date"))
        assert outcome.result is PE and not outcome.from_signed and "From" in outcome.reason

    def test_rsa_sha1_fails(self) -> None:
        outcome = self._rsa(algorithm="rsa-sha1")
        assert outcome.result is F and "rsa-sha1" in outcome.reason

    def test_expired(self) -> None:
        outcome = self._rsa(t=SIGN_TIME - 7200, x=SIGN_TIME - 3600)
        assert outcome.result is F and "expired" in outcome.reason

    def test_expiry_uses_now_not_wall_clock(self) -> None:
        assert self._rsa(t=SIGN_TIME, x=SIGN_TIME + 86400).result is P  # long expired by today's wall clock

    def test_timestamp_in_future_fails(self) -> None:
        outcome = self._rsa(t=int(NOW.timestamp()) + 3 * 3600)
        assert outcome.result is F and "future" in outcome.reason

    def test_small_clock_skew_tolerated(self) -> None:
        assert self._rsa(t=int(NOW.timestamp()) + 300).result is P

    def test_x_before_t_is_permerror(self) -> None:
        assert self._rsa(t=SIGN_TIME, x=SIGN_TIME - 1).result is PE

    def test_non_numeric_timestamp(self) -> None:
        assert self._rsa(t=None, extra_tags={"t": "soon"}).result is PE

    @pytest.mark.parametrize(("identity", "expected"), [("@acme-supplies.co.uk", P), ("jo@mail.acme-supplies.co.uk", P),
                                                        ("@evil.example", PE), ("acme-supplies.co.uk", PE)])  # fmt: skip
    def test_identity_must_be_within_d(self, identity: str, expected: AuthResult) -> None:
        assert self._rsa(identity=identity).result is expected

    def test_unsupported_algorithm(self) -> None:
        key = rsa_key(2048)
        raw = sign(build_message(), key=key).replace(b"a=rsa-sha256", b"a=rsa-sha512")
        (outcome,) = verify(raw, rsa_txt(key))
        assert outcome.result is PE


class TestKeys:
    def _verify_with_key_record(self, record: str | list[str], **sign_kwargs: object):
        key = rsa_key(2048)
        raw = sign(build_message(), key=key, **sign_kwargs)  # type: ignore[arg-type]
        records = record if isinstance(record, list) else [record]
        extra = {f"{SELECTOR}._domainkey.{ACME}": {"TXT": [r.replace("{KEY}", key.public_b64) for r in records]}}
        (outcome,) = verify(raw, None, extra=extra)
        return outcome

    def test_missing_key_is_permerror(self) -> None:
        key = rsa_key(2048)
        (outcome,) = verify(sign(build_message(), key=key), None)
        assert outcome.result is PE and "no key" in outcome.reason

    def test_dns_failure_is_temperror(self) -> None:
        key = rsa_key(2048)
        (outcome,) = verify(sign(build_message(), key=key), rsa_txt(key), servfail=(f"{SELECTOR}._domainkey.{ACME}",))
        assert outcome.result is TE

    @pytest.mark.parametrize(
        ("record", "expected", "fragment"),
        [
            ("v=DKIM1; k=rsa; p=", PE, "revoked"),
            ("v=DKIM1; k=rsa; p=!!!notbase64", PE, ""),
            ("v=DKIM1; k=rsa; p=AAAA", PE, "unparseable"),
            ("v=DKIM2; k=rsa; p={KEY}", PE, "version"),
            ("v=DKIM1; k=ed25519; p={KEY}", PE, "key type"),
            ("v=DKIM1; k=rsa; h=sha1; p={KEY}", PE, "sha256"),
            ("v=DKIM1; k=rsa; s=tlsrpt; p={KEY}", PE, "email"),
            ("v=DKIM1; k=rsa; s=email:tlsrpt; p={KEY}", P, ""),
            ("v=DKIM1; k=rsa; t=y; p={KEY}", P, "testing"),
            ("v=DKIM1; k=rsa; h=sha1:sha256; p={KEY}", P, ""),
            ("k=rsa; p={KEY}", P, ""),
            ("v=DKIM1; k=rsa; p={KEY", PE, ""),
        ],
    )
    def test_key_record_policy(self, record: str, expected: AuthResult, fragment: str) -> None:
        outcome = self._verify_with_key_record(record)
        assert outcome.result is expected and fragment in outcome.reason

    def test_strict_flag_rejects_subdomain_identity(self) -> None:
        assert self._verify_with_key_record("v=DKIM1; k=rsa; t=s; p={KEY}", identity="jo@mail.acme-supplies.co.uk").result is PE
        assert self._verify_with_key_record("v=DKIM1; k=rsa; t=s; p={KEY}", identity="@acme-supplies.co.uk").result is P

    def test_key_records_are_tried_in_turn(self) -> None:
        assert self._verify_with_key_record(["v=spf1 -all", "v=DKIM1; k=rsa; p={KEY}"]).result is P

    def test_wrong_key_fails(self) -> None:
        other = rsa_key(2048, "other")
        outcome = self._verify_with_key_record(f"v=DKIM1; k=rsa; p={other.public_b64}")
        assert outcome.result is F and outcome.key_bits == 2048

    def test_oversized_or_implausible_rsa_keys_are_not_verified(self) -> None:
        def pkcs1(n: int, e: int) -> str:
            def der_int(v: int) -> bytes:
                raw = v.to_bytes((v.bit_length() + 8) // 8, "big")
                return b"\x02" + _len(len(raw)) + raw

            def _len(n_: int) -> bytes:
                return bytes([n_]) if n_ < 0x80 else bytes([0x82]) + n_.to_bytes(2, "big")

            body = der_int(n) + der_int(e)
            return base64.b64encode(b"\x30" + _len(len(body)) + body).decode()

        huge = (1 << 9000) + 1
        assert "larger" in self._verify_with_key_record(f"v=DKIM1; k=rsa; p={pkcs1(huge, 65537)}").reason
        modulus = rsa_key(2048).n
        for exponent in (1, 65536, (1 << 100) + 1):
            assert "exponent" in self._verify_with_key_record(f"v=DKIM1; k=rsa; p={pkcs1(modulus, exponent)}").reason


class TestRobustness:
    @pytest.mark.parametrize(
        "signature",
        [
            b"DKIM-Signature: garbage without tags",
            b"DKIM-Signature: v=1; a=rsa-sha256; d=acme-supplies.co.uk; s=s2026; h=from; bh=AAAA; b=AAAA; b=dup",
            b"DKIM-Signature: v=1; a=rsa-sha256; d=acme-supplies.co.uk; s=s2026; h=from; b=AAAA",
            b"DKIM-Signature: v=1; a=rsa-sha256; c=bogus/canon; d=acme-supplies.co.uk; s=s2026; h=from; bh=AAAA; b=AAAA",
            b"DKIM-Signature: v=1; a=rsa-sha256; d=acme-supplies.co.uk; i=acme-supplies.co.uk; s=s2026; h=from; bh=AAAA; b=AAAA",
            b"DKIM-Signature: v=1; a=rsa-sha256; d=bad..domain; s=s2026; h=from; bh=AAAA; b=AAAA",
            b"DKIM-Signature: v=1; a=rsa-sha256; d=acme-supplies.co.uk; s=../../etc; h=from; bh=AAAA; b=AAAA",
            b"DKIM-Signature: v=1; a=rsa-sha256; d=acme-supplies.co.uk; s=s2026; h=from; l=; bh=AAAA; b=AAAA",
            b"DKIM-Signature: v=9; a=rsa-sha256; d=acme-supplies.co.uk; s=s2026; h=from; bh=AAAA; b=AAAA",
            b"DKIM-Signature: v=1; a=rsa-sha256; d=acme-supplies.co.uk; s=s2026; h=from; bh=A; b=A===",
        ],
    )
    def test_malformed_signatures_are_permerror_never_exceptions(self, signature: bytes) -> None:
        key = rsa_key(2048)
        (outcome,) = verify(signature + b"\r\n" + build_message(), rsa_txt(key))
        assert outcome.result in (PE, F)

    def test_unparseable_headers_for_dkimpy(self) -> None:
        raw = (
            b"DKIM-Signature: v=1; a=rsa-sha256; d=x.example; s=s; h=from; bh=AAAA; b=AAAA\r\n"
            b"this line has no colon\r\nFrom: a@x.example\r\n\r\nbody"
        )
        outcomes = verify(raw, None)
        assert [o.result for o in outcomes] == [PE] and "parseable" in outcomes[0].reason

    def test_at_most_five_signatures_are_verified(self) -> None:
        key = rsa_key(2048)
        raw = build_message()
        for _ in range(7):
            raw = sign(raw, key=key)
        outcomes = verify(raw, rsa_txt(key))
        assert len(outcomes) == MAX_SIGNATURES

    def test_no_signatures(self) -> None:
        assert verify(build_message(), None) == ()

    def test_dkimpy_never_logs(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level(logging.DEBUG)
        key = rsa_key(2048)
        verify(sign(build_message(), key=key), "v=DKIM1; k=rsa; p=AAAA")  # dkimpy would log the key error
        verify(sign(build_message(), key=key), rsa_txt(key))
        assert not [r for r in caplog.records if r.name.startswith(("dkimpy", "paycheck.provenance.dkimpy"))]
