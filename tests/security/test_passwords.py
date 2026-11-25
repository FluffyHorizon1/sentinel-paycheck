"""Password hashing and the NIST SP 800-63B rev. 4 policy."""

from __future__ import annotations

import pytest

from paycheck.auth.passwords import (
    PASSWORD_MAX_LENGTH,
    PasswordPolicyViolation,
    PasswordService,
    load_blocklist,
    normalise_password,
)
from paycheck.config import Argon2Params
from paycheck.errors import ConfigurationError

FAST = Argon2Params(time_cost=1, memory_cost_kib=8, parallelism=1)


@pytest.fixture(scope="module")
def service() -> PasswordService:
    return PasswordService(FAST, min_length=12)


def reason(service: PasswordService, password: str, **context: str) -> str | None:
    try:
        service.check_policy(password, **context)
    except PasswordPolicyViolation as exc:
        assert password not in exc.public_message  # never echoed
        return exc.reason
    return None


@pytest.mark.parametrize(
    "password",
    ["tangerine oyster violin", "correct-horse-battery-stapler", "ZOË-likes-ﬁsh-and-chips", "ALLUPPERCASEPHRASE",
     "alllowercasephrase", "ünïcödé-pässwörd-ok"],
)
def test_acceptable_passwords_need_no_composition_rules(service, password):
    assert reason(service, password, username="clerk.amy", display_name="Amy Clerk") is None


@pytest.mark.parametrize(
    ("password", "expected"),
    [
        ("short-pass", "too_short"),
        ("x" * (PASSWORD_MAX_LENGTH + 1), "too_long"),
        ("abc\x00defghijklm", "control_character"),
        ("aaaaaaaaaaaaaaaa", "predictable"),
        ("abcabcabcabcabc", "predictable"),
        ("123456789012345", "predictable"),
        ("qwertyuiopasdfgh", "predictable"),
        ("Password12345678", "blocklisted"),
        ("P@ssw0rd2026!!", "blocklisted"),
        ("2026-Liverpool!!", "blocklisted"),
        ("correct horse battery staple", "blocklisted"),
        ("MyPayCheckPass2026", "context"),
        ("harbourside-rocks-1", "context"),
        ("clerk.amy-is-great", "context"),
    ],
)
def test_policy_rejections(service, password, expected):
    assert reason(service, password, username="clerk.amy", display_name="Amy Clerk") == expected


def test_length_counts_code_points_after_nfkc(service):
    ligatures = "ﬁ" * 6  # "ﬁ" x6 -> "fi" x6 = 12 code points after NFKC
    assert len(ligatures) == 6 and len(normalise_password(ligatures)) == 12
    assert reason(service, ligatures) in {None, "predictable"}  # long enough after normalisation


def test_hash_verify_and_unicode_normalisation(service):
    stored = service.hash("Café-au-lait-2026")  # decomposed é
    assert stored.startswith("$argon2id$")
    assert service.verify(stored, "Café-au-lait-2026")  # composed é verifies (NFKC)
    assert not service.verify(stored, "Cafe-au-lait-2026")
    assert not service.verify(stored, "")


def test_corrupt_hash_fails_closed(service):
    assert not service.verify("$argon2id$v=19$m=8,t=1,p=1$bm90LWEtc2FsdA$garbage", "whatever")
    assert not service.verify("not-a-hash", "whatever")
    assert service.needs_rehash("not-a-hash")


def test_rehash_is_requested_when_parameters_change(service):
    stored = service.hash("tangerine oyster violin")
    assert not service.needs_rehash(stored)
    stronger = PasswordService(Argon2Params(time_cost=2, memory_cost_kib=16, parallelism=1), min_length=12)
    assert stronger.needs_rehash(stored)
    assert stronger.verify(stored, "tangerine oyster violin")  # old hashes keep verifying


class CountingHasher:
    def __init__(self, inner):
        self.inner = inner
        self.verifications = 0

    def verify(self, stored, password):
        self.verifications += 1
        return self.inner.verify(stored, password)

    def __getattr__(self, name):
        return getattr(self.inner, name)


def test_unknown_account_still_costs_one_argon2_verification():
    svc = PasswordService(FAST, min_length=12)
    counter = CountingHasher(svc._hasher)
    svc._hasher = counter
    assert svc.verify(None, "anything at all") is False
    svc.burn("anything at all")
    assert counter.verifications == 2


def test_blocklist_is_bundled_and_normalised():
    entries = load_blocklist()
    assert len(entries) > 200 and "password" in entries and "qwerty" in entries
    assert all(entry == entry.casefold() for entry in entries)


def test_minimum_length_floor_is_enforced():
    with pytest.raises(ConfigurationError):
        PasswordService(FAST, min_length=6)
