"""Password hashing and the NIST SP 800-63B rev. 4 policy."""

from __future__ import annotations

import pytest

from paycheck.auth.passwords import (
    PASSWORD_MAX_LENGTH,
    PasswordPolicyViolation,
    PasswordService,
    has_recovery_code_form,
    load_blocklist,
    normalise_password,
)
from paycheck.auth.recovery import canonical_code, new_code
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


# Review round 3, B3-3: sign-in attempts of the form of a recovery code stay out of the account-wide failure counter,
# so no password anybody chooses may have that form (it would be guessable past that counter).
@pytest.mark.parametrize(
    "password",
    ["7KQ2M-X9TRC-4HWBN-ZD3FP", "7kq2m x9trc 4hwbn zd3fp", "7KQ2MX9TRC4HWBNZD3FP", "correcthorsebattery1",
     "\uff53\uff41\uff46\uff46\uff52-onGla-cierH-arp31",  # full-width "saffr": NFKC makes it the plain text
     "  ABCDE.FGHJK_MNPQR-STVWX  ", "glacierharpsaffron31"],
)
def test_passwords_of_the_form_of_a_recovery_code_are_refused(service, password):
    assert has_recovery_code_form(password)
    assert reason(service, password, username="clerk.amy", display_name="Amy Clerk") == "recovery_code_form"


@pytest.mark.parametrize(
    "password",
    ["Saffron-Glacier-Harp-31",  # 20 letters and digits, but not grouped as a code
     "7KQ2M-X9TRC-4HWBN-ZD3FU",  # "U" is not in the alphabet
     "7KQ2M-X9TRC-4HWBN-ZD3FP7", "7KQ2M-X9TRC-4HWBN-ZD3F", "7KQ2M/X9TRC/4HWBN/ZD3FP", "tangerine oyster violin"],
)
def test_the_form_is_narrow(service, password):
    assert not has_recovery_code_form(password) and canonical_code(password) is None
    assert reason(service, password) != "recovery_code_form"


def test_the_form_is_decided_on_the_text_that_is_hashed():
    """Whatever verifies against a stored password has the same NFKC form as that password - so one check on the
    normalised text covers every spelling an attacker could submit (and every genuine code has the form)."""
    for _ in range(50):
        code = new_code()
        assert has_recovery_code_form(code) and canonical_code(code) == code
    fullwidth = "".join(chr(ord(ch) + 0xFEE0) if ch.isalnum() else ch for ch in "ABCDE-FGHJK-MNPQR-STVWX")
    assert fullwidth != "ABCDE-FGHJK-MNPQR-STVWX" and not fullwidth[0].isascii()
    assert normalise_password(fullwidth) == "ABCDE-FGHJK-MNPQR-STVWX" and has_recovery_code_form(fullwidth)
    assert canonical_code("ABCDE\u00a0FGHJK\u3000MNPQR\u2003STVWX") == "ABCDE-FGHJK-MNPQR-STVWX"  # NBSP & co. are spaces
    assert canonical_code("x" * 65) is None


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
