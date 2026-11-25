"""The PII guard keeps personal data and secrets out of the immutable audit chain."""

from __future__ import annotations

import hashlib
import uuid
from datetime import date

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from paycheck.audit.chain import ChainedAuditLog
from paycheck.audit.pii import personal_data_finding, validate_details, validate_object_id
from paycheck.banking import build_gb_iban

pytestmark = pytest.mark.security


@pytest.mark.parametrize(
    "key",
    ["password", "new_password", "totp_code", "csrf_token", "session_token", "secret", "sort_code", "account_number",
     "iban", "phone", "contact_phone", "email", "display_name", "username", "name", "field_name", "account_name",
     "spoke_to", "notes", "comment", "ip", "client_ip", "dob", "home_address", "Upper", "with-dash", "x" * 41, ""],
)
def test_deny_listed_or_malformed_keys_are_rejected(key):
    with pytest.raises(ValueError):
        validate_details({key: 1})


@pytest.mark.parametrize(
    "value",
    ["12-34-56", "123456", "sc:601613", "31926819", "GB:601613:31926819", "GB29NWBK60161331926819",
     "gb29nwbk60161331926819", "DE89370400440532013000", "4111111111111111", "someone@example.com",
     "+441752000101", "01752000101", "John Smith", "line\nbreak", "tab\tseparated", "Zoë", "x" * 201],
)
def test_bank_details_contact_data_and_free_text_values_are_rejected(value):
    with pytest.raises(ValueError):
        validate_details({"value": value})
    with pytest.raises(ValueError):
        validate_details({"values": ["ok", value]})
    with pytest.raises(ValueError):
        validate_details({"nested": {"inner": value}})


@pytest.mark.parametrize(
    "value",
    [str(uuid.uuid4()), hashlib.sha256(b"x").hexdigest(), "2026-11-25T13:00:00.123456+00:00", "2026-11-25",
     "gb-20261125-1a2b3c", "/api/admin/users/{user_id}", "STAGE1_APPROVED", "invoice.read|invoice.audit.read",
     "abcd:ef01:2345:6789", "k1", "bad_password", "totp_replay"],
)
def test_identifiers_hashes_enums_and_timestamps_are_accepted(value):
    assert validate_details({"value": value}) == {"value": value}


def test_structure_limits():
    assert validate_details(None) == {}
    assert validate_details({"n": 2**62, "ok": True, "none": None, "list": [1, "a"], "obj": {"a": 1}})
    with pytest.raises(ValueError):
        validate_details({f"k{i}": 1 for i in range(33)})
    with pytest.raises(ValueError):
        validate_details({"list": list(range(65))})
    with pytest.raises(ValueError):
        validate_details({"deep": {"deeper": {"x": 1}}})  # only one level of nesting
    with pytest.raises(ValueError):
        validate_details({"ratio": 0.5})  # floats are not canonical
    with pytest.raises(ValueError):
        validate_details({"blob": b"bytes"})
    with pytest.raises(ValueError):
        validate_details(["not", "a", "mapping"])  # type: ignore[arg-type]


def test_object_id_is_checked_too():
    assert validate_object_id(str(uuid.UUID(int=7))) == str(uuid.UUID(int=7))
    for bad in ("31926819", "a b", "x" * 65):
        with pytest.raises(ValueError):
            validate_object_id(bad)


@given(st.from_regex(r"\A\d{2}-\d{2}-\d{2}\Z"))
@settings(max_examples=200, deadline=None)
def test_property_every_dashed_sort_code_is_rejected(value):
    assert personal_data_finding(value) is not None


def _not_a_date(digits: str) -> bool:
    try:
        return not 1970 <= date(int(digits[:4]), int(digits[4:6]), int(digits[6:])).year <= 2099
    except ValueError:
        return True


@given(st.integers(min_value=0, max_value=99_999_999).map(lambda n: f"{n:08d}").filter(_not_a_date))
@settings(max_examples=300, deadline=None)
def test_property_every_non_date_eight_digit_number_is_rejected(value):
    assert personal_data_finding(value) is not None
    assert personal_data_finding(f"acct-{value}") is not None


@given(st.integers(min_value=0, max_value=999_999), st.integers(min_value=0, max_value=99_999_999))
@settings(max_examples=200, deadline=None)
def test_property_every_valid_gb_iban_is_rejected(sort_code, account):
    iban = build_gb_iban("NWBK", f"{sort_code:06d}", f"{account:08d}")
    assert personal_data_finding(iban) is not None


@given(st.uuids(), st.binary(min_size=1, max_size=64))
@settings(max_examples=200, deadline=None)
def test_property_uuids_and_digests_are_never_false_positives(identifier, blob):
    assert personal_data_finding(str(identifier)) is None
    assert personal_data_finding(hashlib.sha256(blob).hexdigest()) is None
    assert personal_data_finding(hashlib.blake2b(blob, digest_size=16).hexdigest()) is None


@pytest.mark.db
def test_append_with_personal_data_writes_nothing(db, settings, keyring):
    log = ChainedAuditLog(settings, keyring)
    with db.transaction() as conn, pytest.raises(ValueError):
        log.append(conn, action="callback.recorded", actor_user_id=None,
                   details={"outcome": "CONFIRMED", "number": "+441752000101"})
    with db.connection() as conn:
        assert conn.execute("SELECT count(*) AS n FROM audit_event").fetchone()["n"] == 0


@pytest.mark.parametrize("iban", ["DE89370400440532013000", "de89370400440532013000", "BE68539007547034",
                                  "be68539007547034"])
def test_hex_looking_ibans_are_still_rejected(iban):
    """Regression: an all-hex IBAN must not be mistaken for a hexadecimal digest."""
    assert personal_data_finding(iban) == "IBAN-like value"


@pytest.mark.parametrize("value", ["203.0.113.7", "203.0.113.0/32", "from-198.51.100.23", "2001:db8::1", "::1",
                                   "2001:db8::/128", "fe80::1%eth0"])
def test_full_ip_addresses_are_rejected(value):
    assert personal_data_finding(value) is not None


@pytest.mark.parametrize("value", ["203.0.113.0/24", "10.0.0.0/8", "2001:db8:1234::/48", "2001:db8:1:2::/64",
                                   "abcd:ef01:2345:6789", "13:00:00", "1.9.1"])
def test_networks_fingerprints_and_versions_are_not_ip_addresses(value):
    assert personal_data_finding(value) is None
