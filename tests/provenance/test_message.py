"""Hardened .eml parsing: size limits, header/MIME bounds, RFC 2047, address-parsing differentials."""

from __future__ import annotations

import base64
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from paycheck.config import settings_for_tests
from paycheck.errors import PayloadTooLarge
from paycheck.provenance.message import (
    MAX_HEADER_FIELDS,
    MAX_TEXT_CHARS,
    Anomaly,
    decode_rfc2047,
    find_embedded_addresses,
    parse_address_list,
    parse_message,
)

SETTINGS = settings_for_tests()


def msg(headers: list[str], body: str = "Hello\r\n") -> bytes:
    return ("\r\n".join(headers) + "\r\n\r\n" + body).encode("utf-8")


BASIC = [
    "From: Acme Supplies <accounts@acme-supplies.co.uk>",
    "To: ap@harbourside-accounts.example",
    "Subject: Invoice",
    "Date: Tue, 01 Apr 2025 09:30:00 +0100",
    "Message-ID: <1@acme-supplies.co.uk>",
]


class TestLimits:
    def test_payload_too_large(self) -> None:
        settings = settings_for_tests(max_eml_bytes=1000)
        parse_message(b"x" * 1000, settings)  # exactly at the limit is accepted
        with pytest.raises(PayloadTooLarge) as excinfo:
            parse_message(b"x" * 1001, settings)
        assert "x" not in excinfo.value.public_message

    def test_header_field_limit(self) -> None:
        headers = [f"X-Filler-{i}: {i}" for i in range(MAX_HEADER_FIELDS + 50)] + ["From: late@evil.example"]
        parsed = parse_message(msg(headers), SETTINGS)
        assert len(parsed.headers) == MAX_HEADER_FIELDS
        assert Anomaly.HEADER_LIMIT in parsed.anomalies
        assert parsed.from_header_count == 0  # fields beyond the limit are never interpreted

    def test_overlong_line_and_field(self) -> None:
        parsed = parse_message(msg([*BASIC, "X-Long: " + "a" * 2000, "X-Huge: " + ("b" * 900 + "\r\n ") * 30]), SETTINGS)
        assert Anomaly.OVERLONG_LINE in parsed.anomalies
        assert Anomaly.OVERLONG_FIELD in parsed.anomalies
        assert all(len(h.value) <= 16 * 1024 for h in parsed.headers)

    def test_mime_depth_limit(self) -> None:
        body = ""
        for depth in range(15):
            body += f'--b{depth}\r\nContent-Type: multipart/mixed; boundary="b{depth + 1}"\r\n\r\n'
        body += "--b15\r\nContent-Type: text/plain\r\n\r\ndeep secret text\r\n--b15--\r\n"
        parsed = parse_message(msg([*BASIC, 'Content-Type: multipart/mixed; boundary="b0"'], body), SETTINGS)
        assert Anomaly.MIME_DEPTH in parsed.anomalies
        assert "deep secret text" not in parsed.text
        assert parsed.mime_depth <= 10

    def test_mime_part_limit(self) -> None:
        body = "".join(f"--b\r\nContent-Type: text/plain\r\n\r\npart {i}\r\n" for i in range(150)) + "--b--\r\n"
        parsed = parse_message(msg([*BASIC, 'Content-Type: multipart/mixed; boundary="b"'], body), SETTINGS)
        assert Anomaly.MIME_PARTS in parsed.anomalies
        assert parsed.mime_parts <= 101

    def test_text_budget(self) -> None:
        parsed = parse_message(msg(BASIC, "word " * 80_000), SETTINGS)
        assert len(parsed.text) <= MAX_TEXT_CHARS
        assert Anomaly.TEXT_TRUNCATED in parsed.anomalies

    def test_pathological_nesting_is_bounded_in_time(self) -> None:
        body = "--x\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n" * 20000
        started = time.perf_counter()
        parsed = parse_message(msg([*BASIC, "Content-Type: multipart/mixed; boundary=x"], body), SETTINGS)
        assert time.perf_counter() - started < 2.0
        assert parsed.anomalies & {Anomaly.MIME_DEPTH, Anomaly.MIME_PARTS}


class TestHeaders:
    def test_fields_unfolded_in_order(self) -> None:
        parsed = parse_message(msg([*BASIC, "X-Folded: one\r\n two\r\n\tthree"]), SETTINGS)
        assert parsed.first("x-folded").value == "one two\tthree"
        assert [h.index for h in parsed.headers] == list(range(len(parsed.headers)))

    def test_multiple_from_and_missing_date_and_message_id(self) -> None:
        parsed = parse_message(msg(["From: a@acme-supplies.co.uk", "From: b@evil.example", "Subject: x"]), SETTINGS)
        assert parsed.from_header_count == 2
        assert {m.address for m in parsed.from_mailboxes} == {"a@acme-supplies.co.uk", "b@evil.example"}
        assert not parsed.date_present and parsed.date is None
        assert not parsed.message_id_present

    def test_from_with_multiple_mailboxes(self) -> None:
        parsed = parse_message(msg(["From: a@acme-supplies.co.uk, b@evil.example", *BASIC[1:]]), SETTINGS)
        assert parsed.from_header_count == 1 and len(parsed.from_mailboxes) == 2

    def test_invalid_date_and_message_id(self) -> None:
        parsed = parse_message(msg([BASIC[0], "Date: yesterday-ish", "Message-ID: no-at-sign"]), SETTINGS)
        assert parsed.date_present and parsed.date is None
        assert {Anomaly.DATE_INVALID, Anomaly.MESSAGE_ID_INVALID} <= parsed.anomalies

    def test_date_is_utc_aware(self) -> None:
        parsed = parse_message(msg(BASIC), SETTINGS)
        assert parsed.date is not None and parsed.date.utcoffset().total_seconds() == 0
        assert parsed.date.hour == 8

    def test_rfc2047_subject_and_display_name(self) -> None:
        parsed = parse_message(
            msg(
                [
                    "From: =?utf-8?q?Acme_Supplies_=E2=80=93_Accounts?= <accounts@acme-supplies.co.uk>",
                    "Subject: =?utf-8?b?VXJnZW50OiBuZXcgYmFuayBkZXRhaWxz?=",
                ]
            ),
            SETTINGS,
        )
        assert parsed.subject == "Urgent: new bank details"
        assert parsed.from_mailboxes[0].display_name == "Acme Supplies \u2013 Accounts"

    @pytest.mark.parametrize(
        "text", ["=?utf-8?q?unterminated", "=?x-unknown?b?////?=", "=?utf-8?b?***?=", "=?utf-7?q?+AGEAYgBj-?="]
    )
    def test_malformed_encoded_words_never_raise(self, text: str) -> None:
        assert isinstance(decode_rfc2047(text), str)

    def test_obsolete_whitespace_before_colon_is_still_a_from_field(self) -> None:
        parsed = parse_message(msg(["From: accounts@acme-supplies.co.uk", "From : attacker@evil.example"]), SETTINGS)
        assert parsed.from_header_count == 2
        assert Anomaly.OBSOLETE_SYNTAX in parsed.anomalies

    @pytest.mark.parametrize(
        "raw",
        [b"", b"\x00\xff" * 100, b"\r\n\r\nbody only", b"no separator at all", b"From x\r\n\r\n", b":\r\n\r\n",
         b" leading continuation\r\nFrom: a@b.example\r\n\r\n", b"From: " + b"(" * 5000 + b"\r\n\r\n",
         b"Content-Type: multipart/mixed; boundary=\r\n\r\n--\r\n", b"\n\n\n", b"From: a@b.example\n\nLF only"],
    )  # fmt: skip
    def test_malformed_input_never_raises(self, raw: bytes) -> None:
        parsed = parse_message(raw, SETTINGS)
        assert isinstance(parsed.anomalies, frozenset)


class TestAddresses:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("Acme Supplies <accounts@acme-supplies.co.uk>", [("Acme Supplies", "accounts@acme-supplies.co.uk")]),
            ('"Supplies, Acme" <accounts@acme-supplies.co.uk>', [("Supplies, Acme", "accounts@acme-supplies.co.uk")]),
            ("accounts@acme-supplies.co.uk (Acme Supplies)", [("Acme Supplies", "accounts@acme-supplies.co.uk")]),
            ("<accounts@ACME-Supplies.co.uk>", [("", "accounts@acme-supplies.co.uk")]),
            (
                "Accounts: a@acme-supplies.co.uk, b@acme-supplies.co.uk;",
                [("", "a@acme-supplies.co.uk"), ("", "b@acme-supplies.co.uk")],
            ),
            ("<@relay.example:accounts@acme-supplies.co.uk>", [("", "accounts@acme-supplies.co.uk")]),
            ('"john smith"@acme-supplies.co.uk', [("", "john smith@acme-supplies.co.uk")]),
            ("Acme <accounts@\u0430cme-supplies.co.uk>", [("Acme", "accounts@xn--cme-supplies-w9j.co.uk")]),
        ],
    )
    def test_mailbox_parsing(self, value: str, expected: list[tuple[str, str]]) -> None:
        assert [(m.display_name, m.address) for m in parse_address_list(value).mailboxes] == expected

    def test_null_reverse_path(self) -> None:
        assert parse_address_list("<>").null_path
        assert parse_address_list(" < > ").null_path

    def test_unquoted_address_in_display_name_is_a_defect(self) -> None:
        result = parse_address_list("accounts@acme-supplies.co.uk <attacker@evil.example>")
        assert [m.address for m in result.mailboxes] == ["attacker@evil.example"]
        assert result.mailboxes[0].display_name == "accounts@acme-supplies.co.uk"
        assert Anomaly.ADDRESS_DEFECT in result.defects

    def test_stdlib_differential_yields_union_of_mailboxes(self) -> None:
        """email.headerregistry reads the display text as the address; we keep both interpretations."""
        parsed = parse_message(msg(["From: accounts@acme-supplies.co.uk <attacker@evil.example>"]), SETTINGS)
        assert {m.address for m in parsed.from_mailboxes} == {"attacker@evil.example", "accounts@acme-supplies.co.uk"}
        assert Anomaly.ADDRESS_DIFFERENTIAL in parsed.from_defects

    def test_two_angle_addrs_in_one_element(self) -> None:
        result = parse_address_list("x <a@acme-supplies.co.uk> y <c@evil.example>")
        assert len(result.mailboxes) == 2 and Anomaly.ADDRESS_DEFECT in result.defects

    def test_encoded_word_in_addr_spec_is_flagged_not_decoded(self) -> None:
        mailsploit = "=?utf-8?b?cG90dXNAd2hpdGVob3VzZS5nb3Y=?==?utf-8?Q?=00?=@mailsploit.example"
        result = parse_address_list(mailsploit)
        assert result.mailboxes[0].domain == "mailsploit.example"
        assert Anomaly.ENCODED_WORD_IN_ADDRESS in result.defects
        assert "potus@whitehouse.gov" in find_embedded_addresses(decode_rfc2047(mailsploit))

    def test_deep_comment_nesting_does_not_recurse(self) -> None:
        value = "(" * 10_000 + "x" + ")" * 10_000 + " <q@evil.example>"
        result = parse_address_list(value)
        assert Anomaly.ADDRESS_DEFECT in result.defects
        parsed = parse_message(msg([f"From: {value}"]), SETTINGS)  # stdlib cross-check must not RecursionError
        assert parsed.from_header_count == 1

    @pytest.mark.parametrize(
        "value",
        [
            "",
            "garbage",
            "a@",
            "@b.example",
            "<unterminated@acme.co.uk",
            '"unterminated <x@y.example>',
            "a@[192.0.2.1]",
            "a@-bad-.example",
        ],
    )
    def test_invalid_values_yield_no_mailbox_without_raising(self, value: str) -> None:
        for mb in parse_address_list(value).mailboxes:
            assert "@" in mb.address

    @pytest.mark.parametrize(
        "value",
        ["<bounce@acme.example>\rReturn-Path: <>", "<a@b.example>:x", "<a@b.example>:::::", "x <a@b.example> : <c@d.example>"],
    )
    def test_colon_after_angle_addr_terminates(self, value: str) -> None:
        """Regression (found by fuzzing): a ":" after an angle-addr made the tokenizer stop advancing."""
        started = time.perf_counter()
        result = parse_address_list(value)
        assert time.perf_counter() - started < 0.1
        assert result.mailboxes and Anomaly.ADDRESS_DEFECT in result.defects

    @settings(max_examples=500, deadline=None, database=None, derandomize=True)
    @given(value=st.text(alphabet='<>:;,"()@\\ \r\n\tab.xe', max_size=60))
    def test_structural_alphabet_always_terminates(self, value: str) -> None:
        """A dense alphabet of address metacharacters exercises every tokenizer state transition."""
        started = time.perf_counter()
        parse_address_list(value)
        assert time.perf_counter() - started < 0.1

    def test_embedded_address_scan_is_bounded(self) -> None:
        started = time.perf_counter()
        assert find_embedded_addresses("a" * 50_000 + "@" * 5000) == []
        assert time.perf_counter() - started < 1.0
        assert find_embedded_addresses('Pay "billing@acme-supplies.co.uk" now') == ["billing@acme-supplies.co.uk"]


class TestBodyText:
    def test_multipart_alternative_with_qp_and_html(self) -> None:
        body = (
            "--b1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
            "Our bank details have changed=2E\r\n--b1\r\nContent-Type: text/html\r\n\r\n"
            "<p>Hello <script>alert('x')</script><style>p{}</style>world &amp; co</p>\r\n--b1--\r\n"
        )
        parsed = parse_message(msg([*BASIC, 'Content-Type: multipart/alternative; boundary="b1"'], body), SETTINGS)
        assert "Our bank details have changed." in parsed.text
        assert "Hello" in parsed.text and "world & co" in parsed.text
        assert "alert" not in parsed.text and "p{}" not in parsed.text

    def test_base64_and_charset(self) -> None:
        encoded = base64.b64encode("Caf\u00e9 invoice".encode("iso-8859-1")).decode()
        body = (
            "--b\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            f"{encoded}\r\n--b--\r\n"
        )
        parsed = parse_message(msg([*BASIC, "Content-Type: multipart/mixed; boundary=b"], body), SETTINGS)
        assert "Caf\u00e9 invoice" in parsed.text

    def test_dangerous_charsets_fall_back_to_utf8(self) -> None:
        body = "--b\r\nContent-Type: text/plain; charset=punycode\r\n\r\n" + "a" * 50_000 + "-" + "\r\n--b--\r\n"
        started = time.perf_counter()
        parse_message(msg([*BASIC, "Content-Type: multipart/mixed; boundary=b"], body), SETTINGS)
        assert time.perf_counter() - started < 1.0

    def test_attachments_are_not_scanned(self) -> None:
        body = '--b\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename="x.txt"\r\n\r\nATTACHED\r\n--b--\r\n'
        parsed = parse_message(msg([*BASIC, "Content-Type: multipart/mixed; boundary=b"], body), SETTINGS)
        assert "ATTACHED" not in parsed.text

    def test_forwarded_message_text_is_included(self) -> None:
        inner = "From: x@acme-supplies.co.uk\r\nContent-Type: text/plain\r\n\r\nINNER TEXT\r\n"
        body = f"--b\r\nContent-Type: message/rfc822\r\n\r\n{inner}--b--\r\n"
        parsed = parse_message(msg([*BASIC, "Content-Type: multipart/mixed; boundary=b"], body), SETTINGS)
        assert "INNER TEXT" in parsed.text

    def test_missing_close_delimiter_keeps_last_part(self) -> None:
        body = "--b\r\nContent-Type: text/plain\r\n\r\nno close"
        parsed = parse_message(msg([*BASIC, "Content-Type: multipart/mixed; boundary=b"], body), SETTINGS)
        assert "no close" in parsed.text

    def test_invalid_boundary(self) -> None:
        parsed = parse_message(msg([*BASIC, "Content-Type: multipart/mixed; boundary=" + "x" * 80], "body"), SETTINGS)
        assert Anomaly.MIME_BOUNDARY in parsed.anomalies
