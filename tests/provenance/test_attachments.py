"""Attachment digests (finding F9): an email may vouch only for documents it actually carries.

``ProvenanceReport.attachment_sha256`` lists the lower-case hex SHA-256 of every attachment's decoded payload
(Content-Disposition ``attachment``, an unrecognised disposition, or any part naming a file), under the
parser's MIME depth, part and size bounds; undecodable parts are skipped.
"""

from __future__ import annotations

import base64
import email
import email.policy
import hashlib
import quopri
from email.message import EmailMessage

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from provenance_testkit import acme_zone, analyse, build_message, deliver, genuine_message, resolver, rsa_key, rsa_txt, sign

from paycheck.config import settings_for_tests
from paycheck.contracts import AuthResult, ProvenanceReport, ReasonCode
from paycheck.provenance.message import MAX_ATTACHMENTS, MAX_MIME_DEPTH, Anomaly, parameter, parse_message

PDF = (
    b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    b"4 0 obj\n<< /Length 64 >>\nstream\nBT /F1 12 Tf 72 720 Td (Pay to sort code 60-47-45 account 64344951) Tj ET\n"
    b"endstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
)
DOCTORED = PDF.replace(b"64344951", b"87654321")  # same invoice, attacker's bank account
SETTINGS = settings_for_tests()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64(data: bytes, width: int = 76) -> str:
    encoded = base64.b64encode(data).decode()
    return "\r\n".join(encoded[i : i + width] for i in range(0, len(encoded), width))


def part(headers: list[str], body: str) -> str:
    return "\r\n".join(headers) + "\r\n\r\n" + body


def multipart(*parts: str, boundary: str = "b1", subtype: str = "mixed") -> tuple[str, str]:
    body = "This is a multi-part message in MIME format.\r\n\r\n"
    body += "".join(f"--{boundary}\r\n{p}\r\n" for p in parts) + f"--{boundary}--\r\n"
    return f'multipart/{subtype}; boundary="{boundary}"', body


TEXT = part(["Content-Type: text/plain; charset=utf-8"], "Please find attached invoice ACM-1043.")


def pdf_part(data: bytes = PDF, *, filename: str = "ACM-1043.pdf", disposition: str = "attachment") -> str:
    return part(
        [
            f'Content-Type: application/pdf; name="{filename}"',
            f'Content-Disposition: {disposition}; filename="{filename}"',
            "Content-Transfer-Encoding: base64",
        ],
        b64(data),
    )


def message(*parts: str, boundary: str = "b1", **kwargs: object) -> bytes:
    content_type, body = multipart(*parts, boundary=boundary)
    return build_message(content_type=content_type, body=body, **kwargs)  # type: ignore[arg-type]


def digests(raw: bytes) -> tuple[str, ...]:
    return parse_message(raw, SETTINGS).attachment_sha256


def stdlib_digests(raw: bytes) -> tuple[str, ...]:
    """Independent oracle: the standard library's MIME parser and decoder."""
    found: dict[str, None] = {}
    for item in email.message_from_bytes(raw, policy=email.policy.default).walk():
        if item.is_multipart():
            continue
        disposition = item.get_content_disposition()  # None when absent
        if (disposition is not None and disposition != "inline") or item.get_filename():  # RFC 2183 s2.8
            payload = item.get_payload(decode=True)
            if payload:
                found.setdefault(sha(payload))
    return tuple(found)


class TestVouching:
    """The workflow's question: is this uploaded document one of this authenticated email's attachments?"""

    def signed(self, *parts: str) -> tuple[ProvenanceReport, bytes]:
        key = rsa_key(2048)
        raw = deliver(sign(message(*parts), key=key, signed=("from", "to", "subject", "date", "message-id", "content-type")))
        return analyse(raw, resolver(acme_zone(rsa_txt(key)))), raw

    def test_pdf_attachment_hash_matches_the_document(self) -> None:
        report, _ = self.signed(TEXT, pdf_part())
        assert report.dkim[0].result is AuthResult.PASS and report.dmarc.result is AuthResult.PASS
        assert report.attachment_sha256 == (sha(PDF),)
        assert sha(PDF) in report.attachment_sha256

    def test_doctored_or_unrelated_document_does_not_match(self) -> None:
        report, _ = self.signed(TEXT, pdf_part())
        assert sha(DOCTORED) not in report.attachment_sha256  # one changed account number
        assert sha(b"%PDF-1.4\nan unrelated invoice\n%%EOF\n") not in report.attachment_sha256

    def test_adding_the_doctored_pdf_breaks_dkim(self) -> None:
        _, raw = self.signed(TEXT, pdf_part())
        extra = pdf_part(DOCTORED, filename="ACM-1043-v2.pdf")
        tampered = raw.replace(b"--b1--\r\n", f"--b1\r\n{extra}\r\n--b1--\r\n".encode())
        zone = resolver(acme_zone(rsa_txt(rsa_key(2048))))
        report = analyse(tampered, zone)
        assert sha(DOCTORED) in report.attachment_sha256  # the email does carry it now...
        assert report.dkim[0].result is AuthResult.FAIL and ReasonCode.DKIM_FAIL in report.reason_codes  # ...unsigned
        # The unsealed trace still yields SPF-aligned DMARC in uploaded-headers mode (T43); arc-required removes it.
        assert report.dmarc.result is AuthResult.PASS and not report.dmarc.dkim_aligned
        strict = analyse(tampered, zone, provenance_trust_mode="arc-required")
        assert strict.dmarc.result is AuthResult.FAIL and ReasonCode.DMARC_FAIL in strict.reason_codes

    def test_email_without_attachments(self) -> None:
        raw, zone = genuine_message()
        assert analyse(raw, zone).attachment_sha256 == ()

    def test_digests_are_lower_case_hex(self) -> None:
        (value,) = self.signed(TEXT, pdf_part())[0].attachment_sha256
        assert len(value) == 64 and value == value.lower() and int(value, 16) >= 0


def leaf(*headers: str) -> str:
    return part([*headers, "Content-Transfer-Encoding: base64"], b64(PDF))


@pytest.mark.parametrize(
    ("attachment", "listed"),
    [
        (pdf_part(), True),
        (pdf_part(disposition="inline"), True),  # inline with a filename
        (leaf("Content-Type: application/pdf; name=ACM-1043.pdf"), True),  # legacy name= only
        (leaf("Content-Type: application/pdf", "Content-Disposition: attachment"), True),
        (leaf("Content-Type: application/pdf", "Content-Disposition: attachment; filename*=UTF-8''M%C3%A4rz.pdf"), True),
        (leaf("Content-Type: application/pdf", 'Content-Disposition: inline; filename*0="ACM"; filename*1="-1.pdf"'), True),
        (leaf("Content-Type: application/pdf", "Content-Disposition: x-vendor-specific"), True),  # RFC 2183 s2.8
        (leaf("Content-Type: image/png", "Content-ID: <logo@acme>"), False),
        (leaf("Content-Type: application/pdf", "Content-Disposition: inline"), False),
    ],
    ids=[
        "attachment", "inline+filename", "content-type-name", "attachment-no-name", "rfc2231", "rfc2231-continuation",
        "unknown-disposition", "inline-image", "inline-no-name",
    ],
)  # fmt: skip
def test_which_parts_are_attachments(attachment: str, listed: bool) -> None:
    raw = message(TEXT, attachment)
    assert digests(raw) == ((sha(PDF),) if listed else ())
    assert digests(raw) == stdlib_digests(raw)  # agrees with the standard library on well-formed MIME


class TestDecoding:
    def attached(self, cte: str, body: str) -> tuple[str, ...]:
        headers = ["Content-Type: application/octet-stream", 'Content-Disposition: attachment; filename="x.bin"']
        return digests(message(TEXT, part([*headers, f"Content-Transfer-Encoding: {cte}"], body)))

    def test_base64_missing_padding(self) -> None:
        data = PDF + b"xy"  # length not a multiple of 3
        assert self.attached("base64", base64.b64encode(data).decode().rstrip("=")) == (sha(data),)

    def test_base64_ignores_characters_outside_the_alphabet(self) -> None:
        noisy = b64(PDF, width=20).replace("\r\n", " \t!\r\n")  # RFC 2045 s6.8: must be ignored
        assert self.attached("base64", noisy) == (sha(PDF),)

    def test_base64_stops_at_padding(self) -> None:
        assert self.attached("base64", "QQ==QQ==") == (sha(b"A"),)  # Python's a2b_base64 would yield 3 octets

    def test_truncated_base64_is_skipped(self) -> None:
        assert self.attached("base64", "QUJD" * 10 + "Q") == ()  # a lone final sextet cannot encode an octet

    @pytest.mark.parametrize("cte", ["x-uuencode", "uuencode", "gzip64", "%%%"])
    def test_unknown_transfer_encoding_is_skipped(self, cte: str) -> None:
        assert self.attached(cte, "begin 644 x.bin\r\n`\r\nend") == ()  # RFC 2045 s6.4: opaque

    def test_transfer_encoding_with_comment_and_case(self) -> None:
        assert self.attached("BASE64 (encoded by MUA)", b64(PDF)) == (sha(PDF),)

    def test_quoted_printable(self) -> None:
        data = b"Datum;Betrag\r\n01.04.2025;140,30 \xe2\x82\xac\r\n"  # UTF-8 euro sign
        assert self.attached("quoted-printable", quopri.encodestring(data).decode()) == (sha(data),)

    def test_7bit_payload_excludes_the_crlf_before_the_boundary(self) -> None:
        assert self.attached("7bit", "line one\r\nline two") == (sha(b"line one\r\nline two"),)  # RFC 2046 s5.1.1

    def test_empty_attachment_is_skipped(self) -> None:
        assert self.attached("base64", "") == ()


class TestStructure:
    def test_mime_order_and_duplicates(self) -> None:
        other = b"%PDF-1.7\nremittance advice\n%%EOF\n"
        raw = message(TEXT, pdf_part(), pdf_part(other, filename="remittance.pdf"), pdf_part(filename="copy.pdf"))
        assert digests(raw) == (sha(PDF), sha(other))

    def test_single_part_message_that_is_the_attachment(self) -> None:
        raw = build_message(
            content_type="application/pdf; name=ACM-1043.pdf",
            extra_headers=['Content-Disposition: attachment; filename="ACM-1043.pdf"', "Content-Transfer-Encoding: base64"],
            body=b64(PDF),
        )
        assert digests(raw) == (sha(PDF),)

    def test_attached_message_and_its_attachment(self) -> None:
        inner = message(TEXT, pdf_part(), subject="Fwd: invoice")
        forwarded = part(['Content-Type: message/rfc822; name="original.eml"', "Content-Disposition: attachment"], inner.decode())
        raw = message(TEXT, forwarded, boundary="outer")
        assert digests(raw) == (sha(inner), sha(PDF))
        assert stdlib_digests(raw) == (sha(PDF),)  # the stdlib treats an attached message as a container only

    def test_base64_encoded_attached_message(self) -> None:
        inner = message(TEXT, pdf_part())
        forwarded = part(["Content-Type: message/rfc822", "Content-Transfer-Encoding: base64"], b64(inner))
        assert digests(message(TEXT, forwarded, boundary="outer")) == (sha(PDF),)  # not itself an attachment

    def test_nested_multipart(self) -> None:
        related_type, related = multipart(TEXT, pdf_part(), boundary="inner", subtype="related")
        assert digests(message(part([f"Content-Type: {related_type}"], related))) == (sha(PDF),)

    def test_part_bound_caps_the_list(self) -> None:
        many = [pdf_part(PDF + str(i).encode(), filename=f"{i}.pdf") for i in range(150)]
        parsed = parse_message(message(*many), SETTINGS)
        assert 0 < len(parsed.attachment_sha256) <= MAX_ATTACHMENTS and Anomaly.MIME_PARTS in parsed.anomalies
        report = analyse(deliver(message(*many)), resolver(acme_zone(None)))
        ProvenanceReport.model_validate_json(report.model_dump_json())  # within the contract's max_length

    def test_depth_bound_hides_deeper_attachments(self) -> None:
        content_type, body = multipart(pdf_part(), boundary="d0")
        for level in range(1, MAX_MIME_DEPTH + 2):
            content_type, body = multipart(part([f"Content-Type: {content_type}"], body), boundary=f"d{level}")
        parsed = parse_message(build_message(content_type=content_type, body=body), SETTINGS)
        assert parsed.attachment_sha256 == () and Anomaly.MIME_DEPTH in parsed.anomalies

    def test_malformed_multipart_yields_no_attachments(self) -> None:
        raw = build_message(content_type='multipart/mixed; boundary=""', body=pdf_part())
        assert digests(raw) == ()


attachment_spec = st.tuples(
    st.binary(min_size=1, max_size=600) | st.text(min_size=1, max_size=300),
    st.text(st.characters(codec="utf-8", exclude_categories=("Cs", "Cc")), min_size=1, max_size=40),
    st.sampled_from(["attachment", "inline"]),
)


@settings(max_examples=200, deadline=None, database=None, derandomize=True, suppress_health_check=list(HealthCheck))
@given(specs=st.lists(attachment_spec, min_size=1, max_size=6), body=st.text(max_size=200))
def test_digests_match_the_standard_library_on_generated_mail(specs, body: str) -> None:
    """Differential: messages built by ``email.message.EmailMessage`` (base64, quoted-printable, 7bit and
    RFC 2231 filenames chosen by the stdlib generator) decode to the same payloads in both parsers."""
    generated = EmailMessage()
    generated["From"], generated["To"], generated["Subject"] = "a@acme-supplies.co.uk", "ap@example.com", "Invoices"
    generated.set_content(body)
    for payload, filename, disposition in specs:
        if isinstance(payload, bytes):
            generated.add_attachment(payload, maintype="application", subtype="pdf", filename=filename, disposition=disposition)
        else:
            generated.add_attachment(payload, subtype="csv", filename=filename, disposition=disposition)
    raw = generated.as_bytes(policy=email.policy.SMTP)
    ours = digests(raw)
    assert ours == stdlib_digests(raw)
    expected = [  # an inline part whose filename is blank (after RFC 2231 decoding) is not an attachment
        sha(payload)
        for payload, filename, disposition in specs
        if isinstance(payload, bytes) and (disposition == "attachment" or filename.strip())
    ]
    assert set(expected) <= set(ours) and len(ours) <= MAX_ATTACHMENTS


@pytest.mark.parametrize(
    ("params", "value"),
    [
        ({"filename": "x.pdf"}, "x.pdf"),
        ({"filename*": "UTF-8''M%C3%A4rz.pdf"}, "M" + chr(0xE4) + "rz.pdf"),  # RFC 2231 s4
        ({"filename*0": "ACM", "filename*1": "-1043.pdf"}, "ACM-1043.pdf"),  # s3
        ({"filename*0*": "utf-8'en'%C2", "filename*1*": "%A0"}, chr(0xA0)),  # a UTF-8 sequence split across sections
        ({"filename": "plain.pdf", "filename*": "utf-8''ext.pdf"}, "ext.pdf"),  # the extended form wins
        ({"filename*": "punycode''abc"}, "abc"),  # charset allow-list: no exotic decoders
        ({"name": "x.pdf"}, None),
    ],
)
def test_rfc2231_parameters(params: dict[str, str], value: str | None) -> None:
    assert parameter(params, "filename") == value


def test_blank_filename_does_not_make_an_inline_part_an_attachment() -> None:
    blank = leaf("Content-Type: application/pdf", "Content-Disposition: inline; filename*=utf-8''%C2%A0")
    assert digests(message(TEXT, blank)) == ()
    named = leaf("Content-Type: application/pdf", 'Content-Disposition: attachment; filename="  "')
    assert digests(message(TEXT, named)) == (sha(PDF),)  # an attachment disposition needs no name
