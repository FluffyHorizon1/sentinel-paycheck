"""Latency of a typical message with fixture DNS (target: median < 50 ms on the CI machine).

The message is representative of SME invoice mail: RSA-2048 DKIM, SPF that must follow an ``include``,
DMARC, a multipart/alternative body (~6 KiB) and a directory of 60 verified supplier domains.
"""

from __future__ import annotations

import statistics
import time

from provenance_testkit import (
    ACME,
    SME_DOMAINS,
    acme_zone,
    analyse,
    build_message,
    deliver,
    resolver,
    rsa_key,
    rsa_txt,
    sign,
)

from paycheck.contracts import AuthResult
from paycheck.interfaces import SupplierDirectory

TARGET_MS = 50.0


def _typical() -> tuple[bytes, object, SupplierDirectory]:
    key = rsa_key(2048)
    text = (
        "Dear Accounts,\r\n\r\n"
        + "Please find attached our invoice for goods supplied this month. " * 40
        + "\r\n\r\nKind regards\r\nJo\r\n"
    )
    html = (
        "<html><body><p>"
        + text.replace("\r\n", "<br>")
        + "</p><table><tr><td>Total</td><td>&pound;1,312.50</td></tr></table></body></html>"
    )
    body = (
        "--alt\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + text + "\r\n"
        "--alt\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + html + "\r\n--alt--\r\n"
    )
    message = build_message(content_type='multipart/alternative; boundary="alt"', body=body)
    raw = deliver(sign(message, key=key), client_ip="198.51.100.25", helo="out.mailhost.example", rdns="out.mailhost.example")
    domains = [ACME, *(d for d in SME_DOMAINS if d != ACME)]
    directory = SupplierDirectory(domains={d: i for i, d in enumerate(domains)}, names={"acme supplies": 0})
    return raw, resolver(acme_zone(rsa_txt(key))), directory


def test_typical_message_latency() -> None:
    raw, zone, directory = _typical()
    report = analyse(raw, zone, directory=directory)
    assert report.spf.result is AuthResult.PASS and report.spf.dns_lookups == 1  # passed via include
    assert report.dmarc.result is AuthResult.PASS and report.reason_codes == ()
    for _ in range(3):
        analyse(raw, zone, directory=directory)
    samples = []
    for _ in range(30):
        started = time.perf_counter()
        analyse(raw, zone, directory=directory)
        samples.append((time.perf_counter() - started) * 1000)
    median, p95 = statistics.median(samples), sorted(samples)[int(len(samples) * 0.95) - 1]
    print(f"\nprovenance latency: median {median:.2f} ms, p95 {p95:.2f} ms, max {max(samples):.2f} ms (n={len(samples)})")
    assert median < TARGET_MS, f"median {median:.1f} ms exceeds {TARGET_MS} ms"


def test_lookalike_message_latency() -> None:
    """Worst common case: an unknown sender domain is compared against every verified domain."""
    raw, zone, directory = _typical()
    raw = raw.replace(b"accounts@acme-supplies.co.uk", b"accounts@acme-suppiies.co.uk")
    analyse(raw, zone, directory=directory)
    samples = []
    for _ in range(20):
        started = time.perf_counter()
        report = analyse(raw, zone, directory=directory)
        samples.append((time.perf_counter() - started) * 1000)
    assert report.lookalike is not None and report.lookalike.reference_domain == ACME
    assert statistics.median(samples) < TARGET_MS
