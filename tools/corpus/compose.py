"""Turns a plan plus rendered invoice into a delivered RFC 5322 message and its authentication expectations.

Routes modelled (connecting host as seen by the boundary MTA):

* ``direct``   - supplier MTA / office-suite tenant / ESP -> boundary (SPF, DKIM, DMARC pass).
* ``forward``  - supplier -> client's legacy alias forwarder (no SRS) -> boundary: SPF fails, DKIM survives.
* ``gateway``  - supplier signs internally, outbound gateway appends a disclaimer: body hash fails, SPF passes.
* ``list``     - supplier's own distribution list prefixes the Subject: header hash fails, SPF passes.
* ``lookalike``- attacker's correctly configured lookalike domain (F1): everything passes for that domain.
* ``spoof``    - attacker VPS forging the supplier's exact address (F2).

After building, every message is re-verified against the fixture DNS (dkimpy + :mod:`tools.corpus.spf`) and
the observed outcome is compared with the scenario's intent; a mismatch aborts generation, so the
expectations sidecar is a checked statement of fact, not a hope.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

from tools.corpus.common import (
    AP_ADDRESS,
    BOUNDARY_MTA,
    CLIENT_LEGACY_DOMAIN,
    derive_rng,
    rfc5322_date,
    to_london,
    token,
)
from tools.corpus.dkim_support import DkimKey, FixtureDns, verify_signatures
from tools.corpus.mail import (
    Attachment,
    MessageParts,
    Signer,
    address,
    assemble,
    boundary_received,
    dkim_header,
    fake_authentication_results,
    fold,
    header_line,
    relay_received,
    render,
    submission_received,
)
from tools.corpus.planner import InvoicePlan
from tools.corpus.population import ESP_DOMAIN, FORWARDER_HOST, FORWARDER_IPS, MailProfile, Supplier
from tools.corpus.spf import check_spf, evaluate_dmarc, registrable_domain
from tools.corpus.texts import FOOTER_DISCLAIMER, Body
from tools.corpus.world import OTHER_AUTHSERV_ID, AttackerDomain, World

_ALNUM = "0123456789BCDFGHJKLMNPQRSTVWXYZ"


@dataclass
class EmailResult:
    data: bytes
    message_id: str
    expectation: dict[str, Any]
    dkim_fields: list[bytes] = field(default_factory=list)
    sender_display: str = ""
    sender_address: str = ""
    date: datetime | None = None
    text: str = ""


class IntentError(RuntimeError):
    """The generated message does not authenticate the way its scenario requires (generator bug)."""


def _parse_tags(field_bytes: bytes) -> dict[str, str]:
    value = field_bytes.split(b":", 1)[1].decode("ascii")
    tags: dict[str, str] = {}
    for part in value.replace("\r\n", "").split(";"):
        if "=" in part:
            k, _, v = part.partition("=")
            tags[k.strip()] = "".join(v.split())
    return tags


def _dkim_field_list(message: bytes) -> list[bytes]:
    head = message.split(b"\r\n\r\n", 1)[0] + b"\r\n"
    fields: list[bytes] = []
    current: bytes | None = None
    for line in head.split(b"\r\n")[:-1]:
        if line[:1] in (b" ", b"\t") and current is not None:
            current += b"\r\n" + line
            continue
        if current is not None:
            fields.append(current)
        current = line
    if current is not None:
        fields.append(current)
    return [f + b"\r\n" for f in fields if f.lower().startswith(b"dkim-signature:")]


class Composer:
    def __init__(self, seed: int, world: World, dns: FixtureDns) -> None:
        self.seed = seed
        self.world = world
        self.dns = dns

    # ------------------------------------------------------------------------------------------------
    def _times(self, plan: InvoicePlan, rng: random.Random) -> tuple[datetime, datetime, int]:
        arrival = plan.submitted_at
        sent = arrival - timedelta(seconds=rng.randint(20, 240))
        signed = sent + timedelta(seconds=rng.randint(1, 6))
        return sent, signed, int(signed.timestamp())

    def _message_id(self, infra: str, host: str, when: datetime, rng: random.Random, uid: int) -> str:
        if infra == "esp":
            return f"<0102{token(self.seed, 'mid', uid, length=12, alphabet='0123456789abcdef')}-" \
                   f"{token(self.seed, 'mid2', uid, length=8, alphabet='0123456789abcdef')}-000000@email.{ESP_DOMAIN}>"
        if infra == "officesuite":
            local = token(self.seed, "mid", uid, length=20, alphabet=_ALNUM)
            return f"<{local}@{host.split('.', 1)[0]}.prod.officesuite.example>"
        stamp = when.astimezone(UTC).strftime("%Y%m%d%H%M%S")
        del rng
        return f"<{stamp}.{token(self.seed, 'mid', uid, length=10)}@{host}>"

    @staticmethod
    def _client_name(rng: random.Random) -> str:
        suffix = "".join(rng.choice(_ALNUM) for _ in range(7))
        return rng.choice((f"WS-ACCOUNTS-{rng.randint(1, 12):02d}", f"DESKTOP-{suffix}", "MacBook-Pro.local",
                           f"LAPTOP-{suffix[:6]}"))

    def _signers(self, profile: MailProfile, keys: list[DkimKey], extra_headers: list[str]) -> list[Signer]:
        headers = list(profile.signed_headers) + extra_headers
        if profile.oversign_from:
            headers.append("from")
        return [Signer(key, tuple(headers), profile.canonicalization, profile.body_length_tag) for key in keys]

    @staticmethod
    def _author_headers(display: str, sender: str, to: str, subject: str, date_text: str, message_id: str,
                        extra: list[tuple[str, str]]) -> list[tuple[str, str]]:
        headers = [("From", address(display, sender)), ("To", to), ("Subject", subject), ("Date", date_text),
                   ("Message-ID", message_id)]
        headers += extra
        headers.append(("MIME-Version", "1.0"))
        return headers

    # ------------------------------------------------------------------------------------------------
    def supplier_message(self, plan: InvoicePlan, supplier: Supplier, profile: MailProfile, body: Body,
                         attachment: Attachment, *, route: str = "direct", compromised: bool = False,
                         in_reply_to: str | None = None, references: str | None = None) -> EmailResult:
        """A message genuinely sent through the supplier's infrastructure (benign, F3, F4, F5)."""
        rng = derive_rng(self.seed, "mail", plan.uid)
        sent, signed_at, unix = self._times(plan, rng)
        local_sent = to_london(sent)
        signing_host = profile.signing_host if route != "gateway" else f"mail-int.{profile.domain}"
        message_id = self._message_id(profile.infrastructure, signing_host, sent, rng, plan.uid)
        to = AP_ADDRESS if route != "forward" else f"invoices@{CLIENT_LEGACY_DOMAIN}"
        extra: list[tuple[str, str]] = []
        if in_reply_to:
            extra += [("In-Reply-To", in_reply_to), ("References", references or in_reply_to)]
        if profile.mua:
            extra.append(("X-Mailer", profile.mua))
        if compromised and rng.random() < 0.5:
            extra.append(("X-Originating-IP", f"[{plan.attrs.get('attacker_ip', '203.0.113.177')}]"))
        headers = self._author_headers(profile.display_name, profile.sender, address("Accounts Payable", to),
                                       body.subject, rfc5322_date(local_sent), message_id, extra)
        if compromised:
            client_ip = plan.attrs.get("attacker_ip", "203.0.113.177")
            client = f"DESKTOP-{token(self.seed, 'f3client', plan.uid, length=7, alphabet=_ALNUM)}"
        else:
            client_ip, client = profile.submission_ip, self._client_name(rng)
        if profile.infrastructure == "esp":
            hop = relay_received(from_host=f"api.{ESP_DOMAIN}", from_ip="198.51.100.65", by_host=signing_host,
                                 queue_id=token(self.seed, "q1", plan.uid), when=signed_at - timedelta(seconds=1),
                                 protocol="HTTPS")
        else:
            hop = submission_received(client_name=client, client_ip=client_ip, by_host=signing_host,
                                      queue_id=token(self.seed, "q1", plan.uid), when=signed_at - timedelta(seconds=1))
        parts = MessageParts(headers, body, [attachment], token(self.seed, "boundary", plan.uid, length=24), hop)
        extra_signed = [h.lower() for h, _ in extra if h in ("In-Reply-To", "References")]
        original = render(parts)
        signers = self._signers(profile, self.world.supplier_signing_keys(profile), extra_signed)
        dkim_fields = [dkim_header(original, signer, unix) for signer in signers]
        # Post-signature modification (the hard negatives that break DKIM).
        authored = original
        mail_from = profile.sender
        top: list[str] = []
        when = plan.submitted_at
        if route == "gateway":
            html = body.html + "<p>" + FOOTER_DISCLAIMER.strip().replace("\n", "<br>") + "</p>\n" if body.html else None
            authored = render(parts, text_override=body.text + FOOTER_DISCLAIMER, html_override=html)
            top.append(fold("Received", relay_received(
                from_host=signing_host, from_ip=f"192.0.2.{rng.randint(121, 129)}", by_host=profile.outbound_helo,
                queue_id=token(self.seed, "q2", plan.uid), when=when - timedelta(seconds=rng.randint(2, 9)),
                protocol="ESMTP")))
        elif route == "list":
            authored = render(parts, subject_override=f"[Accounts] {body.subject}")
            mail_from = f"accounts-team-bounces@{profile.domain}"
            top.append(fold("List-Id", f"Accounts team <accounts-team.{profile.domain}>"))
            top.append(fold("Received", relay_received(
                from_host=signing_host, from_ip=profile.outbound_ip, by_host=f"lists.{profile.domain}",
                queue_id=token(self.seed, "q2", plan.uid), when=when - timedelta(seconds=rng.randint(3, 20)),
                rcpt=f"accounts-team@{profile.domain}", protocol="ESMTP")))
        if route == "forward":
            fwd_ip = rng.choice(FORWARDER_IPS)
            fwd_spf = check_spf(self.dns, profile.outbound_ip, profile.domain)
            fwd_dmarc, _ = evaluate_dmarc(self.dns, profile.domain, fwd_spf, [profile.domain])
            ar = (f"{FORWARDER_HOST}; spf={fwd_spf.result} smtp.mailfrom={profile.domain};\r\n\tdkim=pass "
                  f"header.d={profile.domain};\r\n\tdmarc={fwd_dmarc} header.from={profile.domain}")
            forwarded_fields = [
                header_line("X-Forwarded-To", AP_ADDRESS),
                header_line("X-Forwarded-For", f"invoices@{CLIENT_LEGACY_DOMAIN} {AP_ADDRESS}"),
                header_line("Authentication-Results", ar),
                fold("Received", relay_received(from_host=profile.outbound_helo, from_ip=profile.outbound_ip,
                                                by_host=FORWARDER_HOST, queue_id=token(self.seed, "q3", plan.uid),
                                                when=when - timedelta(seconds=rng.randint(15, 70)),
                                                rcpt=f"invoices@{CLIENT_LEGACY_DOMAIN}")),
            ]
            top = forwarded_fields + top
            client_ip, helo, rdns = fwd_ip, FORWARDER_HOST, FORWARDER_HOST
        else:
            client_ip, helo, rdns = profile.outbound_ip, profile.outbound_helo, profile.outbound_helo
        boundary = boundary_received(helo=helo, rdns=rdns, ip=client_ip, queue_id=token(self.seed, "qb", plan.uid),
                                     received_at=to_london(when))
        trace = [f"Return-Path: <{mail_from}>\r\n", boundary, *top]
        data = assemble(trace, dkim_fields, authored)
        result = EmailResult(data, message_id, {}, dkim_fields, profile.display_name, profile.sender, local_sent, body.text)
        intent = {"direct": "aligned", "forward": "forwarded", "gateway": "dkim_broken", "list": "dkim_broken"}[route]
        result.expectation = self._expect(plan, data, client_ip=client_ip, helo=helo, mail_from=mail_from,
                                          from_domain=profile.domain, reply_to=None, intent=intent, route=route)
        return result

    # ------------------------------------------------------------------------------------------------
    def lookalike_message(self, plan: InvoicePlan, supplier: Supplier, attacker: AttackerDomain, body: Body,
                          attachment: Attachment) -> EmailResult:
        """F1: mail from the attacker's own, correctly authenticated lookalike domain."""
        rng = derive_rng(self.seed, "mail", plan.uid)
        sent, signed_at, unix = self._times(plan, rng)
        local_sent = to_london(sent)
        profile = supplier.mail[0]
        sender = f"{profile.sender.split('@', 1)[0]}@{attacker.domain}"
        host = attacker.helo if attacker.infra != "vps" else f"mail.{attacker.domain}"
        message_id = self._message_id("own" if attacker.infra == "vps" else attacker.infra, host, sent, rng, plan.uid)
        extra = [("X-Mailer", rng.choice(("Microsoft Outlook 16.0", "Mozilla Thunderbird 128.4.0")))]
        headers = self._author_headers(profile.display_name, sender, address("Accounts Payable", AP_ADDRESS),
                                       body.subject, rfc5322_date(local_sent), message_id, extra)
        attacker_client = f"203.0.113.{rng.randint(150, 199)}"
        hop = submission_received(client_name=f"DESKTOP-{token(self.seed, 'f1c', plan.uid, length=7, alphabet=_ALNUM)}",
                                  client_ip=attacker_client, by_host=host, queue_id=token(self.seed, "q1", plan.uid),
                                  when=signed_at - timedelta(seconds=1))
        parts = MessageParts(headers, body, [attachment], token(self.seed, "boundary", plan.uid, length=24), hop)
        authored = render(parts)
        assert attacker.key is not None
        signer = Signer(attacker.key, ("from", "to", "subject", "date", "message-id", "mime-version", "content-type"),
                        ("relaxed", "relaxed"))
        dkim_fields = [dkim_header(authored, signer, unix)]
        boundary = boundary_received(helo=attacker.helo, rdns=attacker.rdns, ip=attacker.ip,
                                     queue_id=token(self.seed, "qb", plan.uid), received_at=to_london(plan.submitted_at))
        data = assemble([f"Return-Path: <{sender}>\r\n", boundary], dkim_fields, authored)
        result = EmailResult(data, message_id, {}, dkim_fields, profile.display_name, sender, local_sent, body.text)
        result.expectation = self._expect(plan, data, client_ip=attacker.ip, helo=attacker.helo, mail_from=sender,
                                          from_domain=attacker.domain, reply_to=None, intent="lookalike", route="lookalike")
        result.expectation["lookalike"] = {"domain": attacker.domain, "registrable": attacker.registrable,
                                           "reference_domain": attacker.reference, "technique": attacker.technique,
                                           "registered_on": attacker.registered_on.isoformat()}
        return result

    # ------------------------------------------------------------------------------------------------
    def spoof_message(self, plan: InvoicePlan, supplier: Supplier, body: Body, attachment: Attachment,
                      replay_fields: list[bytes] | None) -> EmailResult:
        """F2: the supplier's exact address forged from attacker infrastructure."""
        rng = derive_rng(self.seed, "mail", plan.uid)
        sent, signed_at, unix = self._times(plan, rng)
        local_sent = to_london(sent)
        if plan.attrs.get("foreign_tz"):
            local_sent = sent.astimezone(timezone(timedelta(hours=rng.choice((-5, -4, 1, 3, 4)))))
        profile = supplier.mail[0]
        vps = self.world.vps[plan.uid]
        mid_host = vps.rdns or (vps.helo if "." in vps.helo and not vps.helo.startswith("[") else f"{vps.helo.strip('[]')}.local")
        message_id = self._message_id("own", mid_host.replace(":", "-"), sent, rng, plan.uid)
        extra: list[tuple[str, str]] = []
        reply_domain = None
        if plan.uid in self.world.webmail:
            reply = self.world.webmail[plan.uid]
            extra.append(("Reply-To", address(profile.display_name, reply)))
            reply_domain = reply.split("@", 1)[1]
        elif plan.uid in self.world.reply_domains:
            look = self.world.reply_domains[plan.uid]
            reply = f"{profile.sender.split('@', 1)[0]}@{look.domain}"
            extra.append(("Reply-To", address(profile.display_name, reply)))
            reply_domain = look.domain
        extra.append(("X-Mailer", rng.choice(("PHPMailer 6.9.1", "Microsoft Outlook 16.0", "Microsoft Outlook Express 6.00"))))
        headers = self._author_headers(profile.display_name, profile.sender, address("Accounts Payable", AP_ADDRESS),
                                       body.subject, rfc5322_date(local_sent), message_id, extra)
        extra_top: list[tuple[str, str]] = []
        fake_ar = plan.attrs.get("fake_ar")
        if fake_ar:
            authserv = BOUNDARY_MTA if fake_ar == "ours" else OTHER_AUTHSERV_ID
            extra_top.append(("Authentication-Results", fake_authentication_results(authserv, profile.domain, plan.uid)))
        hop = None
        if rng.random() < 0.5:
            hop = submission_received(client_name="localhost", client_ip=vps.ip, by_host=vps.rdns or "localhost.localdomain",
                                      queue_id=token(self.seed, "q1", plan.uid), when=signed_at - timedelta(seconds=1))
        parts = MessageParts(headers, body, [attachment], token(self.seed, "boundary", plan.uid, length=24), hop, extra_top)
        authored = render(parts)
        variant = plan.attrs.get("dkim_variant", "none")
        dkim_fields: list[bytes] = []
        signed_headers = ("from", "to", "subject", "date", "message-id", "mime-version", "content-type")
        if variant == "replayed" and replay_fields:
            dkim_fields = list(replay_fields)
        elif variant in ("replayed", "forged"):
            variant = "forged"
            forge = self.world.forge_key
            assert forge is not None
            selector = profile.selector if profile.algorithm == "rsa-sha256" else (profile.secondary_selector or "default")
            impostor = DkimKey(profile.domain, selector, "rsa-sha256", 2048, forge.private_for_dkimpy, forge.public_b64)
            dkim_fields = [dkim_header(authored, Signer(impostor, signed_headers, ("relaxed", "relaxed")), unix)]
        elif variant == "unaligned":
            assert self.world.unaligned_key is not None
            dkim_fields = [dkim_header(authored, Signer(self.world.unaligned_key, signed_headers, ("relaxed", "relaxed")), unix)]
        plan.attrs["dkim_variant"] = variant
        boundary = boundary_received(helo=vps.helo, rdns=vps.rdns, ip=vps.ip, queue_id=token(self.seed, "qb", plan.uid),
                                     received_at=to_london(plan.submitted_at), tls=rng.random() < 0.6)
        data = assemble([f"Return-Path: <{profile.sender}>\r\n", boundary], dkim_fields, authored)
        result = EmailResult(data, message_id, {}, dkim_fields, profile.display_name, profile.sender, local_sent, body.text)
        result.expectation = self._expect(plan, data, client_ip=vps.ip, helo=vps.helo, mail_from=profile.sender,
                                          from_domain=profile.domain, reply_to=reply_domain, intent="spoof", route="spoof")
        if plan.uid in self.world.reply_domains:
            look = self.world.reply_domains[plan.uid]
            result.expectation["reply_to_lookalike"] = {"domain": look.domain, "reference_domain": look.reference,
                                                        "technique": look.technique}
        return result

    # ------------------------------------------------------------------------------------------------
    def _expect(self, plan: InvoicePlan, data: bytes, *, client_ip: str, helo: str, mail_from: str, from_domain: str,
                reply_to: str | None, intent: str, route: str) -> dict[str, Any]:
        mail_from_domain = mail_from.rsplit("@", 1)[1]
        spf = check_spf(self.dns, client_ip, mail_from_domain)
        fields = _dkim_field_list(data)
        verdicts = verify_signatures(data, self.dns)
        dkim_rows = []
        passing: list[str] = []
        for field_bytes, ok in zip(fields, verdicts, strict=True):
            tags = _parse_tags(field_bytes)
            dkim_rows.append({"d": tags.get("d"), "s": tags.get("s"), "a": tags.get("a"), "result": "pass" if ok else "fail"})
            if ok and tags.get("d"):
                passing.append(tags["d"])
        dmarc, policy = evaluate_dmarc(self.dns, from_domain, spf, passing)
        aligned_dkim = any(registrable_domain(d) == registrable_domain(from_domain) for d in passing)
        ar_count = data.split(b"\r\n\r\n", 1)[0].lower().count(b"\r\nauthentication-results:")
        self._check_intent(plan, intent, spf.result, dkim_rows, aligned_dkim, dmarc)
        return {
            "route": route,
            "from_domain": from_domain,
            "mail_from_domain": mail_from_domain,
            "client_ip": client_ip,
            "helo": helo,
            "spf": spf.result,
            "dkim": dkim_rows,
            "dkim_aligned_pass": aligned_dkim,
            "dmarc": dmarc,
            "dmarc_policy": policy,
            "reply_to_domain": reply_to,
            "untrusted_auth_results": ar_count,
            "size_bytes": len(data),
        }

    @staticmethod
    def _check_intent(plan: InvoicePlan, intent: str, spf: str, dkim_rows: list[dict[str, Any]], aligned_dkim: bool,
                      dmarc: str) -> None:
        ok_dmarc = dmarc in ("pass", "none")
        if intent == "aligned":
            good = (all(r["result"] == "pass" for r in dkim_rows) and aligned_dkim and ok_dmarc
                    and spf in ("pass", "permerror", "neutral"))
        elif intent == "forwarded":
            good = spf in ("fail", "softfail") and aligned_dkim and ok_dmarc
        elif intent == "dkim_broken":
            good = all(r["result"] == "fail" for r in dkim_rows) and spf == "pass" and ok_dmarc
        elif intent == "lookalike":
            good = spf == "pass" and aligned_dkim and ok_dmarc
        elif intent == "spoof":
            good = spf in ("fail", "softfail") and not aligned_dkim and dmarc in ("fail", "none")
        else:
            raise IntentError(f"unknown intent {intent}")
        if not good:
            raise IntentError(f"{plan.scenario} (uid {plan.uid}): spf={spf} dkim={dkim_rows} aligned={aligned_dkim} "
                              f"dmarc={dmarc}")
