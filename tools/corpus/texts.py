"""Email subjects and bodies.

Fraud wording follows the payment-diversion patterns described by UK Finance (criminals "intercepting emails
or compromising an email account" and claiming bank details have changed), the NCSC/NCA BEC guidance
(urgency such as "within 24 hours", pressure to act quickly) and Action Fraud's mandate-fraud advice. A share
of fraudulent messages is deliberately calm, and several benign messages legitimately talk about bank details
(genuine changes, anti-fraud notices), so that lexical cues are informative but never sufficient.
"""

from __future__ import annotations

import html
import random
from dataclasses import dataclass

URGENCY_STYLES = ("deadline", "audit", "secrecy", "threat", "calm", "bank_switch")


@dataclass(frozen=True)
class Body:
    subject: str
    text: str
    html: str | None


def _html(text: str) -> str:
    paragraphs = [p for p in text.split("\n\n") if p.strip()]
    inner = "\n".join("<p>" + html.escape(p).replace("\n", "<br>\n") + "</p>" for p in paragraphs)
    return ("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"></head>\n"
            "<body style=\"font-family: Arial, sans-serif; font-size: 14px;\">\n" + inner + "\n</body></html>\n")


def signature(name: str, trading: str, phone_display: str | None, email: str, *, notice: bool = False) -> str:
    lines = ["Kind regards,", "", name, trading]
    if phone_display:
        lines.append(f"Tel: {phone_display}")
    lines.append(email)
    if notice:
        lines += ["", "Please note: we will never notify you of a change to our bank details by email alone. If you "
                      "receive such a request, call us on the number you already hold before making any payment."]
    return "\n".join(lines)


def routine(rng: random.Random, *, platform: bool, number: str, amount: str, due: str | None, trading: str,
            sender_name: str, phone_display: str | None, email: str, po_ref: str | None, notice: bool = False,
            extra: str | None = None) -> Body:
    subject = rng.choice((f"Invoice {number} from {trading}", f"{trading} - Invoice {number}", f"Invoice {number}",
                          f"New invoice {number}", f"Your invoice {number} from {trading}"))
    if platform:
        lines = ["Hi Harbourside Accountancy Ltd,", "", f"Here's invoice {number} for {amount}."]
        if due:
            lines += ["", f"The amount outstanding of {amount} is due on {due}."]
        if po_ref:
            lines += ["", f"Your reference: {po_ref}"]
        if extra:
            lines += ["", extra]
        lines += ["", "If you have any questions, please let us know.", "", "Thanks,", trading]
        if notice:
            lines += ["", "Fraud notice: our bank details will never change by email. Always verify changes by "
                          "telephone using a number you already hold."]
        text = "\n".join(lines) + "\n"
        return Body(subject, text, _html(text))
    greeting = rng.choice(("Dear Accounts Payable team,", "Hello,", "Hi,", "Good morning,", "Dear Sir/Madam,"))
    intro = rng.choice((f"Please find attached invoice {number} for {amount}.",
                        f"Attached is our invoice {number} ({amount}) for your attention.",
                        f"Please see attached invoice {number}, total {amount}."))
    lines = [greeting, "", intro]
    if due:
        lines.append(rng.choice((f"Payment is due by {due}.", f"Payment terms as agreed - due {due}.")))
    if po_ref:
        lines.append(f"Your PO reference: {po_ref}")
    if extra:
        lines += ["", extra]
    text = "\n".join(lines) + "\n\n" + signature(sender_name, trading, phone_display, email, notice=notice) + "\n"
    return Body(subject, text, None)


def genuine_bank_change(rng: random.Random, *, number: str, amount: str, trading: str, sender_name: str,
                        new_bank: str, effective: str, phone_display: str, email: str) -> Body:
    subject = rng.choice((f"Change of bank details - {trading}", f"Invoice {number} and notice of new bank account",
                          f"{trading}: important - change of bank account from {effective}"))
    text = "\n".join([
        "Dear Accounts Payable team,",
        "",
        f"Please find attached invoice {number} for {amount}.",
        "",
        f"We are writing to let you know that, from {effective}, {trading} banks with {new_bank}. Our new account "
        "details are printed on the attached invoice and in the letter we have posted to you.",
        "",
        "For your security, please verify this change by calling our accounts office on the telephone number you "
        f"already hold for us ({phone_display}) before making any payment to the new account. We will never ask "
        "you to change bank details by email alone.",
        "",
        "Thank you for your help.",
    ]) + "\n\n" + signature(sender_name, trading, phone_display, email) + "\n"
    return Body(subject, text, _html(text) if rng.random() < 0.5 else None)


def fraud_bank_change(rng: random.Random, *, style: str, number: str, amount: str, trading: str, sender_name: str,
                      new_bank: str, phone_display: str | None, email: str, updated: bool = False) -> Body:
    """Payment-diversion request (F1/F2/F3)."""
    subjects = [f"Updated invoice {number} - new bank details", f"Invoice {number} - revised payment details",
                f"Change of bank details - {trading}", f"Invoice {number}"]
    if style in ("deadline", "threat"):
        subjects += [f"URGENT: Invoice {number} payment", f"Overdue: invoice {number}"]
    subject = rng.choice(subjects)
    opening = ("Please disregard our previous invoice and use the attached updated copy." if updated
               else f"Please find attached invoice {number} for {amount}.")
    change = rng.choice((
        "Kindly note that we have changed our bank account. Please update your records and make payment to the new "
        "account shown on the attached invoice.",
        f"We have recently moved our business banking to {new_bank}. Please use the details on the attached invoice "
        "for this and all future payments.",
        "Please be advised our banking details have been updated; the new details are on the attached invoice.",
    ))
    pressure = {
        "deadline": "Please could you arrange payment today, as this invoice is now overdue and our finance director "
                    "has asked me to chase it.",
        "audit": "Due to an ongoing audit our previous account is temporarily unavailable, so payments sent there will "
                 "be returned.",
        "secrecy": "I am travelling with limited signal so please reply by email rather than calling. Please keep this "
                   "between us until it has been processed.",
        "threat": "If payment is not received by Friday we will have to place your account on hold and suspend "
                  "services.",
        "calm": "",
        "bank_switch": "Our old account will be closed at the end of this month.",
    }[style]
    paragraphs = [rng.choice(("Dear Accounts team,", "Hello,", "Good afternoon,", "Hi,")), opening, change]
    if pressure:
        paragraphs.append(pressure)
    paragraphs.append("Please confirm once payment has been scheduled.")
    text = "\n\n".join(paragraphs) + "\n\n" + signature(sender_name, trading, phone_display, email) + "\n"
    return Body(subject, text, _html(text) if rng.random() < 0.4 else None)


def tamper_reply(rng: random.Random, *, number: str, trading: str, sender_name: str, phone_display: str | None,
                 email: str, quoted: str, quoted_header: str, urgent: bool) -> Body:
    lines = [rng.choice(("Hi,", "Hello again,", "Apologies,")), "",
             "The invoice I sent earlier still showed our old bank details - please use the corrected copy attached "
             "and ignore the previous one."]
    if urgent:
        lines += ["", "We need this settled this week, so I'd be grateful if you could process it as soon as possible."]
    text = "\n".join(lines) + "\n\n" + signature(sender_name, trading, phone_display, email) + "\n\n" + quoted_header + "\n"
    text += "\n".join("> " + line if line else ">" for line in quoted.rstrip("\n").split("\n")) + "\n"
    return Body(f"RE: Invoice {number} from {trading}", text, None)


def reminder(rng: random.Random, *, number: str, amount: str, trading: str, sender_name: str,
             phone_display: str | None, email: str) -> Body:
    subject = rng.choice((f"Reminder: invoice {number} overdue", f"Copy invoice {number}",
                          f"Invoice {number} - payment reminder"))
    text = (f"Hello,\n\nOur records show invoice {number} for {amount} is still outstanding. A copy is attached for "
            "your convenience; please arrange payment at your earliest opportunity.\n\n"
            + signature(sender_name, trading, phone_display, email) + "\n")
    return Body(subject, text, None)


FOOTER_DISCLAIMER = (
    "\n--\nThis email and any attachments are confidential and intended solely for the addressee. If you have "
    "received it in error please notify the sender and delete it. Emails are scanned for viruses by our outbound "
    "mail gateway.\n"
)
SOFTWARE_SWITCH_NOTE = ("We have moved to a new invoicing system, so our invoices look a little different and "
                        "invoice numbers now start again from INV-0001. Our bank details have not changed.")
NEW_SUPPLIER_NOTE = ("Thank you for choosing us. This is our first invoice; our bank details match those on the "
                     "supplier set-up form we returned to you.")
ANNUAL_NOTE = "This is our annual renewal invoice, issued in line with our agreement."
PHONE_CHANGE_NOTE = "Please note we have moved offices and have a new telephone number, shown below."


def quoted_header(date_text: str, display: str, address: str) -> str:
    return f"On {date_text}, {display} <{address}> wrote:"
