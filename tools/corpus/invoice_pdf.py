"""Invoice PDF rendering with ReportLab: seven layouts emulating common UK invoicing tools.

| template       | emulates                         | layout traits                                            |
|----------------|----------------------------------|----------------------------------------------------------|
| ``classic``    | Xero                             | title top-left, label-over-value meta, payment advice    |
| ``modern``     | QuickBooks Online                | accent header band, "BILL TO", balance-due emphasis      |
| ``ledger``     | Sage Accounting                  | boxed grid, serif font, net/VAT columns per line         |
| ``minimal``    | FreeAgent                        | whitespace, labels above values (next-line values)       |
| ``word_letter``| Microsoft Word letterhead        | centred letterhead, prose payment paragraph              |
| ``libre_table``| LibreOffice Writer table         | ruled two-column tables, grey header rows                |
| ``bespoke_mono``| in-house billing systems        | monospaced, upper-case labels, ISO dates                 |

Only the Info dictionary claims a producer: the byte structure is always ReportLab's (a documented validity
threat). ReportLab's identifying header comment is blanked to the same length (xref offsets unchanged) and
the trailer ``/ID`` is set deterministically, so the only producer signal is the emulated metadata.
Every value whose position matters later (bank details, phone) is recorded as a :class:`FieldBox`.
"""

from __future__ import annotations

import hashlib
import io
import os
from dataclasses import dataclass, field, replace
from datetime import datetime
from decimal import Decimal

import reportlab
from reportlab import rl_config
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

from tools.corpus.common import format_date, format_money, format_sort_code, format_vat, group4, pdf_date
from tools.corpus.content import InvoiceContent, LineItem
from tools.corpus.identities import format_phone
from tools.corpus.population import Branding

rl_config.invariant = 1  # fixed timestamps/IDs inside ReportLab itself (we override both explicitly too)

_FONT_DIR = os.path.join(os.path.dirname(reportlab.__file__), "fonts")
pdfmetrics.registerFont(TTFont("Vera", os.path.join(_FONT_DIR, "Vera.ttf")))
pdfmetrics.registerFont(TTFont("VeraBd", os.path.join(_FONT_DIR, "VeraBd.ttf")))
FONTS: dict[str, tuple[str, str]] = {
    "helvetica": ("Helvetica", "Helvetica-Bold"),
    "times": ("Times-Roman", "Times-Bold"),
    "courier": ("Courier", "Courier-Bold"),
    "vera": ("Vera", "VeraBd"),
}
_RL_HEADER = b"%\x93\x8c\x8b\x9e ReportLab Generated PDF document (opensource)"
PAGE_W, PAGE_H = A4


@dataclass(frozen=True)
class FieldBox:
    """Where a value was drawn: baseline origin, advance width, font and size (PDF user space)."""

    field: str
    page: int
    x: float
    y: float
    width: float
    size: float
    font: str
    text: str


@dataclass(frozen=True)
class PdfMeta:
    producer: str
    creator: str
    title: str
    author: str
    created: datetime
    doc_key: str  # seeds the trailer /ID


@dataclass
class RenderResult:
    pdf: bytes
    boxes: dict[str, FieldBox]
    page_count: int
    form_fields: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RenderStyle:
    template: str
    font: str
    accent: tuple[float, float, float]
    labels: dict[str, str]
    colon: bool
    value_below: bool
    title: str
    date_style: str
    amount_style: str
    sort_code_style: str
    iban_grouped: bool
    vat_spaced: bool
    phone_style: str
    footer_bank_line: bool
    footer_notice: bool
    terms_page: bool
    jitter: tuple[float, float]
    acroform: bool = False

    @classmethod
    def from_branding(cls, branding: Branding, **overrides: object) -> RenderStyle:
        base = cls(
            template=branding.template, font=branding.font, accent=branding.accent, labels=dict(branding.labels),
            colon=branding.colon, value_below=branding.value_below, title=branding.title, date_style=branding.date_style,
            amount_style=branding.amount_style, sort_code_style=branding.sort_code_style,
            iban_grouped=branding.iban_grouped, vat_spaced=branding.vat_spaced, phone_style=branding.phone_style,
            footer_bank_line=branding.footer_bank_line, footer_notice=branding.footer_notice,
            terms_page=branding.terms_page, jitter=branding.jitter,
        )
        return replace(base, **overrides) if overrides else base  # type: ignore[arg-type]


# ---------------------------------------------------------------------------------------------------
# Drawing helpers
# ---------------------------------------------------------------------------------------------------


class Painter:
    """Thin canvas wrapper: fonts from the style, jittered coordinates, recorded value boxes."""

    def __init__(self, canvas: Canvas, style: RenderStyle) -> None:
        self.c = canvas
        self.style = style
        self.regular, self.bold = FONTS[style.font]
        self.boxes: dict[str, FieldBox] = {}
        self.page = 0
        self.dx, self.dy = style.jitter

    def label(self, key: str) -> str:
        text = self.style.labels[key]
        return f"{text}:" if self.style.colon else text

    def width(self, text: str, size: float, bold: bool = False) -> float:
        return pdfmetrics.stringWidth(text, self.bold if bold else self.regular, size)

    def text(self, x: float, y: float, text: str, size: float = 9, *, bold: bool = False,
             color: tuple[float, float, float] = (0, 0, 0), align: str = "left", record: str | None = None) -> float:
        font = self.bold if bold else self.regular
        width = pdfmetrics.stringWidth(text, font, size)
        x += self.dx
        y += self.dy
        if align == "right":
            x -= width
        elif align == "centre":
            x -= width / 2
        self.c.setFillColorRGB(*color)
        self.c.setFont(font, size)
        self.c.drawString(x, y, text)
        if record:
            self.boxes[record] = FieldBox(record, self.page, x, y, width, size, font, text)
        return width

    def pair(self, x: float, y: float, key: str, value: str, size: float = 9, *, gap: float = 6,
             value_x: float | None = None, record: str | None = None, below: bool | None = None,
             bold_label: bool = False, bold_value: bool = False) -> float:
        """Label and value on one line (or value on the next line); returns the y of the last line drawn."""
        below = self.style.value_below if below is None else below
        label = self.label(key)
        lw = self.text(x, y, label, size, bold=bold_label, color=(0.25, 0.25, 0.25) if below else (0, 0, 0))
        if below:
            y -= size * 1.3
            self.text(x, y, value, size, bold=bold_value, record=record)
            return y
        vx = value_x if value_x is not None else x + lw + gap
        self.text(vx, y, value, size, bold=bold_value, record=record)
        return y

    def rule(self, x0: float, y: float, x1: float, width: float = 0.6, grey: float = 0.6) -> None:
        self.c.setStrokeColorRGB(grey, grey, grey)
        self.c.setLineWidth(width)
        self.c.line(x0 + self.dx, y + self.dy, x1 + self.dx, y + self.dy)

    def box(self, x: float, y: float, w: float, h: float, *, fill: tuple[float, float, float] | None = None,
            stroke: bool = True) -> None:
        self.c.setLineWidth(0.6)
        self.c.setStrokeColorRGB(0.45, 0.45, 0.45)
        if fill is not None:
            self.c.setFillColorRGB(*fill)
        self.c.rect(x + self.dx, y + self.dy, w, h, stroke=1 if stroke else 0, fill=1 if fill is not None else 0)
        self.c.setFillColorRGB(0, 0, 0)


def _qty(q: Decimal) -> str:
    return str(int(q)) if q == q.to_integral_value() else f"{q.normalize()}"


def _unit(pence: int) -> str:
    return f"{pence / 100:,.2f}"


def _rate(item: LineItem, content: InvoiceContent) -> str:
    if item.vat_rate is None:
        return "-"
    if content.exempt:
        return "Exempt"
    return f"{item.vat_rate}%"


def _wrap(text: str, max_width: float, font: str, size: float) -> list[str]:
    words, lines, current = text.split(), [], ""
    for word in words:
        trial = f"{current} {word}".strip()
        if pdfmetrics.stringWidth(trial, font, size) <= max_width or not current:
            current = trial
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines[:3]


def _v(content: InvoiceContent, style: RenderStyle) -> dict[str, str]:
    """Display strings for every printed field under ``style``."""
    bank = content.bank
    iban = bank.iban
    values = {
        "invoice_number": content.invoice_number,
        "invoice_date": format_date(content.invoice_date, style.date_style),
        "due_date": format_date(content.due_date, style.date_style) if content.due_date else "",
        "total": format_money(content.totals.gross_pence, style.amount_style),
        "net": format_money(content.totals.net_pence, style.amount_style),
        "vat_total": format_money(content.totals.vat_pence, style.amount_style),
        "vat_number": format_vat(content.vat_number, style.vat_spaced) if content.vat_number else "",
        "sort_code": format_sort_code(bank.sort_code, style.sort_code_style),
        "account_number": bank.account_number,
        "iban": (group4(iban) if style.iban_grouped else iban) if iban else "",
        "account_name": bank.account_name,
        "bank_name": bank.bank_name,
        "bic": bank.bic or "",
        "phone": format_phone(content.phone, style.phone_style),
        "company_number": content.company_number or "",
    }
    return values


def _vat_label(content: InvoiceContent) -> str:
    if content.exempt:
        return "VAT (exempt)"
    rates = [r for r, _, _ in content.totals.by_rate if r > 0]
    return f"VAT @ {rates[0]}%" if len(rates) == 1 else "VAT"


def _notes(p: Painter, content: InvoiceContent, x: float, y: float, width: float, size: float = 8.5) -> float:
    for note in content.notes:
        for line in _wrap(note, width, p.bold, size):
            p.text(x, y, line, size, bold=True, color=(0.6, 0.1, 0.1))
            y -= size * 1.35
    return y


def display_legal(content: InvoiceContent) -> str:
    """Legal name as printed; sole traders print "Name t/a Trading Name"."""
    if content.sole_trader and content.trading_name != content.legal_name:
        return f"{content.legal_name} t/a {content.trading_name}"
    return content.legal_name


def _footer(p: Painter, content: InvoiceContent, v: dict[str, str], y: float = 40, centre: bool = False) -> None:
    parts = []
    if content.company_number:
        parts.append(f"{p.label('company_number')} {v['company_number']}")
    if content.vat_number:
        parts.append(f"{p.label('vat_number')} {v['vat_number']}")
    line1 = f"{display_legal(content)}. " + "  |  ".join(parts) if parts else display_legal(content)
    address_label = "Trading address: " if content.sole_trader else "Registered office: "
    lines = [line1, address_label + ", ".join(content.address)]
    if p.style.footer_bank_line:
        lines.append(f"Please pay by BACS to {v['bank_name']}, sort code {v['sort_code']}, account {v['account_number']}, "
                     "quoting the invoice number.")
    if p.style.footer_notice:
        lines.append("Fraud warning: we will never change our bank details by email. Always confirm any change by "
                     "telephone on a number you already hold.")
    x = PAGE_W / 2 if centre else 40
    for i, line in enumerate(lines):
        record = "footer_bank" if line.startswith("Please pay by BACS") else None
        p.text(x, y - i * 9.5, line, 6.8, color=(0.35, 0.35, 0.35), align="centre" if centre else "left", record=record)


def _stamp(p: Painter, content: InvoiceContent) -> None:
    """Diagonal "COPY"/"REMINDER" watermark across the (normally empty) middle of the page."""
    if not content.stamp:
        return
    p.c.saveState()
    p.c.setFillColorRGB(0.85, 0.35, 0.35)
    p.c.translate(PAGE_W / 2, 420)
    p.c.rotate(28)
    p.c.setFont(p.bold, 46)
    p.c.drawCentredString(0, 0, content.stamp)
    p.c.restoreState()


def _terms_page(p: Painter, content: InvoiceContent) -> None:
    p.c.showPage()
    p.page += 1
    p.text(40, 790, "Terms of Business", 14, bold=True)
    paragraphs = [
        "1. Invoices are payable within the period stated on the invoice. Interest may be charged on overdue "
        "amounts under the Late Payment of Commercial Debts (Interest) Act 1998.",
        "2. Queries must be raised in writing within seven days of the invoice date.",
        "3. Services are provided subject to the engagement letter agreed between the parties.",
        "4. Any change to our payment arrangements will be confirmed in writing and must be verified by telephone "
        "using contact details you already hold. Do not rely on contact details contained in an email.",
        f"5. These terms are governed by the laws of England and Wales. {content.legal_name}.",
    ]
    y = 760
    for para in paragraphs:
        for line in _wrap(para, PAGE_W - 80, p.regular, 9):
            p.text(40, y, line, 9)
            y -= 12
        y -= 6


def _items_table(p: Painter, content: InvoiceContent, y: float, cols: dict[str, float], size: float = 8.5,
                 grid: bool = False, header_fill: tuple[float, float, float] | None = None,
                 headers: tuple[str, str, str, str, str] = ("Description", "Qty", "Unit Price", "VAT", "Amount")) -> float:
    """Draw the line-item table starting at baseline ``y``; returns the y below the table."""
    if header_fill is not None:
        p.box(cols["desc"] - 4, y - 4, cols["amount"] - cols["desc"] + 8, size + 7, fill=header_fill, stroke=False)
    white = header_fill is not None and sum(header_fill) < 1.5
    colour = (1, 1, 1) if white else (0, 0, 0)
    p.text(cols["desc"], y, headers[0], size, bold=True, color=colour)
    p.text(cols["qty"], y, headers[1], size, bold=True, color=colour, align="right")
    p.text(cols["unit"], y, headers[2], size, bold=True, color=colour, align="right")
    if content.vat_registered:
        p.text(cols["vat"], y, headers[3], size, bold=True, color=colour, align="right")
    p.text(cols["amount"], y, headers[4], size, bold=True, color=colour, align="right")
    y -= 6
    p.rule(cols["desc"] - 4, y, cols["amount"] + 4, 0.8, 0.3)
    y -= size + 6
    desc_width = cols["qty"] - cols["desc"] - 40
    for item in content.items:
        lines = _wrap(item.description, desc_width, p.regular, size)
        p.text(cols["desc"], y, lines[0], size)
        p.text(cols["qty"], y, _qty(item.quantity), size, align="right")
        p.text(cols["unit"], y, _unit(item.unit_pence), size, align="right")
        if content.vat_registered:
            p.text(cols["vat"], y, _rate(item, content), size, align="right")
        p.text(cols["amount"], y, f"{item.net_pence / 100:,.2f}", size, align="right")
        for extra in lines[1:]:
            y -= size * 1.25
            p.text(cols["desc"], y, extra, size)
        y -= size * 1.9
        if grid:
            p.rule(cols["desc"] - 4, y + size * 0.9, cols["amount"] + 4, 0.4, 0.75)
    return y


def _totals(p: Painter, content: InvoiceContent, v: dict[str, str], x_label: float, x_value: float, y: float,
            size: float = 9, big: float = 11) -> float:
    def row(label: str, value: str, sz: float, bold: bool) -> None:
        label_x = min(x_label, x_value - p.width(value, sz, bold) - 12)
        p.text(label_x, y, label, sz, bold=bold, align="right")
        p.text(x_value, y, value, sz, bold=bold, align="right")

    if content.vat_registered:
        row("Subtotal", v["net"], size, False)
        y -= size * 1.6
        row(_vat_label(content), v["vat_total"], size, False)
        y -= size * 1.8
    row(p.label("total_amount"), v["total"], big, True)
    return y - big * 1.8


def _bank_lines(p: Painter, x: float, y: float, v: dict[str, str], size: float = 8.5, value_x: float | None = None,
                below: bool | None = None, include_bank_name: bool = True) -> float:
    step = size * (2.7 if (p.style.value_below if below is None else below) else 1.5)
    if include_bank_name:
        p.text(x, y, f"Bank: {v['bank_name']}", size)
        y -= size * 1.5
    p.pair(x, y, "account_name", v["account_name"], size, value_x=value_x, record="account_name", below=below)
    y -= step
    p.pair(x, y, "sort_code", v["sort_code"], size, value_x=value_x, record="sort_code", below=below)
    y -= step
    p.pair(x, y, "account_number", v["account_number"], size, value_x=value_x, record="account_number", below=below)
    y -= step
    if v["iban"]:
        _iban(p, x, y, v, size, value_x, below)
        y -= step
        if v["bic"]:
            p.text(x, y, f"BIC: {v['bic']}", size)
            y -= size * 1.5
    return y


def _iban(p: Painter, x: float, y: float, v: dict[str, str], size: float, value_x: float | None, below: bool | None) -> None:
    label = "IBAN:" if p.style.colon else "IBAN"
    below = p.style.value_below if below is None else below
    lw = p.text(x, y, label, size)
    if below:
        p.text(x, y - size * 1.3, v["iban"], size, record="iban")
    else:
        p.text(value_x if value_x is not None else x + lw + 6, y, v["iban"], size, record="iban")


# ---------------------------------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------------------------------


def _classic(p: Painter, content: InvoiceContent, v: dict[str, str]) -> None:
    p.text(40, 790, p.style.title, 20, bold=True)
    y: float = 760
    for line in content.customer:
        p.text(40, y, line, 9)
        y -= 11.5
    # Meta: label over value (Xero style), middle column
    mx, my = 300, 775
    for key, value in (("invoice_date", v["invoice_date"]), ("invoice_number", v["invoice_number"])):
        p.pair(mx, my, key, value, 8.5, below=True, bold_label=True)
        my -= 26
    if content.po_ref:
        p.text(mx, my, "Reference", 8.5, bold=True)
        p.text(mx, my - 11, content.po_ref, 8.5)
        my -= 26
    if content.vat_number:
        p.pair(mx, my, "vat_number", v["vat_number"], 8.5, below=True, bold_label=True)
    # Supplier block, right column
    sx, sy = 420.0, 790.0
    p.text(sx, sy, content.trading_name, 10, bold=True)
    sy -= 12
    for line in content.address:
        p.text(sx, sy, line, 8.5)
        sy -= 10.5
    p.pair(sx, sy, "phone", v["phone"], 8.5, record="phone", below=False)
    p.text(sx, sy - 10.5, content.email, 8.5)
    _stamp(p, content)
    y = 640
    cols: dict[str, float] = {"desc": 40, "qty": 360, "unit": 430, "vat": 480, "amount": 555}
    y = _items_table(p, content, y, cols, headers=("Description", "Quantity", "Unit Price", "VAT", "Amount GBP"))
    y = _totals(p, content, v, 470, 555, y - 6)
    if content.due_date:
        p.pair(40, y + 10, "due_date", v["due_date"], 9, bold_label=True, below=False)
    y = _notes(p, content, 40, y - 12, 500)
    # Payment advice
    pay_y = min(y - 20, 230)
    p.rule(40, pay_y + 18, 555, 0.8, 0.5)
    p.text(40, pay_y, "PAYMENT ADVICE", 11, bold=True)
    p.text(40, pay_y - 14, f"To: {display_legal(content)}", 8.5)
    _bank_lines(p, 40, pay_y - 32, v, 8.5, value_x=135, below=False)
    p.text(330, pay_y - 14, "Customer", 8.5, bold=True)
    p.text(410, pay_y - 14, content.customer[1], 8.5)
    p.text(330, pay_y - 28, p.label("invoice_number"), 8.5, bold=True)
    p.text(410, pay_y - 28, v["invoice_number"], 8.5)
    p.text(330, pay_y - 42, "Amount Enclosed", 8.5, bold=True)
    p.rule(410, pay_y - 44, 520, 0.6, 0.3)
    _footer(p, content, v)


def _modern(p: Painter, content: InvoiceContent, v: dict[str, str]) -> None:
    accent = p.style.accent
    p.box(0, PAGE_H - 92, PAGE_W, 92, fill=accent, stroke=False)
    p.text(40, PAGE_H - 52, content.trading_name, 20, bold=True, color=(1, 1, 1))
    p.text(555, PAGE_H - 52, p.style.title, 22, bold=True, color=(1, 1, 1), align="right")
    y = PAGE_H - 116
    for line in (display_legal(content), *content.address):
        p.text(40, y, line, 8.5)
        y -= 10.5
    p.pair(40, y, "phone", v["phone"], 8.5, record="phone", below=False)
    p.text(40, y - 10.5, f"{content.email}  |  {content.website}", 8.5)
    mx, my = 380, PAGE_H - 116
    for key, value in (("invoice_number", v["invoice_number"]), ("invoice_date", v["invoice_date"]),
                       ("due_date", v["due_date"])):
        if value:
            p.pair(mx, my, key, value, 9, value_x=470, bold_label=True, below=False)
            my -= 13
    terms_days = (content.due_date - content.invoice_date).days if content.due_date else 0
    p.text(mx, my, "Terms", 9, bold=True)
    p.text(470, my, f"Net {terms_days}" if terms_days else "Due on receipt", 9)
    y = PAGE_H - 210
    p.text(40, y, "BILL TO", 9, bold=True, color=accent)
    for line in content.customer[1:]:
        y -= 11
        p.text(40, y, line, 9)
    if content.po_ref:
        p.text(380, PAGE_H - 210, "P.O. Number", 9, bold=True, color=accent)
        p.text(380, PAGE_H - 222, content.po_ref, 9)
    _stamp(p, content)
    cols: dict[str, float] = {"desc": 44, "qty": 380, "unit": 450, "vat": 500, "amount": 552}
    y = _items_table(p, content, PAGE_H - 300, cols, header_fill=accent,
                     headers=("ACTIVITY", "QTY", "RATE", "VAT", "AMOUNT"))
    y = _totals(p, content, v, 470, 552, y - 8, big=13)
    y = _notes(p, content, 44, y - 6, 500)
    by = min(y - 24, 220)
    p.text(44, by, "Pay by bank transfer", 10, bold=True, color=accent)
    _bank_lines(p, 44, by - 16, v, 8.5, value_x=150, below=False)
    if content.vat_number:
        p.pair(330, by - 16, "vat_number", v["vat_number"], 8.5, below=False)
    _footer(p, content, v)


def _ledger(p: Painter, content: InvoiceContent, v: dict[str, str]) -> None:
    p.text(40, 795, display_legal(content), 14, bold=True)
    y: float = 780
    for line in content.address:
        p.text(40, y, line, 9)
        y -= 11
    p.pair(40, y, "phone", v["phone"], 9, record="phone", below=False)
    p.box(380, 770, 175, 36)
    p.text(467, 783, p.style.title, 15, bold=True, align="centre")
    # Meta grid
    gx, gy, gw, gh = 300, 640, 255, 78
    p.box(gx, gy, gw, gh)
    rows = [("invoice_number", v["invoice_number"]), ("invoice_date", v["invoice_date"])]
    if content.vat_number:
        rows.append(("vat_number", v["vat_number"]))
    ry = gy + gh - 15
    for key, value in rows:
        p.pair(gx + 6, ry, key, value, 9, value_x=gx + 125, below=False)
        ry -= 16
    if content.po_ref:
        p.text(gx + 6, ry, "Customer Order No:", 9)
        p.text(gx + 125, ry, content.po_ref, 9)
    p.box(40, 640, 230, 78)
    p.text(46, 704, "Invoice Address", 9, bold=True)
    yy: float = 690
    for line in content.customer[1:]:
        p.text(46, yy, line, 8.5)
        yy -= 10
    _stamp(p, content)
    cols: dict[str, float] = {"desc": 46, "qty": 330, "unit": 410, "vat": 470, "amount": 550}
    top = 612
    y = _items_table(p, content, top, cols, grid=True, headers=("Details", "Quantity", "Unit Price", "VAT Rate", "Net Amount"))
    p.box(40, y + 8, 515, top - y + 8, fill=None)
    # Totals box
    tb_y = y - 70
    p.box(355, tb_y, 200, 62)
    _totals(p, content, v, 470, 548, tb_y + 46, size=9, big=10)
    if content.due_date:
        p.pair(46, tb_y + 46, "due_date", v["due_date"], 9, below=False)
    ny = _notes(p, content, 46, tb_y + 28, 290)
    by = min(ny - 14, tb_y - 30)
    p.box(40, by - 92, 300, 102)
    p.text(46, by - 6, "Bank Details", 9, bold=True)
    _bank_lines(p, 46, by - 20, v, 8.5, value_x=150, below=False, include_bank_name=True)
    _footer(p, content, v, 44)


def _minimal(p: Painter, content: InvoiceContent, v: dict[str, str]) -> None:
    p.text(50, 785, content.trading_name, 16, bold=True)
    p.text(545, 785, p.style.title, 16, align="right", color=(0.4, 0.4, 0.4))
    y: float = 765
    for line in content.address:
        p.text(50, y, line, 8.5, color=(0.3, 0.3, 0.3))
        y -= 10.5
    p.pair(50, y - 2, "phone", v["phone"], 8.5, record="phone", below=False)
    # Meta row: label above value
    x = 50
    for key, value in (("invoice_number", v["invoice_number"]), ("invoice_date", v["invoice_date"]),
                       ("due_date", v["due_date"])):
        if value:
            p.pair(x, 680, key, value, 9, below=True)
            x += 128
    if content.po_ref:
        p.text(x, 680, "Your reference", 9, color=(0.25, 0.25, 0.25))
        p.text(x, 668.3, content.po_ref, 9)
    p.text(50, 640, "Billed to", 9, color=(0.25, 0.25, 0.25))
    yy: float = 628
    for line in content.customer[1:]:
        p.text(50, yy, line, 9)
        yy -= 11
    _stamp(p, content)
    cols: dict[str, float] = {"desc": 50, "qty": 370, "unit": 440, "vat": 490, "amount": 545}
    y = _items_table(p, content, 545, cols, headers=("Item", "Quantity", "Price", "VAT", "Amount"))
    p.rule(50, y + 8, 545, 0.5, 0.7)
    y = _totals(p, content, v, 470, 545, y - 10, big=14)
    y = _notes(p, content, 50, y, 480)
    by = min(y - 20, 250)
    p.text(50, by, "Payment details", 10, bold=True)
    _bank_lines(p, 50, by - 18, v, 8.5, below=True, include_bank_name=False)
    if content.vat_number:
        p.pair(330, by - 18, "vat_number", v["vat_number"], 8.5, below=True)
    if content.company_number:
        p.pair(330, by - 48, "company_number", v["company_number"], 8.5, below=True)
    _footer(p, content, v, 46)


def _word_letter(p: Painter, content: InvoiceContent, v: dict[str, str]) -> None:
    cx = PAGE_W / 2
    p.text(cx, 790, content.trading_name, 18, bold=True, align="centre")
    p.text(cx, 774, ", ".join(content.address), 9, align="centre")
    contact = f"{p.label('phone')} {v['phone']}"
    w = p.width(contact, 9) + p.width(f"   |   {content.email}", 9)
    left = cx - w / 2
    lw = p.text(left - p.dx, 762, f"{p.label('phone')} ", 9)
    p.text(left - p.dx + lw, 762, v["phone"], 9, record="phone")
    p.text(left - p.dx + lw + p.width(v["phone"], 9), 762, f"   |   {content.email}", 9)
    p.rule(40, 752, 555, 1.0, 0.2)
    p.text(cx, 724, p.style.title, 16, bold=True, align="centre")
    y: float = 696
    for line in content.customer:
        p.text(40, y, line, 10)
        y -= 12.5
    mx, my = 340, 696
    rows = [("invoice_number", v["invoice_number"]), ("invoice_date", v["invoice_date"])]
    if content.due_date:
        rows.append(("due_date", v["due_date"]))
    for key, value in rows:
        p.pair(mx, my, key, value, 10, value_x=450, below=False)
        my -= 14
    if content.po_ref:
        p.text(mx, my, "Your Ref:", 10)
        p.text(450, my, content.po_ref, 10)
    _stamp(p, content)
    cols: dict[str, float] = {"desc": 46, "qty": 360, "unit": 430, "vat": 485, "amount": 550}
    y = _items_table(p, content, 600, cols, size=9.5, grid=True)
    y = _totals(p, content, v, 470, 550, y - 6, size=10, big=11)
    y = _notes(p, content, 46, y - 4, 500, 9.5)
    y = min(y - 10, 300)
    p.text(46, y, "Please make payment by bank transfer to:", 10)
    _bank_lines(p, 46, y - 18, v, 10, value_x=160, below=False)
    if content.vat_number:
        p.pair(46, 120, "vat_number", v["vat_number"], 9.5, below=False)
    p.text(46, 100, "Thank you for your business.", 10)
    _footer(p, content, v, 60, centre=True)


def _libre_table(p: Painter, content: InvoiceContent, v: dict[str, str]) -> None:
    grey = (0.88, 0.88, 0.88)
    p.box(40, 700, 515, 100)
    p.c.setStrokeColorRGB(0.45, 0.45, 0.45)
    p.c.line(297 + p.dx, 700 + p.dy, 297 + p.dx, 800 + p.dy)
    p.text(48, 785, display_legal(content), 11, bold=True)
    y: float = 772
    for line in content.address:
        p.text(48, y, line, 8.5)
        y -= 10.5
    p.pair(48, y, "phone", v["phone"], 8.5, record="phone", below=False)
    p.text(48, y - 10.5, content.email, 8.5)
    p.text(305, 785, p.style.title, 13, bold=True)
    ry: float = 770
    rows = [("invoice_number", v["invoice_number"]), ("invoice_date", v["invoice_date"])]
    if content.due_date:
        rows.append(("due_date", v["due_date"]))
    if content.vat_number:
        rows.append(("vat_number", v["vat_number"]))
    for key, value in rows:
        p.pair(305, ry, key, value, 8.5, value_x=410, below=False)
        ry -= 13
    p.box(40, 640, 515, 50)
    p.box(40, 676, 515, 14, fill=grey)
    p.text(48, 680, "Invoice to", 8.5, bold=True)
    p.text(48, 662, ", ".join(content.customer[1:3]), 8.5)
    p.text(48, 650, ", ".join(content.customer[3:]), 8.5)
    if content.po_ref:
        p.text(400, 662, f"Order ref: {content.po_ref}", 8.5)
    _stamp(p, content)
    cols: dict[str, float] = {"desc": 48, "qty": 360, "unit": 430, "vat": 485, "amount": 548}
    y = _items_table(p, content, 610, cols, grid=True, header_fill=grey)
    y = _totals(p, content, v, 470, 548, y - 6)
    y = _notes(p, content, 48, y, 480)
    by = min(y - 16, 260)
    p.box(40, by - 86, 330, 100)
    p.box(40, by, 330, 14, fill=grey)
    p.text(48, by + 4, "Payment details", 8.5, bold=True)
    _bank_lines(p, 48, by - 14, v, 8.5, value_x=150, below=False)
    _footer(p, content, v)


def _bespoke_mono(p: Painter, content: InvoiceContent, v: dict[str, str]) -> None:
    size = 8.8
    y: float = 800
    p.text(40, y, display_legal(content).upper(), 12, bold=True)
    y -= 14
    p.text(40, y, " / ".join(a.upper() for a in content.address), size)
    y -= 12
    p.pair(40, y, "phone", v["phone"], size, record="phone", below=False)
    p.text(330, y, content.email.upper(), size)
    y -= 22
    p.text(40, y, "=" * 88, size)
    y -= 14
    p.text(40, y, p.style.title, 13, bold=True)
    y -= 20
    p.pair(40, y, "invoice_number", v["invoice_number"], size, value_x=170, below=False)
    p.pair(330, y, "invoice_date", v["invoice_date"], size, value_x=440, below=False)
    y -= 13
    if content.due_date:
        p.pair(330, y, "due_date", v["due_date"], size, value_x=440, below=False)
    if content.vat_number:
        p.pair(40, y, "vat_number", v["vat_number"], size, value_x=170, below=False)
    y -= 13
    if content.po_ref:
        p.text(40, y, "CUSTOMER ORDER", size)
        p.text(170, y, content.po_ref, size)
        y -= 13
    p.text(40, y, "BILL TO: " + ", ".join(c.upper() for c in content.customer[1:]), size)
    y -= 20
    _stamp(p, content)
    cols: dict[str, float] = {"desc": 40, "qty": 380, "unit": 450, "vat": 495, "amount": 555}
    y = _items_table(p, content, y, cols, size=size, headers=("DESCRIPTION", "QTY", "PRICE", "VAT", "NET"))
    p.text(40, y + 4, "-" * 88, size)
    y = _totals(p, content, v, 470, 555, y - 10, size=size, big=10)
    y = _notes(p, content, 40, y, 500, size)
    y = min(y - 10, 250)
    p.text(40, y, "REMITTANCE", 10, bold=True)
    _bank_lines(p, 40, y - 16, v, size, value_x=170, below=False)
    _footer(p, content, v)


_TEMPLATES = {
    "classic": _classic, "modern": _modern, "ledger": _ledger, "minimal": _minimal, "word_letter": _word_letter,
    "libre_table": _libre_table, "bespoke_mono": _bespoke_mono,
}


def _add_form_fields(p: Painter, content: InvoiceContent) -> list[str]:
    """Benign fillable fields (customer PO and approval initials), as some Word/LibreOffice forms carry."""
    form = p.c.acroForm
    form.textfield(name="customer_po", tooltip="Customer purchase order", x=360, y=60, width=120, height=16,
                   value="", fontName="Helvetica", fontSize=8, borderStyle="inset", forceBorder=True)
    form.textfield(name="approved_by", tooltip="Approved by (initials)", x=490, y=60, width=60, height=16,
                   value="", fontName="Helvetica", fontSize=8, borderStyle="inset", forceBorder=True)
    p.text(360, 80, "Customer PO / approval (optional)", 7, color=(0.35, 0.35, 0.35))
    del content
    return ["customer_po", "approved_by"]


def render_invoice(content: InvoiceContent, style: RenderStyle, meta: PdfMeta) -> RenderResult:
    """Render ``content`` with ``style`` and emulated ``meta``; deterministic for identical inputs."""
    buffer = io.BytesIO()
    canvas = Canvas(buffer, pagesize=A4, invariant=1, pageCompression=1)
    canvas.setTitle(meta.title)
    canvas.setAuthor(meta.author)
    canvas.setSubject("")
    canvas.setKeywords("")
    canvas.setCreator(meta.creator)
    canvas.setProducer(meta.producer)
    stamp = pdf_date(meta.created)
    canvas.setDateFormatter(lambda *_: stamp)
    painter = Painter(canvas, style)
    values = _v(content, style)
    _TEMPLATES[style.template](painter, content, values)
    fields = _add_form_fields(painter, content) if style.acroform else []
    if style.terms_page:
        _terms_page(painter, content)
    canvas.showPage()
    digest = hashlib.sha256(meta.doc_key.encode("utf-8")).hexdigest()[:32].encode("ascii")
    canvas._doc._ID = b"\n[<" + digest + b"><" + digest + b">]\n"  # deterministic trailer /ID (private API)
    canvas.save()
    return RenderResult(neutralise_header(buffer.getvalue()), painter.boxes, painter.page + 1, fields)


def neutralise_header(pdf: bytes) -> bytes:
    """Blank ReportLab's identifying header comment with an equal-length binary comment (offsets preserved)."""
    if pdf.count(_RL_HEADER) != 1:
        return pdf
    replacement = b"%\xe2\xe3\xcf\xd3" + b" " * (len(_RL_HEADER) - 5)
    return pdf.replace(_RL_HEADER, replacement, 1)
