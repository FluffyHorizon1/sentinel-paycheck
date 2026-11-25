"""Deterministic synthetic invoices and hostile documents for the document-parser tests.

Everything here is fictional: organisations are invented, phone numbers come from Ofcom's drama ranges
(01632 960xxx, 020 7946 0xxx, 0113/0161/0117 496 0xxx, 07700 900xxx), bank accounts are random digits with
correctly computed IBAN check digits, VAT numbers are random digits with correctly computed HMRC check digits.
Documents are generated in memory (reportlab / pypdf / Pillow); no binaries are committed.
"""

from __future__ import annotations

import io
import random
import zlib
from dataclasses import dataclass, field
from datetime import date, timedelta

from paycheck.banking import build_gb_iban, format_iban, gb_vat_checksum_valid
from paycheck.contracts import FieldName
from paycheck.phone import normalise_phone

F = FieldName

# FIXTURES.md label table (every variant must be exercised).
FIELD_LABELS: dict[FieldName, tuple[str, ...]] = {
    F.INVOICE_NUMBER: ("Invoice No", "Invoice Number", "Invoice #", "Inv No", "Our Ref"),
    F.INVOICE_DATE: ("Invoice Date", "Date", "Tax Point", "Date of Issue"),
    F.DUE_DATE: ("Due Date", "Payment Due", "Pay By"),
    F.TOTAL_AMOUNT: ("Total Due", "Amount Due", "Total (GBP)", "Balance Due", "Invoice Total", "TOTAL"),
    F.VAT_NUMBER: ("VAT Reg No", "VAT Registration Number", "VAT No", "VAT Number"),
    F.SORT_CODE: ("Sort Code", "Sort-Code", "Bank Sort Code"),
    F.ACCOUNT_NUMBER: ("Account Number", "Account No", "Acc No", "A/C No"),
    F.IBAN: ("IBAN",),
    F.ACCOUNT_NAME: ("Account Name", "Payee", "Beneficiary"),
    F.PHONE: ("Tel", "Telephone", "Phone", "Call us"),
    F.COMPANY_NUMBER: ("Company No", "Company Number", "Registered in England No"),
}
DATE_FORMATS = ("dmy_slash", "d_month_y", "dd_mon_yyyy", "iso")
AMOUNT_FORMATS = ("pound", "gbp_prefix", "plain")
SORT_FORMATS = ("dash", "space", "compact")
LAYOUTS = ("inline", "stacked", "table", "compact")
FONTS = ("Helvetica", "Times-Roman", "Courier")
SUPPLIERS = (
    "Acme Office Supplies Ltd", "Brightwater Logistics Ltd", "Northfield Catering Services Ltd", "Kestrel IT Solutions Ltd",
    "Harlow and Finch Stationers LLP", "Pennine Facilities Management Ltd", "Corbridge Print Works Ltd",
    "Saltmarsh Cleaning Company Ltd", "Ashdown Electrical Contractors Ltd", "Merrow Valley Water Coolers Ltd",
)
BANK_CODES = ("NWBK", "BARC", "LOYD", "HBUK", "MIDL", "SRLG")
PHONE_PATTERNS = ("01632 960{:03d}", "020 7946 0{:03d}", "0113 496 0{:03d}", "0161 496 0{:03d}", "07700 900{:03d}",
                  "+44 (0)117 496 0{:03d}")
PREFIXES = ("ACM-", "INV/2025/", "BW", "NC-2025-", "KIT-", "")
STREETS = ("1 Example Street", "22 Harbour Road", "7 Mill Lane", "Unit 4, Riverside Park", "15 Station Approach")
TOWNS = ("Plymouth PL1 1AA", "Leeds LS1 1AA", "Bristol BS1 1AA", "Manchester M1 1AA", "Exeter EX1 1AA")


@dataclass(frozen=True)
class InvoiceSpec:
    seed: int
    supplier: str
    truth: dict[FieldName, str]  # normalised expected values for the fields printed
    printed: dict[FieldName, str]  # value text exactly as printed
    labels: dict[FieldName, str]
    layout: str
    font: str
    date_format: str
    amount_format: str
    sort_format: str
    colon: bool
    pages: int = 1
    extra_lines: tuple[str, ...] = field(default=())


def vat_number(rng: random.Random) -> str:
    while True:
        digits = [rng.randrange(10) for _ in range(7)]
        weighted = sum(d * w for d, w in zip(digits, range(8, 1, -1), strict=True))
        check = (-weighted) % 97
        value = "GB" + "".join(map(str, digits)) + f"{check:02d}"
        if gb_vat_checksum_valid(value):
            return value


def format_date(value: date, style: str) -> str:
    if style == "dmy_slash":
        return value.strftime("%d/%m/%Y")
    if style == "d_month_y":
        return f"{value.day} {value.strftime('%B %Y')}"
    if style == "dd_mon_yyyy":
        return value.strftime("%d-%b-%Y")
    return value.isoformat()


def format_amount(pence: int, style: str) -> str:
    pounds, rem = divmod(pence, 100)
    if style == "pound":
        return f"\u00a3{pounds:,}.{rem:02d}"
    if style == "gbp_prefix":
        return f"GBP {pounds}.{rem:02d}"
    return f"{pounds:,}.{rem:02d}"


def format_sort_code(code: str, style: str) -> str:
    if style == "dash":
        return f"{code[:2]}-{code[2:4]}-{code[4:]}"
    if style == "space":
        return f"{code[:2]} {code[2:4]} {code[4:]}"
    return code


def make_spec(seed: int, *, layout: str | None = None, include_all: bool = False) -> InvoiceSpec:
    """Deterministic invoice spec; label variants and formats cycle with ``seed`` so a run of N >= 24 seeds
    covers every label in FIXTURES.md and every date/amount/sort-code format."""
    rng = random.Random(seed)
    supplier = SUPPLIERS[seed % len(SUPPLIERS)]
    labels = {name: variants[(seed + k) % len(variants)] for k, (name, variants) in enumerate(FIELD_LABELS.items())}
    if rng.random() < 0.15:
        labels = {k: v.upper() for k, v in labels.items()}
    date_style = DATE_FORMATS[seed % len(DATE_FORMATS)]
    amount_style = AMOUNT_FORMATS[(seed // 2) % len(AMOUNT_FORMATS)]
    sort_style = SORT_FORMATS[(seed // 3) % len(SORT_FORMATS)]
    chosen_layout = layout or LAYOUTS[(seed // 4) % len(LAYOUTS)]
    font = FONTS[(seed // 5) % len(FONTS)]
    invoice_date = date(2024, 1, 1) + timedelta(days=rng.randrange(900))
    due = invoice_date + timedelta(days=rng.choice((14, 30, 45, 60)))
    net = rng.randrange(1_000, 2_000_000)
    total = net + (net * 20 + 50) // 100
    sort_code = f"{rng.randrange(10, 100)}{rng.randrange(100):02d}{rng.randrange(100):02d}"
    account = f"{rng.randrange(10_000_000, 100_000_000)}"
    iban = build_gb_iban(rng.choice(BANK_CODES), sort_code, account)
    vat = vat_number(rng)
    company = f"SC{rng.randrange(100000, 1000000)}" if rng.random() < 0.2 else f"{rng.randrange(1, 15_000_000):08d}"
    phone_text = rng.choice(PHONE_PATTERNS).format(rng.randrange(1000))
    prefix = PREFIXES[seed % len(PREFIXES)]
    invoice_number = f"{prefix}{rng.randrange(1000, 99999)}"
    account_name = supplier.upper() if rng.random() < 0.7 else supplier
    vat_style = seed % 3
    grouped = f"{vat[2:5]} {vat[5:9]} {vat[9:]}"
    vat_printed = (vat, f"GB {grouped}", grouped)[vat_style]
    printed = {
        F.INVOICE_NUMBER: invoice_number,
        F.INVOICE_DATE: format_date(invoice_date, date_style),
        F.DUE_DATE: format_date(due, date_style),
        F.TOTAL_AMOUNT: format_amount(total, amount_style),
        F.VAT_NUMBER: vat_printed,
        F.SORT_CODE: format_sort_code(sort_code, sort_style),
        F.ACCOUNT_NUMBER: account if seed % 7 else f"{account[:4]} {account[4:]}",
        F.IBAN: format_iban(iban) if seed % 2 else iban,
        F.ACCOUNT_NAME: account_name,
        F.PHONE: phone_text,
        F.COMPANY_NUMBER: company,
    }
    truth = {
        F.INVOICE_NUMBER: invoice_number,
        F.INVOICE_DATE: invoice_date.isoformat(),
        F.DUE_DATE: due.isoformat(),
        F.TOTAL_AMOUNT: str(total),
        F.VAT_NUMBER: vat,
        F.SORT_CODE: sort_code,
        F.ACCOUNT_NUMBER: account,
        F.IBAN: iban,
        F.ACCOUNT_NAME: account_name,
        F.PHONE: normalise_phone(phone_text) or "",
        F.COMPANY_NUMBER: company,
    }
    if not include_all:
        for optional, p in ((F.IBAN, 0.3), (F.DUE_DATE, 0.1), (F.COMPANY_NUMBER, 0.15), (F.PHONE, 0.1)):
            if rng.random() < p:
                printed.pop(optional)
                truth.pop(optional)
    return InvoiceSpec(seed, supplier, truth, printed, labels, chosen_layout, font, date_style, amount_style, sort_style,
                       colon=bool(seed % 3))


# ---------------------------------------------------------------------------------------------------------------
# Rendering with reportlab
# ---------------------------------------------------------------------------------------------------------------


def _label_text(spec: InvoiceSpec, name: FieldName) -> str:
    return spec.labels[name] + (":" if spec.colon else "")


def render_invoice(
    spec: InvoiceSpec,
    *,
    white_box_overlay: dict[FieldName, str] | None = None,
    positions_out: dict[FieldName, tuple[float, float, float, float]] | None = None,
) -> bytes:
    """Render ``spec`` to PDF bytes. ``white_box_overlay`` paints a white box over the printed value of each
    named field and prints the given replacement text on top (classic overlay tampering). ``positions_out``
    receives (x, baseline_y, width, font_size) of every printed value."""
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    rng = random.Random(spec.seed * 7919)
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4, pageCompression=1)
    c.setTitle(f"Invoice {spec.printed.get(F.INVOICE_NUMBER, '')}")
    c.setProducer("Fictional Accounts 3.2")
    width, height = A4
    bold = {"Helvetica": "Helvetica-Bold", "Times-Roman": "Times-Bold", "Courier": "Courier-Bold"}[spec.font]
    size = 10 if spec.font != "Courier" else 9
    positions: dict[FieldName, tuple[float, float, float]] = {}

    def text(x: float, y: float, s: str, *, font: str | None = None, fsize: float | None = None) -> None:
        c.setFont(font or spec.font, fsize or size)
        c.drawString(x, y, s)

    def pair(x: float, y: float, name: FieldName, *, layout: str | None = None) -> float:
        """Draw label + value; return the vertical space used."""
        if name not in spec.printed:
            return 0.0
        mode = layout or spec.layout
        label, value = _label_text(spec, name), spec.printed[name]
        if mode == "stacked":
            text(x, y, label, font=bold)
            text(x, y - size - 3, value)
            positions[name] = (x, y - size - 3, c.stringWidth(value, spec.font, size))
            return 2 * size + 10
        if mode == "table":
            text(x, y, label, font=bold)
            text(x + 150, y, value)
            positions[name] = (x + 150, y, c.stringWidth(value, spec.font, size))
            return size + 6
        prefix = f"{label} "
        text(x, y, prefix + value)
        offset = c.stringWidth(prefix, spec.font, size)
        positions[name] = (x + offset, y, c.stringWidth(value, spec.font, size))
        return size + 6

    def compact_row(x: float, y: float, names: tuple[FieldName, ...]) -> float:
        present = [n for n in names if n in spec.printed]
        if not present:
            return 0.0
        cursor = x
        for name in present:
            label, value = _label_text(spec, name), spec.printed[name]
            text(cursor, y, f"{label} ")
            offset = c.stringWidth(f"{label} ", spec.font, size)
            text(cursor + offset, y, value)
            positions[name] = (cursor + offset, y, c.stringWidth(value, spec.font, size))
            cursor += offset + c.stringWidth(value, spec.font, size) + 28
        return size + 6

    # header
    y = height - 60
    text(50, y, spec.supplier, font=bold, fsize=17)
    text(width - 160, y, "INVOICE", font=bold, fsize=20)
    y -= 20
    text(50, y, STREETS[spec.seed % len(STREETS)])
    y -= 13
    text(50, y, TOWNS[spec.seed % len(TOWNS)])
    y -= 13
    if F.PHONE in spec.printed and spec.seed % 2 == 0:
        y -= pair(50, y, F.PHONE, layout="inline")
    y -= 14
    meta = (F.INVOICE_NUMBER, F.INVOICE_DATE, F.DUE_DATE)
    if spec.layout == "compact":
        y -= compact_row(50, y, meta[:2])
        y -= compact_row(50, y, meta[2:])
    else:
        for name in meta:
            y -= pair(50, y, name)
    y -= 10
    text(50, y, "Bill To:", font=bold)
    text(50, y - 13, "Harbourside Accountancy Ltd")
    text(50, y - 26, "3 Quay Street, Plymouth PL4 0AA")
    text(320, y, "Customer Ref: HAR-0042", font=spec.font)
    y -= 50
    # line items (header deliberately says "Total" or "Amount": a distractor for the bare TOTAL label)
    column = "Total" if spec.seed % 2 else "Amount"
    text(50, y, "Description", font=bold)
    text(300, y, "Qty", font=bold)
    text(360, y, "Unit Price", font=bold)
    text(470, y, column, font=bold)
    y -= 16
    items = rng.randint(1, 3)
    total_pence = int(spec.truth.get(F.TOTAL_AMOUNT, "120000"))
    net = round(total_pence / 1.2)
    remaining = net
    for k in range(items):
        part = remaining if k == items - 1 else rng.randrange(1, max(2, remaining // 2))
        remaining -= part
        text(50, y, rng.choice(("Office paper A4 (box)", "Consulting services", "Equipment hire", "Monthly support", "Delivery")))
        text(300, y, "1")
        text(360, y, format_amount(part, "pound"))
        text(470, y, format_amount(part, "pound"))
        y -= 14
    y -= 10
    text(330, y, "Subtotal:")
    text(470, y, format_amount(net, "pound"))
    y -= 14
    text(330, y, "VAT @ 20%:")
    text(470, y, format_amount(total_pence - net, "pound"))
    y -= 16
    if F.TOTAL_AMOUNT in spec.printed:
        if spec.layout == "stacked":
            text(330, y, _label_text(spec, F.TOTAL_AMOUNT), font=bold)
            text(330, y - size - 3, spec.printed[F.TOTAL_AMOUNT], font=bold)
            positions[F.TOTAL_AMOUNT] = (330, y - size - 3, c.stringWidth(spec.printed[F.TOTAL_AMOUNT], bold, size))
            y -= 2 * size + 10
        else:
            text(330, y, _label_text(spec, F.TOTAL_AMOUNT), font=bold)
            text(470, y, spec.printed[F.TOTAL_AMOUNT], font=bold)
            positions[F.TOTAL_AMOUNT] = (470, y, c.stringWidth(spec.printed[F.TOTAL_AMOUNT], bold, size))
            y -= size + 6
    y -= 24
    text(50, y, "Payment details", font=bold, fsize=11)
    y -= 16
    text(50, y, "Payment terms: 30 days")
    y -= 16
    bank = (F.ACCOUNT_NAME, F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN)
    if spec.layout == "compact":
        y -= compact_row(50, y, (F.SORT_CODE, F.ACCOUNT_NUMBER))
        y -= pair(50, y, F.IBAN, layout="inline")
        y -= pair(50, y, F.ACCOUNT_NAME, layout="inline")
    else:
        for name in bank:
            y -= pair(50, y, name)
    y -= 20
    footer = [n for n in (F.VAT_NUMBER, F.COMPANY_NUMBER) if n in spec.printed]
    if F.PHONE in spec.printed and spec.seed % 2 == 1:
        footer.append(F.PHONE)
    for name in footer:
        y -= pair(50, y, name, layout="inline" if spec.layout == "stacked" else None)
    for line in spec.extra_lines:
        text(50, y, line)
        y -= 14
    if white_box_overlay:
        for name, replacement in white_box_overlay.items():
            x, by, w = positions[name]
            c.setFillColorRGB(1, 1, 1)
            c.rect(x - 1, by - 3, w + 2, size + 5, stroke=0, fill=1)
            c.setFillColorRGB(0, 0, 0)
            text(x, by, replacement)
    if positions_out is not None:
        positions_out.update({name: (x, by, w, float(size)) for name, (x, by, w) in positions.items()})
    c.showPage()
    for extra in range(1, spec.pages):
        text(50, height - 60, f"Terms and conditions - page {extra + 1}")
        c.showPage()
    c.save()
    return buf.getvalue()


# ---------------------------------------------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------------------------------------------


def rasterise(
    pdf: bytes, *, dpi: int = 200, angle: float = 0.0, noise: float = 0.0, seed: int = 0, jpeg_quality: int | None = None
):
    """Render page 1 of ``pdf`` like a scanner would: grayscale, slight rotation, Gaussian noise + speckle."""
    import numpy as np
    import pypdfium2 as pdfium
    from PIL import Image

    doc = pdfium.PdfDocument(pdf)
    image = doc[0].render(scale=dpi / 72, grayscale=True).to_pil().convert("L")
    doc.close()
    if angle:
        image = image.rotate(angle, resample=Image.Resampling.BICUBIC, expand=False, fillcolor=255)
    if noise:
        rng = np.random.default_rng(seed)
        arr = np.asarray(image, dtype=np.float32)
        arr += rng.normal(0.0, noise, arr.shape)
        speckle = rng.random(arr.shape)
        arr[speckle < 0.0015] = 0
        arr[speckle > 0.9985] = 255
        image = Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="L")
    if jpeg_quality is not None:
        out = io.BytesIO()
        image.save(out, format="JPEG", quality=jpeg_quality)
        image = Image.open(io.BytesIO(out.getvalue())).convert("L")
    return image


def image_bytes(image, fmt: str = "PNG", **kwargs) -> bytes:
    out = io.BytesIO()
    image.save(out, format=fmt, **kwargs)
    return out.getvalue()


def image_only_pdf(image, *, dpi: int = 200) -> bytes:
    """Wrap a raster page in a PDF with no text layer (what most scanners produce)."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.utils import ImageReader
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.setProducer("Fictional Scan Station 2")
    c.drawImage(ImageReader(image), 0, 0, width=A4[0], height=A4[1])
    c.showPage()
    c.save()
    return buf.getvalue()


# ---------------------------------------------------------------------------------------------------------------
# Raw PDF construction (hostile documents)
# ---------------------------------------------------------------------------------------------------------------


def raw_pdf(
    objects: list[bytes], *, root: int = 1, info: int | None = None, header: bytes = b"%PDF-1.7", extra_trailer: bytes = b""
) -> bytes:
    """Assemble numbered objects (1-based, in order) with a correct classic xref table."""
    out = bytearray(header + b"\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    trailer = b"<< /Size %d /Root %d 0 R" % (len(objects) + 1, root)
    if info is not None:
        trailer += b" /Info %d 0 R" % info
    out += b"trailer\n" + trailer + extra_trailer + b" >>\nstartxref\n%d\n%%%%EOF\n" % xref
    return bytes(out)


def stream_obj(dictionary: bytes, data: bytes, *, compress: bool = True) -> bytes:
    payload = zlib.compress(data) if compress else data
    filt = b" /Filter /FlateDecode" if compress else b""
    return b"<< " + dictionary + filt + b" /Length %d >>\nstream\n" % len(payload) + payload + b"\nendstream"


def text_page_objects(lines: list[str], *, extra_catalog: bytes = b"", extra_page: bytes = b"") -> list[bytes]:
    """Objects 1-5: catalog, pages, page, content stream, font - a minimal one-page text PDF."""
    def show(s: str) -> bytes:
        return b"(" + s.encode("latin-1").replace(b"(", b"\\(").replace(b")", b"\\)") + b") '\n"

    content = b"BT /F1 11 Tf 50 780 Td 14 TL\n" + b"".join(show(s) for s in lines) + b"ET"
    return [
        b"<< /Type /Catalog /Pages 2 0 R" + extra_catalog + b" >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R"
        + extra_page
        + b" >>",
        stream_obj(b"", content),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]


def objstm_pdf(hidden: list[bytes], *, lines: list[str]) -> bytes:
    """A PDF 1.5 file whose extra objects live *inside a compressed object stream* with an xref stream, so their
    keys are invisible to a raw byte scan (ISO 32000-1 s7.5.7, s7.5.8)."""
    base = text_page_objects(lines, extra_catalog=b" /OpenAction 6 0 R")
    n_base = len(base)
    first_hidden = n_base + 1
    header_parts, body = [], b""
    for k, obj in enumerate(hidden):
        header_parts.append(b"%d %d" % (first_hidden + k, len(body)))
        body += obj + b" "
    head = b" ".join(header_parts) + b" "
    objstm_number = first_hidden + len(hidden)
    objstm = stream_obj(b"/Type /ObjStm /N %d /First %d" % (len(hidden), len(head)), head + body)
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    for number, obj in enumerate(base, start=1):
        offsets[number] = len(out)
        out += b"%d 0 obj\n" % number + obj + b"\nendobj\n"
    offsets[objstm_number] = len(out)
    out += b"%d 0 obj\n" % objstm_number + objstm + b"\nendobj\n"
    xref_number = objstm_number + 1
    size = xref_number + 1
    rows = bytearray(b"\x00\x00\x00\x00\x00\xff\xff")
    for number in range(1, size):
        if number in offsets:
            rows += b"\x01" + offsets[number].to_bytes(4, "big") + b"\x00\x00"
        elif first_hidden <= number < objstm_number:
            rows += b"\x02" + objstm_number.to_bytes(4, "big") + (number - first_hidden).to_bytes(2, "big")
        else:
            rows += b"\x01" + len(out).to_bytes(4, "big") + b"\x00\x00"
    xref_offset = len(out)
    xref = stream_obj(b"/Type /XRef /Size %d /W [1 4 2] /Root 1 0 R" % size, bytes(rows))
    out += b"%d 0 obj\n" % xref_number + xref + b"\nendobj\nstartxref\n%d\n%%%%EOF\n" % xref_offset
    return bytes(out)


def png_header_only(width: int, height: int) -> bytes:
    """A syntactically valid PNG declaring ``width`` x ``height`` with a tiny IDAT (a pixel-bomb probe)."""
    import struct

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 1, 0, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"\x00" * 64)) + chunk(b"IEND", b"")


def incremental_overlay(
    pdf: bytes, edits: list[tuple[float, float, float, float, str]], *, dx: float = 0.8, dy: float = -0.5
) -> bytes:
    """Append a pypdf incremental update that white-outs boxes and retypes text on top - the commonest real
    invoice-tampering workflow (and the corpus F4 mechanism). ``edits`` are (x, baseline_y, width, size, new_text)
    in PDF user space; the new text is slightly misregistered by (dx, dy) as hand-placed edits are."""
    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import ArrayObject, DictionaryObject, NameObject, StreamObject

    writer = PdfWriter(PdfReader(io.BytesIO(pdf)), incremental=True)
    page = writer.pages[0]
    resources = page["/Resources"].get_object()
    fonts = resources["/Font"].get_object()
    fonts[NameObject("/FEd1")] = writer._add_object(DictionaryObject({
        NameObject("/Type"): NameObject("/Font"), NameObject("/Subtype"): NameObject("/Type1"),
        NameObject("/BaseFont"): NameObject("/Helvetica"), NameObject("/Encoding"): NameObject("/WinAnsiEncoding")}))
    ops = [b"Q", b"q"]
    for x, y, width, size, text in edits:
        ops.append(f"1 1 1 rg {x - 1.5:.2f} {y - size * 0.28:.2f} {width + 3:.2f} {size * 1.22:.2f} re f".encode())
        ops.append(f"0 0 0 rg BT /FEd1 {size:.2f} Tf {x + dx:.2f} {y + dy:.2f} Td ({text}) Tj ET".encode())
    ops.append(b"Q")
    save, restore = StreamObject(), StreamObject()
    save.set_data(b"q\n")
    restore.set_data(b"\n".join(ops) + b"\n")
    contents = ArrayObject([writer._add_object(save)])
    existing = page.raw_get("/Contents")
    resolved = existing.get_object()
    contents.extend(resolved if isinstance(resolved, ArrayObject) else [existing])
    contents.append(writer._add_object(restore))
    page[NameObject("/Contents")] = contents
    writer.add_metadata({"/Producer": "PDF Editor 10"})
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


# ---------------------------------------------------------------------------------------------------------------
# Ground truth for redaction regions
# ---------------------------------------------------------------------------------------------------------------


def printed_boxes(pdf: bytes, needle: str) -> list[tuple[float, float, float, float]]:
    """Normalised boxes (top-left origin) of every occurrence of ``needle`` - whole words on one line - on page 1,
    read with pdfplumber directly (independent of the parser's own text-layer code)."""
    import pdfplumber

    with pdfplumber.open(io.BytesIO(pdf)) as doc:
        page = doc.pages[0]
        width, height = float(page.width), float(page.height)
        words = page.extract_words(x_tolerance=1.5, y_tolerance=2)
    parts = needle.split()
    out: list[tuple[float, float, float, float]] = []
    for i in range(len(words) - len(parts) + 1):
        run = words[i : i + len(parts)]
        if [w["text"] for w in run] == parts and len({round(w["top"]) for w in run}) == 1:
            out.append((min(w["x0"] for w in run) / width, min(w["top"] for w in run) / height,
                        max(w["x1"] for w in run) / width, max(w["bottom"] for w in run) / height))
    return out


def box_inside(inner, outer, tol: float = 2e-5) -> bool:
    """``inner`` lies within ``outer`` (normalised boxes; ``tol`` absorbs the contract's 5-decimal rounding)."""
    return (outer[0] <= inner[0] + tol and outer[1] <= inner[1] + tol and inner[2] <= outer[2] + tol
            and inner[3] <= outer[3] + tol)


def padded_rect(box, width: int, height: int) -> tuple[int, int, int, int]:
    """Test oracle for the redaction geometry, written out from the specification rather than imported: a normalised
    box padded by max(4 px, ceil(0.35 x its pixel height)) on every side, inclusive pixel edges, clamped."""
    import math

    x0, y0, x1, y1 = box
    pad = max(4, math.ceil(0.35 * (y1 - y0) * height))
    return (max(0, math.floor(x0 * width) - pad), max(0, math.floor(y0 * height) - pad),
            min(width - 1, math.ceil(x1 * width) + pad), min(height - 1, math.ceil(y1 * height) + pad))


CONFIDENTIAL = frozenset({"sort_code", "account_number", "iban", "account_name", "phone", "email"})


def redaction_problems(analysis) -> list[str]:
    """Pixel-level check of ``analysis.redacted_page_images`` against ``analysis.page_images`` (empty = correct).

    Every sensitive region and every located confidential field box must be solid black including its padding, and
    every other pixel must equal the preview's: same dimensions, nothing else changed.
    """
    import numpy as np
    from PIL import Image, ImageDraw

    extraction = analysis.extraction
    if len(analysis.redacted_page_images) != len(analysis.page_images) or not analysis.page_images:
        return ["one redacted preview per page"]
    problems = []
    for page, (preview_png, redacted_png) in enumerate(zip(analysis.page_images, analysis.redacted_page_images,
                                                           strict=True)):
        preview, redacted = Image.open(io.BytesIO(preview_png)), Image.open(io.BytesIO(redacted_png))
        if preview.size != redacted.size:
            problems.append(f"page {page}: dimensions differ")
            continue
        width, height = preview.size
        boxes = [r.bbox for r in extraction.sensitive_regions if r.page == page]
        boxes += [f.bbox for name, f in extraction.fields.items()
                  if name.value in CONFIDENTIAL and f.page == page and f.bbox is not None]
        mask_image = Image.new("L", (width, height), 0)
        draw = ImageDraw.Draw(mask_image)
        for box in boxes:
            draw.rectangle(padded_rect(box, width, height), fill=255)
        mask = np.asarray(mask_image) > 0
        before, after = np.asarray(preview.convert("RGB")), np.asarray(redacted.convert("RGB"))
        if not (after[mask] == 0).all():
            problems.append(f"page {page}: a padded box is not solid black")
        if not (after[~mask] == before[~mask]).all():
            problems.append(f"page {page}: pixels outside the boxes changed")
        if boxes and not (before[mask] != 0).any():
            problems.append(f"page {page}: nothing was printed under the boxes")  # the check would be vacuous
    return problems
