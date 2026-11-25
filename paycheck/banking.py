"""UK banking and tax identifier normalisation and validation.

Every component that compares bank details (document parser, feature builder, ledger, export) uses
these functions, so there is exactly one definition of "the same payee".

References
----------
* IBAN structure and MOD 97-10 check digits: ISO 13616-1:2020 and ISO/IEC 7064:2003.
* GB IBAN layout: ``GBkk BBBB SSSSSS AAAAAAAA`` - 4-letter bank code, 6-digit sort code,
  8-digit account number (SWIFT IBAN Registry).
* GB VAT registration number check digits: HMRC "mod 97" and "mod 9755" schemes.
* UK domestic account numbers are 8 digits; Pay.UK guidance pads 6- and 7-digit numbers with leading
  zeros. 9/10-digit "non-standard" accounts are out of scope and are rejected (fail closed).
"""

from __future__ import annotations

import re
import string

from pydantic import BaseModel, ConfigDict

# Registered IBAN lengths for the countries a UK SME is likely to pay (SWIFT IBAN Registry).
IBAN_LENGTHS: dict[str, int] = {
    "GB": 22, "IE": 22, "DE": 22, "FR": 27, "ES": 24, "IT": 27, "NL": 18, "BE": 16, "PT": 25,
    "LU": 20, "AT": 20, "CH": 21, "DK": 18, "SE": 24, "NO": 15, "FI": 18, "PL": 28, "CZ": 24,
    "GI": 23, "JE": 22, "GG": 22, "IM": 22, "MT": 31, "CY": 28, "GR": 27, "HU": 28, "RO": 24,
}
# Crown dependencies use GB-format IBANs under the GB country code; JE/GG/IM entries kept for parsing.

_NON_DIGIT = re.compile(r"[^0-9]+")
_IBAN_CHARS = re.compile(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$")
_GB_IBAN = re.compile(r"^GB[0-9]{2}([A-Z]{4})([0-9]{6})([0-9]{8})$")


def digits_only(raw: str) -> str:
    """Strip separators. Only ASCII 0-9 count as digits: Unicode digits (e.g. Arabic-Indic U+0660) are
    *removed*, never converted, so a visually different identifier cannot normalise to a real one."""
    return _NON_DIGIT.sub("", raw)


def _ascii_or_none(raw: str) -> str | None:
    """Bank and tax identifiers are ASCII by definition; anything else fails closed.

    Without this, ``"ß".upper() == "SS"`` and similar case mappings could turn an invalid string into a
    *different* valid identifier (CWE-176, improper handling of Unicode encoding)."""
    return raw if raw.isascii() else None


def normalise_sort_code(raw: str | None) -> str | None:
    """Return a 6-digit sort code or ``None``. Accepts ``12-34-56``, ``12 34 56``, ``123456``."""
    if raw is None or _ascii_or_none(raw) is None:
        return None
    digits = digits_only(raw)
    return digits if len(digits) == 6 else None


def format_sort_code(sort_code: str) -> str:
    return f"{sort_code[0:2]}-{sort_code[2:4]}-{sort_code[4:6]}"


def normalise_account_number(raw: str | None) -> str | None:
    """Return an 8-digit UK account number or ``None`` (6/7 digits are zero-padded; others rejected)."""
    if raw is None or _ascii_or_none(raw) is None:
        return None
    digits = digits_only(raw)
    if len(digits) in (6, 7):
        digits = digits.zfill(8)
    return digits if len(digits) == 8 else None


def _iban_mod97(iban: str) -> int:
    rearranged = iban[4:] + iban[:4]
    converted = "".join(str(int(ch, 36)) if ch in string.ascii_uppercase else ch for ch in rearranged)
    return int(converted) % 97


def normalise_iban(raw: str | None) -> str | None:
    """Return the compact upper-case IBAN if structurally valid with correct check digits, else ``None``."""
    if raw is None or _ascii_or_none(raw) is None:
        return None
    compact = re.sub(r"[ \t\r\n\-]", "", raw).upper()
    if not _IBAN_CHARS.match(compact):
        return None
    expected_length = IBAN_LENGTHS.get(compact[:2])
    if expected_length is not None and len(compact) != expected_length:
        return None
    if _iban_mod97(compact) != 1:
        return None
    return compact


def iban_check_digits(country: str, bban: str) -> str:
    """Compute the two ISO 7064 MOD 97-10 check digits for ``country`` + ``bban``."""
    provisional = f"{country}00{bban}"
    remainder = _iban_mod97(provisional)
    return f"{98 - remainder:02d}"


def build_gb_iban(bank_code: str, sort_code: str, account_number: str) -> str:
    if not re.fullmatch(r"[A-Z]{4}", bank_code, flags=re.ASCII):
        raise ValueError("bank code must be four upper-case letters")
    sc = normalise_sort_code(sort_code)
    acct = normalise_account_number(account_number)
    if sc is None or acct is None:
        raise ValueError("invalid sort code or account number")
    bban = f"{bank_code}{sc}{acct}"
    return f"GB{iban_check_digits('GB', bban)}{bban}"


def gb_iban_components(iban: str) -> tuple[str, str, str] | None:
    """Split a normalised GB IBAN into (bank_code, sort_code, account_number)."""
    match = _GB_IBAN.match(iban)
    return (match.group(1), match.group(2), match.group(3)) if match else None


def format_iban(iban: str) -> str:
    return " ".join(iban[i : i + 4] for i in range(0, len(iban), 4))


def normalise_vat_number(raw: str | None) -> str | None:
    """Return ``GB`` + 9 digits (branch suffix dropped) for standard UK VAT numbers, else ``None``.

    Government-department (``GBGD``) and health-authority (``GBHA``) numbers are accepted verbatim.
    """
    if raw is None or _ascii_or_none(raw) is None:
        return None
    compact = re.sub(r"[ \t\r\n\.\-]", "", raw).upper()
    if compact.startswith(("GBGD", "GBHA")) and re.fullmatch(r"GB(GD|HA)[0-9]{3}", compact):
        return compact
    if compact.startswith("GB"):
        compact = compact[2:]
    if re.fullmatch(r"[0-9]{9}", compact) or re.fullmatch(r"[0-9]{12}", compact):
        return "GB" + compact[:9]
    return None


def gb_vat_checksum_valid(vat: str) -> bool:
    """HMRC check-digit validation for a normalised ``GB#########`` VAT number.

    Weighted sum of digits 1-7 with weights 8..2 plus the two check digits must be 0 mod 97
    (original scheme) or 0 mod 97 after adding 55 (the "9755" scheme for newer numbers).
    """
    if vat.startswith(("GBGD", "GBHA")):
        return True  # no published check-digit scheme; treated as structurally valid
    if not re.fullmatch(r"GB[0-9]{9}", vat):
        return False
    digits = [int(ch) for ch in vat[2:]]
    weighted = sum(d * w for d, w in zip(digits[:7], range(8, 1, -1), strict=True))
    total = weighted + digits[7] * 10 + digits[8]
    return total % 97 == 0 or (total + 55) % 97 == 0


class BankDetails(BaseModel):
    """A payee's bank details in normalised form. Never log or audit an instance of this class."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    sort_code: str | None = None
    account_number: str | None = None
    iban: str | None = None
    account_name: str | None = None

    @classmethod
    def from_raw(
        cls,
        *,
        sort_code: str | None = None,
        account_number: str | None = None,
        iban: str | None = None,
        account_name: str | None = None,
    ) -> BankDetails:
        name = " ".join(account_name.split())[:140] if account_name else None
        return cls(
            sort_code=normalise_sort_code(sort_code),
            account_number=normalise_account_number(account_number),
            iban=normalise_iban(iban),
            account_name=name or None,
        )

    def domestic_pair(self) -> tuple[str, str] | None:
        """(sort_code, account_number) from explicit fields, else derived from a GB IBAN."""
        if self.sort_code and self.account_number:
            return self.sort_code, self.account_number
        if self.iban:
            parts = gb_iban_components(self.iban)
            if parts:
                return parts[1], parts[2]
        return None

    def canonical_account_key(self) -> str | None:
        """Identity of the destination account: ``GB:<sort>:<acct>`` or ``IBAN:<iban>``.

        A GB IBAN and its embedded sort code/account number therefore produce the same key, so a
        supplier switching presentation (IBAN vs sort code) is not mistaken for a bank change.
        """
        pair = self.domestic_pair()
        if pair:
            return f"GB:{pair[0]}:{pair[1]}"
        if self.iban:
            return f"IBAN:{self.iban}"
        return None

    def is_empty(self) -> bool:
        return self.canonical_account_key() is None

    def iban_consistent_with_domestic(self) -> bool | None:
        """``False`` when a GB IBAN embeds a different sort code/account from the printed ones.

        Fraudsters who edit an invoice frequently change the printed sort code and account number but
        leave the IBAN untouched (or vice versa). ``None`` means "not checkable".
        """
        if not (self.iban and self.sort_code and self.account_number):
            return None
        parts = gb_iban_components(self.iban)
        if parts is None:
            return None
        return parts[1] == self.sort_code and parts[2] == self.account_number

    def same_account_as(self, other: BankDetails | None) -> bool:
        if other is None:
            return False
        mine, theirs = self.canonical_account_key(), other.canonical_account_key()
        return mine is not None and mine == theirs

    # Masking helpers used by the API layer (show only the last digits).
    def masked(self) -> dict[str, str | None]:
        def tail(value: str | None, keep: int) -> str | None:
            if not value:
                return None
            return "*" * max(0, len(value) - keep) + value[-keep:]

        masked_iban = None
        if self.iban:
            masked_iban = format_iban(self.iban[:2] + "*" * max(0, len(self.iban) - 6) + self.iban[-4:])
        return {
            "sort_code": f"**-**-{self.sort_code[-2:]}" if self.sort_code else None,
            "account_number": tail(self.account_number, 4),
            "iban": masked_iban,
            "account_name": self.account_name,
        }

    def __repr__(self) -> str:  # never leak details through logs or tracebacks
        return "BankDetails(<redacted>)"

    __str__ = __repr__
