"""Bounded lexicon scoring of social-engineering language in the email Subject and text body.

Two signals are produced, both returning *canonical lexicon terms only* - never body text, which may
contain personal data or bank details:

* ``urgency_score`` in [0, 1] for urgency / secrecy / pressure / channel-avoidance language, the
  persuasion cues documented for business email compromise (FBI IC3 BEC advisories; NCSC "Business email
  compromise" guidance: urgency, confidentiality requests, avoidance of phone verification). Each distinct
  term contributes its weight once; the sum ``S`` saturates as ``1 - exp(-S / 2)``, so one strong cue gives
  ~0.4-0.5, two give ~0.6-0.7 and further cues approach 1 without exceeding it.
* ``bank_change`` - the message announces new or changed bank details: an explicit phrase, or a change
  word (``new``, ``changed``, ``updated``...) within six tokens of a bank object (``bank details``, ``sort
  code``, ``iban``, ``account number``...), unless a negator (``not``, ``never``...) precedes the change
  word in the same sentence (up to six tokens earlier). The negation rule keeps the standard supplier footer
  "we will never notify you of a change to our bank details by email" from triggering the signal.

Matching is on NFKC-case-folded, punctuation-stripped word tokens (linear time, no regular-expression
backtracking on attacker text); input is capped at 256 KiB by the message parser.
"""

from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass

MAX_TERMS_REPORTED = 16
URGENCY_REASON_THRESHOLD = 0.5
_WINDOW = 6
NEGATION_WINDOW = 6  # tokens before a change word, within the same sentence
_SENTENCE_RE = re.compile(r"[.!?;\n\r]+")

# canonical term -> weight. Multi-word terms are matched as token sequences.
URGENCY_LEXICON: dict[str, float] = {
    # urgency / deadlines
    "urgent": 1.0, "urgently": 1.0, "immediately": 1.0, "asap": 1.0, "as soon as possible": 1.0,
    "right away": 1.0, "without delay": 1.0, "time sensitive": 1.0, "act now": 1.0, "today": 0.25,
    "by end of day": 0.75, "end of day": 0.5, "eod": 0.5, "close of business": 0.75, "cob": 0.5,
    "within 24 hours": 0.75, "within the hour": 1.0, "within one hour": 1.0, "deadline": 0.5,
    "high priority": 0.75, "priority": 0.25, "expedite": 0.75, "final notice": 0.75, "final reminder": 0.75,
    "overdue": 0.4, "last chance": 0.75,
    # secrecy
    "keep this confidential": 1.5, "strictly confidential": 1.0, "confidential": 0.3, "discreet": 1.25,
    "discretion": 1.0, "do not discuss": 1.5, "do not share": 1.0, "do not mention": 1.5, "between us": 1.5,
    "keep this between": 1.5, "do not tell": 1.5, "don't tell": 1.5,
    # avoidance of out-of-band verification
    "do not call": 1.25, "don't call": 1.25, "do not phone": 1.25, "cannot take calls": 1.25,
    "can't take calls": 1.25, "unable to take calls": 1.25, "in a meeting": 0.75, "on a conference call": 0.75,
    "reply by email only": 1.25, "email only": 1.0, "only by email": 1.0, "phones are down": 1.25,
    "phone lines are down": 1.25, "not available by phone": 1.25,
    # consequences / authority
    "legal action": 1.0, "account will be suspended": 1.0, "suspended": 0.5, "penalty": 0.5,
    "late fees": 0.5, "quick favour": 1.0, "quick favor": 1.0, "are you at your desk": 1.25,
    "are you available": 0.5, "kindly": 0.25,
}  # fmt: skip

BANK_CHANGE_PHRASES: tuple[str, ...] = (
    "new bank details", "new banking details", "new account details", "new bank account", "new account",
    "different account", "alternative account", "another account", "change of bank details",
    "change in bank details", "change of bank account", "change of account details", "changed banks",
    "moved banks", "switched banks", "new sort code", "new account number", "new iban", "new payment details",
    "updated bank details", "updated payment details", "revised bank details", "amended bank details",
    "account is under audit", "currently under audit",
    "change of mandate", "new mandate",
)  # fmt: skip

_CHANGE_WORDS = frozenset(
    {"new", "changed", "change", "changing", "updated", "update", "updating", "revised", "amended", "amend",
     "different", "alternative", "alternate", "moved", "switched", "replacement", "replaced"}
)  # fmt: skip
_BANK_OBJECTS = frozenset(
    {"bank_details", "bank_account", "account_details", "account_number", "sort_code", "iban", "payment_details",
     "banking_details", "remittance_details", "beneficiary", "payee", "mandate", "banks"}
)  # fmt: skip
_BIGRAMS = {
    ("bank", "details"): "bank_details", ("banking", "details"): "banking_details", ("bank", "account"): "bank_account",
    ("account", "details"): "account_details", ("account", "number"): "account_number", ("account", "no"): "account_number",
    ("sort", "code"): "sort_code", ("payment", "details"): "payment_details", ("remittance", "details"): "remittance_details",
    ("bank", "holiday"): "bank_holiday", ("bank", "transfer"): "bank_transfer",
}  # fmt: skip
_NEGATORS = frozenset({"not", "never", "no", "unchanged", "nt", "cannot", "wont", "won't", "don't", "haven't", "hasn't", "isn't"})
_TOKEN_RE = re.compile(r"[a-z0-9]+(?:'[a-z]+)?")


@dataclass(frozen=True, slots=True)
class LanguageFindings:
    urgency_score: float
    urgency_terms: tuple[str, ...]
    bank_change: bool
    bank_change_terms: tuple[str, ...]


def tokenise(text: str) -> list[str]:
    folded = unicodedata.normalize("NFKC", text).casefold().replace("\u2019", "'").replace("\u2018", "'")
    return _TOKEN_RE.findall(folded)


def _phrase_index(phrases: list[str]) -> dict[str, list[tuple[str, tuple[str, ...]]]]:
    index: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
    for phrase in phrases:
        tokens = tuple(tokenise(phrase))
        index.setdefault(tokens[0], []).append((phrase, tokens))
    for entries in index.values():
        entries.sort(key=lambda item: -len(item[1]))
    return index


_URGENCY_INDEX = _phrase_index(list(URGENCY_LEXICON))
_BANK_INDEX = _phrase_index(list(BANK_CHANGE_PHRASES))


def _match_phrases(tokens: list[str], index: dict[str, list[tuple[str, tuple[str, ...]]]]) -> set[str]:
    found: set[str] = set()
    for i, token in enumerate(tokens):
        for phrase, seq in index.get(token, ()):
            if tuple(tokens[i : i + len(seq)]) == seq:
                found.add(phrase)
    return found


def _merge_bigrams(tokens: list[str]) -> list[str]:
    merged: list[str] = []
    i = 0
    while i < len(tokens):
        pair = (tokens[i], tokens[i + 1]) if i + 1 < len(tokens) else None
        if pair in _BIGRAMS:
            merged.append(_BIGRAMS[pair])  # type: ignore[index]
            i += 2
        else:
            merged.append(tokens[i])
            i += 1
    return merged


def _bank_change_proximity(tokens: list[str]) -> set[str]:
    merged = _merge_bigrams(tokens)
    found: set[str] = set()
    for i, token in enumerate(merged):
        if token not in _CHANGE_WORDS:
            continue
        if any(t in _NEGATORS for t in merged[max(0, i - NEGATION_WINDOW) : i]):
            continue
        for obj in merged[max(0, i - _WINDOW) : i + _WINDOW + 1]:
            if obj in _BANK_OBJECTS:
                found.add(f"{token}~{obj}")
    return found


def analyse_language(subject: str, body: str) -> LanguageFindings:
    """Score Subject + body text. Pure function of its inputs; returns lexicon terms only.

    Matching runs per sentence, so a phrase never spans sentences and a negator can only negate a change
    word in its own sentence (a preceding "we never ..." sentence cannot mask a later announcement).
    """
    urgency_found: set[str] = set()
    bank_terms: set[str] = set()
    folded = unicodedata.normalize("NFKC", subject + "\n" + body).casefold()
    for sentence in _SENTENCE_RE.split(folded):
        tokens = tokenise(sentence)
        if not tokens:
            continue
        urgency_found |= _match_phrases(tokens, _URGENCY_INDEX)
        phrases = _match_phrases(tokens, _BANK_INDEX)
        bank_terms |= {p for p in phrases if not _negated_phrase(tokens, p)}
        bank_terms |= _bank_change_proximity(tokens)
    urgency = sorted(urgency_found)
    # A longer matched phrase subsumes its sub-phrases (e.g. "strictly confidential" vs "confidential").
    urgency = [t for t in urgency if not any(t != other and f" {t} " in f" {other} " for other in urgency)]
    total = sum(URGENCY_LEXICON[t] for t in urgency)
    score = round(1.0 - math.exp(-total / 2.0), 4) if total else 0.0
    return LanguageFindings(
        urgency_score=min(1.0, score),
        urgency_terms=tuple(urgency[:MAX_TERMS_REPORTED]),
        bank_change=bool(bank_terms),
        bank_change_terms=tuple(sorted(bank_terms)[:MAX_TERMS_REPORTED]),
    )


def _negated_phrase(tokens: list[str], phrase: str) -> bool:
    """True if every occurrence of ``phrase`` is preceded (within the negation window) by a negator."""
    seq = tuple(tokenise(phrase))
    positions = [i for i in range(len(tokens)) if tuple(tokens[i : i + len(seq)]) == seq]
    return bool(positions) and all(any(t in _NEGATORS for t in tokens[max(0, i - NEGATION_WINDOW) : i]) for i in positions)
