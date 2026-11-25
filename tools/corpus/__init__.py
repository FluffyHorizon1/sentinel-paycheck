"""Synthetic invoice and attack corpus for PayCheck (WBS 2.3).

Generates realistic, entirely fictional UK supplier invoices (PDF and scanned images) with accompanying
RFC 5322 messages, a supplier ledger seed, a DNS zone fixture and a domain-age registry, so that no
component ever needs live client personal data. Output formats are fixed by ``docs/specs/FIXTURES.md``.

Entry points::

    python -m tools.corpus.generate --seed 20261125 --out data [--n 1000]
    python -m tools.corpus.validate data

See ``tools/corpus/README.md`` for the realism rationale, class definitions and limitations.
"""

CORPUS_FORMAT_VERSION = 1
GENERATOR_VERSION = "corpus-gen/1.0"
