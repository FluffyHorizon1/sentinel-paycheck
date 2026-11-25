# Handoff: synthetic invoice and attack corpus (WBS 2.3)

Owner: corpus WP. Code in `tools/corpus/` (see its `README.md` for the realism rationale and citations), tests in
`tests/corpus/`, outputs in `data/fixtures/{dns_zone,domain_registry,ledger_seed}.json`, `data/fixtures/keys/` and
`data/corpus/`. Datasheet: `data/corpus/CORPUS_CARD.md`.

## What was generated (seed 20261125, n = 1,000)

| class | invoices | scenarios |
|---|---|---|
| BENIGN | 850 | routine 587, forwarded_spf_fail 40, portal_download_upload 35, scanned_emailed 31, off_hours_legitimate 30, genuine_bank_change 25, large_periodic_invoice 25, scanned_upload 25, anti_fraud_notice 20, footer_added_after_signing 15, subject_tagged_by_list 5, acroform_invoice 4, new_supplier_first_invoice 4, acroform_filled_incremental 2, software_switch 1, benign_phone_change 1 |
| LOOKALIKE_DOMAIN (F1) | 30 | lookalike_{typo, ascii_confusable, homoglyph_idn, tld_swap, combosquat, subdomain_embed}: 5 each |
| SPOOFED_DOMAIN (F2) | 30 | spoof_none_dkim 15, spoof_replayed_dkim 6, spoof_forged_dkim 6, spoof_unaligned_dkim 3 (18 carry injected Authentication-Results) |
| VENDOR_ACCOUNT_TAKEOVER (F3) | 30 | vat_new_invoice_bank_change 11, vat_updated_invoice_bank_change 10, vat_intercepted_invoice 9 |
| DOCUMENT_TAMPERING (F4) | 30 | tamper_reply_in_thread 12, tamper_intercepted 12, tamper_upload_no_email 6 (10 leave the IBAN unchanged) |
| DUPLICATE_OR_INFLATED (F5) | 30 | 5 each: duplicate_same_number, duplicate_same_bytes, duplicate_same_amount, inflated_amount, threshold_avoidance, round_amount_inflated |

The corpus has 920 `.eml` and 80 uploads without email. Documents are 964 PDFs (23 of them image-only scans,
48 with a second terms page), 23 JPEG and 13 PNG, so 60 scans in all (6 %). Sizes: `data/corpus` 63 MB,
`data/fixtures` 0.7 MB (94 cached keys); the largest message is 820 KiB. Generation takes 73-81 s (about 40 s CPU)
on the shared 2-CPU box; validation takes about 60 s, or about 2 min with `--ocr 20`. The ledger has 42
suppliers (4 onboarded mid-corpus, empty history), 548 history rows and 9 users (3 clerks, 3 approvers, one
manager with both roles, one auditor, one admin). The DNS zone has 387 names; the registry has 89 domains.

## How to regenerate, validate and test

```bash
python -m tools.corpus.generate --seed 20261125 --out data   # byte-identical given data/fixtures/keys/
python -m tools.corpus.validate data [--ocr 20]              # 65,333 checks, exit 1 on any failure
python -m pytest tests/corpus                                # 45 tests, ~45 s (must be `python -m`)
cd data/corpus && sha256sum -c SHA256SUMS
```

Determinism is verified at full scale (regeneration from the committed keys reproduces identical
`SHA256SUMS`) and in the tests, including under a different `PYTHONHASHSEED`. `data/corpus/` is git-ignored
by team policy (`make corpus` regenerates it); the TEST-ONLY keys in `data/fixtures/keys/` are committed and
already allow-listed in `.gitleaks.toml`.

## Integration cross-checks (run against the other components as they stand today)

* **`paycheck.provenance.analyse_message` agrees on all 920 messages.** SPF result, the client IP taken from
  the boundary `Received`, every DKIM signature verdict (including Ed25519), DMARC and the count of ignored
  untrusted Authentication-Results all match `expectations.jsonl`, with 0 mismatches.
* **`paycheck.document.analyse_document`, stratified sample of 90 documents:**
  * Text-layer benign and F1/F2/F3/F5 PDFs: 100 % exact match on every `truth` field (invoice number, dates,
    total, sort code, account, IBAN, VAT, phone, company number, account name).
  * F4 overlays: 30/30 incremental updates detected, 30/30 correct IBAN-consistency flags, and 30/30 correct
    overlaid sort code and account number. **But** the overlaid IBAN (14/26) and account name (14/30) come
    out as interleaved old and new text (e.g. `LARKSPUR LARKSPUR LEGAL LEGAL LLP LLP`). The worker drops
    white, tiny or off-page text but not text occluded by a *later-drawn opaque rectangle*. See the parser
    notes below.
  * Scans (15): about 93 % per field. The misses are a 0/O confusion and a few missed due dates, company
    numbers and one account number.

## What downstream components must know

### Provenance (`paycheck.provenance`)

* **Trusted fields.** `Return-Path:` is the first field and holds the envelope sender. The topmost `Received:`
  is the only trusted trace field, in this exact Postfix shape (IPv6 literals carry the `IPv6:` prefix; `rdns`
  is `unknown` when there is no PTR):
  `from <HELO> (<rDNS|unknown> [<ip>|IPv6:<ip6>])` / `by mx.harbourside-accounts.example (Postfix) with ESMTP[S] id <qid>` /
  optional `(using TLSv1.3 ...)` comment lines / `for <accounts.payable@harbourside-accounts.example>; <RFC 5322 date> (BST|GMT)`.
* **No trusted Authentication-Results.** The boundary MTA adds none, so every `Authentication-Results` field
  is untrusted. That covers 40 benign forwarded messages (the forwarder's honest A-R) and 18 F2 messages
  (attacker-written `pass`; 12 use our own authserv-id `mx.harbourside-accounts.example`). All of them sit
  below the boundary `Received`.
* **Deliberately broken DKIM.**
  * `footer_added_after_signing`: body hash fails.
  * `subject_tagged_by_list`: header hash fails; Return-Path is `accounts-team-bounces@<supplier>`.
  * F2 `replayed`: a genuine earlier signature is copied in, so the body hash fails.
  * F2 `forged`: signed under the supplier's `d=`/`s=` with the attacker's key.
  * F2 `unaligned`: a valid signature for `notify-mailrelay.com`, so DMARC fails.

  `expectations.jsonl` gives the verdict per signature.
* **Ed25519.** S010 and S032 dual-sign (Ed25519 above RSA, RFC 8463 section 6).
  `paycheck.provenance.dkim` verifies Ed25519 natively and agrees with the corpus. Bare dkimpy needs PyNaCl
  (not installed); the corpus tools use `tools.corpus.dkim_support.install_ed25519_adapter()` instead, which
  is verified against the RFC 8463 test vector.
* **Other deliberate configurations.**
  * S018 publishes two SPF records (`permerror`; DMARC passes via DKIM); S034 publishes `?all`.
  * S017, S028, S033 and S035 publish no DMARC record (DMARC `none`).
  * S013 uses RSA-1024 (passes with dkimpy `minkey=1024`); S026 signs with `l=`.
  * Some DMARC records use `adkim=s`/`aspf=s` or `pct=50`. `profile.dmarc: null` means no DMARC record.
  * Benign office-suite/ESP mail has a Message-ID domain that differs from From.
* **Attacker artefacts.**
  * About 30 % of F2 `Date:` fields use non-UK offsets; HELO values include IP literals and `localhost`.
  * Reply-To webmail domains are real provider names (`outlook.com`, `gmail.com`, `hotmail.co.uk`,
    `yahoo.co.uk`, `aol.com`, `gmx.co.uk`, `proton.me`, `icloud.com`).
* **Domain registry.** Keyed by registrable domain (PSL eTLD+1, A-labels), so look up the org domain of From;
  subdomain-embedding lookalikes such as `hollinsrowe.co.uk.pay-remit.com` register `pay-remit.com`. Homoglyph
  From domains are A-labels (`xn--`): decode them before the UTS #39 skeleton check. `.example`
  infrastructure is not in the registry, and tldextract yields no registrable domain for it.

### Document parser (`paycheck.document`)

* **F4 overlays (open issue).** The original glyphs stay in the content stream under an opaque white rectangle.
  pdfplumber's default `extract_text()` interleaves the overlapping glyphs (`SSoorrtt CCooddee::`). Use
  `extract_text(use_text_flow=True)` or z-order-aware extraction and take the last-drawn value.
  Overlapping/hidden text is itself a tampering signal, and the overlay font often differs from the body font.
  `truth` holds the *visible* values. Measured today, sort code and account number come out right but IBAN and
  account name interleave. Suggested fix in `textlayer.py`: drop characters whose bounding box lies inside a
  filled rectangle painted *later* in the content stream (pdfplumber exposes `rects`; draw order is available
  from pdfminer's layout object sequence), and raise a hidden-text flag.
* **Incremental updates and producers.** Incremental updates occur only in F4 (30) and
  `acroform_filled_incremental` (2, producer unchanged). Producers are emulated in the Info dictionary only.
  Scanned PDFs name the scanner; PNG/JPEG have none.
* **Phone false positives (concerns `paycheck/phone.py`).** `find_phone_numbers` matches digit runs inside
  grouped IBANs (`GB04 PNCB 5688 0331 1238 25` gives `+44331123825`). It also matches a sort code followed by
  an account number on the next line (`18-52-07\n10992992` gives `+44710992992`). Mask IBAN, sort-code and
  8-digit account tokens before extracting phones (the validator does this).
* **Label hazards (realistic).** `Subtotal` contains "total", `Due Date` contains "Date", and the `minimal`
  template prints values on the line below the label. VAT numbers may be printed as `GB 123 4567 89`. Sole
  traders print `Name t/a Trading Name`.
* **OCR.** At 200 DPI tesseract 5.3.4 read 59/60 key fields from 20 scans. The miss was a 0/O confusion in an
  invoice number.

### Features, ledger and replay

* **Genuine bank changes.** `truth.bank_changed` assumes the replay activates each genuine change (25 rows,
  `callback_outcome: CONFIRMED`) one working day later. If it does not, later invoices from those suppliers
  will look like bank changes. Fraud proposals must be rejected (`DENIED`).
* **Mid-corpus suppliers** (S039-S042) are in the seed with a mandate activated on `onboarded_on`, which falls
  inside the window, and no invoices before that date.
* **Mule reuse.** One account is shared by two suppliers in each pair: F3 S022 and S006; F3 S020 and S015; F1
  S002 and F2 S035.
* **Behavioural hard negatives.**
  * S001 switches from Sage to Xero on 2025-10-20 and its numbering restarts at `INV-0001`.
  * S028 prints a new phone number from 2026-01-12; the ledger keeps the old callback number.
  * S004 and S034 bill fixed amounts (S004 weekly, so identical totals 7 days apart).
  * 12 benign invoices are at or above GBP 10,000.
  * There are natural off-hours habits (sole traders in the evening, S026 at 05:40).
* **Identical files (`stored_file.sha256` is UNIQUE).** Five `duplicate_same_bytes` documents are
  byte-identical to earlier ones. Ingestion must reuse or reference the existing stored file rather than fail
  on the constraint.

### ML and evaluation

* **Prevalence.** Fraud is 15 % by design. Re-weight precision, PR-AUC and alert volume to a realistic
  prevalence before reporting.
* **Leakage.** `scenario`, `notes` and `expectations.jsonl` are generator intent and must never be features.
* **Splits.** Use time-based splits, and keep dependent pairs in the same split: F4 replies and F3 "updated"
  invoices with their genuine originals, F5 duplicates with their originals, and mule groups.

## Requested contract changes

0. **Blocking for `make evaluate` / CI corpus-eval: `paycheck.ml.datasets.labels_from_manifest`.** It keys
   labels by `document_sha256` and raises "conflicting labels for one document". The five
   `duplicate_same_bytes` F5 rows are byte-identical to earlier BENIGN invoices *by specification* (F5 "same
   PDF bytes later"): INV-0204/0168, INV-0267/0200, INV-0298/0266, INV-0319/0294 and INV-0505/0496. One
   document legitimately carries two labels depending on its context. Please key labels by manifest `id`, or
   by `(document_sha256, submitted_at)`, with the replay recording the manifest id of each upload. The same
   rows need item 3.
1. **FIXTURES.md.** Document the additive keys: the `truth` extras (`due_date`, `account_name`, `phone`,
   `company_number`, `supplier_name`, `currency`), the `profile` extras, `dmarc: null`,
   `data/corpus/expectations.jsonl`, and that the registry is keyed by registrable domain.
2. **Document parser (`paycheck.document.textlayer`).** Drop text occluded by later-drawn opaque fills (F4
   overlays), as described above.
3. **Upload path.** Make it tolerate byte-identical documents (`stored_file.sha256` UNIQUE).
4. **CI.** Run tests with `python -m pytest`, because `tools/` is not installed. The keys are already
   allow-listed in `.gitleaks.toml`. `tests/corpus` takes about 45 s; its OCR test is marked `slow` and skips
   when tesseract is absent.
5. **`paycheck/phone.py` owner.** Consider masking bank identifiers or requiring phone-shaped grouping, given
   the false positives above.
6. **pypdf note.** In pypdf 6.17 incremental mode needs `PdfWriter(reader, incremental=True)`; `clone_from=`
   alone fails on the empty default file object.
