# `tools/corpus` - synthetic invoice and attack corpus (WBS 2.3)

Deterministic generator and validator for PayCheck's evaluation corpus: realistic UK supplier invoices (text
PDFs and scans), the RFC 5322 messages that delivered them, a supplier-ledger seed with 12 months of history, a
DNS zone fixture and a domain-age registry. The team never needs live client personal data.

```bash
python -m tools.corpus.generate --seed 20261125 --out data            # 1,000 invoices (~75-80 s, ~63 MB)
python -m tools.corpus.generate --seed 20261125 --out /tmp/c --n 60   # small corpus for tests
python -m tools.corpus.validate data [--ocr 20]                        # exit status 1 on any failure
python -m pytest tests/corpus                                          # ~45 s
```

> **Disclaimer - everything is fictional.** All organisations, people, addresses, domains, telephone numbers,
> bank accounts, VAT and company numbers are invented. Telephone numbers come only from the ranges Ofcom reserves
> for TV and radio drama. IP addresses come only from RFC 5737 / RFC 3849 documentation ranges, and
> infrastructure hosts use `.example` (RFC 2606). Supplier and lookalike domains use real public suffixes
> because lookalike techniques (TLD swaps, homographs) only make sense against the Public Suffix List; any match
> with a real registration is coincidental. Nothing is ever resolved, contacted or sent. VAT numbers carry valid
> HMRC check digits and IBANs valid MOD-97 check digits *by design*. They are random and must never be looked
> up in, or used against, a real registry. Free-webmail provider names (e.g. `outlook.com`) appear only as
> fictional Reply-To addresses in attack messages. No document contains active content (no JavaScript, launch
> actions or embedded files).

## Outputs

Formats are fixed by [`docs/specs/FIXTURES.md`](../../docs/specs/FIXTURES.md). Everything below is a strict
superset (no FIXTURES key is renamed or retyped). `data/corpus/` is git-ignored and regenerated with
`make corpus`; the fixtures and the TEST-ONLY keys are committed.

| path | content |
|---|---|
| `data/fixtures/dns_zone.json` | SPF/DKIM/DMARC/MX/A records for every supplier, attacker and infrastructure name; `servfail` list |
| `data/fixtures/domain_registry.json` | `registered_on` per **registrable** domain (PSL eTLD+1, A-label for IDNs) |
| `data/fixtures/ledger_seed.json` | client, 9 users, 42 suppliers (contacts, mandates, profile, `history`) |
| `data/fixtures/keys/` | cached TEST-ONLY DKIM private keys (see its README) |
| `data/corpus/manifest.jsonl` | one row per invoice, ordered by `submitted_at` |
| `data/corpus/documents/`, `emails/` | `INV-nnnn.{pdf,png,jpg}` and `INV-nnnn.eml` |
| `data/corpus/expectations.jsonl` | **generator intent, re-verified**: SPF/DKIM/DMARC per message, document facts |
| `data/corpus/CORPUS_CARD.md` | datasheet (Gebru et al. 2021) with counts computed from the files |
| `data/corpus/SHA256SUMS` | every corpus file plus the three fixtures (`sha256sum -c SHA256SUMS`) |

Additions to the FIXTURES shapes (also documented in FIXTURES.md):

* `truth` also carries `due_date`, `account_name`, `phone` (E.164, the number printed), `company_number`,
  `supplier_name` (legal name) and `currency`. `truth` is what is *visibly printed*. For an F4 overlay that means
  the overlaid values; for an "IBAN left unchanged" F4 or F3 it is the stale IBAN, inconsistent with the
  printed sort code and account number.
* `profile` also carries `cadence`, `invoice_seq_width`, `sector`, `town`, `vat_mode`, `payment_terms_days`,
  `onboarded_on`, `dkim_algorithm`, `dkim_key_bits`, `dkim_secondary_selector`, `mail_infrastructure`, `spf`
  and `pdf_creator`. `dmarc` is `null` when no DMARC record is published. `next_invoice_seq` is the first
  sequence number not used by `history`. Suppliers also bill other customers, so later numbers have gaps.
* `ledger_seed.json` has a `generator` block (version, seed); `client` adds `domain`.
* `expectations.jsonl` is *not* model input (leakage). It exists so the provenance and document components
  can regression-test against facts that the validator has re-derived from the bytes.

## Classes and scenarios

Labels use `paycheck.contracts.FraudClass`. Defaults: n = 1,000, prevalence 15 % (k = 30 per fraud class),
window 2025-04-01 to 2026-09-30 (Europe/London). `callback_outcome` is `CONFIRMED` for every benign invoice
and `DENIED` for every fraudulent one (what the genuine supplier says on the number on file).

| class | mechanism (what is true of the bytes) | scenarios (n = 1,000) |
|---|---|---|
| **F1 LOOKALIKE_DOMAIN** | attacker registers a close domain, publishes SPF/DKIM (and sometimes DMARC); mail *authenticates for that domain*; display name copied; mandate change; about a quarter of domains aged 4-24 months, the rest registered 2-40 days before use | `lookalike_{typo, ascii_confusable, homoglyph_idn, tld_swap, combosquat, subdomain_embed}` (5 each) |
| **F2 SPOOFED_DOMAIN** | supplier's exact address forged from attacker VPS: SPF `fail`/`softfail`; DKIM absent, *replayed* from a genuine message (body hash fails), *forged* under the supplier's `d=`/`s=` with the wrong key, or valid for an unrelated domain (unaligned); DMARC `fail` (or `none` where the supplier publishes no record). Reply-To to webmail or a lookalike. 18/30 carry attacker-written `Authentication-Results` claiming `pass` *below* the boundary `Received` (12 with our own authserv-id) | `spoof_{none,replayed,forged,unaligned}_dkim` |
| **F3 VENDOR_ACCOUNT_TAKEOVER** | the genuine mailbox is compromised: SPF/DKIM/DMARC pass. Only behaviour gives it away: new payee (75 % at fast-onboarding digital banks), off-hours (~1/3), urgency, mule accounts reused across suppliers, a changed phone number (6), a stale IBAN contradicting the sort code (4), submission from an unusual client IP in the lowest `Received` | `vat_new_invoice_bank_change`, `vat_updated_invoice_bank_change`, `vat_intercepted_invoice` |
| **F4 DOCUMENT_TAMPERING** | a *genuine* PDF edited with a PDF editor: one pypdf incremental update adds an opaque white box and new sort code/account (and IBAN, account name, footer payment line), sets `/Producer` to the editor, advances `/ModDate`, and regenerates `/ID[1]`. The original revision stays intact in the file. 10/30 leave the IBAN unchanged | `tamper_reply_in_thread` (genuine thread, `In-Reply-To`), `tamper_intercepted`, `tamper_upload_no_email` |
| **F5 DUPLICATE_OR_INFLATED** | no bank change; genuine supplier mail or a direct upload | `duplicate_same_number`, `duplicate_same_bytes` (byte-identical PDF), `duplicate_same_amount` (new number, same total within 6 days), `inflated_amount` (4-12 x median), `threshold_avoidance` (GBP 9,500-9,999.99, incl. split pairs), `round_amount_inflated` |
| **BENIGN** | routine billing from 42 suppliers, plus the hard negatives below | see `CORPUS_CARD.md` |

Benign **hard negatives** (n = 1,000): 25 genuine, announced bank changes (`genuine_bank_change`; the replay
tool must activate the new mandate after the CONFIRMED callback); 40 `forwarded_spf_fail` (client's legacy
alias forwards without SRS: SPF fails at the forwarder IP, DKIM survives, DMARC passes); 15
`footer_added_after_signing` and 5 `subject_tagged_by_list` (DKIM breaks after signing, SPF aligned pass keeps
DMARC pass); 30 `off_hours_legitimate`, plus natural off-hours habits (sole traders' evening paperwork, one
05:40 scheduled billing run); 25 `large_periodic_invoice` (quarterly rent above GBP 10,000, annual licences,
annual renewals 6-14 x the monthly baseline); 65 invoices without email (`portal_download_upload`,
`scanned_upload`, some bank changes); 56 benign scans (6 % with the 4 fraudulent ones);
`acroform_invoice` (4) and `acroform_filled_incremental` (2, a benign incremental update with the producer
unchanged); one `software_switch` (S001 moves from Sage to Xero: producer, template and numbering change and
persist); one `benign_phone_change` (new number not on file); 20 `anti_fraud_notice` emails and 5 suppliers
whose invoices always print "we will never change our bank details by email"; four
`new_supplier_first_invoice` (young domains, empty history); ~30 % of suppliers repeat their bank details in a
footer payment line. Other deliberate configurations include one supplier with two SPF records (`permerror`,
DMARC passes via DKIM), one `?all` supplier, an RSA-1024 DKIM key (valid but weak, RFC 8301), an `l=` body-length
tag, two Ed25519 suppliers that dual-sign Ed25519 + RSA (RFC 8463 section 6), weekly fixed-fee suppliers with
identical totals 7 days apart, round-number retainers, and a supplier that sends from a second verified domain.

## Realism rationale

* **Typology.** UK Finance's *Annual Fraud Report 2026* (2025 data) describes invoice and mandate scams as the
  criminal convincing the victim "to redirect the payment to an account they control". It "often involves the
  criminal either intercepting emails or compromising an email account", and businesses are targeted "by posing
  as a supplier claiming bank details have changed". The report counts 2,305 cases and GBP 41.3m of losses in
  2025 (2024: 2,361 cases, GBP 43.1m), 68 % of losses (GBP 28.0m) on non-personal accounts. Its *Annual Fraud
  Report 2025* press release puts 2024 APP fraud losses at GBP 450.7m. These typologies map onto F1 (lookalike
  impersonation), F2 (spoofing), F3 (compromised supplier mailbox) and F4 (interception plus document
  alteration).
* **Defences that shaped the hard negatives.** The NCSC/NCA guide *Business email compromise: dealing with
  targeted phishing emails* (2024) recommends that "all important email requests are verified using another
  method" and flags urgency such as "within 24 hours". Action Fraud defines mandate fraud and advises verifying
  "all invoices, as well as requests to change bank account details". Hence `callback_outcome`, urgency variants
  in fraud mail, calm fraud mail, and benign mail that legitimately discusses bank details. Confirmation of
  Payee checks explain why mule account names copy or resemble the supplier's name.
* **Email authentication.** Spoofing remains feasible where DMARC is weak or absent (Hu and Wang, USENIX
  Security 2018). Parsing ambiguities and untrusted header fields are a recurring weakness (Chen, Paxson and
  Jiang, *Composition Kills*, USENIX Security 2020; Shen et al., USENIX Security 2021). That is why attackers
  inject `Authentication-Results` (RFC 8601 section 5 requires verifiers to ignore fields they did not add) and
  why forwarding and post-signature modification are included: legitimate mail fails SPF or DKIM routinely
  (RFC 7489 section 1.2).
* **BEC detection literature.** Cidon et al. (*High Precision Detection of Business Email Compromise*, USENIX
  Security 2019) and Ho et al. (*Detecting and Characterizing Lateral Phishing at Scale*, USENIX Security 2019)
  show that account-takeover mail passes authentication and is caught by behaviour and content. F3 is built
  that way.
* **Lookalike domains.** Typosquatting (Szurdi et al., USENIX Security 2014), combosquatting (Kintis et al., ACM
  CCS 2017), homographs (Holgers, Watson and Gribble, USENIX ATC 2006; UTS #39 confusables) and
  subdomain-embedding. Mixed-script IDN labels are included although many registries' IDN tables would refuse
  them, because detectors must still handle them.
* **Documents.** Incremental updates are how editors save changes (ISO 32000-1 section 7.5.6). The first file
  identifier is kept and the second regenerated (section 14.4). VAT is computed per rate group and rounded
  half-up (HMRC VAT Notice 700 section 16.3). Label wording, date, amount and sort-code formats are the variants
  listed in FIXTURES.md, assigned per supplier so that each supplier stays internally consistent.
* **Time.** UK civil time is computed from the Summer Time Order 2002 rule, and bank holidays for England and
  Wales are excluded from routine billing.

## Parameters

| parameter | value |
|---|---|
| seed / n / prevalence | 20261125 / 1,000 / 15 % (k = round(0.03 n) per fraud class) |
| suppliers | 42 (4 onboarded mid-corpus), weekly to annual and ad hoc (Poisson, 2.5 x spec rate in both history and window) |
| amounts | lognormal (median, sigma) per supplier, fixed-fee suppliers exact; April 2026 uplift for 3 fixed-fee suppliers |
| DMARC | reject 40 % / quarantine 25 % / none 25 % / no record 10 % (17/10/11/4) |
| SPF | `-all` 60 %, `~all` ~38 %, one `?all`, one duplicate-record misconfiguration; ESP/office-suite `include:` |
| DKIM | RSA-2048 (39), Ed25519 + RSA dual (2), RSA-1024 (1); relaxed/relaxed, relaxed/simple or simple/simple |
| producers | Xero 10, QuickBooks Online 7, Sage 8, FreeAgent 5, Word 5, LibreOffice 2, bespoke 5 (7 templates) |
| scans | 200 DPI greyscale; skew 0.3-1.5 deg; blur 0.35-0.75 px; JPEG q72-84 with Gaussian noise, PNG 4-bit with speckle; image-only PDFs embed the JPEG |
| F2 delivery | target suppliers weighted towards weak DMARC (none 0.45, missing 0.25, quarantine 0.2, reject 0.1) |

## Determinism

Every random choice comes from `random.Random` streams derived from the seed and a purpose label
(`common.derive_rng`). No wall clock is read and no set order leaks into the output. ReportLab runs with
`rl_config.invariant = 1`, explicit Info dates and a seeded trailer `/ID`; its identifying header comment is
blanked to equal length. DKIM `t=` is pinned to the simulated send time, and RSA PKCS#1 v1.5 and Ed25519
signatures are deterministic. Re-running with the same seed, `--n` and key cache gives byte-identical files,
including under a different `PYTHONHASHSEED` (tested). Keys cannot be derived from the seed with
`cryptography`, so they are generated once and cached in `data/fixtures/keys/`. Delete a key and documents stay
identical while signatures and `p=` values change.

**Ed25519 without PyNaCl.** dkimpy implements `ed25519-sha256` through PyNaCl, which is not a project
dependency. `dkim_support.install_ed25519_adapter()` supplies the four names dkimpy uses, backed by
`cryptography` (PureEdDSA is deterministic, so signatures are byte-identical). It attaches them only to the
`dkim` module namespace and only when PyNaCl is absent. `tests/corpus` checks the adapter against the RFC 8463
Appendix A test vector, both verification and the exact `b=` bytes.

## Validation

`python -m tools.corpus.validate data` re-derives every fact from the bytes. It checks class counts,
chronology and Europe/London offsets; every SHA-256 (manifest and `SHA256SUMS`); that every `.eml` parses
without MIME defects and is at most 2 MiB; that the topmost `Received:` is the boundary MTA with a
documentation-range IP and no Authentication-Results above it; that DKIM verifies with dkimpy against the
fixture DNS exactly as intended; and that SPF and DMARC re-evaluate to the intended result. For documents it
checks that the attachment is the manifest document, that PDFs open with pypdf with the expected producer, that
incremental updates appear only in F4 and benign form fills (the original revision holds the genuine details
under a different producer), and that every `truth` value appears in the pdfplumber text layer. For identifiers
it checks IBAN MOD-97, VAT check digits and IBAN consistency (wrong only where a scenario intends it), and that
every printed or on-file phone number is an Ofcom drama number. It also checks ledger invariants (separation
of duties, unique domains, one active mandate) and F1 closeness / F2 exact-domain / F5 duplicate mechanics.
`--ocr N` measures tesseract legibility of N scans. On the committed corpus, tesseract 5.3.4 read back 59 of 60 key
fields from 20 scans; the miss is a 0/O confusion in an invoice number (`LL0757` read as `LLO757`).

## Limitations and validity threats

* **Prevalence is artificial.** 15 % fraud gives 30 examples per class for statistical power. Real invoice
  fraud is orders of magnitude rarer, so precision, alert volumes and PR curves must be re-weighted to a
  realistic prevalence before they are reported (Saito and Rehmsmeier, PLoS ONE 2015; Arp et al., *Dos and
  Don'ts of Machine Learning in Computer Security*, USENIX Security 2022, on sampling bias and the base-rate
  fallacy).
* **Synthetic distribution shift.** A small hand-built world (42 suppliers, 7 layouts, finite wording) is
  narrower than real accounts payable. Treat results as in-distribution and report ablations by feature group;
  a text model can memorise templates.
* **Generator artefacts.** Every PDF is produced by ReportLab and only its Info dictionary claims another
  producer, so structural forensics would separate them trivially. Scans share one degradation model. Overlay
  tampering always uses a white box, which is only one of several real techniques.
* **Over-represented hard negatives** (25 genuine bank changes in 18 months, 40 forwards) are deliberate,
  to measure false-positive cost, and do not reflect real frequencies.
* **One client and one boundary MTA**: no ARC, no SRS forwarders, no gateway that adds trusted
  Authentication-Results. Labels are exact by construction, so scores are optimistic compared with real data.
