# Handoff: quarantined, sandboxed PDF/OCR invoice parser (`paycheck.document`)

Owner: document-parser engineer (Team Sentinel, CITY2165). Status: complete; `ruff check paycheck/document tests/document`,
`bandit -q -r paycheck/document` and `mypy paycheck/document` are clean; `pytest tests/document` passes (267 tests, ~1.5-2 min on the shared host).

## 0. Round 2 (lead requests, 2026-11-25)

| # | Request | Resolution |
|---|---|---|
| 1 | Populate `ExtractedField.visual_check`; validate risk flags/warnings against the shared vocabularies | `Selection.visual` carries the outcome (`verified` / `override` / `hidden-candidate` / `unconfirmed` / `skipped` / `not-applicable`); legacy `validation_detail` tokens kept. The parent rejects any flag not in `contracts.DOCUMENT_RISK_FLAGS`, any warning not in `contracts.DOCUMENT_WARNINGS` (prefix entries must be followed by a real `FieldName`), and inconsistent `visual_check` (only on sort code/account/IBAN/total; `override` iff OCR source and the `text-layer-visual-mismatch` flag; `hidden-candidate` requires `hidden-text`). |
| 2 | Occlusion: text hidden under later opaque fills (incl. incremental updates) | `textlayer.py` now applies a **content-order visibility model** (s6.1): glyphs covered >= 60 % by an opaque rectangle painted later are dropped (the retyped text on top survives); glyphs under a later unmasked image send the page to OCR; contrast is judged against the background painted *before* the glyph (fixes a latent false positive: white-on-dark headers used to be treated as hidden). Corpus F4: **IBAN 26/26, account name 30/30** (was 12/26 and 16/30), every bank field 100 %, no regression on benign documents (s8). |
| 3 | Wire `parser_concurrency`, `parser_service_allowed_uids` | `sandbox.worker_slots(settings.parser_concurrency)` (one process-wide semaphore per value); `ParserService` takes concurrency/uids from settings; CLI `--concurrency`, `--allowed-uid UID` (repeatable). Empty uid list = the service's own uid only; unknown peers (no `SO_PEERCRED`) are refused. |
| 4 | DevSecOps test failures | Root causes and fixes in s9.1: (a) false `text-layer-visual-mismatch` from single OCR misreads -> crops normalised to text height + 2-of-3 read vote (reproduced on 3 corpus documents, now 0 false alarms on 970 benign docs); (b) bomb detection depended on pypdf parsing the bomb object -> raw stream scan + filter-chain decoding, deterministic `resource_limit`; (c) incidental `producer` assertion removed from the OCR test; timing-sensitive tests made load-tolerant. |
| 5 | Full-corpus per-field accuracy | s8.1 (1000 documents: text PDFs, scans, F4). |

Also in this round: supplier name now prefers the registered name stated beside the company number (UK trading
disclosures) or the person in "X t/a Y" (corpus text PDFs 16 % -> see s8.1); currency is inferred as GBP from UK
domestic bank details when no marker is printed (83 % -> see s8.1).

## 1. Public API

```python
from paycheck.document import analyse_document, sniff_media_type

analysis = analyse_document(data, settings=settings)   # implements paycheck.interfaces.AnalyseDocument
analysis.extraction    # paycheck.contracts.ExtractionResult (validated in the parent)
analysis.page_images   # tuple[bytes, ...]: one PNG preview per page, rendered in the sandbox
```

| Raises | When | API mapping |
|---|---|---|
| `PayloadTooLarge` | `len(data) > settings.max_upload_bytes` (checked first) | 413 |
| `UnsupportedMediaType` | no PDF/PNG/JPEG signature **at offset 0** (no worker is spawned) | 415 |
| `DocumentSandboxFailure` (subclass of `SandboxFailure`) | worker crashed / timed out / refused the document / output failed validation | 422 `DOCUMENT_ANALYSIS_FAILED` |

`DocumentSandboxFailure.reason` is a `FailureReason` (`timeout`, `too_many_pages`, `encrypted`, `resource_limit`,
`image_rejected`, `malformed`, `hash_mismatch`, `schema_violation`, `bad_preview`, `crashed`, `busy`, ...) for the
`invoice.analysis_failed` audit record. `public_message` is chosen by the parent from a fixed table (e.g. "Password-protected
documents cannot be analysed."); `detail` contains only reason, exit status, stderr byte count and a stderr SHA-256 prefix -
**never worker output** (stderr may quote document content).

`ExtractionResult.duration_ms` is the parent-measured wall time including process start.

## 2. Modules

| Module | Runs in | Purpose |
|---|---|---|
| `sniff.py` | parent | strict offset-0 magic bytes (PDF `%PDF-1.d`/`%PDF-2.d`, PNG sig + IHDR, JPEG SOI + legal marker + length) |
| `sandbox.py` | parent | `analyse_document`, `run_worker` (spawn + bounded pipes + timeout), `preexec_fn`, env scrubbing |
| `validate.py` | parent | `validate_worker_output`: treats worker JSON as hostile (see s4) |
| `protocol.py` | both | framing, `WorkerRequest`, `WorkerExit`, `FailureReason`, `DocumentSandboxFailure`, `PARSER_VERSION` |
| `service.py` | parser service | `python -I -m paycheck.document.service --socket PATH` + client side used by `sandbox.py` |
| `limits.py` | both | every hard bound in one place |
| `worker.py` | **sandbox** | entry point; self-attestation; orchestrates triage -> text/OCR -> extraction -> visual check -> previews |
| `triage.py` | sandbox | pdfid-style keyword scan (with `#xx` normalisation), revisions, bounded pypdf object walk, Info/XMP, PDF dates |
| `textlayer.py` | sandbox | pdfplumber words of *visible* glyphs: content-order visibility model (occlusion, contrast, tiny, off-page) |
| `ocr.py` | sandbox | tesseract via `pytesseract.image_to_data`; deskew; noise-gated Gaussian denoise; strip OCR for crops |
| `render.py` | sandbox | PDFium page bitmaps (pixel-budgeted) and bounded PNG previews |
| `layout.py` | sandbox | positioned words, Unicode normalisation (NFKC, dashes, Cf/Cc removal, mixed-script detection), line building |
| `values.py` | sandbox | total, pure value parsers (amount -> integer pence via `Decimal`, UK dates, sort code, account, IBAN, VAT, ...) |
| `extract.py` | sandbox | label vocabulary, candidates, scoring/confidence, corroboration, document-level fields |
| `visual.py` | sandbox | visual cross-check of text-layer money fields against the rendering; populates `visual_check` (s6) |

## 3. Data flow

```
API process (trusted)                          worker process (untrusted input; resource-limited)
-------------------------------------------    -------------------------------------------------------------
size check -> sniff (offset 0) -> SHA-256
spawn: python -I [-m paycheck.document.worker]  self-check (uid, no_new_privs, RLIMIT_AS, RLIMIT_CORE) else exit 9
  preexec: rlimits, unshare(NEWNET),            sniff again; PDF: triage (bomb -> exit 8) -> PDFium open
  no_new_privs, setres[ug]id(nobody),           (password -> exit 5) -> page count (> max_pages -> exit 4)
  PDEATHSIG, RLIMIT_AS last                     -> visible glyphs per page (content-order visibility model, s6.1);
stdin: PCW1|hdr|len|document  ───────────────►    OCR pages with < 25 visible chars, hidden text, image occlusion or
                                                  /Rotate -> label extraction -> visual cross-check (visual_check)
stdout (<= 40 MiB) / stderr (counted)  ◄───────  -> PNG previews -> ExtractionResult JSON (ASCII) on a private fd
wall-clock timeout -> killpg(SIGKILL)           PNG/JPEG: Pillow (MAX_IMAGE_PIXELS 40 MP, verify, reopen, 1 frame,
validate JSON as hostile (s5) -> DocumentAnalysis   EXIF transpose, flatten) -> OCR -> extraction -> preview
```

## 4. Isolation layers - what each defends against, and what it does not

Verified from inside a worker by `test_worker_runs_inside_every_isolation_layer` (uid/gid 65534, groups `[]`, `no_new_privs=1`,
all rlimits, fresh netns with `ENETUNREACH`, scrubbed env, only fds 0-2 inherited, new session).

| Layer | Defends against | Does **not** defend against |
|---|---|---|
| Separate process, `python -I` (`-m` when the package is installed; otherwise a fixed bootstrap that puts only the package root on `sys.path`) | memory-corruption/RCE in pdfminer/PDFium/Pillow/tesseract reaching API memory, keys, DB sessions; `PYTHON*` env, user site, cwd module planting | kernel exploits |
| Scrubbed env; private 0700 temp dir as cwd/HOME/TMPDIR (chowned to `nobody`), removed with fd-based `rmtree` | secret leakage via `environ` (DSN, keys); temp-file races (CWE-377/379); symlink tricks on cleanup (CWE-59) | files readable by the worker uid elsewhere on disk |
| `close_fds=True` | inherited DB sockets/key files | - |
| `RLIMIT_AS` (`parser_memory_mb`), `RLIMIT_CPU` (`parser_cpu_s`, hard = soft + 1) | memory/CPU exhaustion (bombs, pathological layouts) | page-cache / kernel memory; cgroup accounting |
| `RLIMIT_NOFILE` 64, `RLIMIT_FSIZE` 128 MiB, `RLIMIT_CORE` 0 | fd exhaustion; disk filling via temp files; document data in core dumps | inode exhaustion |
| `prctl(PR_SET_NO_NEW_PRIVS)` (ctypes, resolved before fork) | privilege gain via setuid/setcap binaries after compromise | - |
| `unshare(CLONE_NEWNET)` (best effort; needs `CAP_SYS_ADMIN`) | exfiltration, SSRF, callbacks from a compromised parser | when unavailable: reported as warning `network-isolation-unavailable` (the worker compares its netns inode with the parent's) |
| Drop to `nobody` when the parent is root (`setgroups([])`, `setresgid`, `setresuid`, verified) | reading/modifying app code, keys, `/etc/shadow` | non-root deployments: worker shares the API uid (see s11) |
| `start_new_session` + `killpg(SIGKILL)`; `PR_SET_PDEATHSIG` | runaway workers and their children (tesseract) on timeout; orphans if the API dies | a grandchild that calls `setsid()` itself (use cgroup `pids`/systemd scope) |
| Wall-clock timeout (`parser_timeout_s`), bounded non-blocking pipe pump | hangs; floods (stdout capped at 40 MiB and aborted, stderr counted, 64 KiB kept only for a hash) | - |
| Results only via pipe; parent never reads worker-written files | symlink/hard-link attacks on the parent | - |
| Worker self-attestation (exit 9) | a regression in `preexec_fn` silently parsing unconfined | - |
| Bounded concurrency (`Settings.parser_concurrency` workers per process; parser service: fixed acceptor pool of the same size) | fork storms / memory pile-up under upload bursts (CWE-770) | distributed DoS (rate limiting is the API's job) |
| Parser service peer authentication (`SO_PEERCRED` against `parser_service_allowed_uids`, default own uid) on top of the 0660 socket | other local users/containers sharing the socket directory submitting documents | a compromised allowed peer |

**Not provided in-process (container profile must supply):** seccomp syscall filter, Landlock/AppArmor/SELinux file
confinement, cgroup `pids.max`/memory limits, read-only root filesystem. Recommended worker/service container: Docker default
seccomp profile (or stricter), `--read-only` + tmpfs `/tmp`, `--network none` for the parser service, `--pids-limit 64`,
`--memory 1.5g`, non-root user distinct from the API user, `cap_drop: ALL` (then netns unsharing is unavailable - the network
is already `none`).

`preexec_fn` caveat: CPython warns it is not thread-safe. The hook only calls `setrlimit`/`unshare`/`prctl`/`set*id` on values
computed before `fork`, imports nothing, and applies `RLIMIT_AS` last (the forked child still has the parent's address space).
For a heavily threaded API server prefer `sandbox_mode="unix-socket"`: spawning then happens in the single-purpose service.

## 5. Parent-side validation (`validate.py`) - every check fails closed

1. Size (<= 40 MiB) and **pure ASCII** (the worker emits `ensure_ascii` JSON; rules out BOM/UTF-16 tricks).
2. `json.loads` with **duplicate keys rejected** (CWE-436 interpretation conflict) and `NaN`/`Infinity` rejected; recursion
   bombs caught.
3. Pydantic **strict** JSON validation of `WorkerOutput{protocol, extraction: ExtractionResult, page_images}`; all models
   `extra="forbid"`, no lax coercion (`"123"` is not an int).
4. Identity: `file_sha256` == parent's own hash (`hmac.compare_digest`), media type, size, `parser_version`, page count
   `1..settings.max_pages`, triage present iff PDF.
5. Semantics: field key == `field.name`; values canonical per field (`\d{6}` sort code, `\d{8}` account, compact IBAN, `GB\d{9}`,
   ISO dates, integer pence, E.164...); fields marked `valid` must **re-validate** with `paycheck.banking`/`paycheck.phone`
   (a lying worker cannot mark a bad IBAN valid); no control/bidi characters in raw text; bbox inside the unit square and
   ordered; `page < page_count`; keyword counts bounded and pattern-checked; **risk flags must be in
   `contracts.DOCUMENT_RISK_FLAGS` and warnings in `contracts.DOCUMENT_WARNINGS`** (prefix entries followed by a
   real field name); `visual_check` consistent with field, source and flags.
6. Previews: canonical base64; PNG chunk walk without inflating (signature, lengths, **CRC-32 of every chunk**, IHDR first with
   1..1400 px sides and a legal depth/colour type, chunk allow-list - no `tEXt`/`iTXt`/`zTXt`, IDAT present, **nothing after
   IEND**); one preview per page; <= 1.5 MiB each, <= 24 MiB total.

## 6. Extraction, confidence model and the visual cross-check

### 6.1 Visibility model (which text-layer glyphs count)

pdfminer's layout objects are taken **in content order** (`page.iter_layout_objects`: Form XObjects inlined, streams
appended by incremental updates last - ISO 32000-1 s8.2: later paint covers earlier paint). A glyph is dropped when:

| Rule | Test | Page consequence |
|---|---|---|
| occluded by a later opaque **rectangle** | >= 60 % of the glyph box covered by a filled rect painted after it | glyph removed, page keeps its text layer (retyped text on top survives); `hidden-text` flag, `hidden-text-layer-ignored` |
| occluded by a later unmasked **image** | same, image without `/SMask`/`/Mask`/stencil | page OCR'd from the rendering (what is visible is pixels) |
| low contrast | glyph colour within 0.12 relative luminance of the background painted *before* it (last fill covering >= 50 % of the glyph, else white paper; text on an image is not judged) | page OCR'd |
| tiny / off-page | < 2 pt, or outside the page box | page OCR'd |

White-on-dark header bands (corpus "modern" template) are correctly visible. Not modelled (pdfminer does not expose
them): clipping paths, transparency/blend modes (a later fill is assumed opaque), render mode 3 - the visual
cross-check covers these. Bounds: > 5000 opaque paints on one page -> the page is OCR'd; paints are indexed in a
32 pt grid so the check is linear in glyphs.

### 6.2 Labels, parsers, confidence

**Labels**: FIXTURES.md table plus synonyms (e.g. `Invoice Ref`, `Issue Date`, `Grand Total`, `Total inc VAT`, `Account Holder`,
`Company Registration No`, OCR-tolerant `A/C`->`AIC`, truncated `Reg...`). Overlaps resolve longest-first ("Due Date" beats "Date").
**Blockers** ("Sub Total", "VAT @ 20%", "Total VAT", "Customer Ref", "Fax", "BIC", "Payment terms", "Bank Name", ...) are labels
that yield nothing, so their values are never mistaken for a field and they terminate a preceding value. Values are read to the
right (skipping the first column gap; up to three column runs) or directly below (first line overlapping the label).
Fallback: unanchored IBAN scan (strength 0.5) and `nn-nn-nn` sort-code scan that skips plausible `dd-mm-yy` dates (0.4).

**Parsers** (`values.py`) are total and anchored. Amounts: `Decimal` with the `Inexact` trap -> integer pence; negatives, zero
(invalid), Indian grouping, 3 decimals and conflicting currency markers rejected. Dates: UK **day-first**, 2000-01-01..2099-12-31.
OCR repairs are positional (`O->0`, `S/$->5`, `B->8`...) inside mostly-digit tokens; IBAN repairs are accepted only if MOD 97-10
passes. Every repair is flagged `ocr-repaired`.

**Confidence** = `label_strength x position x validation x word_confidence x ambiguity` (rationale in `extract.py` docstring):

| factor | values |
|---|---|
| label strength | 1.0 specific ("Sort Code"); 0.8-0.95 abbreviations ("A/C No", "Tel"); 0.6 generic ("Date", "TOTAL"); 0.5 IBAN scan; 0.4 sort-code scan; 0.35 supplier-name heuristic |
| position | 1.0 right of label; 0.9 below |
| validation | 1.0 check passed; 0.9 no check exists; failed check: 0.85 on a text layer (the printed value *is* invalid - a fraud signal), 0.45 after OCR (likely misread); x0.9 if OCR-repaired |
| word confidence | geometric mean of tesseract word confidences (1.0 for a text layer) - length-normalised joint probability |
| ambiguity | `1 - 0.5 x s2/s1` (s2 = best score of a *different* value) |

Post-selection: sort code/account/IBAN that agree with a checksum-valid GB IBAN halve their residual uncertainty
(`iban-corroborated`); visually verified money fields halve it again (`visual-verified`); due date before invoice date x0.7.
The product is a ranking/triage signal, not a calibrated probability (empirical accuracy per band below).

### 6.3 Visual cross-check (`visual.py`, text-layer PDFs only) -> `ExtractedField.visual_check`

Sort code, account number, IBAN and total are cropped from the PDFium rendering (+3 characters to the right, so a wider
forged value is not clipped), each rendered so its text is **~34 px tall** (tesseract's LSTM sweet spot; fixed
300-400 DPI made 11 pt bold totals ~55 px and produced misreads such as "2,519.82" -> "2,919.82" on the corpus), and
OCR'd in one tesseract run. If that strip read disagrees with the text layer, two confirmation reads of the crop alone
follow (single-line segmentation, ~30 px and ~44 px). Outcomes:

| `visual_check` | Rule | Effect |
|---|---|---|
| `verified` | any read equals the text-layer value | residual uncertainty halved |
| `hidden-candidate` | the chosen value is not visible but a competing text-layer value is | visible one wins; `text-layer-hidden-candidate:<f>`, flag `hidden-text` |
| `override` | >= 2 of the 3 reads agree on the same *different* valid value | visible value replaces it (`source="ocr"`); `text-layer-visual-mismatch:<f>`, flag `text-layer-visual-mismatch` |
| `unconfirmed` | anything else (reads disagree / nothing parseable visible) | confidence capped at 0.3, `text-layer-not-visible:<f>` -> `OCR_LOW_CONFIDENCE` |
| `skipped` | tesseract unavailable, or text-layer and render geometry differ | confidence x0.9 / x0.8 |
| `not-applicable` | not a money field, or the value came from page OCR | - |

The vote exists because sort codes, account numbers and amounts have no check digits: one OCR misread of a genuine
invoice (Times "77" read as "71" at some scales) must not raise a tampering alarm. Words overprinting a value
(>= 50 % overlap, different text, no occluder between them) still become competing candidates (`overprinted-text`).
Pages with hidden text or `/Rotate` are OCR'd from the rendering. Tests: white-out + retype (drawn in the page, or
appended as an incremental update - the corpus F4 mechanism), render-mode-3 text over an image (override) and text
under a later image (page OCR) all resolve to the *visible* forged values, with `iban_consistent=False` where the
IBAN was left untouched.

**Vocabularies** - now published by the lead as `contracts.DOCUMENT_RISK_FLAGS` / `DOCUMENT_WARNINGS` /
`VISUAL_MISMATCH_FLAGS` and enforced by the parent validator:
* `PdfTriage.risk_flags`: `javascript open-action additional-actions launch-action embedded-file xfa-form acroform rich-media
  submit-form remote-goto import-data jbig2 uri-actions incremental-update encrypted name-obfuscation trailing-data-after-eof
  zip-signature html-markup markup-annotations object-walk-incomplete deep-nesting object-limit-reached unparseable-date
  moddate-before-creationdate xmp-producer-mismatch page-count-differential hidden-text overprinted-text text-layer-visual-mismatch`
* `ExtractionResult.warnings`: `network-isolation-unavailable text-layer-unreadable hidden-text-layer-ignored
  format-characters-removed mixed-script-text page-text-truncated rotated-pages-ocr deskewed overprinted-text
  text-layer-hidden-candidate:<f> text-layer-visual-mismatch:<f> text-layer-not-visible:<f> visual-check-skipped:<f>
  visual-check-unavailable due-date-before-invoice-date multiple-values:<f> no-bank-details-found`
* `ExtractedField.validation_detail` tokens (`; `-joined): `format mod97 checksum e164 iso4217 ocr-repaired out-of-range
  iban-corroborated visual-verified visual-override visual-unconfirmed visual-skipped visual-unavailable hidden-candidate-rejected
  inferred-from-uk-bank-details` (kept for compatibility; `visual_check` is the structured form)
* `keyword_counts`: pdfid keywords (`/JS`, `/OpenAction`, `/ObjStm`, ...), structure counts (`obj`, `xref`, `startxref`, `%%EOF`...)
  and `<keyword>#obfuscated`.
* `bbox`: normalised 0..1, **top-left origin** (the frame of the PNG previews).

## 7. Static triage

pdfid-style counts after `#xx` name normalisation (`/J#61vaScript` counts as `/JavaScript` and sets `name-obfuscation`);
`incremental_updates` = (`startxref <n> %%EOF` revisions) - 1, minus one more for a linearized file (Annex F); bounded pypdf walk
(<= 10 000 objects incl. object streams, iterative, depth 64, 400 000 nodes) finds keys hidden in compressed object streams.
Decompression bombs are measured **twice, independently**: a raw-bytes pass inflates every `stream` whose dictionary names
FlateDecode as its only filter (so a bomb in an object pypdf cannot parse, or that no xref references, is still found), and
the walk inflates Flate streams and decodes non-image filter *chains* (ASCII85/Hex/LZW/RunLength/Flate) through pypdf with
lowered limits; any stream > 128 MiB (or > 256 MiB in total) -> `resource_limit` before pdfminer/PDFium (which inflate
fully) touch it; pypdf's own limits lowered and its external `jbig2dec` disabled; Info
`Producer/Creator/CreationDate/ModDate` with ISO 32000-1 s7.9.4 date parsing (offset `Z`/`+HH'mm'`, optional apostrophes;
no offset -> UTC); XMP producer compared by regex (no XML parser).

## 8. Measured accuracy and timings

### 8.1 Full corpus (`data/corpus`, 1000 documents, per-field exact match against `manifest.jsonl` `truth`)

Run in-process with the worker's analysis code (`worker.analyse_bytes`; identical to the sandboxed path minus
isolation) with the round-2 code. Groups: **text** = text-layer PDFs (910, all classes except F4), **scan** =
scanned PDFs + PNG/JPEG uploads (60), **F4** = `DOCUMENT_TAMPERING` (30, white-out + retype appended as an
incremental update; truth = the *visible* forged values). `total_pence` is compared with `total_amount`; fields whose
truth is `null` (e.g. no IBAN printed) are not scored, and no value was ever invented for them (0 spurious).

| Field | Text PDFs (910) | Scans (60) | F4 tampered (30) |
|---|---|---|---|
| sort_code | **910/910 = 100 %** | 60/60 = 100 % | **30/30** |
| account_number | **910/910 = 100 %** | 57/60 = 95.0 % | **30/30** |
| iban | **630/630 = 100 %** | 44/47 = 93.6 % | **26/26** (was 12/26) |
| account_name | **910/910 = 100 %** | 60/60 = 100 % | **30/30** (was 16/30) |
| total_amount | 910/910 = 100 % | 60/60 = 100 % | 30/30 |
| invoice_number | 910/910 = 100 % | 54/60 = 90.0 % | 30/30 |
| invoice_date | 910/910 = 100 % | 54/60 = 90.0 % | 30/30 |
| due_date | 910/910 = 100 % | 55/60 = 91.7 % | 30/30 |
| vat_number | 846/846 = 100 % | 56/56 = 100 % | 29/29 |
| company_number | 829/829 = 100 % | 46/53 = 86.8 % | 28/28 |
| phone | 910/910 = 100 % | 60/60 = 100 % | 30/30 |
| currency | 910/910 = 100 % (was 83 %) | 60/60 = 100 % | 30/30 |
| supplier_name (heuristic) | 910/910 = 100 % (was 16 %) | 46/60 = 76.7 % | 30/30 |

* Bank fields together: text 3,360/3,360; scans 221/227 = **97.4 %**; F4 116/116.
* Scan errors are OCR omissions or low-confidence misreads (wrong values had confidence 0.20-0.52, one alphanumeric
  invoice number "LLO780" at 0.77); `I`/`O`-vs-`0/1` in alphanumeric invoice numbers is not repaired (no check digits).
* **Tampering signal, all 964 PDFs:** `hidden-text` on **30/30 F4 and 0/934 others**; benign documents raise only
  `acroform` (6) and `incremental-update` (2) - both on the corpus's deliberate benign form-fill hard negatives.
* **Visual cross-check, all text-layer PDFs:** 3,476 money fields checked on 940 documents - every outcome `verified`
  (0 `override`, 0 `unconfirmed`; before the read vote 3 benign documents raised false visual mismatches). On F4 the
  visible forged values are what was verified.
* Median in-process time: text PDF 0.19-0.23 s, F4 0.20-0.23 s, scan 1.3-1.4 s.

### 8.2 Synthetic suites (generated in the tests; every FIXTURES.md label variant and value format)

| Suite | Result | Target |
|---|---|---|
| Text layer, test-suite corpus (64 docs) | 661/661 = 100 % (bank 236/236) | >= 98 % |
| Text layer, 200 fresh docs (round-1 bench) | 2083/2083 = 100 % (bank 754/754) | >= 98 % |
| OCR @ 200 DPI, 10 noisy rotated scans (`test_ocr_accuracy_on_noisy_rotated_scans`) | bank 35/36 = 97.2 %, all 101/103 = 98.1 % | >= 90 % bank |
| OCR @ 200 DPI, 20 fresh noisy rotated scans (round-1 bench) | bank 74/75 = 98.7 %, all 207/210 = 98.6 % | >= 90 % bank |

Calibration (round-1 bench): every text-layer band 0.3-1.0 was 100 % correct; OCR 100 % correct in every band >= 0.3
(OCR errors were omissions). Corpus: no wrong value had confidence above 0.77 (8.1).

### 8.3 Timings

The 2 vCPUs are shared with other agents' suites, so **worker CPU time** (load-independent; ~= wall time on an idle core
for this single-threaded pipeline) is the reliable figure. Final code:

| Path (end to end through the sandbox) | Worker CPU (median) | Wall (median, shared host) |
|---|---|---|
| Text-layer PDF (spawn, triage, visibility model, pdfplumber, visual check, preview, validation) | **0.55-0.65 s** | 0.57-1.1 s |
| F4 tampered PDF (incremental update, occlusion) | **0.61-0.72 s** | 0.73-0.85 s |
| Scanned 1-page PDF (render, deskew, denoise, OCR) | **1.62 s** | 1.69 s |
| PNG scan, 1 page | **1.37 s** | 1.42 s |
| Hostile: Flate bomb refused / pixel bomb refused | 0.4 s / 0.3 s | parent RSS growth < 64 MiB |

Target < 3 s per invoice: met for every single-page path; multi-page scans cost ~1.4 s CPU per extra page. Round-2
performance work: tesseract is fed uncompressed netpbm instead of PNG (-0.25 s per OCR call), and ASCII85 image
chains are not re-decoded in triage (they cost ~2 s per scanned page in pure-Python ASCII85).

## 9. Tests (`tests/document`, 267 tests; ~1.5-2 min on the shared host)

`test_document_sniff` (polyglots, signatures, size-first) - `test_document_values` (Hypothesis round-trips for amounts, dates,
sort codes, IBANs; totality on arbitrary text) - `test_document_triage` (JS/OpenAction, Launch, EmbeddedFile, AA/URI/SubmitForm/XFA,
`#xx` obfuscation, JS hidden in an object stream, pypdf incremental update, linearized files, encryption with/without user password,
Flate bomb, deep nesting, 12 000 objects, polyglot markers, metadata anomaly, PDF dates) - `test_document_extract` (accuracy suite,
label resolution, total-column distractor, confidence model, IBAN inconsistency, invalid VAT, hidden text, overprint, Unicode tricks) -
`test_document_validation` (schema, extra keys at every level, strict types, wrong SHA-256, oversize, duplicate keys, NaN, non-ASCII,
recursion bomb, lying `valid` flags, bidi in raw text, vocabulary abuse, bad PNGs: CRC, text chunk, trailing data, huge IHDR, truncation) -
`test_document_sandbox` (isolation probe, self-attestation, timeout incl. grandchild kill, output flood, stderr never surfaced, SIGSEGV,
RLIMIT_CPU, RLIMIT_AS, every hostile document through the real worker, overlay and invisible-text tampering, PNG/JPEG uploads) -
`test_document_service` (socket 0660, concurrency, protocol abuse, slow client, peer-uid allow-list, socket placement, unavailable
service, client re-validates a lying service) - `test_document_ocr` (accuracy, calibration sanity, deskew, denoise gate, flattening,
scanned PDF, rotated page) - `test_document_performance`. OCR-heavy tests are marked `slow`; abuse cases `security`.
No environment-variable hooks: tests drive `run_worker(command=...)` and module constants via `monkeypatch`.
Round 2 added: visibility-model unit tests (occlusion vs retyped text, contrast against the earlier background,
white-on-dark header, image occlusion), incremental white-out tampering in-process and end to end, `visual_check` on
every path, vocabulary and `visual_check` validation, bombs in unindexed objects and behind filter chains, service
uid policy/CLI `--allowed-uid`/settings-driven concurrency.

### 9.1 DevSecOps failures (docs/handoff/devsecops.md item 8): root causes and fixes

| Failure | Root cause | Fix |
|---|---|---|
| `test_text_layer_invoice_end_to_end`: triage `risk_flags` not empty | most likely a false `text-layer-visual-mismatch`: the visual check overrode on a **single** tesseract read at a fixed 300 DPI. Reproduced on this host on 3 corpus documents (INV-0196/0307/0344: genuine "77-07-15", "771.91", "2,519.82" misread). A different tesseract build (CI apt package) shifts which glyphs misread | crops rendered to a normalised text height; override needs 2 of 3 reads at different scales to agree; any read matching the text layer verifies. Corpus: 0 visual-mismatch flags on benign documents (s8.1). The test now prints flags and warnings if it fails |
| `test_flate_bomb_never_reaches_the_parent`: `TIMEOUT` instead of `RESOURCE_LIMIT` | bomb detection relied on pypdf parsing and indexing the bomb object; a pypdf that fails on it (other version in the dev lock) skips the measurement, the bomb reaches pdfminer, which inflates 300 MiB and lexes it until the wall clock expires (fails closed, but slowly and with the wrong reason) | raw-bytes stream scan independent of pypdf + filter-chain decoding under lowered limits (s7); test gets a 120 s wall clock so the deterministic outcome is `resource_limit` even on a loaded runner |
| `test_scanned_pdf_end_to_end`: `producer` assertion | incidental to an OCR test and dependent on the PDF library producing the fixture | assertion removed there; producer extraction stays covered by deterministic triage tests on hand-built PDFs |
| (hardening) timing/uid sensitivity | absolute wall-clock bounds and exact rlimit equality fail on shared, non-root CI runners | CPU-limit test asserts the signal only; process-group test 6 s; performance tests fail only beyond 3-4x the target; isolation probe accepts lower inherited hard limits and checks fds structurally |

## 10. Integration notes for the lead

* Install the package in the image (`pip install .`): the worker is then started as `python -I -m paycheck.document.worker`.
  Without an installed package `sandbox.worker_command()` falls back to `python -I -c <fixed bootstrap> <package root>`; the
  source tree must then be readable by `nobody` when the API runs as root.
* System packages: `tesseract-ocr` 5.x + `tesseract-ocr-eng` on `/usr/local/bin:/usr/bin:/bin`; `TESSDATA_PREFIX` is passed through
  only if set to an existing absolute directory.
* Store `page_images` under `settings.pages_dir`; serve only those PNGs (never the raw PDF), with `Content-Type: image/png`,
  `X-Content-Type-Options: nosniff`.
* Parser service: run as its own user/container with no DB credentials/keys; socket directory must not be world-writable
  (enforced); the API user needs group access to the 0660 socket and must be allowed by uid:
  `python -I -m paycheck.document.service --socket /run/paycheck/parser.sock --allowed-uid 10001` (or
  `PAYCHECK_PARSER_SERVICE_ALLOWED_UIDS=10001`); concurrency from `--concurrency` / `PAYCHECK_PARSER_CONCURRENCY`.
* Fields that move money (`sort_code`, `account_number`, `iban`, `total_amount`) carry their visual-check outcome in
  `visual_check`; `iban_consistent=False` and `contracts.VISUAL_MISMATCH_FLAGS` are strong tampering signals (feature
  `pdf_visual_mismatch`, rule R13).

## 11. Limitations and residual risks

* No in-process seccomp/Landlock; when the API is **not** root the worker keeps the API uid and can read whatever that uid can
  (mitigate with the parser-service container or a read-only, secret-free filesystem view).
* Network isolation needs `CAP_SYS_ADMIN`; without it a warning is emitted and the container must provide `--network none`.
* OCR: English only; no orientation detection (pages displayed sideways are not auto-rotated); handwriting unsupported;
  multi-column tables with values far from labels on noisy scans can be missed; low-quality scans fail **closed** only as low
  confidence/omissions, not as errors. Numeric dates are always day-first (US invoices would be misread).
* Visual cross-check needs matching text-layer and PDFium geometry (CropBox == MediaBox); otherwise the field is
  `visual_check="skipped"` (confidence x0.8). Render-mode-3 detection is indirect (via OCR), not from the content stream.
* Visibility model: clipping paths and transparency/blend modes are not modelled (a later fill is assumed opaque), so a
  semi-transparent highlight painted *over* text would drop that text (failing towards OCR/low confidence, never towards
  hiding a change). Occlusion only considers rectangles and images, not arbitrary filled curves.
* Sort code/account validation is structural only (Vocalink modulus tables are licensed data). Invoice numbers must be single tokens.
* Supplier name is a heuristic (registered name beside the company number 0.5; "X t/a Y" 0.45; largest header type 0.35)
  and must not be used for matching on its own. Exact-match scoring is case-sensitive; uppercase legal names count as misses.
* A worker grandchild that calls `setsid()` escapes `killpg`; rely on the container's `pids` cgroup. `RLIMIT_NPROC` is not used
  because it counts per uid across all workers.
* Synthetic corpus only: real-world label/layout variety will be wider; re-measure on the team corpus (`tools/corpus`).

## 12. Requested contract changes

Round 1 requests 1-6 below were **applied by the lead** (`visual_check`, top-left `bbox` comment, `PDF_VISUAL_MISMATCH` via
`VISUAL_MISMATCH_FLAGS` + feature `pdf_visual_mismatch` + rule R13, simplified `active_content` incl. submit-form, shared
vocabularies, `parser_concurrency`/`parser_service_allowed_uids`) and are consumed by this round. No new requests: the
occlusion fix reuses the existing `hidden-text` flag and `hidden-text-layer-ignored` warning. Original list, for the record:

1. `contracts.ExtractedField.bbox`: state in the comment that the frame is **top-left origin** (preview pixel frame).
2. `contracts.ExtractedField`: add `visual_check: Literal["verified", "override", "hidden-candidate", "unconfirmed",
   "skipped", "not-applicable"] = "not-applicable"` instead of encoding it in `validation_detail`.
3. `contracts.ReasonCode`/`REASON_CATALOG`/`FEATURE_SPECS`: add `PDF_VISUAL_MISMATCH` ("Invoice text differs from what is
   displayed", CRITICAL) with feature `pdf_visual_mismatch` = 1 if any of `hidden-text`, `overprinted-text`,
   `text-layer-visual-mismatch` is in `PdfTriage.risk_flags` (no current reason fits; `PDF_ACTIVE_CONTENT` is wrong for it).
4. `PdfTriage.active_content`: the `(has_open_action and has_javascript)` term is subsumed by `has_javascript`; consider adding
   `"launch"`-like actions found via `/S` values (already reflected in `has_launch`) and `submit-form` (exfiltration).
5. Publish the warning/risk-flag vocabularies of s6 as constants (e.g. `paycheck.contracts.DOCUMENT_RISK_FLAGS`) so the feature
   builder and the parent validator share one list.
6. `config.Settings`: `parser_concurrency: int` (today `min(4, cpu_count)` per process) and `parser_service_allowed_uids`.

## 13. Extra dependencies

None installed; nothing added to `pyproject.toml`. Uses only the listed packages (pdfplumber, pdfminer.six, pypdf 6, pypdfium2,
pytesseract, Pillow) plus the tesseract binary. Tests additionally use reportlab, numpy (scan simulation only) and hypothesis.
The worker deliberately blocks `numpy`/`pandas` imports (pytesseract would import pandas eagerly).
