# Handoff: quarantined, sandboxed PDF/OCR invoice parser (`paycheck.document`)

Owner: document-parser engineer (Team Sentinel, CITY2165). Status: complete; `ruff check paycheck/document tests/document`,
`bandit -q -r paycheck/document` and `mypy paycheck/document` are clean; `pytest tests/document` passes (238 tests, ~2 min on the shared host).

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
| `textlayer.py` | sandbox | pdfplumber words; drops hidden text (white, < 2 pt, off-page) and flags the page |
| `ocr.py` | sandbox | tesseract via `pytesseract.image_to_data`; deskew; noise-gated Gaussian denoise; strip OCR for crops |
| `render.py` | sandbox | PDFium page bitmaps (pixel-budgeted) and bounded PNG previews |
| `layout.py` | sandbox | positioned words, Unicode normalisation (NFKC, dashes, Cf/Cc removal, mixed-script detection), line building |
| `values.py` | sandbox | total, pure value parsers (amount -> integer pence via `Decimal`, UK dates, sort code, account, IBAN, VAT, ...) |
| `extract.py` | sandbox | label vocabulary, candidates, scoring/confidence, corroboration, document-level fields |
| `visual.py` | sandbox | visual cross-check of text-layer money fields against the rendering (s6) |

## 3. Data flow

```
API process (trusted)                          worker process (untrusted input; resource-limited)
-------------------------------------------    -------------------------------------------------------------
size check -> sniff (offset 0) -> SHA-256
spawn: python -I [-m paycheck.document.worker]  self-check (uid, no_new_privs, RLIMIT_AS, RLIMIT_CORE) else exit 9
  preexec: rlimits, unshare(NEWNET),            sniff again; PDF: triage (bomb -> exit 8) -> PDFium open
  no_new_privs, setres[ug]id(nobody),           (password -> exit 5) -> page count (> max_pages -> exit 4)
  PDEATHSIG, RLIMIT_AS last                     -> pdfplumber words per page; OCR pages with < 25 visible chars,
stdin: PCW1|hdr|len|document  ───────────────►    hidden text or /Rotate -> label extraction -> visual cross-check
stdout (<= 40 MiB) / stderr (counted)  ◄───────  -> PNG previews -> ExtractionResult JSON (ASCII) on a private fd
wall-clock timeout -> killpg(SIGKILL)           PNG/JPEG: Pillow (MAX_IMAGE_PIXELS 40 MP, verify, reopen, 1 frame,
validate JSON as hostile (s4) -> DocumentAnalysis   EXIF transpose, flatten) -> OCR -> extraction -> preview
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
| Bounded concurrency (`min(4, cpu_count)` workers per process; parser service: fixed acceptor pool) | fork storms / memory pile-up under upload bursts (CWE-770) | distributed DoS (rate limiting is the API's job) |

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
   ordered; `page < page_count`; warnings/risk flags/keyword counts bounded and pattern-checked.
6. Previews: canonical base64; PNG chunk walk without inflating (signature, lengths, **CRC-32 of every chunk**, IHDR first with
   1..1400 px sides and a legal depth/colour type, chunk allow-list - no `tEXt`/`iTXt`/`zTXt`, IDAT present, **nothing after
   IEND**); one preview per page; <= 1.5 MiB each, <= 24 MiB total.

## 6. Extraction, confidence model and the visual cross-check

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

**Visual cross-check** (`visual.py`, text-layer PDFs only): sort code, account number, IBAN and total are cropped from the PDFium
rendering at 300 DPI (+3 characters to the right, so a wider forged value is not clipped) and OCR'd in one tesseract run.
Outcomes: verified; **hidden candidate** (chosen value invisible, a competing text-layer value visible -> visible one wins,
`text-layer-hidden-candidate:<field>`, flag `hidden-text`); **override** (crop shows another valid value -> `source="ocr"`,
`text-layer-visual-mismatch:<field>`, flag `text-layer-visual-mismatch`); **unconfirmed** (nothing visible -> confidence capped at
0.3, `text-layer-not-visible:<field>`, so `OCR_LOW_CONFIDENCE` forces an eyes-on check). Words overprinting a value
(>= 50 % overlap, different text) become competing candidates and set `overprinted-text`. Pages with hidden text (white,
< 2 pt, off-page) or `/Rotate` are OCR'd from the rendering instead of trusting their text layer. Tests: white-box overlay and
render-mode-3 invisible text both resolve to the *visible* forged values, with `iban_consistent=False` for the overlay.

**Vocabularies** (stable strings for the feature/risk teams):
* `PdfTriage.risk_flags`: `javascript open-action additional-actions launch-action embedded-file xfa-form acroform rich-media
  submit-form remote-goto import-data jbig2 uri-actions incremental-update encrypted name-obfuscation trailing-data-after-eof
  zip-signature html-markup markup-annotations object-walk-incomplete deep-nesting object-limit-reached unparseable-date
  moddate-before-creationdate xmp-producer-mismatch page-count-differential hidden-text overprinted-text text-layer-visual-mismatch`
* `ExtractionResult.warnings`: `network-isolation-unavailable text-layer-unreadable hidden-text-layer-ignored
  format-characters-removed mixed-script-text page-text-truncated rotated-pages-ocr deskewed overprinted-text
  text-layer-hidden-candidate:<f> text-layer-visual-mismatch:<f> text-layer-not-visible:<f> visual-check-skipped:<f>
  visual-check-unavailable due-date-before-invoice-date multiple-values:<f> no-bank-details-found`
* `ExtractedField.validation_detail` tokens (`; `-joined): `format mod97 checksum e164 iso4217 ocr-repaired out-of-range
  iban-corroborated visual-verified visual-override visual-unconfirmed visual-skipped visual-unavailable hidden-candidate-rejected`
* `keyword_counts`: pdfid keywords (`/JS`, `/OpenAction`, `/ObjStm`, ...), structure counts (`obj`, `xref`, `startxref`, `%%EOF`...)
  and `<keyword>#obfuscated`.
* `bbox`: normalised 0..1, **top-left origin** (the frame of the PNG previews).

## 7. Static triage

pdfid-style counts after `#xx` name normalisation (`/J#61vaScript` counts as `/JavaScript` and sets `name-obfuscation`);
`incremental_updates` = (`startxref <n> %%EOF` revisions) - 1, minus one more for a linearized file (Annex F); bounded pypdf walk
(<= 10 000 objects incl. object streams, iterative, depth 64, 400 000 nodes) finds keys hidden in compressed object streams;
every FlateDecode stream is inflated incrementally and **refused** beyond 128 MiB (256 MiB total) -> `resource_limit` before
pdfminer/PDFium (which inflate fully) touch it; pypdf's own limits lowered and its external `jbig2dec` disabled; Info
`Producer/Creator/CreationDate/ModDate` with ISO 32000-1 s7.9.4 date parsing (offset `Z`/`+HH'mm'`, optional apostrophes;
no offset -> UTC); XMP producer compared by regex (no XML parser).

## 8. Measured accuracy and timings

Synthetic invoices generated in the tests (reportlab, 4 layouts x 3 fonts, every FIXTURES.md label variant and value format;
scans = 200 DPI rasterisation, Gaussian noise sigma 10 + 0.3 % salt-and-pepper, +/-1.0-1.2 degree rotation).

| Suite | Result | Target |
|---|---|---|
| Text layer, in-process, 200 fresh docs (bench) | **2083/2083 = 100 %** (bank 754/754) | >= 98 % |
| Text layer, test-suite corpus (64 docs) | 661/661 = 100 % (bank 236/236) | >= 98 % |
| Text layer end to end through the sandbox (20 docs) | 211/211 = 100 %; zero visual-check false positives (24/24 docs all `visual-verified`) | - |
| OCR @ 200 DPI, 20 fresh noisy rotated scans (bench) | **bank 74/75 = 98.7 %**, all fields 207/210 = 98.6 % | >= 90 % bank |
| OCR test-suite scans (10 docs, `test_ocr_accuracy_on_noisy_rotated_scans`, final run) | bank 35/36 = 97.2 %, all 101/103 = 98.1 % | >= 90 % bank |

Calibration (bench, fields extracted): text layer - every band 0.3-1.0 was 100 % correct (1593 fields at >= 0.9); OCR - 100 % correct
in every band (103 at >= 0.9, 54 at 0.8-0.9, 38 at 0.6-0.8, 12 at 0.3-0.6); OCR errors were omissions. In earlier runs with a median
filter the only wrong OCR values had confidence 0.09 and 0.37.

Timings. The 2 vCPUs were shared with other agents' suites (load average 4.5-5.5) during measurement, so wall times are inflated;
**worker CPU time** (load-independent, ~= wall time on an idle core for this single-threaded pipeline) is the better figure:

| Path | Worker CPU (median) | Wall, loaded host (median) | Wall, lightly loaded (earlier run) |
|---|---|---|---|
| Text-layer PDF end to end (spawn, triage, pdfplumber, visual check, preview, validation) | **0.55 s** | 0.93-1.13 s | 0.59-0.63 s |
| One noisy A4 page OCR (deskew + denoise + tesseract), in-process | ~1.0 s | 1.73 s | - |
| Scanned 1-page PDF end to end | **1.60 s** | 3.4-4.0 s | ~2.2 s |
| PNG/JPEG scan end to end | **1.48 s** | 2.8 s | 2.0-2.35 s |
| Hostile: Flate bomb refused / pixel bomb refused | 0.4 s / 0.3 s | | parent RSS growth < 64 MiB |

Target < 3 s per invoice: met for text-layer invoices with a wide margin; met for single-page scans on an uncontended core;
under 2.5x CPU oversubscription scans exceed it. Multi-page scans cost ~1.5 s CPU per page.

## 9. Tests (`tests/document`, 238 tests; ~2 min on the shared host)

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

## 10. Integration notes for the lead

* Install the package in the image (`pip install .`): the worker is then started as `python -I -m paycheck.document.worker`.
  Without an installed package `sandbox.worker_command()` falls back to `python -I -c <fixed bootstrap> <package root>`; the
  source tree must then be readable by `nobody` when the API runs as root.
* System packages: `tesseract-ocr` 5.x + `tesseract-ocr-eng` on `/usr/local/bin:/usr/bin:/bin`; `TESSDATA_PREFIX` is passed through
  only if set to an existing absolute directory.
* Store `page_images` under `settings.pages_dir`; serve only those PNGs (never the raw PDF), with `Content-Type: image/png`,
  `X-Content-Type-Options: nosniff`.
* Parser service: run as its own user/container with no DB credentials/keys; socket directory must not be world-writable
  (enforced); the API user needs group access to the 0660 socket. `ParserService(..., allowed_uids=...)` adds a `SO_PEERCRED` check.
* Fields that move money (`sort_code`, `account_number`, `iban`, `total_amount`) carry their visual-check outcome in
  `validation_detail`; `iban_consistent=False` and the risk flags `hidden-text`/`overprinted-text`/`text-layer-visual-mismatch`
  are strong tampering signals (see requested contract changes).

## 11. Limitations and residual risks

* No in-process seccomp/Landlock; when the API is **not** root the worker keeps the API uid and can read whatever that uid can
  (mitigate with the parser-service container or a read-only, secret-free filesystem view).
* Network isolation needs `CAP_SYS_ADMIN`; without it a warning is emitted and the container must provide `--network none`.
* OCR: English only; no orientation detection (pages displayed sideways are not auto-rotated); handwriting unsupported;
  multi-column tables with values far from labels on noisy scans can be missed; low-quality scans fail **closed** only as low
  confidence/omissions, not as errors. Numeric dates are always day-first (US invoices would be misread).
* Visual cross-check needs matching text-layer and PDFium geometry (CropBox == MediaBox); otherwise the field is
  `visual-skipped` (confidence x0.8). Render-mode-3 detection is indirect (via OCR), not from the content stream.
* Sort code/account validation is structural only (Vocalink modulus tables are licensed data). Invoice numbers must be single tokens.
* Supplier name is a heuristic (largest type near the top, confidence <= 0.35) and must not be used for matching on its own.
* A worker grandchild that calls `setsid()` escapes `killpg`; rely on the container's `pids` cgroup. `RLIMIT_NPROC` is not used
  because it counts per uid across all workers.
* Synthetic corpus only: real-world label/layout variety will be wider; re-measure on the team corpus (`tools/corpus`).

## 12. Requested contract changes (not made - shared files)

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
