# Handoff: quarantined, sandboxed PDF/OCR invoice parser (`paycheck.document`)

Owner: document-parser engineer (Team Sentinel, CITY2165). Status: complete (round 6); `ruff check paycheck/document tests/document`,
`bandit -q -r paycheck/document` and `mypy paycheck/document` are clean; `pytest tests/document` passes (424 tests, ~125 s on the shared host).

## 0. Change log

### Round 6 (review finding R3-2, round-3 review, 2026-11-26): glyphs that differ from their text layer

The text layer is what a font's `/ToUnicode` map (or encoding) *claims* each glyph is; an embedded font program draws
whatever shapes it contains. Reviewer variant A - a DejaVu copy whose cmap sends "A".."J" to the digit glyphs - showed
"40-44-55 11223344" for the text "EA-EE-FF BBCCDDEE": no image, no annotation (so no render diff), nothing bank-shaped
in the text layer, so nothing extracted, cross-checked or redacted (reproduced: `regions=0`, 0 pixels painted, the
redacted preview read both values).

| # | Requirement | Resolution |
|---|---|---|
| 1 | Bank-shaped content drawn by such a font is painted and reaches extraction / the cross-check, or is flagged | New `glyphs.py` (s6.7), the reviewer's option (b) applied to every glyph the document itself supplies. Lines drawn by a font that cannot be vouched for are read back at 120 DPI in one tesseract run. A sort code, account number, IBAN, phone number, e-mail address or strongly labelled total that the text layer does not explain at that place is re-read at two sharper text heights. If both still show it, the page is read from its rendering (as a page with hidden text is): fields, regions and phone numbers come from what is drawn. Flag `text-layer-visual-mismatch`; warnings `text-layer-visual-mismatch:<field>` and `hidden-text-layer-ignored`. |
| 2 | Robust against adversarial fonts | Nothing about a font program is trusted, only what it draws: embedded Type 1/TrueType/CFF, CID/Identity-H without glyph names, Type 3 and lying maps are all read back. Vouched for (`textlayer.glyphs_vouched`) is only a **non-embedded standard Type 1 text font** whose ToUnicode, if any, agrees with its encoding - PDFium draws those from its own glyphs by name. Three bypasses were closed on the way: embedding is judged on the document's font dictionary (pdfminer swaps in built-in metrics for standard names, PDFium draws the embedded program); the document's `BaseFont` must be standard (pdfminer reports "Arial" as "Helvetica"); every font is seen, direct dictionaries included, and a name is vouched for only if every font of that name is. |
| 3 | No false alarms | An honest embedded-font invoice raises nothing (tested on two layouts; 0 suspicious lines on 8 at any setting). A letter O typed for a zero is no mismatch: both sides are read as a reader takes them (`repair_digits`) - and region rule 2 now does the same, so such a value is redacted instead of left readable (s6.4). |
| 4 | Fail closed | Unvouched text beyond `GLYPH_CHECK_MAX_PIXELS` or the budget -> `drawn-content-not-read`; tesseract failing or missing -> `visual-check-unavailable`; values the detection read saw but the confirming reads could not check -> painted. |
| 5 | Variant B (a located value drawn as other digits) | Already caught by the visual cross-check: override to the drawn value, flag. (The reviewer's script embedded variant A's font for B - reportlab reuses an embedding by internal font name - so its B document drew the genuine digits; the port gives each font its own name and checks what the preview shows.) |
| 6 | Latency | Standard-font invoices (the whole corpus): no glyph read, unchanged. Embedded-font invoice, every line read: 1.23 s end to end (max 1.29 s); bounded by the cap (s8.3). |

Tests: 21 new (s9). No contract change (s12).

### Round 5 (review finding N4, confirmed by the round-2 adversarial review, 2026-11-25): content drawn without a text layer

A text-layer page used to be read from its text layer alone: whatever it *drew* without text was never OCR'd,
extracted or redacted. That covered a pasted image of the bank-details box (a common real-world invoice style) and
any annotation appearance; the old s11 claimed only "images the OCR cannot read" were missed, which was false.
Both reviewer PoCs reproduced: `sensitive_regions: []`, 0 pixels painted, and OCR of the "redacted" preview read
the sort code, account number and IBAN. A fraudster could also put new bank details only in an image, while the
text layer kept the genuine ones for the fraud checks.

| # | Requirement | Resolution |
|---|---|---|
| 1 | Find every rendered region the text layer does not account for | New `unaccounted.py` (s6.6). It applies to each text-layer page with an annotation or an image object, Form XObjects walked (inline images are image objects too). The preview-scale rendering is diffed against one with every image object deactivated (`FPDFPageObj_SetIsActive`, on a separate page handle) and annotations off. The differing ink is pooled into a 6 pt grid, dilated by one cell and split into 8-connected components: these are the regions. The preview is the oracle, so rotated, clipped and tiled images, images behind text, and annotation flags (`/Hidden`, `/NoView`, `/Invisible`), `/OC` and generated appearances all behave exactly as PDFium draws them. Widgets are not drawn in previews (no form environment, verified); if one ever were, the diff would find it. |
| 2 | OCR them like OCR'd pages; feed extraction, regions, cross-check; fail closed | Crops are rendered at `ocr_dpi` with the preview's flags. Each has its background lifted to white (a tinted panel defeated tesseract's global threshold) and is deskewed and noise-gated; all are read in **one** tesseract run (`ocr.ocr_regions`). Words repeating the text layer underneath are dropped; the rest join the page's text-layer words in a **merged page**, so a text-layer label pairs with a pasted value. Merged pages go through region rules 1, 2 and 4, so their regions are painted. Region values fill fields the text layer lacks (`source="ocr"`). Text-like ink that the read cannot vouch for (turned, stylised, upside down) is re-read turned level and painted whole. Anything not read (bounds, deadline, unrenderable crop, OCR failure or missing) is painted whole as a `bank_block` region, with warning `drawn-content-not-read` (or `visual-check-unavailable` when tesseract failed or is missing). |
| 2b | Visual cross-check of images and annotations | A labelled region value of sort code, account number or total (any MOD-97-valid IBAN) that contradicts the text layer's value is re-read twice (`visual.corroborate`, the override's 2-of-3 rule). If any read shows the text-layer value, it was a misread and is dropped. If 2 of 3 agree on another valid value, the result is `text-layer-visual-mismatch:<f>` plus risk flag `text-layer-visual-mismatch` (feature `pdf_visual_mismatch`, rule R13). The text layer's value stays selected; the visible one is an alternative (`multiple-values:<f>`). |
| 3 | Widen the annotation flag | `markup-annotations` (name kept) now covers every annotation except a `/Link` without `/AP`, a `/Popup` and a `/Widget`. Unknown and missing subtypes are included, because PDFium draws their appearances. |
| 4 | Latency; caps | Pages with neither images nor annotations do no extra work (0.3 ms object walk; tested). Caps live in `limits.py`: `REGION_OCR_MAX_REGIONS` 48, `REGION_OCR_MAX_PIXELS` 4.2 MP per region, `REGION_OCR_MAX_TOTAL_PIXELS` 6 MP per document (smallest regions read first), and `REGION_OCR_RESERVE_S` 2 s of budget kept for the previews. Timings are in s8.3. |
| 5 | Docs | `regions.py` docstring (rule 5, "Not covered"), `render.py` (what PDFium draws), s6.4, s6.6, s7, s11. The text for workflow limitation 1 went to the lead (another agent owns `workflow.md`). |

Tests: 80 new (s9). Corpus: the change cannot alter any of its 964 PDFs except through the region pass, and only 30
have images or annotations: 24 are scans (OCR'd whole), and 6 carry form widgets, which are not drawn (s8.1).

### Round 4 (lead request, 2026-11-25): redacted previews rendered inside the sandbox (control C44)

| # | Request | Resolution |
|---|---|---|
| 1 | Move the redaction geometry into a document-owned module; the worker paints the redacted previews | New `paycheck/document/redact.py` holds the geometry, identical to the workflow's former `paycheck.ingest.redaction` (since removed by its owner): `normalise_box` (malformed box -> `WHOLE_PAGE`), `pixel_rect`, `PAD_MIN_PX` 4 / `PAD_FRACTION` 0.35, `FILL`, `REDACTED_FIELDS` = `ENCRYPTED_FIELDS`. A field whose page is known but whose box is missing paints the whole page. Per page the worker paints the union of the `sensitive_regions` and the located confidential field boxes, on the **exact bitmap the preview PNG encodes**. One redacted PNG per preview -> `DocumentAnalysis.redacted_page_images` (s6.5). |
| 2 | Parent validation | `redacted_page_images` is **required**: one per page, the same PNG walk as the previews, the **identical IHDR width/height** as that page's preview, <= 24 MiB per set and <= 32 MiB for both sets; any violation -> `DocumentSandboxFailure` (`bad_preview` / `schema_violation`). The parent never decodes an image. |
| 3 | Socket protocol / service | The service forwards the worker's validated JSON, which now carries both sets, and the client re-validates it. `analyse_document` returns the redacted set in both modes (it was rebuilding `DocumentAnalysis` and would have dropped it). The response bound is the new output cap. |
| 4 | Tests | `test_document_redact.py` (15); validation (6): count, dimensions, PNG walk, missing key, joint bound; pixel checks on 6 end-to-end paths (text layer, 2-page, F4 overlay, PNG and JPEG OCR, unix socket) using an oracle written from the geometry spec (s9). |
| 5 | Output cap for two sets | `MAX_WORKER_OUTPUT_BYTES` 40 -> **48 MiB** (32 MiB of PNG x 4/3 base64 = 42.7 MiB, plus < 1 MiB of extraction); `IMAGES_TOTAL_MAX_BYTES` 32 MiB for both sets; `PREVIEW_TOTAL_MAX_BYTES` stays 24 MiB per set. A redacted PNG is about its preview's size (synthetic A4 invoice page: 66 KB vs 103 KB). |

Measured: painting and encoding a redacted A4 preview (910 x 1287) takes 8.9 ms median (16 ms max). The workflow suites
that use the parser pass (21 tests: `test_invoices_pages`, `test_ingest`, `test_redaction`, `test_retention`); the
`test_invoices_pages` failure reported in round 3 is resolved now that the workflow serves these bytes.

### Round 3 (lead request, 2026-11-25): `ExtractionResult.sensitive_regions` for redaction (control C32)

| # | Request | Resolution |
|---|---|---|
| 1 | Every candidate of the confidential fields, all alternatives | New `regions.py` (s6.4). Every candidate of sort code, account number, IBAN, account name, phone and e-mail (`contracts.ENCRYPTED_FIELDS`) from every origin (right/below/overprint/scan/visual), plus the final selections. A visual override covers the crop its visible value was read from (`visual.crop_box`). |
| 2 | Every phone number and e-mail address on every page, text layer and OCR alike | `extract.phone_scan` locates **every occurrence** of every number in `phone_numbers`. It uses the smallest word windows on which the same `values.phone_numbers_in` decision yields the number, so the boxes cannot drift from the list. Also covered: an e-mail scan of every line, and unlabelled MOD-97-valid IBANs, `nn-nn-nn` sort codes (not dates) and 8-digit numbers on a line holding a sort code. |
| 3 | One padded `bank_block` per recognisable labelled block | Labels of at least 2 distinct bank fields, clustered (<= 2.5 line heights apart, <= 12 beside). Each label is taken with its value cell and linked values, padded 0.6 line heights; overlapping blocks are merged. Corpus: exactly one block on each of the 1000 documents. |
| 4 | F4 overlays: hidden **and** visible value | The text layer now keeps the glyphs the visibility model drops (`TextLayer.concealed`). An *underlay* re-read (concealed words plus the visible words not drawn over them) feeds the same rules. Corpus F4: **93/93** edited field instances on 30 documents have both boxes (s8.1). |
| 5 | Parent validation | At most 500 regions; each has `page < page_count` and a finite, non-empty box inside the unit square; **every located confidential field must lie inside some region on its page** (s5). |
| 6 | Tests | `test_document_regions.py` (19), region validation (13), two end-to-end sandbox tests (second IBAN + every phone/e-mail; F4 hidden + visible), region checks added to the text-layer and PNG/JPEG end-to-end tests, and an OCR test for deskewed boxes (s9). |

Two frame defects found and fixed along the way. Both made existing `ExtractedField.bbox` values, and therefore the
workflow's current redaction, miss the printed text:

* **Deskewed OCR boxes** were reported in the deskewed bitmap's frame. They are now rotated back
  (`layout.unskew_box`: the axis-aligned box of the rotated box, so it never shrinks). On scans skewed 2.5-4.5
  degrees, the share of each value's ink inside the padded box is now **100 %** for IBAN, sort code, account and phone;
  before the fix it was 0-49 % (a phone number at -3.5 degrees was missed completely).
* **Text-layer coordinates** were relative to the MediaBox, but PDFium renders, and previews show, the **CropBox**. They are
  now relative to the visible page (CropBox clipped to the MediaBox, ISO 32000-1 s14.11.2). Consequences:
  * text outside the crop box is off-page (hidden, never read as if shown);
  * the visual cross-check now also runs on cropped pages;
  * a page whose visible size pdfplumber and PDFium disagree on is OCR'd.

  No corpus PDF has a CropBox, so corpus results are unchanged.

### Round 2 (lead requests, 2026-11-25)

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
analysis.redacted_page_images  # the same previews with every sensitive region / confidential field painted black,
                               # also rendered in the sandbox: same count and dimensions (store and serve as bytes)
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
| `textlayer.py` | sandbox | pdfplumber words of *visible* glyphs in the visible-page (CropBox) frame: content-order visibility model (occlusion, contrast, tiny, off-page); concealed glyphs kept as words for redaction |
| `ocr.py` | sandbox | tesseract via `pytesseract.image_to_data`; deskew (angle kept on the page); noise-gated Gaussian denoise; strip OCR for crops |
| `render.py` | sandbox | PDFium page bitmaps (pixel-budgeted) and bounded PNG previews |
| `layout.py` | sandbox | positioned words, Unicode normalisation (NFKC, dashes, Cf/Cc removal, mixed-script detection), line building, preview-frame boxes (`normalised_bbox`, `unskew_box`) |
| `values.py` | sandbox | total, pure value parsers (amount -> integer pence via `Decimal`, UK dates, sort code, account, IBAN, VAT, ...) |
| `extract.py` | sandbox | label vocabulary, candidates, scoring/confidence, corroboration, document-level fields, located phone occurrences |
| `visual.py` | sandbox | visual cross-check of text-layer money fields against the rendering; populates `visual_check` (s6) |
| `regions.py` | sandbox | `ExtractionResult.sensitive_regions`: every confidential candidate, phone, e-mail, concealed value and bank block (s6.4) |
| `unaccounted.py` | sandbox | content text-layer pages draw without text (images, annotation appearances): render-diff detection, region OCR, merged pages, contested values, fail-closed painting (s6.6) |
| `glyphs.py` | sandbox | glyphs of fonts that cannot be vouched for are read back; a page whose glyphs show values its text layer does not say is read from its rendering (s6.7) |
| `redact.py` | sandbox (painting); geometry is pure | redaction geometry (`normalise_box`, `pixel_rect`, padding, fail-closed rules) and the redacted previews (s6.5); importing it never imports Pillow |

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
                                                  /Rotate, or glyphs that contradict the text layer (s6.7)
                                                  -> label extraction -> text-layer pages with images or
                                                  annotations: render diff -> region OCR -> merged pages (s6.6)
                                                  -> visual cross-check (visual_check; contested region values)
                                                  -> sensitive regions (visible pass + concealed-text underlay
                                                  + merged pages + regions painted unread, s6.4)
                                                  -> PNG previews + redacted previews (same bitmap, boxes painted)
stdout (<= 48 MiB) / stderr (counted)  ◄───────  -> ExtractionResult JSON (ASCII) on a private fd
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
| Wall-clock timeout (`parser_timeout_s`), bounded non-blocking pipe pump | hangs; floods (stdout capped at 48 MiB and aborted, stderr counted, 64 KiB kept only for a hash) | - |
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

1. Size (<= 48 MiB) and **pure ASCII** (the worker emits `ensure_ascii` JSON; rules out BOM/UTF-16 tricks).
2. `json.loads` with **duplicate keys rejected** (CWE-436 interpretation conflict) and `NaN`/`Infinity` rejected; recursion
   bombs caught.
3. Pydantic **strict** JSON validation of `WorkerOutput{protocol, extraction: ExtractionResult, page_images,
   redacted_page_images}` (the redacted set is required: there is no unredacted fallback); all models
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
   IEND**); one preview per page; <= 1.5 MiB each, <= 24 MiB total. **Redacted previews:** the same walk, one per page,
   with exactly the IHDR width and height of that page's preview; <= 24 MiB per set and <= 32 MiB for both sets.
   Nothing is ever decoded in the parent (C44), so whether the boxes really are black is the worker's guarantee
   (tested end to end, s9). A compromised worker could emit an unredacted image here, just as it could misreport
   any value; the isolation layers are what contain that.
7. Sensitive regions:
   * at most `MAX_SENSITIVE_REGIONS` (500, the contract's `max_length`, checked again independently);
   * `0 <= page < page_count`;
   * box values finite. Strict JSON parsing turns `1e999` into `inf`, so finiteness is checked explicitly (tested);
   * box non-empty and ordered inside the unit square (`0 <= x0 < x1 <= 1`, same for y);
   * kind from the contract's Literal;
   * **every located confidential field (`ENCRYPTED_FIELDS`) inside some region on its page**. Downstream redaction may
     therefore rely on the regions alone.

   A compromised worker can still *omit* a region: that is the same power as misreporting the document, which
   validation cannot rule out either.

## 6. Extraction, confidence model and the visual cross-check

### 6.1 Visibility model (which text-layer glyphs count)

pdfminer's layout objects are taken **in content order** (`page.iter_layout_objects`: Form XObjects inlined, streams
appended by incremental updates last - ISO 32000-1 s8.2: later paint covers earlier paint). A glyph is dropped when:

| Rule | Test | Page consequence |
|---|---|---|
| occluded by a later opaque **rectangle** | >= 60 % of the glyph box covered by a filled rect painted after it | glyph removed, page keeps its text layer (retyped text on top survives); `hidden-text` flag, `hidden-text-layer-ignored` |
| occluded by a later unmasked **image** | same, image without `/SMask`/`/Mask`/stencil | page OCR'd from the rendering (what is visible is pixels) |
| low contrast | glyph colour within 0.12 relative luminance of the background painted *before* it (last fill covering >= 50 % of the glyph, else white paper; text on an image is not judged) | page OCR'd |
| tiny / off-page | < 2 pt, or outside the **visible page** (CropBox clipped to the MediaBox) | page OCR'd |

White-on-dark header bands (corpus "modern" template) are correctly visible. Not modelled (pdfminer does not expose
them): clipping paths, transparency/blend modes (a later fill is assumed opaque), render mode 3 - the visual
cross-check covers these. Bounds: > 5000 opaque paints on one page -> the page is OCR'd; paints are indexed in a
32 pt grid so the check is linear in glyphs.

**Frame.** Text-layer coordinates are relative to the visible page. That is what PDFium renders, so text-layer boxes,
visual-check crops and previews share one frame. For `/Rotate`'d pages pdfplumber 0.11 does not map the CropBox into
the rotated frame (verified by probing), so those pages keep the MediaBox frame. They are OCR'd anyway. A page whose
text-layer size differs from PDFium's by more than 1 pt is also distrusted and OCR'd.

**Concealed glyphs.** Every dropped glyph that lies on the visible page is kept and grouped into words
(`TextLayer.concealed`, bounded like the visible text). It is used *only* for redaction regions (s6.4), never for
field extraction.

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
  format-characters-removed mixed-script-text page-text-truncated drawn-content-not-read rotated-pages-ocr deskewed overprinted-text
  text-layer-hidden-candidate:<f> text-layer-visual-mismatch:<f> text-layer-not-visible:<f> visual-check-skipped:<f>
  visual-check-unavailable due-date-before-invoice-date multiple-values:<f> no-bank-details-found`
* `ExtractedField.validation_detail` tokens (`; `-joined): `format mod97 checksum e164 iso4217 ocr-repaired out-of-range
  iban-corroborated visual-verified visual-override visual-unconfirmed visual-skipped visual-unavailable hidden-candidate-rejected
  inferred-from-uk-bank-details` (kept for compatibility; `visual_check` is the structured form)
* `keyword_counts`: pdfid keywords (`/JS`, `/OpenAction`, `/ObjStm`, ...), structure counts (`obj`, `xref`, `startxref`, `%%EOF`...)
  and `<keyword>#obfuscated`.
* `bbox`: normalised 0..1, **top-left origin** (the frame of the PNG previews). Text-layer boxes are relative to the
  visible page (CropBox); OCR boxes are rotated back out of the deskewed frame.

### 6.4 Sensitive regions (`regions.py`) -> `ExtractionResult.sensitive_regions` (redaction, control C32)

The server blacks these regions out in page previews unless the viewer holds an audited reveal
(`paycheck.ingest.redaction`). The regions cover **everything confidential the sandbox saw**, so redaction no longer
depends on which candidate won extraction:

| Rule | What becomes a region | Kind |
|---|---|---|
| 1 candidates | Every candidate of the six `ENCRYPTED_FIELDS`, all alternatives, every origin (value right of / below a label, overprint, unlabelled scan), plus the final selections (visual overrides, reading-order phone fallback). A **visual override** covers the crop the cross-check read: +3 characters right, +/-0.3 line. The forged value a viewer sees can be wider than the text-layer box it was drawn over. | the field's |
| 2 unlabelled values | **Every occurrence** of every number in `phone_numbers`: the smallest non-overlapping word windows on which `values.phone_numbers_in` yields that number - the same decision that built the list, so boxes and list cannot drift. A number no window reproduces gets its whole line. Also: an e-mail scan of every line; MOD 97-10-valid IBAN shapes; `nn-nn-nn` that are not `dd-mm-yy` dates; 8-digit numbers on a line that holds a sort code ("...sort code 40 18 20, account 42271818..."). | phone / email / iban / sort_code / account_number |
| 3 concealed text | Each text-layer page with concealed glyphs is re-read as an **underlay**: its concealed words plus the visible words not drawn over them (>= 30 % overlap of the smaller box). The retyped words are left out, so old and new glyphs do not interleave into one garbled line, and labels stay. Rules 1, 2 and 4 then apply. A page that was OCR'd contributes its whole text layer. This also covers the visibility model's blind spots: a value wrongly judged hidden (e.g. under a transparent "white" box) is still redacted, and over-redacting white paper costs nothing. | as above |
| 4 bank block | Labels of **>= 2 distinct bank fields** (sort code, account number, IBAN, account name) within 2.5 line heights vertically and 12 horizontally (rows of side-by-side labels). Each label is taken with its value cell (first column run right of it) and its linked candidates (`Candidate.label_box`: values below the label, multi-run values). The block is padded by **0.6 line heights**; overlapping blocks from the visible and underlay passes are merged. A lone label is no block. | bank_block |
| 5 drawn content (round 5) | On text-layer pages, what images and annotation appearances add to the rendering is OCR'd (s6.6) and merged with the page's text-layer words; rules 1, 2 and 4 then run on that merged page, so pasted bank details are candidates, scans and blocks like printed ones. A region that is not read within the bounds, or whose ink is text the read cannot vouch for, is painted **whole**. | as above; unread region: bank_block |

* **As a reader takes it (round 6).** Rule 2 matches sort codes and account numbers with letters that look like
  digits inside mostly-digit tokens counted as digits (`values.repair_digits`: "4O-44-55" with a letter O), and
  IBANs with the OCR repairs that MOD 97-10 must confirm - on text-layer lines too. A typo, or a font drawing "0"
  for "O", no longer leaves a sort code readable. This can only add regions; extraction is unchanged.
* **Frames.** `layout.normalised_bbox` maps text-layer points (visible-page frame) and OCR pixels into the preview
  frame. For deskewed OCR it rotates the box back. Regions are tight word boxes; the workflow adds its own padding
  (`max(4 px, 0.35 x height)`), and bank blocks carry their own padding on top of that. Every box is widened to at
  least 1e-4 each way (a zero-size glyph still gets a region).
* **Bound.** At most 500. Above that, regions are **merged, never dropped**: first into one box per page and kind,
  then into one box per page (kind `bank_block` if any bank detail is in the union). One box per page always fits
  (`HARD_MAX_PAGES` 100 < 500), and a union covers every member, so the bound can only cost over-redaction.
  Corpus: 5-14 regions per document.
* **Kinds are advisory.** Redaction should treat every region alike. The parent accepts any covering region for a
  located field.

### 6.5 Redacted previews (`redact.py`) -> `DocumentAnalysis.redacted_page_images` (controls C32, C44)

Painting happens in the sandbox, so the API process - the one that holds the key ring - never decodes an image (C44;
Pillow is not in the API image). Per page the worker paints, in solid black, the union of that page's
`sensitive_regions` and the bbox of every located confidential field (`ENCRYPTED_FIELDS`).

* **Geometry** (the single definition, moved from the workflow):
  * boxes are normalised (top-left origin, preview frame);
  * each is padded by `max(4 px, ceil(0.35 x box height in px))` on every side, with inclusive, clamped pixel edges;
  * a box that is not four finite numbers paints the **whole page**, and so does a field whose page is known but
    whose box is missing.
* **Same bitmap.** `render.encode_preview_image` returns the PNG and the exact image it encodes (after any downscale
  or palette reduction). The boxes are painted on a copy of that image, which is re-encoded at the same size and mode
  with no fallback of its own. Hence identical dimensions and every pixel outside the padded boxes unchanged; a page
  with nothing to paint gives byte-identical PNGs.
* **Palettes.** Previews that are too large for RGB are reduced to at most 255 (then 63) colours, so pure black can
  always be added. Pillow cannot allocate a 257th colour (verified), and painting a near-black instead would not be
  the guaranteed fill.
* **Fail closed.** If the painted image ever exceeded the 1.5 MiB per-preview bound (not observed: flat black
  compresses better than text), the whole page is painted instead. The unredacted pixels are never the fallback.

### 6.6 Content drawn without a text layer (`unaccounted.py`, round 5)

**Why a render diff, not object geometry.** Enumerating image bounding boxes and annotation `/Rect`s would need a
rule for every way a PDF can draw: clip paths and soft masks, transforms, tiles, nesting, occlusion by later
content, and PDFium's own choices about annotations. Those choices were verified on the bundled PDFium (s2,
`render.py`):

* every subtype with `/AP` is drawn, unknown ones and `/Link` included; `/Popup` and `/Widget` are not;
* appearances are generated for Circle, Square, Ink, Text, FreeText and Highlight that have no `/AP`;
* `/Hidden` and `/NoView` are honoured; `/Invisible` and `/OC` are not.

Diffing two renders with the preview's own flags follows all of this by construction, because the preview is the
oracle.

| Step | What | Bound / rule |
|---|---|---|
| qualify | A text-layer page whose objects (Form XObjects walked) include an image, or that has an annotation. Otherwise nothing happens: 0.3 ms. | > 50 000 objects or > 64 form levels -> the page is painted whole |
| detect | Grey renders at the preview's scale: as shown, and with every image object deactivated (`FPDFPageObj_SetIsActive` on a second page handle - the preview's handle is never touched, tested) and annotations off. Pixels differing by >= 32 grey levels (~0.12, the visibility model's contrast) -> 6 pt cells -> dilated one cell -> 8-connected components (run-length union-find, pure Pillow/Python). | > 256 components -> one box |
| plan | Smallest region first | 48 regions, 4.2 MP each, 6 MP per document at `ocr_dpi`; the last 2 s of budget are reserved; beyond -> painted |
| read | Crops at `ocr_dpi` with the preview's flags. Each has its background lifted to white (`ocr.flatten_background`: tesseract's single global threshold turned a 170-grey panel into a solid block, so no word was read), then is deskewed and noise-gated. All are stacked in one sheet and read with `--psm 3`; words are mapped back to points. | tesseract failure/absence -> painted, `visual-check-unavailable` |
| doubt | The ink the region adds (crop diffed again) has >= 8 glyph-like blobs, and the read got < 40 % of them as confident characters or has a mean word confidence < 0.75 (upside-down text reads as confident-looking garbage). The region is then re-read turned to the angle that levels its lines (projection-profile search over 180 degrees), both ways up, and **painted whole** whatever that read gets. Logos, photos, signatures and gradients have no glyph-like blobs (0 measured), so they are not touched. | painted; `drawn-content-not-read` |
| merge | OCR words that repeat the visible text-layer word under them (same alphanumerics, or a piece of it) are dropped; the rest join the page's text-layer words in a merged page (source `ocr`) | - |
| extract | Candidates of merged pages containing a region word. They fill fields the text layer lacks; otherwise they never outrank it. For bank fields and the total they become alternatives (ambiguity penalty). | - |
| contest | A labelled region sort code, account number or total (any MOD-97 IBAN) that differs from a text-layer value: 2 confirmation reads (`visual.corroborate`). If a read shows the text-layer value -> misread, dropped. If 2 of 3 agree on another value -> `text-layer-visual-mismatch(:<f>)`. | - |
| redact | Merged pages go through rules 1, 2 and 4; their phone numbers join `phone_numbers` | unread regions: one `bank_block` each |

`ocr_used` becomes true (and `ocr_mean_confidence` includes the region words) only when a field's value came from a
region. Text drawn over a background image is the text layer's: its words repeat and are dropped, so a letterhead
raises nothing (tested). A searchable scan - one page image under an invisible OCR layer - reads its whole page as one
region (~0.7 s): its words repeat the invisible layer, and only true disagreements are contested (tested: no false
alarm).

### 6.7 Glyph shapes against the text layer (`glyphs.py`, round 6)

**Why read back, not inspect the font.** Comparing glyph names or charstrings with ToUnicode works only for fonts
that have names; CID/Identity-H fonts have none, Type 3 glyphs are content streams, and a subset can be built to look
consistent. What a font *draws* cannot be faked, so that is what is read. The only glyphs not read are those the
document does not supply:

| Font | Glyph shapes come from | Read back? |
|---|---|---|
| Standard Type 1 text font (Helvetica, Times, Courier families), not embedded, ToUnicode absent or equal to the encoding | PDFium's built-in font, chosen by glyph name - the names pdfminer reports | no (vouched) |
| The same with a ToUnicode entry that differs from the encoding | PDFium's font, but the text layer reports other characters | yes |
| Any embedded program (also under a standard name), TrueType, CID/Type 0, Type 3, any other name | the document | yes |

| Step | What | Bound / rule |
|---|---|---|
| select | Text-layer lines holding a word of an unvouched font, with their labels (context), padded 0.35 line heights | first and last page first; `GLYPH_CHECK_MAX_PIXELS` 0.6 MP per document at 120 DPI; pages beyond -> `drawn-content-not-read` |
| detect | Lines rendered at `GLYPH_CHECK_DPI` (120) with the preview's flags, background lifted, no deskew (text-layer lines are level); one tesseract run | failure/absence -> `visual-check-unavailable` |
| compare | The words read go through region rules 1, 2 and 4 and the extractor. *Suspicious*: a sort code, account number, IBAN, phone number or e-mail address with no text-layer region covering half of it, or a total behind a specific label with no equal text-layer total there. The text layer is read OCR-tolerantly for this, so reading noise and confusable typos do not count. | - |
| confirm | Suspicious lines re-read at 30 px and 44 px text height (the visual check's confirmation sizes); the page is contradicted only if **both** still show an unexplained value | confirming reads cannot run -> the values seen are painted, `drawn-content-not-read` |
| act | The page is read from its rendering at `ocr_dpi` (the hidden-text path): extraction, regions, phone numbers and the cross-checks then work on what is drawn. Flag `text-layer-visual-mismatch`. | - |

A value drawn *where the text layer has another value* (reviewer variant B) is explained for redaction - that place is
painted either way - and is the visual cross-check's case: every located money field is read and overridden (s6.3).

## 7. Static triage

pdfid-style counts after `#xx` name normalisation (`/J#61vaScript` counts as `/JavaScript` and sets `name-obfuscation`);
`markup-annotations` (widened in round 5): the walk found an annotation - `/Type /Annot`, or a dictionary with `/Rect` and
`/Subtype` or `/AP` - that can draw over the page. That is any subtype except a `/Link` without `/AP`, a `/Popup` and a
`/Widget`; unknown and missing subtypes count, since PDFium draws their appearances. The flag is structural, so an
annotation the preview hides (`/Hidden`, `/NoView`) is flagged too: other viewers and printers may draw it.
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

**Round 3 re-run** (all 1000 documents through `worker.analyse_bytes` **and** the parent validator,
`/tmp`-only script):

* **Accuracy:** every per-field figure in the table above is unchanged; 0 analysis or validation failures.
* **Coverage:** every located confidential field lies inside a region of its own kind on all 1000 documents.
  Exactly one `bank_block` on every document. It contains every located bank field on 967. The other 33 print a
  *second* occurrence outside the block, which has its own region:
  * 30: a footer sentence, e.g. "...pay ... sort code 40 18 20, account 42271818..." - both the sort code and the
    unlabelled account number are regions;
  * 3: OCR'd IBAN lines whose label was misread - the IBAN is a region via the scan.
* **F4 (30 documents, 93 edited field instances):** sort code 30/30, account number 30/30, IBAN 16/16, account name
  17/17 have **both** boxes among the regions of their kind:
  * the hidden original - located by reading the PDF's *previous revision* with the extractor;
  * the visible replacement - the extracted field, which equals the manifest truth in every case.

  The 16 documents with an edited IBAN carry exactly two IBAN regions.
* **Cost:** region work takes a median of 1.8 ms per document (p95 3.0 ms, max 10.3 ms); F4 documents take 8.7 ms
  median (13.9 ms max) including the underlay re-read.

**Round 5 check** (the 30 corpus PDFs with images or annotations plus every 10th other one - 127 documents, 341
truth fields - through `worker.analyse_bytes`):

* no benign document gained a flag (still only `acroform` and `incremental-update`), and no document did region OCR
  or painting: the 24 image PDFs are scans (OCR'd whole) and the 6 annotated ones carry form widgets, which are not
  drawn;
* fields unchanged: the one miss (INV-0855, a scanned account number) is identical under the pre-round-5 code and is
  one of the three scan omissions above;
* median in-process time 0.21 s (unchanged).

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
| Round 3-4 additions per document / page | regions 1.8 ms median (F4 8.7 ms); redacted preview 8.9 ms per page | - |
| Round 5, page with neither images nor annotations | object walk 0.29 ms median (p95 0.40 ms) per page; nothing else | - |
| Round 5, full invoice + header logo (detect, read logo, nothing painted) | - | 0.69-0.72 s (same invoice without the logo: 0.65-0.76 s in the same runs) |
| Round 5, bank details only in a pasted image / only in a `/Circle` appearance | - | 0.67-0.85 s / 0.70-0.73 s |
| Round 5, genuine details in the text layer, new ones in an image (2 confirmation reads per contested field) | - | 1.14-1.40 s |
| Round 5, searchable scan (page image + invisible OCR layer: whole page read as one region) | - | 1.36-1.62 s |
| Round 6, invoice in the standard fonts (the corpus): glyphs vouched for, nothing read | 0 | 0.56 s (unchanged) |
| Round 6, invoice set entirely in an embedded font (24 lines, 0.27 MP read back) | glyph check 0.45-0.64 s | 1.23 s (max 1.29 s) |
| Round 6, lying font (detect, two confirming reads, page re-read at 200 DPI) | - | 1.24 s (max 1.30 s) |
| Round 6, cost model | ~1.4 s of tesseract per MP of lines at 120 DPI; dense full-width page 1.04 MP = 1.53 s | cap 0.6 MP: worst case about +1.1 s |

Target < 3 s per invoice: met for every single-page path; multi-page scans cost ~1.4 s CPU per extra page. Round 5
adds at most its caps: 6 MP of region OCR (~1.5-2 s of tesseract on dense text), a turned re-read within the same 6 MP,
and two confirmation reads per contested field. Anything beyond the caps is painted, not read. Round-2
performance work: tesseract is fed uncompressed netpbm instead of PNG (-0.25 s per OCR call), and ASCII85 image
chains are not re-decoded in triage (they cost ~2 s per scanned page in pure-Python ASCII85).

## 9. Tests (`tests/document`, 424 tests; ~125 s on the shared host)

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
Round 3 added (35 tests):
* `test_document_regions` (19, pure), covering:
  * a second IBAN printed elsewhere, labelled and unlabelled;
  * every phone occurrence, including an unlabelled repeat, and every e-mail address, against pdfplumber's own word
    boxes;
  * every confidential field inside a region of its kind on the 64-invoice synthetic corpus;
  * F4 overlay: hidden and visible boxes, against the factory's drawing positions;
  * underlay construction; bank blocks in all four layouts, lone labels and two separate blocks; account number beside
    a sort code;
  * `unskew_box` against Pillow's rotation; OCR boxes in the preview frame;
  * CropBox frame against PDFium's ink;
  * merge-never-drop bound, de-duplication and widening.

  The phone and overlay tests were mutation-checked: each fails with its mechanism removed.
* `test_document_validation` (13): region page/box/finiteness (`1e999`)/count/kind/extra keys; located field outside
  every region.
* `test_document_sandbox` (2 new, 2 extended): second IBAN + every phone/e-mail end to end; F4 hidden + visible end to
  end; region assertions on the text-layer and PNG/JPEG end-to-end tests.
* `test_document_ocr` (1): a 4.5 degree scan's padded boxes cover 100 % of each value's ink (sensitivity: the
  uncorrected boxes cover < 50 %).

Round 4 added (21 tests):
* `test_document_redact` (15): `normalise_box` fail-closed cases; `pixel_rect` against an oracle written from the
  specification (`factory.padded_rect`); page boxes (regions + located confidential fields only; box missing ->
  whole page); RGB and palette previews painted in place (black added to a palette without it, mode kept, other
  pixels unchanged); a foreign full palette falls back to RGB; an unencodable redaction becomes a fully painted page;
  the parent-side modules (`sandbox`, `validate`, `service`, `redact` geometry) import no Pillow, checked in a fresh
  interpreter.
* `test_document_validation` (6): redacted count (none, too many), missing key, three dimension mismatches, CRC /
  text chunk / trailing data, the joint bound.
* Pixel-level redaction check (`factory.redaction_problems`) on the end-to-end paths: text layer, 2-page (page 2
  byte-identical), F4 overlay, PNG and JPEG OCR (deskewed), and over the unix socket. Mutation-checked: it fails for
  an unredacted image, for unpadded boxes and for over-painting.

Round 6 added (21 tests):
* `test_document_glyphs` (19). Lying fonts are reportlab's bundled Vera with a rewritten cmap (fontTools, already in
  the dev lock); each test first checks that the preview really shows the drawn digits.
  * variant A through the real sandbox: flagged, page read from its rendering, sort code extracted, both values
    painted, redacted preview reads neither;
  * variant B: the visual check overrides both fields to the drawn values;
  * a lying `/ToUnicode` on a non-embedded Helvetica: caught;
  * no false alarm: an honest embedded-font invoice on two layouts (every line read, all fields verified); confusable
    typos ("4O-44-55", "l1223344") raise nothing and are redacted;
  * standard fonts are not read at all;
  * vouching rules on real pdfminer fonts (7 cases, including an embedded program under a standard name) and the
    name-collision rule;
  * fail closed: over the cap, tesseract failing, confirming reads unable to run (values painted).
* `test_document_performance` (2): the embedded-font invoice and the lying font end to end.

Round 5 added (80 tests; documents generated in the tests, no binaries). "Readable" is judged by an independent
reader: tesseract on the served PNG, upscaled 2x (`factory.ocr_text`). Every redaction assertion first checks that
the *unredacted* preview shows the secret, so none is vacuous.
* `test_document_unaccounted` (49):
  * both reviewer PoCs through the real sandbox:
    * the pasted bank-box image: fields extracted, `source="ocr"`, no false flag;
    * the `/Circle` appearance: flagged and extracted;
    * in both, every inked pixel is painted (`factory.unpainted_ink`) and the redacted preview reads nothing.
  * the image as inline image, inside a Form XObject, as 24 tiles, and clipped to its left half;
  * turned 30/90/180 degrees: painted whole, sort code still read;
  * on page 2 only: page 1 byte-identical;
  * on a 200- and a 140-grey panel: read and painted (pixel oracle, since the independent reader fails there too).
  * genuine details in the text layer with new ones in an image: `text-layer-visual-mismatch` flag and warnings,
    text-layer values kept and verified, both painted;
  * a fabricated misread is dropped by `combine`; text over a tinted background image raises nothing;
  * annotation subtypes `/Polygon`, `/Line`, `/FreeText`, unknown and none.
  * annotation flags against what the preview shows:
    * `/Hidden` and `/NoView`: not drawn, nothing painted, byte-identical preview;
    * `/Invisible` and `/OC` OFF: drawn, read and painted.
  * widgets (AcroForm and bare): not drawn, nothing read or painted, no markup flag;
  * fail closed: each of the three caps, OCR failure, deadline (the page painted whole), object walk over its bound;
  * a header logo, with and without text, on a full invoice: no flag, no region on it, all fields verified;
  * a searchable scan without false alarms (`slow`).
  * units: the detection box against the image's ink; the preview's page handle untouched; white-on-white is no
    region; 8-connected components; strict repeat rule; `unrotate_box` against Pillow at 7 angles; `glyph_count`
    (text at 4 angles vs logo/gradient/signature/photo); region-sheet word placement; text-only documents do no
    region work (call counting); a text-layer label paired with a pasted value.
* `test_document_triage` (26): 22 drawing subtypes, including unknown and missing, are flagged; a `/Link` only with
  `/AP`; `/Popup` and `/Widget` are not.
* `test_document_performance` (5): end-to-end latency of the five round-5 variants of s8.3.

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
* **Redaction previews (round 4).**
  * Store and serve `DocumentAnalysis.redacted_page_images` as opaque bytes (already done by the workflow: `<n>.redacted.png`).
  * For any geometry on the server side, import it from `paycheck.document.redact`: the functions are pure, and
    importing them never imports Pillow.
  * Keep Pillow out of the API image; a test guards the document package's parent-side imports.
* **Glyphs that differ from their text layer (round 6).**
  * `text-layer-visual-mismatch` can now also mean that a font draws bank details or a total its text layer does not
    say; the page is then read from its rendering (`ocr_used` true, fields `source="ocr"`).
  * `drawn-content-not-read` can now also mean that text in an embedded font was beyond the glyph check's bound.
  * Workflow limitation 1's "Still visible" list should drop nothing and add the round-6 residuals (text sent to
    the lead).
* **Content drawn without a text layer (round 5).**
  * Pasted images and annotation appearances on text-layer pages are now read, extracted and redacted (s6.6).
  * What could not be read is painted whole, as a `bank_block` region. The warning is `drawn-content-not-read`, or
    `visual-check-unavailable` when tesseract failed or is missing; `page-text-truncated` keeps its original meaning
    (a text layer cut at the word/character bounds).
  * Workflow limitation 1 (`docs/handoff/workflow.md` s10) should be reworded; the text went to the lead.
  * The console label for `markup-annotations` ("Annotations drawn over the page") still fits.
  * `text-layer-visual-mismatch` can now also mean that a pasted image or an annotation shows bank details or a total
    the text layer does not. Feature `pdf_visual_mismatch` / rule R13 apply unchanged.
* **Redaction (workflow, round 3 note, superseded by round 4 for painting).**
  * Redact `sensitive_regions`. They contain every located confidential field box (enforced by the parent
    validator), so the per-field boxes add nothing; keeping them in the union is harmless defence in depth.
  * This closes items 1 and 2 of the workflow's limitation 1: a second IBAN or sort code printed elsewhere, and
    phone numbers after the first.
  * It also covers the overlay case "visible value away from the text-layer box", for the cases in s6.4 rule 3.
  * The pre-existing field boxes were wrong on deskewed scans and on CropBox'd PDFs. Both are fixed (s0), so stored
    boxes from earlier analyses of such documents should be refreshed by re-analysis.

## 11. Limitations and residual risks

* No in-process seccomp/Landlock; when the API is **not** root the worker keeps the API uid and can read whatever that uid can
  (mitigate with the parser-service container or a read-only, secret-free filesystem view).
* Network isolation needs `CAP_SYS_ADMIN`; without it a warning is emitted and the container must provide `--network none`.
* OCR: English only; no orientation detection (pages displayed sideways are not auto-rotated); handwriting unsupported;
  multi-column tables with values far from labels on noisy scans can be missed; low-quality scans fail **closed** only as low
  confidence/omissions, not as errors. Numeric dates are always day-first (US invoices would be misread).
* Visual cross-check needs matching text-layer and PDFium geometry. Since round 3 text-layer boxes are CropBox-relative,
  so this holds for every unrotated page whose visible size both libraries agree on. Pages where they disagree are OCR'd.
  Render-mode-3 detection is indirect (via OCR), not from the content stream.
* Redaction regions do **not** cover:
  * details drawn as vector outlines (paths shaped like glyphs: no text layer, no image);
  * images that are not page objects: inside tiling patterns, Type 3 glyph procedures or soft-mask groups;
  * drawn content that OCR can neither read nor recognise as text (`glyph_count`, s6.6): isoluminant colours on a
    background, handwriting, QR codes and other 2-D barcodes (which can encode an IBAN);
  * turned or stylised text on pages OCR'd as a whole (scans, distrusted text layers): the turned re-read of s6.6
    runs on regions of text-layer pages only;
  * an account name printed without any label;
  * hidden text on `/Rotate`'d pages or on pages whose text-layer geometry disagrees with PDFium. Their *visible*
    content is OCR'd and covered;
  * values an operator types;
  * phone numbers in formats `paycheck.phone` does not recognise.

  A redacted preview must therefore still not be presented as "fully redacted". Images and annotation appearances
  on text-layer pages are covered since round 5 (s6.6): read, or painted whole when they cannot be.
* Round-5 residuals beyond redaction:
  * only labelled drawn values (and MOD-97-valid IBANs) contest the text layer; an unlabelled `nn-nn-nn` in an image
    can be a product code. It is still a region and an alternative;
  * values in turned text are extracted only as far as the turned read and line building recover them (the region is
    painted whole regardless);
  * a document can push drawn content beyond the caps on purpose. That content is then painted and reported
    (`drawn-content-not-read`), but neither extracted nor cross-checked;
  * (closed in round 6: glyphs that differ from their own text layer through the font, s6.7.)
* Round-6 residuals (glyph check, s6.7):
  * it looks for values a reader would act on - sort codes, account numbers, IBANs, phone numbers, e-mail addresses,
    labelled totals. A font that swaps glyphs without showing such a value the text layer lacks is not detected: for
    example an account *name* drawn differently from its text layer (names carry no pattern, and the visual
    cross-check covers sort code, account number, IBAN and total only);
  * a value drawn where the text layer has a *different* confidential value is painted, but only located money fields
    are corrected (by the visual cross-check); an unlabelled one keeps its text-layer reading;
  * unvouched text beyond 0.6 MP per document (roughly two invoice pages; a dense full-width page alone is ~1 MP) is
    not read: reported as `drawn-content-not-read`, neither painted nor cross-checked;
  * glyphs OCR cannot read (stylised, turned within the line) are not detected - the same limit as for any OCR'd
    page;
  * cost: invoices that embed their fonts (most real ones) pay about 0.5 s per invoice page read.
* The parent cannot check that a redacted preview really is redacted: that would need an image decoder in the
  key-holding process, which is exactly what C44 forbids. It checks structure and dimensions only; the pixels are
  the worker's guarantee (tested end to end). A *compromised* worker could emit unredacted bytes - the same power
  as misreporting any field - which the isolation layers (s4) contain.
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

Round 6: no contract change. Reused: risk flag `text-layer-visual-mismatch`; warnings `text-layer-visual-mismatch:<f>`,
`hidden-text-layer-ignored` (the page's text layer was set aside), `drawn-content-not-read`, `visual-check-unavailable`.

Round 5: one additive change, made by the lead: warning `drawn-content-not-read` in `DOCUMENT_WARNINGS`. It marks
drawn content painted whole unread: over the caps, out of budget, unrenderable, or text OCR cannot vouch for.
Everything else is reused. A region painted unread -> `SensitiveRegion(kind="bank_block")` (kinds are advisory;
its content is unknown and may be bank details). `visual-check-unavailable` (tesseract failed or missing),
`text-layer-visual-mismatch` and `markup-annotations` (name kept, scope widened) are unchanged.

Round 4: no contract changes. `DocumentAnalysis.redacted_page_images` is consumed as specified (populated in both sandbox
modes, validated in the parent).

Round 3: no contract changes. `SensitiveRegion` / `ExtractionResult.sensitive_regions` are consumed as specified.
**For the workflow/API owner (resolved in round 4 - the workflow now serves the sandbox's redacted bytes and the
test passes):** `tests/api/test_invoices_pages.py::test_default_preview_has_confidential_regions_blacked_out_in_the_bytes`
now fails, because the worker populates `sensitive_regions`. Its `expected` image blacks out only the field boxes, but
the served image also blacks out the regions; the difference is the new padded `bank_block` over the bank labels,
which is intended. Reproduced: the served bytes equal the original with *fields + `sensitive_regions`* painted, exactly.
Fix in the test: paint `invoice["fields"]` boxes **and** the recorded `sensitive_regions` of page 0 into `expected`.
The invoice number and total remain readable. All other workflow and API tests that touch the parser pass
(`test_redaction`, `test_ingest`, the remaining `test_invoices_pages` tests). `limits.MAX_SENSITIVE_REGIONS`
mirrors the contract's `max_length` (500), and a test asserts the two are equal. Note for the contract owner: `max_length`
must stay >= `HARD_MAX_PAGES` (100), or the merge-never-drop guarantee of s6.4 no longer holds.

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
