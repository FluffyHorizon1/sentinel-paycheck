# ADR-004: Analyse documents in a hostile-content sandbox; serve only sandbox-rendered previews

* **Status:** Accepted (amended 2026-11-25: redacted previews are painted inside the sandbox)
* **Date recorded:** 2026-11-25
* **Deciders:** Team Sentinel (CITY2165)
* **Related:** ADR-001; threats T21, T26, T28, T33; controls C32, C37, C39, C44; [`SECURITY.md`](../SECURITY.md) §7

## Context

Every invoice PDF or image is attacker-supplied (ADV7). Parsing it exercises pdfminer/pdfplumber, pypdf, PDFium
(C++), zlib, libpng/libjpeg and Tesseract — a large body of memory-unsafe or very complex code with a long history of
code-execution and denial-of-service vulnerabilities (MITRE CWE-787, CWE-400, CWE-409). If that code runs in the API
process, one malicious invoice can read the key ring and the database session (T33). Serving the original PDF to the
finance team's browsers would expose their PDF viewers to the same document (T26). Previews must also not leak bank
details to staff who have not asked to see them (T21).

## Decision

1. **Nothing in the API process parses document content.** The API checks size, sniffs magic bytes at offset 0 and
   hashes; analysis happens in a separate worker per document (`paycheck/document/worker.py`, started as `python -I`),
   with `RLIMIT_AS/CPU/NOFILE/FSIZE/CORE`, `PR_SET_NO_NEW_PRIVS`, its own network namespace, a scrubbed environment,
   a private temporary directory, a wall-clock time-out with `killpg`, `PR_SET_PDEATHSIG`, bounded output pipes,
   bounded concurrency and a self-attestation that refuses to parse if the confinement is missing.
2. **In containers the sandbox is a separate service.** The `parser` container has no network
   (`network_mode: none`), no secrets, its own uid, a read-only root file system, `cap_drop: ALL`,
   `no-new-privileges`, the default seccomp profile and pid/memory limits; the API reaches it through a Unix socket
   whose peers are checked with `SO_PEERCRED`. The API image does not contain the PDF, OCR or image libraries at all
   (`requirements/api.in`).
3. **The sandbox's output is hostile.** The parent validates it strictly (`paycheck/document/validate.py`): bounded
   ASCII JSON without duplicate keys or non-finite numbers, pydantic strict models with `extra="forbid"`, identity
   checks (hash, type, size, page count), semantic re-validation of bank details and phone numbers, closed
   vocabularies, and a structural walk of every PNG (chunk CRCs, IHDR bounds, chunk allow-list) without decoding pixels.
4. **Previews only.** Browsers receive PNG renderings made in the sandbox, never the original document. Each page is
   rendered twice: as is, and with every confidential region painted black (`paycheck/document/redact.py`); the
   default view serves only the redacted rendering, and the unredacted one only inside the user's audited reveal
   window (C32). The API stores and serves these as opaque bytes and never decodes an image.

## Consequences

* Positive: code execution in the parser yields a process (or container) with no secrets, no network and no write
  access to anything that matters; the worst it can do is lie about the document, which validation bounds and the
  risk rules (ADR-008) and call-back (ADR-009) do not depend on.
* Positive: the finance team's browsers never open a hostile PDF, and bank details on page images are hidden by
  default.
* Negative: latency — a worker per document costs about 0.5–0.65 s of CPU for a text PDF and 1.4–1.6 s for a scanned
  page ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §7); concurrency is bounded (2 by default).
* Negative: complexity — two execution modes (subprocess for development, Unix-socket service in containers), and a
  deployment detail that matters: the shipped compose file does not pass the API's uid to the parser's `SO_PEERCRED`
  allow-list, so the service refuses the API ([`OPERATIONS.md`](../OPERATIONS.md) §1, item 7).
* Residual: a compromised worker can omit regions or return an unpainted "redacted" preview, as it could misreport
  any value; the parent cannot check pixels without decoding them. Shared-kernel escapes remain (gVisor recommended).

## Alternatives considered

| Option | Why not |
|---|---|
| Parse in the API process (the usual design) | one memory-corruption bug in the document stack compromises the key ring and the database session |
| Render in the browser with PDF.js | moves the hostile document into every user's browser; the server still needs extraction and OCR |
| Content disarm and reconstruction (CDR) or a cloud document-AI service | invoice data and personal data would leave the organisation (UK GDPR transfers, processor contracts, cost); still needs local validation of the result |
| A micro-VM or gVisor per document | stronger isolation (no shared kernel); recommended for production on top of this design, too heavy for the development environment |
| WebAssembly builds of the parsers | promising memory isolation inside one process, but no mature OCR and PDF stack in WASI at the time of writing |
| Client-side masking of previews with CSS overlays | the pixels would still reach the browser; redaction must happen before the bytes leave the server |
