"""Hard resource bounds for the document pipeline (single source of truth).

Every bound here exists because the bytes being parsed are attacker-controlled (CWE-400 uncontrolled resource
consumption, CWE-770 allocation of resources without limits). The parent (API) process and the sandboxed
worker import the same constants, so a bound enforced by the worker is always re-checked by the parent with
the identical value.

Values are deliberately generous for genuine invoices (one to a few A4 pages, a few hundred words each) and
tight enough that a hostile document hits a limit long before it can exhaust the worker's ``RLIMIT_AS``.
"""

from __future__ import annotations

from typing import Final

# --- parent <-> worker protocol ------------------------------------------------------------------------
MAX_REQUEST_HEADER_BYTES: Final = 4096
# One JSON document on the worker's stdout: both PNG sets base64-encoded (IMAGES_TOTAL_MAX_BYTES x 4/3 = 42.7 MiB)
# plus the extraction (< 1 MiB even at every list bound); the parent buffers at most this much per analysis.
MAX_WORKER_OUTPUT_BYTES: Final = 48 * 1024 * 1024
MAX_WORKER_STDERR_BYTES: Final = 64 * 1024  # captured for diagnostics only; never returned to clients
HARD_MAX_PAGES: Final = 100  # absolute ceiling independent of Settings.max_pages

# --- sandbox process limits not covered by Settings -------------------------------------------------------
SANDBOX_NOFILE: Final = 64
SANDBOX_FSIZE_BYTES: Final = 128 * 1024 * 1024  # largest file the worker (or tesseract) may write
SANDBOX_PATH: Final = "/usr/local/bin:/usr/bin:/bin"

# --- page previews ------------------------------------------------------------------------------------------
PREVIEW_DPI: Final = 110
PREVIEW_MAX_DIMENSION: Final = 1400  # px, longest side (A4 at 110 DPI is 910 x 1286)
PREVIEW_MAX_PIXELS: Final = 2_000_000
PREVIEW_MAX_BYTES: Final = 1536 * 1024  # per PNG, after palette/downscale fallbacks
PREVIEW_TOTAL_MAX_BYTES: Final = 24 * 1024 * 1024  # all PNGs of one set (previews, or redacted previews)
IMAGES_TOTAL_MAX_BYTES: Final = 32 * 1024 * 1024  # both sets together (a redacted PNG is about its preview's size)

# --- text and OCR -----------------------------------------------------------------------------------------------
MAX_WORDS_PER_PAGE: Final = 4000
MAX_CHARS_PER_PAGE: Final = 60_000
MAX_WORD_CHARS: Final = 128
MIN_TEXT_CHARS_PER_PAGE: Final = 25  # fewer visible characters than this -> treat the page as scanned
OCR_MAX_RENDER_PIXELS: Final = 24_000_000  # cap on the bitmap handed to tesseract (A4 @ 400 DPI ~ 15.5 MP)
OCR_MIN_WORD_CONFIDENCE: Final = 0.0  # tesseract reports -1 for non-word boxes; those are dropped
IMAGE_MAX_PIXELS: Final = 40_000_000  # Pillow decompression-bomb threshold for PNG/JPEG uploads

# --- static triage ------------------------------------------------------------------------------------------------
TRIAGE_MAX_OBJECTS: Final = 10_000
TRIAGE_MAX_NODES: Final = 400_000  # dictionary/array members visited in the object walk
TRIAGE_MAX_DEPTH: Final = 64
TRIAGE_MAX_STREAM_DECOMPRESSED: Final = 128 * 1024 * 1024  # a single FlateDecode stream
TRIAGE_MAX_TOTAL_DECOMPRESSED: Final = 256 * 1024 * 1024  # all FlateDecode streams together
TRIAGE_MAX_INFO_CHARS: Final = 256

# --- extracted output -------------------------------------------------------------------------------------------
MAX_PHONE_NUMBERS: Final = 20
MAX_WARNINGS: Final = 64
MAX_RISK_FLAGS: Final = 64
MAX_KEYWORD_COUNTS: Final = 64
MAX_FIELD_VALUE_CHARS: Final = 140
# == contracts.ExtractionResult.sensitive_regions max_length. Must stay >= HARD_MAX_PAGES: the last merge level
# leaves one region per page, so the bound never forces a region to be dropped (paycheck.document.regions).
MAX_SENSITIVE_REGIONS: Final = 500
