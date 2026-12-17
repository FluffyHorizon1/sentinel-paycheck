# Reuse declaration: third-party components, standards and AI assistance (WBS 1.7)

| Item | Value |
|---|---|
| Purpose | The proposal's WBS 1.7 "signed reuse table". It declares everything in PayCheck that the team did not write itself, so that (a) licences are honoured (Copyright, Designs and Patents Act 1988; `docs/governance/LEGAL_OBLIGATIONS_REGISTER.md` §3.6), and (b) assessors can see exactly what is original work (academic integrity) |
| Baseline | Lock files and manifests as of 25 November 2026: `requirements/*.txt` (hash-pinned, compiled with Python 3.12) and `frontend/package.json` / `frontend/package-lock.json` (lockfile v3) |
| How licences were determined | Python: `License-Expression`, `License` and classifier metadata of the installed distributions, or the PyPI JSON metadata for the pinned version where it was not installed. npm: the `license` field of each `package-lock.json` entry. System packages: Debian `copyright` files on the build host, or the upstream licence file. Where these sources disagree with a package's bundled licence files, the bundled files prevail. The CycloneDX SBOMs produced in CI (`make sbom`; `supply-chain` job) are the machine-readable complement |
| Distribution status | PayCheck is not distributed outside the team and assessors. Copyleft obligations attach on distribution, so the flags below say what must happen **before** any distribution |

## 1. Runtime components

### 1.1 API image (`requirements/api.txt`, 35 pins; installed by `deploy/Dockerfile.api`)

| Package | Version | Licence | Note |
|---|---|---|---|
| annotated-doc | 0.0.7 | MIT | |
| annotated-types | 0.8.0 | MIT | |
| anyio | 4.16.0 | MIT | |
| argon2-cffi / argon2-cffi-bindings | 25.1.0 / 26.2.0 | MIT / MIT | Password hashing |
| certifi | 2026.11.20 | **MPL-2.0** | Weak copyleft (file-level); unmodified |
| cffi | 2.1.1 | MIT-0 | |
| charset-normalizer | 3.5.3 | MIT | |
| click | 8.5.1 | BSD-3-Clause | |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause | AES-GCM, Ed25519, HKDF |
| dkimpy | 1.1.8 | "BSD-like" (metadata), DFSG-approved | Only sdist on the allow-list (`requirements/sdist-allowlist.txt`) |
| dnspython | 2.9.2 | ISC | |
| fastapi | 0.165.0 | MIT | |
| filelock | 4.3.1 | MIT | |
| h11 | 0.16.0 | MIT | |
| idna | 3.20 | BSD-3-Clause | |
| numpy | 2.5.5 | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 | The manylinux wheel also bundles **libgfortran under GPL-3.0-or-later WITH GCC-exception-3.1** (bundled licence file of the installed numpy 2.5.3 wheel) |
| opentelemetry-api | 1.45.2 | Apache-2.0 | Transitive |
| psycopg / psycopg-binary / psycopg-pool | 3.3.9 / 3.3.9 / 3.3.3 | **LGPL-3.0-only** | Weak copyleft. The binary wheel bundles native libraries (`psycopg_binary.libs`: libpq, libssl/libcrypto, Kerberos, OpenLDAP, SASL, keyutils, libcrypt), each under its own licence |
| pycparser | 3.12 | BSD-3-Clause | |
| pydantic / pydantic-core | 2.14.4 / 2.50.5 | MIT / MIT | |
| pyotp | 2.12.1 | MIT | TOTP |
| python-multipart | 0.0.34 | Apache-2.0 | |
| requests / requests-file | 2.34.2 / 3.0.1 | Apache-2.0 / Apache-2.0 | Transitive (tldextract) |
| segno | 1.6.6 | BSD (classifier) | QR codes |
| starlette | 1.10.0 | BSD-3-Clause | |
| tldextract | 5.4.0 | BSD-3-Clause | Bundles a **Public Suffix List snapshot (MPL-2.0**, version 2025-04-07, per the file header of `tldextract/.tld_set_snapshot`) |
| typing-extensions / typing-inspection | 4.16.0 / 0.4.5 | PSF-2.0 / MIT | |
| urllib3 | 2.8.0 | MIT | |
| uvicorn | 0.54.0 | BSD-3-Clause | |

### 1.2 Parser sandbox image (`requirements/parser.txt`, 16 pins; `deploy/Dockerfile.parser`)

Packages shared with the API lock use the same versions and are not repeated: annotated-types, cffi, charset-normalizer, cryptography, pycparser, pydantic, pydantic-core, typing-extensions, typing-inspection.

| Package | Version | Licence | Note |
|---|---|---|---|
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | |
| pdfminer.six | 20260107 | MIT | |
| pdfplumber | 0.11.11 | MIT | |
| pillow | 13.0.0 | MIT-CMU | |
| pypdf | 7.1.1 | BSD-3-Clause | |
| pypdfium2 | 5.15.2 | "BSD-3-Clause, Apache-2.0, dependency licenses" | Bundles **PDFium** and its dependencies, each under its own licence (see the wheel's licence files) |
| pytesseract | 0.3.13 | Apache-2.0 | |

### 1.3 System software and base images

| Component | Version | Licence | Source of the licence fact |
|---|---|---|---|
| Tesseract OCR and `tesseract-ocr-eng` traineddata | 5.3.4 (build host) | Apache-2.0 | `/usr/share/doc/tesseract-ocr*/copyright` on the build host |
| PostgreSQL | 16 | PostgreSQL Licence | `/usr/share/doc/postgresql-16/copyright` |
| nginx | 1.30 | BSD-2-Clause | nginx.org (Nginx, Inc., n.d.) |
| Base images | `python:3.12-slim-bookworm`, `node:22-bookworm-slim` (build stage only), `debian:bookworm-slim`, `postgres:16-bookworm`, `nginx:1.30-trixie` | Debian packages under many licences, including **GPL** family licences | Not verified per package here. Trivy image SBOMs list them (CI `container` job). Publishing an image would trigger source-availability duties for GPL components |
| Python | 3.12 (images), 3.13 (dev host) | PSF-2.0 | |
| Node.js | 22 (build only; not shipped) | MIT | |
| C++ toolchain (GCC 13, clang 18) | Build only | Not distributed | `native/` uses only the C++ standard library. `native/CMakeLists.txt` has no third-party dependency |

### 1.4 Frontend (shipped bundle)

The production bundle contains **8 packages, all MIT**: `react` 19.3.1, `react-dom` 19.3.1, `react-router` 7.18.7, `scheduler` 0.28.0, `cookie` 1.1.1, `set-cookie-parser` 2.7.3, `csstype` 3.2.4 and `@types/react` 19.3.2 (types only).

### 1.5 Vendored data (shipped)

| Data | Version | Where it is | Licence | Note |
|---|---|---|---|---|
| Unicode `confusables.txt` (UTS #39 *Unicode Security Mechanisms*, §4 "Confusable Detection"), all 6,311 mappings | Version 13.0.0, dated 2020-02-13 01:38:49 GMT; SHA-256 of the file `96f2500ec78fd96f11561d4b40237435dfece70303b1db3c0974138a333aa206` | generated module `paycheck/provenance/confusables_data.py` (shipped in the API image), produced by `python -m paycheck.provenance.confusables_build generate` from the verbatim, gzip-compressed copy `tests/provenance/data/confusables-13.0.0.txt.gz`; the file was taken from the PyPI sdist `confusables-1.2.0.tar.gz` (member `confusables-1.2.0/confusables/assets/confusables.txt`) — only the Unicode data file is used, none of that package's code | Unicode-DFS-2016 (the release's licence), succeeded by Unicode-3.0; notice reproduced in paycheck/provenance/confusables_data.py | Stream B, B10 (full UTS #39 skeleton for lookalike detection). **The licence wording should be confirmed by the module team**: it follows the generated module's header, which reproduces the Unicode License V3 notice; the source file's own header reads "(c) 2020 Unicode(R), Inc." and refers to `http://www.unicode.org/terms_of_use.html`, which was not reviewed here. The notice's presence is tested (`tests/provenance/test_confusables.py::test_generated_module_carries_the_unicode_licence_notice`), as are the file's digest and the generated module (`::test_vendored_source_is_the_pinned_file`, `::test_generated_module_is_exactly_what_the_source_yields`) |
| Unicode 16.0/17.0 confusable mappings that the pinned 13.0.0 file lacks: 68 keys of `DOMAIN_PROTOTYPES` (83 keys in all) — 22 from review round 3 (thorn, eng, Cyrillic dzhe, Armenian ghad and yiwn, twelve Coptic small letters, Devanagari digit three, Malayalam tta, two Myanmar letters, Khmer zero) and 46 added at integration (Coptic dialect-P alef and ni; Tolong Siki, Beria Erfe and the outlined Latin capitals and digits first encoded in Unicode 16.0/17.0) | Facts of the Unicode data, **verified against the official file**: the official Unicode 17.0.0 `confusables.txt` as shipped in ICU 78.3 (github.com/unicode-org/icu, tag `release-78.3`, commit `21d1eb0f306e1141c10931e914dfc038c06121da`, `icu4c/source/data/unidata/confusables.txt`, SHA-256 `091c7f82fc39ef208faf8f94d29c244de99254675e09de163160c810d13ef22a`) | `paycheck/provenance/lookalike.py` (table `DOMAIN_PROTOTYPES`, second and third groups; shipped in the API image) | Unicode data files are licensed under the Unicode License v3 (Unicode-3.0) for 17.0.0. The official file was read to verify and derive the keys; it is **not** vendored or redistributed (only the 83 code-point-to-letter facts are in the source). The first 22 keys were originally taken from a third-party transcription that the provenance owner did not name; they no longer rest on it — each was checked against the official file | Stream B, round 3, B3-8, completed at integration on 2026-11-26. Repeatable check: `python -m paycheck.provenance.confusables_build compare --source <official confusables.txt> --sha256 <digest>` exits 1 if the given release gives any code point a plain-ASCII key the deployed keys do not give; it reports none for 17.0.0 (`tests/provenance/test_confusables.py::test_compare_*`, `tests/provenance/test_lookalike.py::test_official_unicode_17_keys`). Every key is non-ASCII, so ASCII domains are unaffected (`::test_domain_prototypes_never_touch_ascii`). Limit: 217 code points whose key changed between two non-ASCII prototypes are not carried over (relevant only to a supplier whose own domain is a non-ASCII IDN) |

## 2. Development, test and CI components (not shipped)

**Python.** `requirements/dev.txt` has 124 pins. Highlights, with full licences available through the SBOM:

| Group | Packages (version) | Licences |
|---|---|---|
| Testing | pytest 9.2.0; hypothesis 6.170.17; pytest-cov 7.1.0; coverage 7.17.5; httpx 0.28.1 | MIT; **MPL-2.0**; MIT; Apache-2.0; BSD-3-Clause |
| ML and analysis | scikit-learn 1.9.1; scipy 1.18.1; joblib 1.6.0; pandas 3.1.1; matplotlib 3.11.2 | BSD-3-Clause; BSD; BSD-3-Clause; BSD-3-Clause; PSF-based matplotlib licence |
| Corpus generation | reportlab 5.1.1 | BSD |
| Static analysis | ruff 0.17.6; mypy 2.4.1; bandit 1.9.4 | MIT; MIT; Apache-2.0 |
| Supply chain | pip-audit 2.10.1; cyclonedx-bom 9.0.0; pre-commit 4.7.0 | Apache-2.0; Apache-2.0; MIT |
| Linter wrappers | shellcheck-py 0.11.0.1; hadolint-py 2.15.1.3 | MIT (wrappers). The wrapped ShellCheck and hadolint binaries carry their upstream licences, **not verified in this session** |
| Other notable | pathspec 1.1.1; fqdn 1.6.0 | **MPL-2.0**; **MPL-2.0** |

**Semgrep lock** (`requirements/semgrep.txt`):
- semgrep 1.189.0: **LGPL-2.1-or-later** (PyPI metadata).
- face 26.0.1 and peewee 3.19.0: no licence stated in PyPI metadata; **not verified**.
- 6 CVEs in Semgrep's pinned dependencies are accepted until 2027-02-28 as unreachable (`requirements/audit-exceptions.txt`). The opentelemetry-api ReDoS advisories cleared when the pin moved to 1.45.3.

**Build and lock tools.** setuptools 84.2.1 (MIT), wheel 0.48.0 (MIT), pip-tools 7.7.0 (BSD-3-Clause), build 1.6.1 (MIT).

**Test-only package published as an sdist.** authres 1.2.0 (Apache-2.0, per `docs/handoff/provenance.md` §8) is used for the ARC-signing tests (dkimpy's `dkim.arc_sign`). Since the round-2 lock fix it is listed in `requirements/dev.in` and pinned with hashes in `requirements/dev.txt`; because it publishes no wheel it is on the reviewed sdist allow-list (`requirements/sdist-allowlist.txt`: pure Python, no subprocess, network, exec or eval). `idna` is likewise declared directly in `requirements/api.in` now, so `scripts/check_locks.py` passes (`tests/traceability/test_trace_supply_chain.py::test_c50_the_lock_consistency_gate_passes_on_the_repository`).

**Test oracle outside the locks.** The system ICU library (`libicui18n`/`libicuuc` 74, ICU licence) is loaded with `ctypes` by `tests/provenance/test_confusables.py` to compare the UTS #39 skeleton for every assigned code point; it is not a dependency of the application and the comparison is skipped where no ICU with Python's Unicode version is installed.

**npm devDependencies.** The 19 direct dev dependencies in `frontend/package.json` include vite 8.3.8, vitest 5.1.2, typescript 6.0.3, eslint 9.39.5, axe-core 4.14.1 and playwright-core 1.65.1. Across all 337 transitive dev entries the licences are:

| Licence | Entries |
|---|---|
| MIT | 277 |
| Apache-2.0 | 21 |
| MPL-2.0 | 13 (axe-core and lightningcss with its platform binaries) |
| BSD-2-Clause | 9 |
| ISC | 8 |
| BSD-3-Clause | 3 |
| BlueOak-1.0.0 | 3 |
| Python-2.0 | 1 |
| CC0-1.0 | 1 |
| 0BSD | 1 |

These are build and test tooling, not runtime dependencies of the bundle. The production bundle is separately checked for mock code and source maps by `frontend/tests/dist/no-mocks-in-dist.test.ts`.

## 3. Copyleft and attribution flags (action before any distribution)

| Component | Licence | Where | Obligation if distributed |
|---|---|---|---|
| psycopg, psycopg-binary, psycopg-pool | LGPL-3.0-only | API image | Include the licence text, keep the library replaceable, provide or offer its source. Note: psycopg's documentation calls a local (non-binary) installation "the preferred way to install Psycopg for a production site" because it links to system libraries that OS upgrades update (Psycopg, n.d.). This is a patching consideration as well as a licensing one |
| certifi | MPL-2.0 | API image | Unmodified; include the licence and a source pointer |
| Public Suffix List (inside tldextract) | MPL-2.0 | API image | As above |
| libgfortran (inside the numpy wheel) | GPL-3.0-or-later WITH GCC-exception-3.1 | API image | The runtime-library exception applies. Include the licence |
| Debian base-image packages | Various, including GPL | Both images | Provide source or a written offer if images are published |
| Semgrep | LGPL-2.1-or-later | CI only | None while not distributed |
| Unicode `confusables.txt` 13.0.0 (data in `paycheck/provenance/confusables_data.py`) | Unicode-DFS-2016, succeeded by Unicode-3.0 (wording to be confirmed, §1.5) | API image | Keep the copyright and permission notice with all copies (it is reproduced in the generated module); include it in the NOTICE file |
| hypothesis, pathspec, fqdn, axe-core, lightningcss | MPL-2.0 | Dev / CI only | None while not distributed |

**NOTICE file.** Before any distribution, the team must assemble a `NOTICE` file containing the licence texts of all shipped components, including the Apache-2.0 NOTICE contents where present. It can be generated from the CycloneDX SBOMs.

## 4. Inventory discrepancy found while preparing this declaration (resolved)

- **Finding (25 Nov 2026).** The first version of server-side preview redaction (`paycheck/ingest/redaction.py`) imported
  **Pillow** inside the API process, although `requirements/api.in` keeps the PDF/OCR stack (Pillow included) out of the
  API image so that no hostile-content decoder runs in the process that holds the key ring (threat-model control C44).
- **Resolution.** Option (b) was adopted: redacted previews are now rendered **inside the document sandbox**
  (`paycheck/document/redact.py`, returned as `DocumentAnalysis.redacted_page_images`), and the API only stores and serves
  the bytes. `paycheck/ingest/redaction.py` was deleted. A test imports `paycheck.api.app`, serves a page and asserts that
  no Pillow/pypdfium2/pdfminer/pdfplumber/pypdf/pytesseract module was loaded (`tests/api/test_invoices_pages.py`), so
  `requirements/api.txt` correctly pins no Pillow.

## 5. Standards, specifications and test vectors used

| Item | Used for | Where |
|---|---|---|
| RFC 6238 test vector (SHA-1) | TOTP correctness | `tests/security/test_totp_service.py::test_rfc6238_sha1_test_vector` |
| RFC 7677 §3 test vector; RFC 5802 (SCRAM), RFC 4013 (SASLprep) | Client-side SCRAM-SHA-256 verifiers for database role passwords | `tests/security/test_role_password_scram.py::test_rfc7677_test_vector`; `paycheck/db/migrate.py:scram_sha256_verifier` |
| RFC 5652 (CMS SignedData), RFC 5083 / RFC 5084 (AuthEnvelopedData with AES-GCM), via the OpenSSL command line | Signed and encrypted backup sets | `scripts/backup.sh`; `scripts/restore-test.sh` |
| RFC 7208, Appendix A and §7.4 examples | SPF evaluation and macros | `tests/provenance/test_spf.py::test_rfc7208_s7_4_expansion_examples`, `::test_appendix_a2_include_and_redirect` |
| RFC 8463, Appendix A vector | Ed25519 DKIM | `tests/provenance/test_dkim.py::test_rfc8463_appendix_a_vector` |
| RFC 6376 (DKIM), RFC 7489 (DMARC), RFC 8617 (ARC), RFC 8601 (Authentication-Results), RFC 5322 / RFC 2047 (messages), RFC 8301 (crypto updates) | Provenance analyser design | `paycheck/provenance/`; `docs/handoff/provenance.md` |
| RFC 5737 / RFC 3849 documentation address ranges; Ofcom drama telephone ranges; `.example` (corpus) | Guarantees the corpus is fictional | `data/corpus/CORPUS_CARD.md` |
| RFC 5869 (HKDF), RFC 9106 (Argon2), RFC 8032 (Ed25519), RFC 2104 (HMAC), NIST SP 800-38D (GCM), NIST SP 800-63B rev. 4 | Cryptography and password policy | `paycheck/crypto/`; `paycheck/auth/` |
| ISO 13616 / ISO 7064 MOD 97-10 (IBAN); HMRC VAT check digits | Field validation | `paycheck/banking.py` |
| Unicode UTS #39 (*Unicode Security Mechanisms*), skeleton algorithm and `confusables.txt` 13.0.0 | Lookalike detection on the full skeleton (stream B, B10): NFD, removal of default-ignorables, prototype substitution, NFD (`paycheck/provenance/confusables.py`, `paycheck/provenance/lookalike.py:skeleton`); verified equal to ICU 74.2 for every code point assigned in Unicode 15.1 | Data and licence: §1.5. What Unicode 16.0/17.0 added for look-alikes of ASCII is covered by 68 keys verified against the official 17.0.0 file (§1.5; `docs/handoff/provenance.md` §0, round 3) |
| Password blocklist (323 lines) | Built from "recurring top entries of public breach-frequency lists (e.g. the NCSC/HIBP '100k most used' list, RockYou-derived rankings)" (file header) | `paycheck/auth/data/common_passwords.txt`. The team should record the exact source lists and their terms. **Not verified** here |
| OWASP ASVS 4.0.3; CIS Docker Benchmark; NIST SP 800-190; OpenSSF compiler hardening guide | Security design references | `docs/handoff/security-core.md` §5; `deploy/README.md` |
| WCAG 2.2 | Accessibility target | `frontend/ACCESSIBILITY.md` |
| ISO/IEC 27005:2022; NIST SP 800-30 Rev. 1; ISO/IEC 27001:2022 Annex A; Cyber Essentials v3.3; PTES; ISO/IEC/IEEE 29148:2018; ICO DPIA template | Governance pack | `docs/governance/` |
| Methods reproduced from the literature (algorithms, not code): Saabas contributions; Isolation Forest; isotonic calibration; Wilson and McNemar statistics; datasheets for datasets | ML and evaluation | Cited in the docstrings of `paycheck/ml/*.py` and in `docs/handoff/ml.md` |

No public fraud dataset was used: the evaluation is on the team's synthetic corpus. The proposal's planned "comparison experiment against a public fraud dataset" (WBS 4.5) is therefore **not** reflected in the code at this baseline.

## 6. AI-assistance disclosure

**Statement.** Substantial portions of PayCheck's source code, tests and documentation were produced with an AI coding assistant (Anthropic's Claude, used through Claude Code) working under the team's direction. This includes the governance documents in `docs/governance/`, this declaration and `docs/REQUIREMENTS.md`.

- **The team's direction** included choosing the project, the architecture and scope (the proposal), component briefs and contracts, and the review, testing and acceptance decisions.
- **AI-generated material is not presented as unaided human work.** It must be declared according to the university's academic-integrity policy and the module's rules on generative-AI use, which take precedence over anything stated here.
- **Legal facts.** The legal and regulatory facts in the governance pack were checked against the primary or authoritative sources cited in each document, on 25 November 2026. The team remains responsible for re-checking them before submission.
- **The security reviews were AI-performed as well.** The reviews logged in `docs/SECURITY_REVIEWS.md` (two reviewer streams, three attack rounds and a verification round) were carried out by AI agents with read-only access to the repository, directed by the integrator — not by accredited human penetration testers. "Independent" there means independent of the sessions that wrote the code under review, not independent of the tooling. That document states the limits of the assurance; a human review is recommended before any real use.

**What each member must declare.** Each member describes their own contribution and how they used, checked and understood the AI-assisted material, in their own words. This document does not attribute work to individuals.

| Member | Statement of own contribution and use of AI assistance (in own words) | Signature | Date |
|---|---|---|---|
| Finnian | | ______________________ | __________ |
| Cameron | | ______________________ | __________ |
| Dawid | | ______________________ | __________ |

## 7. Sign-off of the reuse table

By signing, each member confirms that, to the best of their knowledge, the third-party components, data and standards listed above are complete for the baseline stated, and that the AI-assistance disclosure in §6 is accurate.

| Role | Name | Signature | Date |
|---|---|---|---|
| Team member | Finnian | ______________________ | __________ |
| Team member | Cameron | ______________________ | __________ |
| Team member | Dawid | ______________________ | __________ |
| Acknowledged by (module lead or assessor) | ______________________ | ______________________ | __________ |

## References

Accessed 25 November 2026.

- Copyright, Designs and Patents Act 1988, c. 48. Available at: https://www.legislation.gov.uk/ukpga/1988/48/section/3
- Nginx, Inc. (n.d.) *nginx LICENSE*. Available at: https://nginx.org/LICENSE
- Psycopg (n.d.) *Installation*. Available at: https://www.psycopg.org/psycopg3/docs/basic/install.html
