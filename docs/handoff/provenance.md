# Handoff: email provenance verifier (`paycheck.provenance`)

**Status:** complete (version 1.2: ARC boundary trust for T43, address matching, settings wiring, and
attachment digests for F9). 748 tests (747 pass, 1 environment-dependent skip) in 15–30 s on the shared host. `ruff check` and `bandit -q -r` report nothing on
`paycheck/provenance` and `tests/provenance`. The verifier agrees with `data/corpus/expectations.jsonl` on every
compared field for all 920 corpus emails. No shared file was edited. `authres` was installed for tests only
(section 8).

## 1. Public API

| Module | API |
|---|---|
| `__init__` | `analyse_message(raw, *, directory, resolver, registry, settings, now) -> ProvenanceReport` (conforms to `AnalyseMessage`); `ANALYSER_VERSION = "paycheck-provenance/1.2.0"`; `NEW_DOMAIN_DAYS = 90`; fills `attachment_sha256` |
| `dns` | `FixtureResolver(records, servfail)`, `.from_dict(doc)`, `.from_path(p)`; `LiveResolver(nameservers=None, timeout_s=2.0, retries=1, max_cname_chain=8)`; `CountingResolver(inner, max_queries=128, time_budget_s=10.0)` with `.stage(reserve=, max_queries=, time_budget_s=) -> StageResolver`; `resolver_from_settings(settings)` (uses `dns_nameservers`, `dns_timeout_s`); `stage_time_budget(settings, spf=False)` |
| `registry` | `FixtureRegistry(domains)`, `.from_dict`, `.from_path`; `RdapRegistry(bootstrap=None, client=None, timeout_s=3.0, max_bytes=256 KiB)`; `NullRegistry()`; `registry_from_settings(settings)` (switches on `settings.effective_registry_mode`) |
| `arc` | `verify_arc(raw, resolver, *, now) -> ArcVerdict(status, instances, sealer, sealed_at, aar, reason)` (RFC 8617 s5.2); `claimed_sealer(headers)` |
| `trust` | `assess_boundary(raw, parsed, boundary, settings, resolver, *, now) -> BoundaryAssessment(trust, evidence, contradiction, reason)` |
| `message` | `parse_message(raw, settings) -> ParsedMessage` (incl. `attachment_sha256`); `parse_address_list(value)`; `decode_rfc2047`; `find_embedded_addresses`; `decode_payload(data, cte)`; `is_attachment(...)`; `parameter(params, name)` (RFC 2231) |
| `received` | `parse_received(field)`; `find_boundary(headers, boundary_hosts) -> Boundary` |
| `authres` | `evaluate_trust(headers, trusted_ids, trusted_index)`; `parse_authentication_results(field)` |
| `spf` | `check_spf(ip, mail_from, helo, resolver, *, now, receiver) -> SpfEvaluation` (`.outcome() -> SpfOutcome`) |
| `dkim` | `verify_dkim(raw, resolver, *, now, from_domain=None) -> tuple[DkimSignatureOutcome, ...]` |
| `dmarc` | `evaluate_dmarc(from_domain, *, from_ambiguous, spf, dkim, resolver) -> DmarcEvaluation` (has `.outcome`, `.record_domain`, `.effective_policy`) |
| `lookalike` | `find_lookalike(candidate, directory_domains) -> LookalikeMatch \| None`; `skeleton`; `osa_distance`; `HOLD_THRESHOLD = 0.75` |
| `language` | `analyse_language(subject, body) -> LanguageFindings` |
| `headers` | `analyse_headers(...) -> HeaderFindings`; `envelope_sender(...)`; `FREE_WEBMAIL_DOMAINS` |
| `domains` | `normalise_domain`, `org_domain` (PSL), `split_domain`, `to_unicode`, `is_mixed_script` |

`analyse_message` raises only `PayloadTooLarge` (and `TypeError` if `raw` is not bytes-like). `now` is the
arrival time: a naive value is read as UTC, and `analysed_at` is set to it so that corpus replay is
deterministic. Each stage runs under a guard. If a stage throws, the guard substitutes a fail-closed fallback
(`permerror` or unknown) and logs only the stage name and exception type. The fuzz tests check that no guard
fires during the fuzz runs.

## 2. Trust model

* **Boundary.** The trusted field is the topmost `Received` whose `by` host is in `settings.boundary_mta_hosts`.
  Only the top 25 trace fields are searched, because our MTA always prepends. If that field shows an internal
  client (loopback, RFC 1918, link-local or ULA, i.e. a content filter re-injecting the message), the search
  follows contiguous boundary hops downwards, at most 5. "Internal" uses explicit network lists, **not**
  `ipaddress.is_private`: that is `True` for the RFC 5737 ranges the corpus uses for *external* senders.
* **Client IP and HELO.** Both are read from the MTA's own TCP-info comment and never from the HELO token. A
  HELO of `[192.0.2.10]` or `x(unknown[192.0.2.10])` therefore cannot inject an address. Supported formats:
  Postfix, Sendmail, Gmail, Exchange (on-premises and Online), Exim and qmail.
* **Envelope sender (SPF identity).** Taken from the first of these that exists: a Return-Path above the
  boundary (RFC 5321 s4.4), `smtp.mailfrom` in a trusted A-R, `Received-SPF envelope-from`, or Exim's
  `(envelope-from)` comment. If none exists, the SPF result is `none` ("unknown means not authenticated").
* **Authentication-Results** (RFC 8601 s5). Honoured only when the authserv-id is in
  `trusted_authserv_ids` **and** the field sits above the boundary. Even then it only corroborates: it is
  appended to the SPF explanation and never changes a result. Every other A-R field is counted in
  `untrusted_auth_results_ignored`. Those fields are checked with one linear regex and never parsed, so a flood
  of them is cheap.
* **Boundary trust (threat T43, `trust.py`).** `HeaderFindings.boundary_trust` is `sealed` only when all of these
  hold: the ARC chain validates (RFC 8617 s5.2); the most recent ARC-Seal's `d=` is in `arc_trusted_sealers`;
  its ARC-Authentication-Results (AAR) authserv-id is in `trusted_authserv_ids`; and the AAR records the SMTP
  client address (`policy.iprev`, RFC 8601 s2.7.3 and Appendix B.4, or the common unregistered `smtp.remote-ip`),
  and that address equals the one in the boundary Received field. It is `absent` when there is no boundary
  Received, and `uploaded` otherwise. A trusted, valid seal that records a *different* address means the
  trace was edited after sealing. That sets a header anomaly, and SPF is not evaluated in either mode. SPF
  inputs then come from this table:

  | trust | `uploaded-headers` (default) | `arc-required` |
  |---|---|---|
  | sealed | sealed address; sealed `smtp.mailfrom` / `smtp.helo`, else Return-Path / Received | sealed address, MAIL FROM and HELO only |
  | uploaded | boundary Received and Return-Path (version 1) | SPF `none`, "boundary headers not sealed", no client IP; DMARC through aligned DKIM only |
  | contradicted | SPF `none`, "boundary Received contradicts the ARC seal" | as unsealed |
  | absent | SPF `none` (no client address) | same |

  In `arc-required` mode, boundary A-R fields that would otherwise be trusted are counted in
  `untrusted_auth_results_ignored`. They are not counted as injection anomalies, because they sit where our MTA
  writes them. The sealed AAR takes their place as corroboration. The Message-ID/HELO corroboration and the
  Date-skew reference still read the unsealed Received field, with the seal's HELO and `t=` preferred. Their
  other input is written by the sender, so forging the trace can only hide an anomaly the forger could avoid
  anyway. Dropping them raised HEADER_ANOMALY on 666 of the 920 corpus emails.
* **Supplier match.** An exact verified sender address from `SupplierDirectory.addresses` is tried first: local
  part case-insensitive, domain as A-label or U-label, with no folding of dots or `+tags`. This is the only way
  a sole trader on webmail can match. Otherwise the match is a verified domain with the same Organizational
  Domain, and never a webmail domain. An address that names a supplier other than its domain's is a conflict,
  and no supplier is matched. A match says who the message *claims* to be from; DMARC decides authenticity,
  so a spoofed sole-trader address matches *and* gets `DMARC_FAIL`.

**Enabling `arc-required`.** The boundary MTA must do three things:
1. ARC-seal inbound mail **once**, on the internet-facing listener (not again after content-filter
   re-injection; a sealed internal address is reported `uploaded`, without an anomaly).
2. Seal with a key under a domain in `arc_trusted_sealers`. Keep retired keys published for as long as
   messages may be re-analysed.
3. Write `iprev=... policy.iprev=<client IP>` and `spf=... smtp.mailfrom=<MAIL FROM>` into its
   Authentication-Results. Check what the MTA actually writes: many stacks record the client address only
   inside A-R comments, which PayCheck never parses. The unregistered `smtp.remote-ip` property is also
   accepted.

Corpus impact of switching mode without seals: SPF becomes `none` for all 920 emails, 19 DMARC passes that
relied on SPF alignment become `DMARC_FAIL`, and 70 `SPF_FAIL` codes disappear. Header anomalies do not change.

## 3. Design decisions, with standards and security rationale

**SPF (RFC 7208).**
* Implements the whole of `check_host()`.
* The record syntax is validated before evaluation (s4.6).
* The 10-term and 2-void-lookup limits are global across includes and redirects. Voids are counted per term.
* More than 10 MX names is `permerror`.
* Macros follow s7, including the s7.4 examples (tested), URL escaping and truncation to 253 characters.
* `exp=` text is computed but **not persisted**, because the sender controls it.

Two deliberate deviations, both fail-closed:
1. `ptr` is never queried and is treated as non-matching. A top-level `pass` that depended on a `ptr` reached
   under a non-`+` qualifier path (`-ptr`, or `ptr` inside `-include`), or on `%{p}`, is downgraded to
   `neutral`. Otherwise a non-match could turn a true `fail` into `pass`.
2. A target name that is malformed after macro expansion gives `permerror`, not "no match" (s4.8 leaves this
   open). "No match" could fall through to `+all`.

**DKIM (RFC 6376, RFC 8301, RFC 8463).** dkimpy 1.1.8 was profiled empirically. The assumptions are pinned in
`TestDkimpyAssumptions`, so an upgrade that changes them fails loudly.
* **Time checks.** dkimpy checks `t=`/`x=` against the wall clock, so we call `DKIM.verify_sig()` after our own
  checks against `now` (s3.5: verification time = time first received).
* **Policy dkimpy does not enforce.** dkimpy accepts `rsa-sha1` and an `h=` without From. We return `fail` for
  rsa-sha1 (RFC 8301 s3.1) and `permerror` for an unsigned From (s6.1.1).
* **DNS errors.** dkimpy hides DNS errors as `False`. Our `dnsfunc` (`KeyFetcher`) is backed by `DnsResolver`
  and maps servfail to `temperror` and a missing key to `permerror`.
* **Ed25519.** dkimpy can only do Ed25519 with PyNaCl, which is not a dependency. Ed25519-SHA256 is verified
  with `cryptography` over the digest from dkimpy's own canonicalisation. This passes the RFC 8463 Appendix A
  vector, and a test proves the digest matches what dkimpy verifies for RSA. **Neither PyNaCl nor the corpus
  `install_ed25519_adapter()` is needed.**
* **Keys.** RSA below 1024 bits is `fail`. RSA above 8192 bits, or with an implausible exponent, is `permerror`;
  this bounds attacker-chosen modular exponentiation. Key-record `h=`, `s=` and `t=s` are enforced. `t=y` is
  noted in `reason` only.
* **`x=`, `t=` and `l=`.** `x=` in the past is `fail`. `t=` more than 15 minutes in the future is `fail`. With
  `l=`, unsigned content after the signed prefix is `policy` (s8.2): it would let anyone append "new bank
  details" to a genuinely signed message.
* **Signature budget.** At most 5 signatures are verified, choosing From-aligned `d=` first. Header fields not
  named in any `h=` are dropped before dkimpy runs; selection is per name, so this does not change results. The
  signed set is capped at 256 KiB.
* **Errors.** Every exception becomes `permerror`, and dkimpy's logger is silenced because it logs header and
  key material.

**ARC (RFC 8617, `arc.py`).** The validator follows RFC 8617 s5.2:
* Up to 50 sets, with the instance tag as the leading tag (ABNF of s4.1.1–s4.1.3).
* Exactly one AAR/AMS/AS per instance, instances 1..N, `cv=none` at i=1 and `cv=pass` above.
* The top AS must not report `cv=fail`, and an AS with `h=` or `bh=` fails.
* The newest AMS must verify, with DKIM semantics: `c=` defaults to simple/simple, ARC fields must not be
  signed, From must be signed, and content after `l=` is rejected.
* Every AS must verify, newest first, over the sets ordered **by instance**, AAR/AMS/AS within a set
  (s5.1.1), with relaxed canonicalisation.
* Every error is `fail`, DNS errors included (s5.2.1). Keys follow the DKIM policy: RFC 8301 rejects rsa-sha1
  and keys under 1024 bits.

dkimpy 1.1.8's `arc_verify` is not called at runtime. `TestDkimpyArcAssumptions` pins why:
* it checks `t=`/`x=` against the wall clock;
* it rejects Ed25519, because its ARC table holds only rsa-sha256 although RFC 8617 imports RFC 8463;
* it hides DNS failures as `False`;
* it has no 50-set limit (it accepts 51 sets);
* it defaults a missing AMS `c=` to relaxed;
* it selects the fields an AS covers *by position*, so it rejects validly sealed sets once they are reordered;
* it validates every AMS, finds the AMS by a `" i=N;"` substring, and reads `i=` anywhere in the value.

Each signature is checked the way DKIM is. RSA goes through dkimpy `verify_sig` with the DnsResolver-backed
`KeyFetcher` and a policy-checked key; for an AS, dkimpy gets the fields ordered by instance, so that its
positional selection matches s5.1.1. Ed25519 goes through `cryptography` over dkimpy's canonicalisation. The
tests cross-check RSA chains against `arc_verify` in both directions, and seals made by `dkim.arc_sign` verify.

The chain is validated only when the newest seal *claims* a trusted sealer. Unsealed mail and seals by others
cost no DNS, and a forged seal costs one key lookup under our own domain. Limits: 5 key lookups and 256 KiB of
ARC fields per message.

**Why the seal must be bound to the trace.** The AS covers only ARC fields. The AMS covers its `h=` fields,
never the boundary Received: bottom-up selection, RFC 6376 s5.4.2, would require signing every Received. So
an insider can take a fraudulent message that our MTA genuinely sealed (recording `spf=fail` for the real
address), rewrite the Received address to one the supplier's SPF record authorises, and keep a valid seal.
Recomputed SPF would then pass, and DMARC would pass through SPF alignment. Rewriting only the Return-Path
works the same way through shared platforms that the supplier's SPF record includes. Hence the address
binding and the sealed MAIL FROM. `test_trust.py` demonstrates both attacks, and also that they succeed
against unsealed mail in `uploaded-headers` mode.

**DNS budget.** `dns_max_queries_per_message` (default 40) bounds the upstream queries for each message.
* **Reservations.** Each stage gets a `StageResolver` view: ARC (at most 5), then SPF, then DKIM, then DMARC.
  A stage may spend the budget only down to what later stages need (5 DKIM keys, 2 DMARC records). Otherwise
  an attacker-chosen MAIL FROM whose SPF record costs 111 lookups (within RFC 7208 limits) could starve the
  DMARC lookup of a spoofed From domain. That would turn `fail` into `temperror` and drop `DMARC_FAIL`.
  `TestDnsBudget` covers this case.
* **Time.** Time budgets are per stage, so a slow nameserver on the sender's side cannot starve later stages
  either: SPF gets max(20 s, 4 × `dns_timeout_s`) (RFC 7208 s4.6.4 asks for at least 20 s), and the other
  stages get max(10 s, 4 × `dns_timeout_s`).
* **Corpus.** Corpus mail needs at most 6 queries (mean 3.9), and reports are identical with budgets of 40
  and 200.

**DMARC (RFC 7489).**
* Discovery follows s6.6.3: the From domain, then the Organizational Domain only if the From domain has no
  record. Several records means no policy. Invalid `p`/`sp` becomes `p=none` if there is a valid `rua`,
  otherwise the record is ignored.
* Parsing is lenient on version case and `p` position. This only *adds* enforcement.
* A missing From, several From fields or several mailboxes give `permerror` (s6.6.1).
* `record_domain` is where the record was found. `effective_policy` is `p=` for a record at the From domain,
  and `sp=` (falling back to `p=`) when an Organizational Domain record governs a subdomain (s6.6.3).
* The PSL comes from tldextract's offline snapshot (`suffix_list_urls=()`, `cache_dir=None`, verified with
  sockets disabled). It includes the private section, so `a.github.io` ≠ `b.github.io`, and applies the PSL
  default rule `*` that tldextract omits (so `.example` names work).

**Message parsing.**
* Limits: 500 fields; 998-octet lines flagged; fields cut at 16 KiB; MIME depth 10 and 100 parts, walked
  iteratively; 256 KiB of text; allow-listed charsets (no punycode, idna or utf-7); at most 8 From/Reply-To
  fields parsed.
* Addresses follow MUA semantics. The stdlib parser runs as a **differential oracle**, and the *union* of both
  readings is kept. `accounts@acme… <attacker@…>` therefore shows up as two mailboxes and DMARC `permerror`,
  instead of trusting either reading.
* Encoded words are never decoded inside an addr-spec (RFC 2047 s5). The decoded From value is still scanned
  for embedded addresses, which catches Mailsploit-style tricks.
* **Attachment digests (F9).** `attachment_sha256` lists distinct lower-case hex SHA-256 values in MIME order,
  at most 100.
  * **What counts as an attachment.** A leaf part counts if any of these hold:
    * its Content-Disposition is `attachment`;
    * its disposition is unrecognised, which RFC 2183 s2.8 says to treat as an attachment;
    * it names a non-blank file, through Content-Disposition `filename` or the legacy Content-Type `name`,
      after RFC 2231 extended-value and continuation decoding.
  * **Decoding.** Payloads are decoded exactly:
    * base64 per RFC 2045 s6.8: characters outside the alphabet are ignored and the first `=` ends the data.
      Python's `a2b_base64` keeps decoding past padding, so it is not used;
    * quoted-printable;
    * 7bit/8bit/binary as-is, without the CRLF before the boundary (RFC 2046 s5.1.1).
  * **Skipped:** unknown transfer encodings (opaque per RFC 2045 s6.4), truncated base64 and empty payloads.
  * **Attached messages.** An attached `message/rfc822` is hashed if it is an attachment itself, and is
    walked for its own attachments (base64-wrapped ones too).
  * **Bounds.** The depth/part bounds apply; attachments past them are not listed, which is fail-closed.
    Decoding a 1.4 MB attachment takes about 17 ms.

**Headers.**
* Mismatches use the PSL organisation.
* Free-webmail senders never match a supplier, even if the ledger lists `gmail.com`.
* A Message-ID mismatch counts only if the msg-id is malformed or host-local (`.local`, `localhost`, ...), or
  its organisation is neither the From organisation, a known platform, nor infrastructure that handled the
  message (trusted HELO, a verifying `d=`, or the envelope sender). RFC 5322 s3.6.4 says the msg-id names the
  generating host. Before this rule, 78% of benign corpus mail was flagged; after it, 5%.
* `anomaly_count` counts the seven specified criteria plus three extensions: no parseable From (RFC 5322
  s3.6), a parser safety limit hit, and a boundary Received that contradicts our own ARC seal.

**Reason codes.**
* SPF_FAIL = fail or softfail.
* DKIM_FAIL = some signature did not verify (fail, permerror, temperror, neutral or policy) and none passed
  aligned with From.
* DMARC_FAIL = fail or permerror.
* DMARC_WEAK_POLICY = no record, or effective policy `none` (effective means `sp` for a subdomain covered by
  the organisation's record).
* SENDER_DOMAIN_UNKNOWN = no matched supplier.
* LOOKALIKE_DOMAIN = score ≥ 0.75.
* NEW_DOMAIN = age < 90 days.
* URGENCY_LANGUAGE = urgency score ≥ 0.5.
* Codes are emitted in enum order.

## 4. Scoring formulae

**Lookalike.**

`score = min(0.99, max_t B_t + 0.03·mixed_script + 0.02·[≥2 technique families])`

When a label technique coincides with a suffix change, its base is lowered by 0.04. `L` is the length of the
supplier label.

| Technique | B |
|---|---|
| homoglyph (UTS #39-style skeleton: diacritic folding, Cyrillic/Greek/Armenian map, `rn→m vv→w cl→d`, then `0→o 1/i→l 5→s`) | 0.95 (0.97 IDN; 0.72 ASCII-only with L ≤ 4) |
| tld_swap | 0.90 (0.82 if L ≤ 4) |
| hyphenation | 0.90 |
| subdomain_embedding | 0.92 full domain / 0.86 label |
| combosquat | 0.88 lure words only / 0.84 lure + one typo / 0.60 other words when L ≥ 8 |
| typo d=1, fat-finger (transposition, repetition, keyboard, bitsquat) | 0.90 / 0.86 / 0.62 for L ≥ 7 / 5–6 / ≤ 4 |
| typo d=1, other edits | 0.88 / 0.84 / 0.70 / 0.45 for L ≥ 10 / 7–9 / 5–6 / ≤ 4 |
| typo d=2 | 0.76 / 0.66 / 0.50 for L ≥ 14 / 10–13 / 7–9 |

A typo only counts if every hyphen token it changes keeps at least ⅔ of its characters, so
`north-west` vs `north-east` is not a typo. Matches under 0.5 are not reported.

Calibration: cheap attacks that look near-identical score ≥ 0.75, while patterns that also occur between
unrelated firms (short names, two edits, non-lure words) stay below it. Evidence:
* 34 attack patterns, all ≥ 0.75.
* 62 distinct UK SME domains, 3,782 ordered pairs, no match at all.
* Corpus: 30/30 lookalikes held and 0 of the other 890 emails.
* A documented trade-off: one edit in a long word (`plymouth-print` vs `plymouth-paint`) does hold. The string
  alone cannot tell this from typosquatting, so the callback resolves it.

**Urgency.** `urgency_score = 1 − exp(−S/2)`, where `S` is the sum of the weights of distinct lexicon terms.
A longer phrase subsumes the shorter ones inside it. Disclaimer-style "confidential" weighs 0.3.

**Bank change.** Either an explicit phrase, or a change word within 6 tokens of a bank object. Negation is
scoped to the same sentence and up to 6 tokens back; the corpus showed the standard "we will never notify you
of a change to our bank details" footer needs the wider window. Outputs are lexicon terms only, never body
text.

## 5. Verification evidence

* **Tests:** 748 in total. SPF 110, lookalike 81, analyse 75, DKIM 73, message 64, DNS 58, ARC 48,
  attachments 43, domains 37, DMARC 37, received 31, registry 27, trust 26, language 23, fuzz 9 (2,700
  hypothesis cases), corpus 4, performance 2.
* **Attachment cross-check:** attachment digests are compared with the standard library's MIME parser on
  messages generated by `EmailMessage`. That covers base64, quoted-printable, 7bit and RFC 2231 names. The
  suite runs 200 cases; outside it, 12,000 seeded and 3,000 randomised cases found one discrepancy, now fixed:
  a filename that decodes to whitespace. Another 3,000 mutation cases ran clean. Also included: the RFC 7208 Appendix A and s7.4 vectors and the RFC 8463 vector. ARC
  seals come from an independent RFC 8617 sealer in the testkit (RSA and Ed25519), cross-checked with dkimpy
  `arc_verify`, and from `dkim.arc_sign`.
* **Environment-aware tests:** two tests skip depending on the environment:
  * `test_dkimpy_cannot_verify_ed25519_without_pynacl` skips when `nacl` is importable or the corpus adapter
    has set `dkim.nacl`. A companion test makes `dkim.nacl` explode, to prove PayCheck never uses it.
  * `test_arc_sign_requires_authres` skips when `authres` is installed.
  The `dkim.arc_sign` tests use `importorskip("authres")`.
* **Corpus conformance:** 920 emails, 0 mismatches on SPF result, IP and identity, per-signature DKIM,
  aligned-DKIM, DMARC result and policy, From and Reply-To, and A-R counts. Every corpus email reports
  `boundary_trust="uploaded"` (now asserted). Each email lists exactly one attachment digest, and it equals
  the manifest `document_sha256` for all 920 (also re-hashed from the document files). Benign rates: LOOKALIKE, DMARC_FAIL, DISPLAY_NAME_SPOOF and
  SENDER_DOMAIN_UNKNOWN are all 0%. Spoofs: SPF_FAIL 100%, DMARC_FAIL 80%; the rest publish no DMARC record.
* **Fuzzing:** randomised campaigns outside the suite, run under a time and memory watchdog, found a real
  **infinite loop** in version 1: a 437-byte input put a `:` after an angle-addr in the address tokenizer. It
  is fixed and mutation-tested. ARC has two derandomised suite properties:
  * mutated sealed emails analysed in `arc-required` mode raise nothing, fire no guard, and yield SPF on the
    sealed address only while `sealed`, otherwise no address;
  * the validator is total.
  A further 2,500 randomised cases per mode ran clean.
* **Performance:** a typical message takes 2.5–6.6 ms median against the 50 ms target. Validating an ARC seal
  adds about 4.5 ms. A forged seal on a 1.5 MB body costs about 160 ms in total. Header floods in a 2 MiB
  message take about 30–60 ms.

## 6. Limitations and residual risks

1. **Critical in `uploaded-headers` mode (the default): uploaded `.eml` files are attacker-controllable as a
   whole (T43).** A crafted upload can forge the boundary `Received` and Return-Path, so SPF, and DMARC
   through SPF, can be made to *pass*. `boundary_trust="uploaded"` now marks every such report.
   * **Mitigation implemented:** `arc-required` mode with our own ARC seal (section 2). It needs the MTA
     configuration listed there.
   * **Other mitigations:** ingest from the mailbox server (journaling or IMAP); weight `dkim_aligned_pass`
     above `spf_pass`.
   * **Valid seals are honoured in both modes,** including the "contradicted" outcome.
2. **ARC residual risks.**
   * Validation follows RFC 8617 fully, so a lower-instance key rotated before re-analysis fails the chain.
     This is fail-closed. Trusting our own sealer's `cv=` instead would avoid it, but deviates from the RFC.
   * Sets with two signing algorithms per instance are rejected (s5.2 step 3A).
   * Sealed verdicts are corroboration only. SPF is recomputed from the sealed inputs, so DNS changes after
     arrival can change the result.
3. `ptr` and `%{p}` are never evaluated. Legitimate `ptr`-dependent records may fail, by design.
4. LiveResolver does not validate DNSSEC. Point `dns_nameservers` at a local validating resolver.
5. The PSL snapshot ages with the tldextract version. The Message-ID platform list and webmail list need
   maintenance.
6. Forwarded mail's honest A-R claiming `pass` counts as an anomaly. This is the corpus's 40 hard negatives,
   as specified.
7. The language lexicon is English only and easily evaded. It is supplementary; the ledger mandate check is
   the primary control.
8. Display-name matching on generic supplier names can produce false positives. Names under 5 characters are
   ignored. Address matching is exact: a lookalike *local part* on webmail is not detected.
9. A DMARC `temperror` maps to no reason code. The feature builder already treats its missing policy as
   weakest (`dmarc_policy_strength = 0`). Consider mapping it to DMARC_WEAK_POLICY.

## 7. Requested contract changes

Version 1's requests 1–4 are applied by the lead and now used:
* `DmarcOutcome.record_domain` and `effective_policy`;
* `SupplierDirectory.addresses`;
* `HeaderFindings.boundary_trust`;
* the DNS, registry and trust-mode settings;
* httpx and idna as runtime dependencies.

New requests:
1. Add **`authres`** to the dev/test dependency group. It is dkimpy's optional ARC-signing dependency, and
   without it the `dkim.arc_sign` tests skip.
2. Decide, as a product decision, when production switches to `provenance_trust_mode="arc-required"`. It
   needs sealing deployed first (section 2). `validate_for_production` could refuse `arc-required` with an
   empty `arc_trusted_sealers`; today that combination simply means "never sealed".

## 8. Extra dependencies

`authres` 1.2.0 was installed with `pip install --no-deps --break-system-packages`. It is pure Python,
Apache-2.0, and by the dkimpy maintainer; the sdist was inspected before installing.
* **Why:** `dkim.arc_sign`, which the lead asked the tests to use, raises `NameError` without it.
* **Scope:** tests only. The runtime never imports it, because ARC signing is the MTA's job.
* **Fixtures:** none were added under `data/fixtures/test_provenance`; keys, zones and seals are generated
  in-process.
