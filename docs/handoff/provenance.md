# Handoff: email provenance verifier (`paycheck.provenance`)

**Status:** complete (version 1.3: review round 2 - strict boundary walk with `internal_mta_hosts` (B4), the full
UTS #39 skeleton from a hash-pinned, vendored `confusables.txt` (B10), and `DMARC_TEMPERROR`; see section 0.
Version 1.2: ARC boundary trust for T43, address matching, settings wiring, and attachment digests for F9).
`ruff check` and `bandit -q -r` report nothing on `paycheck/provenance` and `tests/provenance`. The verifier agrees
with `data/corpus/expectations.jsonl` on every compared field for all 920 corpus emails, and every field of all 920
corpus reports is identical before and after round 2. `authres` was installed for tests only (section 8).

## 0. Review round 2 (stream B findings B4, B10 and the DMARC temperror note)

**B4 - an external spoof passed SPF and DMARC through a receiving host missing from `boundary_mta_hosts`.**
`find_boundary` used to skip every `Received` field not written by a listed host and trust the first listed one,
which could be the attacker's own forged `by mx...` field below the genuine top field (backup MX, renamed MX,
front-ends). It now walks from the top: fields by hosts in the new setting **`internal_mta_hosts`** (default empty;
`PAYCHECK_INTERNAL_MTA_HOSTS`, comma-separated) are skipped, and the first other field **must** be by a boundary host.
Otherwise the boundary is absent: SPF `none` with the explanation `trust boundary unknown: topmost Received field is by
<host>, which is in neither boundary_mta_hosts nor internal_mta_hosts` (no address, no DNS), Authentication-Results
and Return-Path untrusted, `boundary_trust="absent"`, and one more header anomaly (`HEADER_ANOMALY`). A host in both
lists counts as a boundary host (never skipped); internal hosts count only contiguously from the top; a message with
no `Received` field at all stays absent *without* an anomaly, as before. ARC semantics are unchanged: a seal is bound
to the boundary field found by this walk (sealed below listed internal hops; contradiction still detected there);
with no recognised boundary field a valid seal does not stand in for one (absent, fail closed).
**Deployment: list every MX and every internet-facing front-end in `boundary_mta_hosts`, and every host that writes a
`Received` field above them (final delivery/LMTP, filters, internal relays) in `internal_mta_hosts`.** Until then such
mail gets SPF `none` plus an anomaly; DMARC can still pass through aligned DKIM. The corpus is delivered by the
boundary MTA directly, so no corpus verdict changed (no fixture problem found).

**B10 - Latin-script homoglyphs avoided the lookalike hold.** The hand-picked map is replaced by the full UTS #39
skeleton (`paycheck/provenance/confusables.py`: NFD, `Default_Ignorable_Code_Point` removed, all 6,311 prototypes,
NFD - the Unicode 15.1 definition). `lookalike.skeleton` applies it to every non-ASCII code point, then version 1's
folds, plus `DOMAIN_PROTOTYPES`: fifteen UTS #39 prototypes onto which version 1's curated homoglyphs map (small
capitals, Greek pi/mu/chi/omega, Cyrillic sha, U+A793 for epsilon...), keyed on the prototype so that each extends to
its whole confusable class - e.g. U+025B LATIN OPEN E shares Greek epsilon's class and now folds to `e`. A non-ASCII
candidate is also scored as a typo between the two skeletons, so mixing folded homoglyphs with one unlisted
substitution cannot evade the hold. Both PoC domains and the three-substitution variants now score 0.97 and hold.
ASCII labels keep exactly their version-1 key (property-tested): ASCII scores - and so `lookalike_score` for them -
cannot change. Deliberate differences: Cyrillic be (U+0431) follows UTS #39 (confusable with `6`, not `b`), and the
digit `1` still cannot complete the `cl -> d` contraction (`c1` keys as `cl`), as in version 1.

*Data provenance and supply-chain reasoning.* Vendored, not a dependency: `confusable-homoglyphs` 3.3.1 ships a
symmetric JSON derived from the *comment* column (it loses the source -> prototype direction the skeleton needs) and
would add code and an update channel to the trusted base for a static table. The build host reaches registries only,
so the verbatim Unicode file came from the PyPI sdist `confusables-1.2.0.tar.gz` (SHA-256
`429caad05333832e1edabb80815704cd26530514369430f913002b2ba548c38e`), the only registry artefact found that ships it
unmodified: `confusables.txt` Version 13.0.0 (2020-02-13), 718,282 bytes, SHA-256
`96f2500ec78fd96f11561d4b40237435dfece70303b1db3c0974138a333aa206`, kept gzip-compressed at
`tests/provenance/data/confusables-13.0.0.txt.gz` (the digest is of the decompressed file; compressed because
`.editorconfig` and the `end-of-file-fixer` hook would otherwise rewrite its trailing spaces and final blank line). Its publisher is a third party, so it is trusted because it was
**verified independently**: the skeleton computed from it equals ICU 74.2's `uspoof_getSkeleton` (Unicode 15.1.0 data;
Ubuntu libicu74 74.2-1ubuntu3.1, called via ctypes) for all 287,346 code points assigned in Unicode 15.1 and 25,000
random strings, with zero differences. `paycheck/provenance/confusables_data.py` is generated
(`python -m paycheck.provenance.confusables_build generate`; `... check` exits 1 on drift) and carries the Unicode
licence notice (Unicode License V3, SPDX Unicode-3.0, successor of the Unicode-DFS-2016 terms of the 2020 file - please
have the licence reviewer confirm the wording). `test_confusables.py` checks the digest, that the module equals what the
generator derives from the file, the parser's strictness, the default-ignorable ranges, and - when an ICU with Python's
Unicode version is present - the ICU equivalence. npm and Go-proxy copies were all derived tables (one with custom
"amendments"); none was used.

*Residual (data version).* Unicode 16.0/17.0 revised `confusables.txt` again; the letters this
affected are now covered by `DOMAIN_PROTOTYPES` (round 3 below; the four listed here in round 2 were incomplete). Refresh from the official file when
unicode.org is reachable: gzip it into `tests/provenance/data/`, update `PINNED_SHA256`, run the generator, and repeat the
ICU comparison with an ICU of the same Unicode version (Python 3.13 = 15.1; 3.14 = 16.0).

**DMARC temperror.** A transient failure of the `_dmarc` lookup now yields **`DMARC_TEMPERROR`** (severity MEDIUM,
title "DMARC could not be checked"). No feature changed (`dmarc_pass = dmarc_fail = 0`, strength 0, as before). Small
related fix: an ambiguous From (several mailboxes) is now `permerror` even when the lookup fails - it is decided
without DNS, and a sender could otherwise choose a first mailbox whose `_dmarc` lookup fails to turn `DMARC_FAIL` into
a temporary error (features unchanged: both results give `dmarc_pass = dmarc_fail = 0`).

### Round 3 (stream B findings B3-2 and B3-8; analyser 1.4.0)

**B3-2 - the re-injection descent trusted an attacker-written field.** When the boundary field recorded an internal
client, the walk descended into the next field "by" a boundary host. Behind a source-NAT load balancer or proxy the MX
records an internal address for *every* sender, so that next field was the attacker's forged one (SPF and DMARC passed
for the supplier). Now the walk descends **only** when the client is in the new setting **`reinjection_clients`**
(`PAYCHECK_REINJECTION_CLIENTS`, comma-separated addresses/CIDRs; default `127.0.0.0/8, ::1/128`; an empty value
disables descent; unparseable or `/0` entries are ignored), **only** into a field by the *same host* (fields by
`internal_mta_hosts` in between - a content filter's own field - are passed over), at most 5 times, and **every
descent is a header anomaly** (`HEADER_ANOMALY`; the SPF explanation says "boundary reached through N re-injection
hop(s) by <host> (client <address>)"). Any other internal-looking boundary client (RFC 1918, link-local, ULA, or
loopback when not configured) means **boundary absent**: SPF `none`, explanation "trust boundary unknown: boundary
Received field by <host> records the internal client <address>, which is not in reinjection_clients: a front-end must
pass the real client address (PROXY protocol or XCLIENT)", plus `HEADER_ANOMALY`. The same applies when a
re-injection field has no same-host field below it (previously the loopback field itself became the boundary).
**Deployment:** a load balancer or proxy in front of the MX must hand the real client address to it - PROXY protocol
(Postfix `smtpd_upstream_proxy_protocol = haproxy`, Exim `hosts_proxy`) or XCLIENT. List an address in
`reinjection_clients` only if nothing but our own re-injection can connect from it; if inbound mail reaches the MX
through a *local* proxy on loopback, set the setting to empty. Messages re-injected by a content filter now carry one
header anomaly each (`header_anomaly_count` +1 for them); no corpus message is re-injected, and all 920 corpus reports
are unchanged. Residual: with the default, a field by the MX from loopback is still followed (flagged) - by
construction only a process on the MX itself can produce it.

**B3-8 - Unicode 16.0/17.0 confusables.** `DOMAIN_PROTOTYPES` gained 22 keys (37 in total at that point; 83 after the completion described below): thorn (whose 13.0.0 class
holds wynn and Greek sho) -> `p`, eng -> `n`, Cyrillic dzhe -> `u`, Armenian ghad -> `n` and yiwn -> `i`, twelve Coptic
small letters, Devanagari (and Gujarati) digit three, Malayalam tta, two Myanmar letters and Khmer zero. The set was
derived systematically: it is exactly what makes every code point's key equal the key the 17.0 data would give (49
code points changed, all to the 17.0 key). Round 2's list of four was incomplete - it missed letters whose 17.0
prototype carries a combining mark, and Coptic. The 17.0 mappings came from a third-party transcription with that
project's own amendments removed, i.e. an unverified source. ASCII keys are untouched (all keys are non-ASCII;
property test unchanged). `acme-su` + wynn/thorn/sho + `lies` now score 0.97-0.99 and hold.

**Verified and completed at integration (2026-11-26).** GitHub is reachable from the build host, and the Unicode
Consortium publishes the data there with ICU, so the 22 keys were checked against the official Unicode 17.0.0 `confusables.txt` as shipped in ICU 78.3 (github.com/unicode-org/icu, tag `release-78.3`, commit `21d1eb0f306e1141c10931e914dfc038c06121da`, `icu4c/source/data/unidata/confusables.txt`, SHA-256 `091c7f82fc39ef208faf8f94d29c244de99254675e09de163160c810d13ef22a`).
All 22 agree with the official data and none makes a match the official data would not make. The check also showed
the set was **not** complete, contrary to the claim above: 48 further code points have a plain-ASCII key under the
official 17.0.0 data - Coptic dialect-P alef and ni (they render as a hyphen) and letters, digits and symbols first
encoded in Unicode 16.0/17.0 (Tolong Siki, Beria Erfe, the outlined Latin capitals and digits). A third group of 46
keys covers them (`DOMAIN_PROTOTYPES` now has 83), and the check is repeatable:
`python -m paycheck.provenance.confusables_build compare --source <official file> --sha256 <digest>` runs the
product's own key pipeline over every code point with the deployed data and with the given release, and exits 1 if
that release gives any code point a plain-LDH key the deployed keys do not give. It reports none for 17.0.0
(`tests/provenance/test_confusables.py::test_compare_*`, `tests/provenance/test_lookalike.py::
test_official_unicode_17_keys`). Not carried over: 217 code points whose key changed between two *non-ASCII*
prototypes (Arabic, Devanagari and others) - relevant only to a supplier whose own domain is a non-ASCII IDN. The
official file itself is not vendored (the pinned 13.0.0 file stays the generated table's source, because its
equivalence to ICU 74.2 was verified for every code point and no ICU with 17.0 data is on the build host).

Shared files touched (minimal, additive): `paycheck/config.py` (`internal_mta_hosts`, its environment variable and an
explicit `settings_for_tests` value) and `paycheck/contracts.py` (`ReasonCode.DMARC_TEMPERROR` and its catalogue
entry). The feature schema (`fs-2`, `FEATURE_SPECS`, hash) and `paycheck/features/builder.py` are untouched.

## 1. Public API

| Module | API |
|---|---|
| `__init__` | `analyse_message(raw, *, directory, resolver, registry, settings, now) -> ProvenanceReport` (conforms to `AnalyseMessage`); `ANALYSER_VERSION = "paycheck-provenance/1.4.0"`; `NEW_DOMAIN_DAYS = 90`; fills `attachment_sha256` |
| `confusables` | `uts39_skeleton(text, *, map_ascii=True)` (UTS #39 s4); `prototype(char)`; `DEFAULT_IGNORABLE_RANGES`; `ASCII_SOURCES` |
| `confusables_build` | build time only: `parse_confusables(bytes)`, `render_data_module(source)`, CLI `generate` / `check`; `confusables_data` is its generated output |
| `dns` | `FixtureResolver(records, servfail)`, `.from_dict(doc)`, `.from_path(p)`; `LiveResolver(nameservers=None, timeout_s=2.0, retries=1, max_cname_chain=8)`; `CountingResolver(inner, max_queries=128, time_budget_s=10.0)` with `.stage(reserve=, max_queries=, time_budget_s=) -> StageResolver`; `resolver_from_settings(settings)` (uses `dns_nameservers`, `dns_timeout_s`); `stage_time_budget(settings, spf=False)` |
| `registry` | `FixtureRegistry(domains)`, `.from_dict`, `.from_path`; `RdapRegistry(bootstrap=None, client=None, timeout_s=3.0, max_bytes=256 KiB)`; `NullRegistry()`; `registry_from_settings(settings)` (switches on `settings.effective_registry_mode`) |
| `arc` | `verify_arc(raw, resolver, *, now) -> ArcVerdict(status, instances, sealer, sealed_at, aar, reason)` (RFC 8617 s5.2); `claimed_sealer(headers)` |
| `trust` | `assess_boundary(raw, parsed, boundary, settings, resolver, *, now) -> BoundaryAssessment(trust, evidence, contradiction, reason)` |
| `message` | `parse_message(raw, settings) -> ParsedMessage` (incl. `attachment_sha256`); `parse_address_list(value)`; `decode_rfc2047`; `find_embedded_addresses`; `decode_payload(data, cte)`; `is_attachment(...)`; `parameter(params, name)` (RFC 2231) |
| `received` | `parse_received(field)`; `find_boundary(headers, boundary_hosts, internal_hosts=(), reinjection_clients=loopback) -> Boundary` (`.anomaly`, `.skipped_internal`, `.internal_hops`) |
| `authres` | `evaluate_trust(headers, trusted_ids, trusted_index)`; `parse_authentication_results(field)` |
| `spf` | `check_spf(ip, mail_from, helo, resolver, *, now, receiver) -> SpfEvaluation` (`.outcome() -> SpfOutcome`) |
| `dkim` | `verify_dkim(raw, resolver, *, now, from_domain=None) -> tuple[DkimSignatureOutcome, ...]` |
| `dmarc` | `evaluate_dmarc(from_domain, *, from_ambiguous, spf, dkim, resolver) -> DmarcEvaluation` (has `.outcome`, `.record_domain`, `.effective_policy`) |
| `lookalike` | `find_lookalike(candidate, directory_domains) -> LookalikeMatch \| None`; `skeleton`; `DOMAIN_PROTOTYPES`; `osa_distance`; `HOLD_THRESHOLD = 0.75` |
| `language` | `analyse_language(subject, body) -> LanguageFindings` |
| `headers` | `analyse_headers(...) -> HeaderFindings`; `envelope_sender(...)`; `FREE_WEBMAIL_DOMAINS` |
| `domains` | `normalise_domain`, `org_domain` (PSL), `split_domain`, `to_unicode`, `is_mixed_script` |

`analyse_message` raises only `PayloadTooLarge` (and `TypeError` if `raw` is not bytes-like). `now` is the
arrival time: a naive value is read as UTC, and `analysed_at` is set to it so that corpus replay is
deterministic. Each stage runs under a guard. If a stage throws, the guard substitutes a fail-closed fallback
(`permerror` or unknown) and logs only the stage name and exception type. The fuzz tests check that no guard
fires during the fuzz runs.

## 2. Trust model

* **Boundary.** `Received` fields are walked from the top; fields by `settings.internal_mta_hosts` are skipped and
  the first other field must be by a host in `settings.boundary_mta_hosts`, else there is no boundary (anomaly,
  SPF `none`; section 0, B4). Only the top 25 trace fields are searched, because our MTA always prepends. If the
  boundary field's client is in `settings.reinjection_clients` (default loopback: a content filter re-injecting
  the message), the search follows fields by the same host downwards, at most 5, each descent flagged as an
  anomaly; any other internal-looking client means no boundary (section 0, round 3). "Internal" uses
  explicit network lists, **not** `ipaddress.is_private`: that is `True` for the RFC 5737 ranges the corpus uses
  for *external* senders.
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
* DMARC_TEMPERROR = temperror (the `_dmarc` lookup failed transiently; round 2). An ambiguous From is `permerror`
  (DMARC_FAIL) even then.
* HEADER_ANOMALY now also counts a trace whose topmost non-internal `Received` field is not by a boundary MTA.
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
| homoglyph (full UTS #39 skeleton for non-ASCII code points, 15 `DOMAIN_PROTOTYPES`, diacritic folding, `rn→m vv→w cl→d`, then `0→o 1/i→l 5→s`; section 0) | 0.95 (0.97 IDN; 0.72 ASCII-only with L ≤ 4) |
| tld_swap | 0.90 (0.82 if L ≤ 4) |
| hyphenation | 0.90 |
| subdomain_embedding | 0.92 full domain / 0.86 label |
| combosquat | 0.88 lure words only / 0.84 lure + one typo / 0.60 other words when L ≥ 8 |
| typo d=1, fat-finger (transposition, repetition, keyboard, bitsquat) | 0.90 / 0.86 / 0.62 for L ≥ 7 / 5–6 / ≤ 4 |
| typo d=1, other edits | 0.88 / 0.84 / 0.70 / 0.45 for L ≥ 10 / 7–9 / 5–6 / ≤ 4 |
| typo d=2 | 0.76 / 0.66 / 0.50 for L ≥ 14 / 10–13 / 7–9 |
| typo between the skeletons of a non-ASCII candidate (tagged `homoglyph`, `typo`) | the typo rows above |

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

* **Tests:** 908 in total (round 2 added 160). Lookalike 179, SPF 110, analyse 77, DKIM 73, message 64, DNS 58,
  ARC 48, attachments 43, confusables 39, DMARC 38, domains 37, received 31, registry 27, trust 26, language 23,
  boundary walk 20, fuzz 9 (2,700 hypothesis cases), corpus 4, performance 2. With `tests/features` and
  `tests/risk`: 1,256 pass, 1 environment-dependent skip, about 30 s.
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
9. ~~A DMARC `temperror` maps to no reason code.~~ Resolved in round 2: `DMARC_TEMPERROR`. It adds no hold floor
   (section 7, request 3).
10. Boundary configuration is exact-name only. Front-ends whose host names vary per message (cloud gateways) cannot be
    listed one by one; until suffix patterns are supported (they would need the same care as B4), such mail gets SPF
    `none` plus an anomaly and authenticates through DKIM, or `arc-required` with our own seal. A topmost `Received`
    field without a `by` clause (some MDAs) is also treated as unrecognised.
11. UTS #39 data is 13.0.0, verified equal to ICU 74.2's Unicode 15.1.0 data; what Unicode 16.0/17.0 added for
    ASCII look-alikes is covered by 68 `DOMAIN_PROTOTYPES` keys verified against, and completed from, the official
    17.0.0 file (section 0, round 3); changes between non-ASCII keys are not carried over. Cyrillic be (U+0431) no longer folds to `b` (UTS #39 says
    `6`); a `б`-for-`b` substitution still holds as a one-edit typo in names of seven or more characters.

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
3. Round 2. **Console:** learn `DMARC_TEMPERROR` (after `DMARC_WEAK_POLICY` in `REASON_CODES` and `REASON_CATALOG`
   of `frontend/src/api/contracts.ts`; the contracts drift test fails until then). **Deployment docs:** document
   `PAYCHECK_INTERNAL_MTA_HOSTS` and that every MX/front-end belongs in `PAYCHECK_BOUNDARY_MTA_HOSTS`. **Hold floor
   for DMARC_TEMPERROR:** not recommended as a hard hold - a payee change is already held by R1/P-1 and a first payment
   by P-2, a temperror cannot make a spoof *pass*, and a resolver outage would hold every invoice. If wanted, it cannot
   be a `HARD_RULES` entry (the feature vector cannot tell temperror from "no record") and must not add a feature: add
   it as a policy floor beside P-1/P-2 in `paycheck/ingest/analysis.py`, keyed on
   `ReasonCode.DMARC_TEMPERROR in report.reason_codes` and a matched supplier, ideally as "re-analyse before
   approval" (the re-analysis path exists) rather than a call-back.

## 8. Extra dependencies

`authres` 1.2.0 was installed with `pip install --no-deps --break-system-packages`. It is pure Python,
Apache-2.0, and by the dkimpy maintainer; the sdist was inspected before installing.
* **Why:** `dkim.arc_sign`, which the lead asked the tests to use, raises `NameError` without it.
* **Scope:** tests only. The runtime never imports it, because ARC signing is the MTA's job.
* **Fixtures:** none were added under `data/fixtures/test_provenance`; keys, zones and seals are generated
  in-process.
* **Round 2:** no dependency added. The Unicode data file is vendored test data
  (`tests/provenance/data/confusables-13.0.0.txt.gz`, hash-pinned) and compiled into a generated module; the ICU used to
  verify it is the operating system's `libicu74`, reached through `ctypes` in tests only (skipped without it).
