# ADR-010: Evaluate e-mail authentication independently, with ARC-based trust modes for uploaded headers

* **Status:** Accepted (the `arc-required` mode is implemented and opt-in; the default is `uploaded-headers`; amended 2026-11-25 after the first and the second security review and 2026-11-26 after round 3 — see the amendments at the end)
* **Date recorded:** 2026-11-25
* **Deciders:** Team Sentinel (CITY2165; CITY2163)
* **Related:** ADR-008, ADR-009; threats T01, T02, T04, T31, T43; controls C01–C05, C08, C42, C57;
  [`SECURITY.md`](../SECURITY.md) §8; hand-off [`handoff/provenance.md`](../handoff/provenance.md)

## Context

PayCheck does not receive mail itself: a clerk saves the supplier's message as an `.eml` file and uploads it with the
invoice. Everything in that file is under the control of whoever produced it. Two consequences shape the design:

* an `Authentication-Results: … dmarc=pass` header can be typed by the sender (T04) — RFC 8601 §5 requires such
  headers to be trusted only when added by the receiving organisation's own border, above its boundary `Received`;
* even the boundary `Received` and `Return-Path` can be forged by whoever edits the file — an insider, or a clerk who
  was handed an attacker-supplied `.eml` (T43) — which makes SPF, and SPF-aligned DMARC, pass for a spoofed sender.

## Decision

1. **Compute, do not trust.** PayCheck evaluates SPF (RFC 7208), DKIM (RFC 6376) and DMARC (RFC 7489) itself, from
   DNS, through a per-message counting resolver with RFC 7208 §4.6.4 lookup and void-lookup limits, a query budget
   (`dns_max_queries_per_message`, 40) reserved per stage so that an expensive SPF record cannot starve DKIM and DMARC,
   and time budgets (C01, C42). Trusted `Authentication-Results` are corroboration only.
2. **Find the trust boundary.** The topmost `Received` field written by a configured boundary MTA
   (`boundary_mta_hosts`) yields the SMTP client address, HELO and arrival time; only fields above it are considered,
   and `Authentication-Results` only from `trusted_authserv_ids` (C08).
3. **Seal the boundary with ARC.** If the organisation's boundary MTA adds an ARC set (RFC 8617) whose seal verifies
   and whose sealer is listed in `arc_trusted_sealers`, the sealed values (client address, MAIL FROM, HELO) are used
   for SPF and the trace is `sealed`; a boundary `Received` that contradicts the seal is `contradicted` and not used.
4. **Two trust modes** (`provenance_trust_mode`):
   * `uploaded-headers` (default): an unsealed boundary trace is trusted as uploaded — the behaviour of version 1;
   * `arc-required`: an unsealed trace is not used at all; SPF is reported unverifiable ("boundary headers not
     sealed"), boundary `Authentication-Results` are ignored, and DMARC can pass only through aligned DKIM, which a
     file editor cannot forge without the signer's private key.
5. **Show the operator the basis** of every verdict (`boundary_trust`), and keep the payment controls independent of
   it: a payee change is held and called back whatever the e-mail says (ADR-009).
6. **Detect the look-alikes the protocols cannot**: skeleton (confusables), edit-distance, TLD-swap and embedded-name
   matching against verified supplier domains, plus domain age from RDAP or a fixture (C03–C05).

## Consequences

* Positive: forged `Authentication-Results` and, in `arc-required` mode, forged boundary headers cannot turn a spoofed
  message into an authenticated one.
* Positive: the evaluation is reproducible offline with fixture DNS, which the corpus replay and the tests use.
* Negative: in `arc-required` mode, senders whose DMARC alignment rests on SPF alone lose their pass and are held more
  often (more false holds); the mode is useful only once the boundary MTA actually ARC-seals inbound mail, which is
  why it is opt-in.
* Negative: live DNS adds latency and an external dependency; the SPF stage may take up to max(20 s, 4 × time-out),
  the floor RFC 7208 §4.6.4 asks for, so production needs a local caching, validating resolver
  ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §7). DNSSEC validation is delegated to that resolver.
* Negative: in the default mode, T43 remains a Medium residual risk; the deployment must choose deliberately
  ([`OPERATIONS.md`](../OPERATIONS.md) §1, item 5).
* Configuration matters: the shipped defaults name a fictitious boundary MTA (`mx.harbourside-accounts.example`) and
  no trusted sealer.

## Alternatives considered

| Option | Why not |
|---|---|
| Trust the `Authentication-Results` in the uploaded file | forgeable by the sender (T04) |
| Ingest directly from the mailbox (IMAP, JMAP or a mail-provider API) | removes the upload step and with it T43 — the best long-term design — but needs mailbox credentials, a privileged integration and consent processes outside the project's scope |
| DKIM-only DMARC everywhere | equivalent to `arc-required` without the benefit of sealed SPF; kept as the behaviour of that mode for unsealed mail |
| S/MIME or PGP signatures from suppliers | strong origin authentication, but almost no supplier signs invoices |
| A commercial e-mail security gateway's verdict | a useful extra signal at the mail boundary, but an opaque dependency; PayCheck's own evaluation is explainable and testable |

## Amendment 2026-11-25: security review F1–F9 (commit `fb6a7a9`)

* **An e-mail vouches only for its own attachments (F9, C66, T47).** A genuine, authenticated message could be
  uploaded beside a forged PDF and lend it its `dmarc=pass`. When the provenance report lists attachment digests and
  the uploaded document is not among them, the e-mail is now ignored for supplier matching and features, and reason
  `DOCUMENT_NOT_IN_EMAIL` is added (`paycheck/ingest/analysis.py`;
  `tests/workflow/test_review_regressions.py::test_f9_an_email_vouches_only_for_its_own_attachment`). An empty
  digest list (an older analyser) means "unknown" and changes nothing.

## Amendment 2026-11-25: security review stream B (B4, B10, DMARC temperror)

* **Boundary walk (B4, C75, T54).** The boundary `Received` field was the topmost field by any host in
  `boundary_mta_hosts`, so an external spoof passed SPF and DMARC whenever a receiving host (a backup or renamed MX,
  a front-end) was missing from the list: the attacker's own forged `by mx…` field below the genuine top field was
  taken as the boundary. `paycheck/provenance/received.py:find_boundary` now walks from the top, skips only hosts in
  `internal_mta_hosts` (`PAYCHECK_INTERNAL_MTA_HOSTS`: final delivery, filters, internal relays) and requires the first
  other field to be by a listed boundary host; otherwise the boundary is *absent* — SPF `none`, a header anomaly, and
  DMARC only through aligned DKIM. Every MX and internet-facing front-end must be listed in
  `PAYCHECK_BOUNDARY_MTA_HOSTS`; front-ends whose names change per message cannot be listed (their mail authenticates
  through DKIM only), which is a documented residual ([`OPERATIONS.md`](../OPERATIONS.md) §1, item 4).
* **Full UTS #39 skeleton (B10, C76, T02).** The lookalike detector used a hand-selected subset of confusables, which
  missed Latin-script homoglyphs. It now computes the full UTS #39 skeleton from a vendored, hash-pinned
  `confusables.txt` 13.0.0 (`paycheck/provenance/confusables.py`, generated `confusables_data.py`), verified equal to
  ICU 74.2 for every code point assigned in Unicode 15.1 ([`REUSE_DECLARATION.md`](../REUSE_DECLARATION.md) records the
  data's licence). Four letters revised in Unicode 16.0/17.0 were not yet folded (superseded: amendment of 2026-11-26
  below).
* **`DMARC_TEMPERROR`.** A transient failure of the `_dmarc` lookup is reported with its own reason code (MEDIUM)
  instead of looking like "no policy". In round 2 it carried no hold floor, accepted for availability: a payee change
  is held anyway (R1/P-1), a first payment by P-2, a temperror cannot make a spoof pass, and a hold on every temperror
  would hold every invoice during a resolver outage. Round 3 changed that for known senders (amendment of 2026-11-26
  below).

## Amendment 2026-11-26: security review round 3 (B3-2, B3-8, the DMARC floors)

* **Re-injection only from configured clients (B3-2, C75, T54).** When the boundary field recorded an internal
  client, the walk descended into the next field by a boundary host. Behind a source-NAT load balancer or proxy the
  MX records an internal address for every sender, so that next field was the attacker's forged one, and SPF and
  DMARC passed for the supplier. The walk now descends only for clients in `reinjection_clients`
  (`PAYCHECK_REINJECTION_CLIENTS`, default loopback), only into a field by the same host, at most five times, each
  descent a `HEADER_ANOMALY`; any other internal-looking client means the boundary is absent. **Deployment
  requirement:** a front-end before the MX must hand it the real client address (PROXY protocol or XCLIENT);
  otherwise all mail fails closed to "SPF `none`, DKIM only".
* **Unicode 16.0/17.0 confusables (B3-8, C76, T02).** 22 keys were added to `DOMAIN_PROTOTYPES` (thorn, wynn and sho as `p`, and others) from a third-party transcription of the 17.0 table that the hand-off does not name. At integration they were verified against the official Unicode 17.0.0 file (as shipped in ICU 78.3): all 22 are correct, 48 further code points were missing, and 46 keys were added for them. `python -m paycheck.provenance.confusables_build compare` repeats the check for any release of the data ([`REUSE_DECLARATION.md`](../REUSE_DECLARATION.md) §1.5). The generated table itself stays on 13.0.0: its equivalence to ICU was verified for every code point, and no ICU with 17.0 data is on the build host.
* **DMARC errors hold a known sender.** A temporary error from a sender the provenance match knows is held for a
  call-back, and a permanent error — several mailboxes in From, no usable From domain — is held with `DMARC_FAIL` to
  acknowledge. Both are policy floors outside the model (ADR-008, amendment of the same date). An ambiguous From is
  `permerror` even when the lookup fails, so a sender cannot choose a first mailbox whose lookup fails.
* **Accepted residuals.** A supplier domain that publishes no DMARC record evaluates to `none` and is held by neither
  floor — DMARC cannot fail without a policy. Mail from an unknown or unauthenticated sender that does not change who
  is paid is scored by the model only; there is no hard rule, because genuine suppliers send from third-party
  invoicing domains. In both cases the control that matters does not depend on e-mail authentication: a payee change
  is held for call-backs regardless (ADR-009).
