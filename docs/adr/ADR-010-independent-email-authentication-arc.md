# ADR-010: Evaluate e-mail authentication independently, with ARC-based trust modes for uploaded headers

* **Status:** Accepted (the `arc-required` mode is implemented and opt-in; the default is `uploaded-headers`)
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
