# ADR-011: Call-backs are signed attestations, sign-offs commit to them, and only provable payments count

* **Status:** Accepted. Phase 1 (signed call-backs, approval statement version 2, "paid before" - decisions 1-5) and
  phase 2 (independently verified, signed call-back numbers and independent confirmers - decision 6; DENIED on a
  never-paid payee - 7; sign-offs by since-revoked keys - 8; forced-state alerts - 9) implemented on 2026-11-25.
  Amended 2026-11-26 after the third security review (R3-1): decisions 10-13 in the amendment at the end replace the
  single verifier of decision 6 and the "four people" of the minimum-people paragraph.
* **Date recorded:** 2026-11-25
* **Deciders:** Team Sentinel (CITY2165), after security review round 2 (findings N1, N3, N5 and P-2 variant A) and
  round 3 (R3-1)
* **Related:** ADR-002, ADR-005, ADR-009 (amended: the call-back it mandates is now a signed act), ADR-008 and ADR-010
  (the DMARC-temperror hold of the amendment); threats T03, T07, T45 and T58 (the ghost supplier: its first payment
  and its call-back number; T58 is also the lone verifier of R3-1), T59, T08, T09, T17, T41, T01; controls C06, C13,
  C55, C80, C81; invariants DB-3, DB-8, DB-9, DB-10; migrations `0013_signed_callbacks.sql`,
  `0014_verified_callback_numbers.sql` and `0016_two_person_callback_numbers.sql`; hand-off
  [`handoff/workflow.md`](../handoff/workflow.md) sections 3.1, 3.2, 4 and 10

## Context

ADR-009 made an out-of-band call-back mandatory for every payee change, and the first review round required two
independent confirmers (F4). Both rest on one assumption the second review disproved: that a `callback_verification`
row means a call happened. The application role (`paycheck_app`) may insert such rows, and every database guard can
only check the user ids the inserter asserts. With the application's database credentials alone - no key ring, no
password, no superuser - the reviewer inserted two CONFIRMED call-backs "by" two real finance users and moved the
invoice to VERIFIED; the honest maker and checker saw "2 of 2 confirmed", signed, and the export paid the mule
account (N1). Approvals already were Ed25519 attestations (ADR-005), but they did not say *which* call-backs they
relied on. A related weakness (variant A): policy P-2 holds the first payment to a never-paid mandate, but "paid
before" was decided from invoice states and batch rows the same role can fabricate.

Phase 2 addressed what signing the call-back does not: *which number* is dialled (N3). A supplier's first number was
whatever its creator typed, recorded as verified by that same person, so one malicious clerk could create a "ghost
supplier" whose number rings their own phone; every honest colleague's signed, genuine call-back then reached the
fraudster. A DENIED call-back on the first payment to a never-paid ACTIVE mandate rejected only the invoice and left
the mule as the supplier's verified mandate (N5). And a sign-off by a key revoked afterwards - a departed employee, a
lost authenticator, a compromised account - kept counting for invoices not yet paid.

## Decision

1. **Every call-back outcome is signed by its performer.** `CONFIRMED`, `DENIED` and `NO_ANSWER` alike require
   step-up (password + fresh TOTP, the approvals' service and semantics) and an Ed25519 signature with the
   performer's own server-certified key under the domain `PAYCHECK-CALLBACK-V1`, over a canonical statement binding
   the call-back, invoice, outcome, supplier, payee mandate and its account MAC, amount and currency, the number dialled
   and its phone MAC, the six checklist items, digests of the encrypted free text, the performer, the time and a nonce
   (`paycheck/policy/callback_statement.py`).
2. **One verification path; only authentic call-backs count.** Every load of call-backs
   (`paycheck.policy.records.callbacks_for`) re-verifies each one: hash, signature (key owned and certified for the
   performer, valid when signed) and the statement **rebuilt from the current rows** byte-compared - so later changes
   to any column or check are caught even with every trigger disabled. Only verified call-backs count after recording,
   at stage 1 and 2, in views, in activation evidence and at export. Separation-of-duties *exclusions* keep looking at
   every row: a refusal must never depend on a forgery.
3. **Sign-offs commit to the call-backs relied on.** The approval statement becomes version 2 with `callbacks`: the
   sorted SHA-256 of each call-back statement counted towards the requirement when the approver signed. Re-verification
   rebuilds the list from the call-backs that count now; export also checks that each committed call-back exists, is
   live and authentic and that the committed set alone satisfies the requirement. A call-back added, invalidated or
   altered after sign-off refuses the batch. Version 1 is not accepted (no production data exists).
4. **The database remains the second, independent layer** (ADR-002): migration 0013 requires the attestation on every
   new row, binds it to the performer's live key, checks that the statement describes the row and each check row
   equals the signed value, makes all of it immutable (only invalidation and the retention purge of the free text
   remain possible), and makes its own counts ignore unsigned rows. It cannot verify Ed25519; the Python checks are
   authoritative and say so.
5. **Only provable payments make a mandate "paid"** (P-2): a BATCHED historical import (owner-only, DB-9) or an item
   listed in a payment-batch manifest whose export-key signature verifies. Nothing the application role can write
   counts.
6. **Call-back numbers are verified independently** (phase 2, N3; *amended: two such approvers since decision 10*).
   A number is proposed `PENDING_VERIFICATION` with
   its proposer, stated source and an encrypted note; it becomes `VERIFIED` only when a FINANCE_APPROVER who is not its
   proposer looks it up in an independent source of their own and, after step-up, signs a canonical statement under
   `PAYCHECK-CONTACT-VERIFICATION-V1` (supplier, number and phone MAC, label, both sources and note digests, proposer,
   verifier, times, nonce). Numbers of the owner-run ledger import are attested with the `ledger-import-signing` key;
   numbers from before migration 0014 are pending. The attestation is re-verified - rebuilt and signature-checked -
   before every call-back, in every view and reveal, and for the history features. Only a verified, unretired number
   may be dialled; retiring a number keeps the confirmations made through it before. The confirmer may not be the
   uploader, the supplier's creator, the proposer or the verifier of the number dialled, the proposer of the payee
   mandate or a repeat confirmer, in Python and - mirrored exactly, for the first time including the uploader in
   `confirmed_callback_by` - in SQL.
7. **A DENIED call-back rejects a never-paid payee** (phase 2, N5): PROPOSED, or ACTIVE but not proven paid. The
   previous mandate is not restored; every other unpaid invoice paying the rejected mandate is pulled back (call-backs
   and approvals invalidated; AUTHORISED -> REJECTED, other states -> HELD) and call-backs to a rejected payee are
   refused. The database allows ACTIVE -> REJECTED only for a mandate without any payment and with a signed DENIED
   call-back.
8. **Until an invoice is paid, a sign-off by a since-revoked key does not count** (phase 2, C) - in views, at stage 1
   and 2 (stage 2 re-verifies the stage-1 approval) and at export; the SQL counts ignore call-backs whose key is
   revoked. Evaluating a sign-off as it was made (the call-backs an approval relied on, a mandate activation's
   evidence) judges keys as of that moment, so activations stay valid. A listener on the security core's revocation
   hook invalidates, inside the revoking transaction, everything the key signed on unpaid invoices (and the approvals
   that depended on it) and moves each invoice back, by legal transitions only, to the state its remaining authentic
   evidence supports; an error aborts the revocation.
9. **A state its evidence does not support is an alarm** (phase 2, E): stage 1 of a VERIFIED and stage 2 of a
   STAGE1_APPROVED invoice re-derive the claimed evidence; if it does not hold the request is refused and a critical
   `security.signature_invalid` (`stage: approval`) is recorded once per attempt.

**Minimum people** (*as decided in phase 2; superseded by decision 13 for numbers added in the application*). With
every overlap the rules permit, paying a new supplier or new bank details takes four distinct
people: a clerk who creates the supplier, proposes its number and mandate, uploads the invoice and gives stage 1; an
approver who activates the mandate, verifies the number and gives stage 2 (none of which is a confirmation); and two
confirmers who are neither of them nor each other. Every cheaper overlap is refused (regression test
`test_n3_minimum_people_stays_four`, since round 3 `test_n3_minimum_people_is_five_for_a_new_number`).

## Consequences

* Positive: the database credentials no longer suffice to satisfy - or fake - the call-back control; a forged or
  altered call-back is visible (`signature_valid: false`), counts for nothing and refuses the export loudly.
* Positive: the evidence chain is end to end: export verifies approvals, the approvals commit to call-backs, the
  call-backs are their performers' signatures, and the mandate's activation commits to the stage-2 statement.
* Negative: every call-back costs a step-up and an Argon2 unwrap; a NO_ANSWER is as expensive to record as a
  confirmation. Accepted: every outcome is evidence.
* Negative: availability against the application role is still not protected - forged rows can block honest users
  through the exclusions, and invalidating a committed call-back refuses that invoice's export; both fail loudly and
  need the owner role to clean up.
* Positive (phase 2): one person can no longer make the call-back control reach a phone they chose - the ghost-supplier
  attack of a clerk with deceived colleagues fails at the first call-back, and a number planted with the database
  credentials is shown invalid, never revealed and refused with an alert.
* Negative (phase 2): onboarding a supplier now needs a second person before any payment, and an approver's lookup;
  revocations can pull invoices back and reject authorised ones (only legal transitions exist); a DENIED call-back
  can pull back invoices a colleague still believes in.
* Residual: a signature proves who attested the outcome, not that the call happened or that the person answering was
  genuine (ADR-009); a number's verification proves an independent person attested an independent source, not that
  the source was genuine (a convincing fake website); verifications by a since-revoked key stay valid (retire the
  numbers if the key was compromised); a fully compromised application server can sign during a user's own step-up
  (ADR-005; FIDO2 transaction confirmation is the upgrade path).

## Alternatives considered

| Option | Why not |
|---|---|
| Keep call-backs as rows, tighten triggers | the database can check only the identities the inserter asserts; this is exactly what N1 exploited |
| Sign only CONFIRMED call-backs | DENIED and NO_ANSWER drive rejections and holds; unsigned they could be forged or suppressed to steer the workflow |
| A server-key (HMAC/Ed25519) seal on call-back rows | proves the application wrote the row, not which person attested it - non-repudiation and separation of duties need the performer's own key |
| Re-count all call-backs at export without a commitment in the approval | a call-back added or swapped after sign-off would silently change what the approvers relied on |
| Trust batch rows for P-2 and check signatures only at export | P-2 decides at analysis whether to hold; the hold must not be removable with the database role |
| Let the supplier's creator vouch for its first number (status quo) | the creator is exactly the person a ghost supplier needs to exclude |
| Verify numbers with a server-key seal | proves the application stored the number, not that a second person checked it independently |
| Exclude the supplier's creator from verifying too | API.md excludes the proposer only; the creator can never confirm, and every number another person proposed has its own independent proposer - kept as specified |
| Void past confirmations when a number is retired | retirement is routine (a changed office line); voiding would strand authorised payments behind false alarms - a fraudulent number calls for rejecting the invoices |
| Leave revoked-key sign-offs until export | the invoice would sit in a state nothing supports and be refused with an alarm later; invalidating at revocation keeps states truthful |

## Amendment 2026-11-26: security review round 3 (R3-1, the lone verifier; stream B; residual R26)

**Context.** Decision 6 made a number dialable on the word of one approver. The third review showed that this one
person was enough, with an outside fraudster: an honest clerk proposes the fraudster's "new direct line" - taken, as
the fraudster asked, from a compromised supplier mailbox; the dishonest approver verifies it alone and retires the
genuine number; two honest colleagues dial the only verified number and the fraudster confirms the mule account;
stage 1 is honest and the same approver gives stage 2. Every signature in that chain is genuine. The number on file is
the trust anchor of the whole out-of-band check, and one insider could replace it.

10. **Two-person verification of call-back numbers.** A number added in the application becomes `VERIFIED` only
    after `callback_number_verifiers_required` (default 2; production refuses less; fixed on the row as
    `verifications_required` when it is proposed) distinct FINANCE_APPROVERs, none of them its proposer, have each
    signed a verification statement from an independent source of their own. Each `verify` call adds one signed
    record; the number stays pending until the last. Every record is rebuilt and its signature checked on every use,
    and the workflow requires the larger of the setting and the row's value, so neither a planted record nor a row
    planted with "one is enough" makes a number dialable. Every verifier, like the proposer, is excluded from
    confirming through the number - in Python and, mirrored, in SQL (migration 0016). Numbers of the owner-run ledger
    import stay attested by the import key alone. One approver's verification from before 0016 counts as the first of
    the two; such numbers are pending again.
11. **A payee change right after a number change is held and acknowledged.** New reason
    `CALLBACK_NUMBER_RECENTLY_CHANGED` (critical): an invoice that changes who is paid (P-1 or P-2) for a supplier
    whose call-back numbers changed - proposed, verified or retired - within `callback_number_change_window_days`
    (default 30; 0 disables) before the upload. It is a policy floor beside P-1 and P-2, not a model feature: the
    control must not depend on the model, and the feature schema - and with it the signed model - stays as it is.
    It is re-derived when stage 2 signs (a number changed after the analysis counts) and, as of that signature, at
    export; stage 2 is refused without the acknowledgement, which is part of the signed approval statement.
    Retiring a supplier's last dialable number stays possible for one person but raises
    `security.callback_number_retired` (critical).
12. **A verifier may still be the checker.** Not excluding verifiers from stage 2 is deliberate. The exclusions
    exist to keep the *confirmation* independent, and a verifier confirms nothing and never can through that number;
    with decision 10 a lone verifier-checker can no longer make a number dialable; and decision 11 makes the checker
    of exactly this sequence sign an acknowledgement of it. An exclusion would cost a sixth person - three approvers
    for every new supplier - and would not remove the residual it aims at: two colluding verifiers would hand an
    honest third approver an invoice with two genuine, signed confirmations.
13. **Minimum people: five for a number added in the application, four otherwise.** With every overlap the rules
    permit: a maker (creates the supplier, proposes number and mandate, uploads, stage 1); an approver who activates
    the mandate, gives one verification and stage 2; a second approver for the other verification; and two
    confirmers who are none of them nor each other. Every cheaper overlap is refused
    (`test_n3_minimum_people_is_five_for_a_new_number`). A payee change confirmed through an imported number still
    takes four. The cheapest collusions are therefore two insiders: two approvers who both verify a number the
    fraudster answers (`test_r3_two_colluding_approvers_still_succeed` pins that this still pays), or two confirmers
    who both lie.

**Also decided in this round, outside R3-1.**

* *DMARC temperror from a known sender is held* (stream B). ADR-010's amendment accepted "no hold floor" for a
  transient `_dmarc` failure. The review then showed a spoof from a supplier subdomain whose lookup fails: it matches
  the supplier, shows `DKIM_MISSING` and `DMARC_TEMPERROR` but not `DMARC_FAIL`, so rule R3 never holds it - and the
  feature vector cannot tell the two apart. A policy floor in `paycheck/ingest/analysis.py` now holds an invoice whose
  e-mail matched a known supplier and carries `DMARC_TEMPERROR` (one call-back, no acknowledgement; no feature
  changed). **Trade-off, accepted:** availability - while the resolver fails, every e-mailed invoice from a known
  sender waits for a call-back, and the hold does not lift by itself when DNS recovers. Unknown senders and uploads
  without an e-mail are unaffected.
* *The CLI registers the revocation listener* (residual R26; decision 8). `paycheck user reset-password` revoked a
  signing key in a process without a workflow context, so nothing was invalidated proactively. Every CLI command
  that can revoke a key now builds the context first (`CliContext.workflow()`, no model loaded); if it cannot, the
  command fails before revoking.

**Consequences.**

* Positive: one dishonest approver can no longer change the number honest colleagues dial; the reviewer's PoC stops
  at the single verification, with nothing revealed, dialable or signable.
* Positive: the "new number, then new bank details" sequence is on the record - two signed verifications, an audited
  retirement, a signed acknowledgement - whoever carries it out.
* Negative: every new supplier and every replacement number needs two approvers besides the proposer (five people
  for the first payment); a team with one approver cannot add a number at all. Raising the setting later strands
  numbers verified by fewer approvers (retire and propose again).
* Negative: honest sequences are flagged too (a supplier that moved office and bank in one month; every new
  supplier's first payment) - one more acknowledgement.
* Negative: a DNS outage now costs a call-back per e-mailed invoice from a known sender.
* Residual: **two colluding approvers** (or two lying confirmers) plus the fraudster still succeed; two honest
  verifiers can be deceived by a fabricated "independent" source; the number-change hold is a warning the checker
  signs, not a block, and it looks back 30 days only; one person can still retire the last number (availability,
  alerted).

| Alternative (round 3) | Why not |
|---|---|
| Keep one verifier and exclude the verifier from stage 2 | the dishonest verifier only needs an honest checker, who sees two genuine confirmations; the anchor would still be replaceable by one person |
| Two verifiers *and* verifiers excluded from stage 2 | six people and three approvers per new supplier, for a residual (two colluding verifiers) it does not remove - decision 12 |
| Forbid retiring the last verified number | a number known to be compromised must be removable at once by whoever notices; an alert costs nothing in that case |
| The number change as a model feature | the control would depend on the model and its retraining; the feature schema and the signed model would have to change |
| Refuse stage 2 outright inside the window | suppliers do move; a block would be worked around by waiting, an acknowledgement puts the decision on the record |
| A hold for every `DMARC_TEMPERROR` | an unknown sender is no supplier's voice anyway; holding those adds outage cost without closing a spoof |
