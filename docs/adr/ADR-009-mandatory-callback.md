# ADR-009: A mandatory out-of-band call-back to the number on file for every payee change

* **Status:** Accepted
* **Date recorded:** 2026-11-25
* **Deciders:** Team Sentinel (CITY2165)
* **Related:** ADR-002, ADR-008, ADR-010; threats T03, T07, T41; controls C06, C13, C14, C55; invariants DB-2,
  DB-3, DB-8

## Context

The most damaging mandate fraud uses a supplier's **real, compromised mailbox** (ADV2): SPF, DKIM and DMARC pass, the
writing style is right, and the invoice may be a genuine one with altered bank details (T03). No e-mail or document
analysis can reliably tell this apart from a genuine change of bank. The established countermeasure is to confirm the
change through a channel the attacker does not control, using contact details obtained independently of the request —
the advice of UK Finance's *Take Five* campaign, the NCSC's business e-mail compromise guidance and Action Fraud. The
classic failure mode is phoning the number printed on the fraudulent invoice (T07).

## Decision

1. **Every new payee is held, whatever the score.** An invoice whose payee resolves to a new, PROPOSED mandate is
   held (policy P-1, `paycheck/ingest/analysis.py:apply_outcome`), and R1 adds its floor and acknowledgement; the
   database refuses VERIFIED, and STAGE1_APPROVED/AUTHORISED for held invoices, without a live CONFIRMED call-back
   (DB-3).
2. **Only numbers on file.** The clerk chooses a verified call-back number of the *same supplier* from the ledger; the
   console never offers numbers taken from the invoice (C13), and `callback_guard` refuses any contact that is retired,
   belongs to another supplier or is not a call-back number.
3. **The call-back binds what was confirmed.** Each call-back records the mandate and the exact amount confirmed, the
   six checklist items (number on file used, invoice contact details ignored, sort code, account number, account name
   and amount confirmed) and, encrypted, whom the clerk spoke to; a later change of amount voids it.
4. **Outcomes have consequences.** CONFIRMED moves the invoice to VERIFIED; DENIED rejects the PROPOSED mandate (its
   blind index keeps feeding mule detection) and the invoice and raises `security.callback_denied`; NO_ANSWER keeps it
   held.
5. **Separation of duties.** The checker who gives stage-2 approval may not be the person who performed the call-back
   (DB-2, C55), and activation of the new mandate happens only through that stage-2 approval or an independent
   approver (DB-8).

## Consequences

* Positive: a fully authenticated fraudulent change request still cannot be paid without a person confirming it with
  the genuine supplier on a number the attacker did not supply; the control does not depend on the model or on e-mail
  authentication.
* Positive: the evidence (who phoned which number, when, what was confirmed) is part of the signed and audited record.
* Negative: friction — every genuine change of bank details costs a phone call and a second approver; this is the
  intended trade-off.
* Residual: the control is only as good as the number on file (supplier onboarding must verify it independently) and
  is defeated by a takeover of the supplier's telephone line (SIM swap, call forwarding) or by a clerk and a checker
  colluding (T41); the call-back cannot prove that the conversation happened. Confirmation of Payee at the paying bank
  is the recommended second, independent check ([`THREAT_MODEL.md`](../THREAT_MODEL.md) §8).
* Note: the threat model's `PHONE_MISMATCH` warning (C14) is produced only as a model explanation, not as a rule
  reason ([`TRACEABILITY.md`](../TRACEABILITY.md) §6); C13 makes this harmless for the call-back itself.

## Alternatives considered

| Option | Why not |
|---|---|
| Confirm by replying to the e-mail | uses the channel the attacker controls |
| Call the number on the invoice or in the e-mail signature | the textbook failure (T07) |
| Hold only when the risk score is high | a compromised mailbox produces a low-risk-looking message; the payee change itself must trigger verification |
| A supplier self-service portal with MFA for bank changes | strong, but every supplier must enrol and the portal becomes a target; out of scope |
| Confirmation of Payee (Pay.UK) only | checks the account name at the receiving bank, not whether the supplier asked for the change; complementary, not a substitute |
| Letter to the registered address | slow and still spoofable; acceptable as a fallback when no number can be verified |
