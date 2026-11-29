# Ethical analysis of PayCheck (CITY2162 C2)

| Item | Value |
|---|---|
| Module mapping | CITY2162 C2: LO3 (repercussions of non-compliance within industry: case studies with costs) and LO4 (ethical issues). The designed and implemented risk assessment is `RISK_ASSESSMENT_ISO27005.md` |
| Owner | Security Lead: governance (Cameron), with contributions from all three members per the proposal |
| Version / date | 1.0, 25 November 2026 |
| Evidence base | The PayCheck code and handoff notes; verified industry and enforcement sources (references) |

## 1. Scope and stakeholders

PayCheck decides nothing about consumers, but it affects people who never log in. Stakeholders are identified using Value Sensitive Design's distinction between direct and indirect stakeholders (Friedman and Hendry, 2019):

| Stakeholder | Type | Stake in PayCheck |
|---|---|---|
| Finance clerks and approvers | Direct | Workload, blame when things go wrong, monitoring of their actions |
| Security auditor; system administrator | Direct | Oversight power; may be targets of collusion pressure |
| **Suppliers**, especially **sole traders and micro-businesses** | Indirect | Timely payment (cash flow), being suspected, their bank details and personal data |
| Bank account holders; people answering call-backs | Indirect | Personal data; being called |
| Harbourside's own clients | Indirect | A firm that loses money or data harms them indirectly |
| Fraudsters and mule-account holders | Indirect (adversarial) | Still data subjects with rights. Mule-account holders may themselves be exploited |
| Team Sentinel | Builders | Professional duties, academic integrity, dual-use artefacts |

## 2. Industry case studies (LO3): costs and repercussions

| Case (verified) | What happened | Cost | Repercussion | Lesson for PayCheck |
|---|---|---|---|---|
| **Peebles Media Group Ltd v Reilly** [2021] CSIH 23 (Scottish Legal News, 2021) | E-mails impersonating the managing director instructed payments to unknown payees. The bank flagged later payments but authorised them after a call | **£193,250** paid out; about £85,000 recovered by the bank | The firm **sued its credit controller** for the loss and lost at first instance and on appeal. The court noted she "was neither trained nor experienced in the payment of creditors", and that "few employees insure themselves in respect of their own negligence" | Blaming the last human in the chain fails legally and ethically. Controls and training are the organisation's duty. PayCheck puts the duty in the *system*: a mandatory call-back and two signers (§4.4) |
| **Abbas / London hotel** (UK Finance, 2024) | The fraudster changed a five-star hotel's bank details at its payment service. When the service rang to verify, he answered on landlines mimicking the hotel's switchboard | **£867,299** diverted; £657,404 recovered | **7 years 10 months**' imprisonment | Call-back verification is defeated if the number comes from the fraudster. PayCheck refuses any number not already on file (C13, `callback_guard`) |
| **Rimasauskas v Facebook and Google** (SecurityWeek, 2019) | Between 2013 and 2015, e-mails impersonating a real hardware supplier (Quanta Computer) persuaded staff to wire money to Latvian and Cypriot accounts | Facebook almost **$100m**, Google over **$23m** | 5 years in prison; forfeiture of nearly $50m; restitution of over $26m | Even the best-resourced firms pay a familiar supplier's lookalike. This motivates PayCheck's lookalike and new-domain checks (C03–C05) |
| **Capita** (ICO, 2025a) | A critical alert was not acted on for 58 hours against a 1-hour target. 6.6 million people affected | **£14m** fine (proposed £45m) | Regulatory penalty; reputational damage | Detection without response is worthless. PayCheck's `security.*` events need owners (`RISK_ASSESSMENT_ISO27005.md` §9) |
| **DPP Law** (ICO, 2025b) | Small law firm. An administrator account without MFA was brute-forced; 32 GB stolen; reported after 43 days | **£60,000** fine | Client data on the dark web | The closest analogue to Harbourside: small professional firms are enforced against |
| Aggregate UK, 2025 (UK Finance, 2026) | Invoice and mandate scams: **2,305 cases**, **£41.3m** lost, 48 % returned. CEO scams: 197 cases, £5.6m, 20 % returned. All authorised push payment fraud: £576.4m (up 19 %) | — | Most invoice-fraud losses fall on the victim business | Prevention matters more than recovery |
| Aggregate US, 2024 (Nacha, 2025, reporting FBI IC3) | 21,442 business e-mail compromise complaints | **Close to $2.8bn** lost in 2024; nearly $8.5bn over 2022–2024 | — | Business e-mail compromise is the second costliest complaint category |

**Repercussions within the industry (LO3).**
- **Regulators** fine on security *process* failures: unanswered alerts (Capita), missing MFA (Advanced, DPP Law, BA). See `LEGAL_OBLIGATIONS_REGISTER.md` §3.1.
- **Courts** will not shift a payee-verification failure onto an untrained junior employee (*Peebles*).
- **Mandatory reimbursement** protects only individuals, micro-enterprises and charities paying through certain payment systems (PSR, 2024). A firm like Harbourside generally bears its own loss.
- Statutory late-payment interest of **8 % plus base rate** is due to suppliers paid late (GOV.UK, n.d.). Over-cautious holds therefore have a cost too (§4.1).

## 3. Ethical framework

**Named framework: professional codes plus principlism, operationalised through Value Sensitive Design.**

1. **Professional duties.**
   - The **BCS Code of Conduct**: (1) public interest, including "due regard for public health, privacy, security and wellbeing of others" and "the legitimate rights of third parties", and conducting work "without discrimination"; (2) professional competence and integrity, including not claiming competence one does not have; (3) duty to relevant authority; (4) duty to the profession (BCS, n.d.).
   - The **ACM Code of Ethics** (adopted 22 June 2018). Most relevant: 1.2 "Avoid harm"; 1.4 "Be fair and take action not to discriminate"; 1.6 "Respect privacy" ("Only the minimum amount of personal information necessary should be collected"); 2.5 "comprehensive and thorough evaluations … including analysis of possible risks"; 2.8 "Access computing and communication resources only when authorized or when compelled by the public good"; 2.9 "robustly and usably secure" systems (ACM, 2018).
   - The codes say what a professional *owes*. They do not say how to resolve conflicts between duties.
2. **Principlism** (Beauchamp and Childress, 2019): respect for autonomy, non-maleficence, beneficence and justice. We add **explicability** following Floridi and Cowls (2019), who argue that AI ethics needs intelligibility and accountability alongside the four bioethical principles. Principlism supplies the *balancing* the codes lack.
3. **Value Sensitive Design** (Friedman and Hendry, 2019) makes the outcome *buildable*. Each value is traced through conceptual analysis (who is affected, which values conflict), empirical evidence (corpus and evaluation data) and technical mechanisms (code that embodies the value). Every analysis below ends with the technical mechanism and its file.

Combining the three is justified because PayCheck's ethical questions are *design* questions: where to put a threshold, who sees what, what gets logged. The codes set the floor, principlism decides trade-offs, and VSD checks that the decision is actually built.

## 4. Analysis

### 4.1 Harm from false-positive holds to small suppliers and sole traders

**Conceptual.** A hold delays payment until a call-back succeeds. For a sole trader, a few days' delay may mean missing rent or payroll. *Non-maleficence* towards genuine suppliers therefore competes with *beneficence*: protecting the same suppliers' money from being diverted to a fraudster. That second good is real: a supplier whose invoice is paid to a fraudster may still not have been paid. *Justice* asks who carries the burden. Every supplier who genuinely changes bank details is held by design: R1 and policy floor P-1 hold every bank change (`paycheck/risk/rules.py`; `docs/handoff/workflow.md` §4). The corpus deliberately includes 25 such genuine changes (`CORPUS_CARD.md` §2.1).

**Empirical.**
- On the independent synthetic corpus B (1,000 invoices, replayed end to end with the model frozen), the deployed system held **4.9 % (42/850)** of benign invoices, against the proposal's **< 5 %** target; 2.4 % on the corpus-A temporal test block (`README.md` §Evaluation; `reports/confirmation_corpus_b.md`).
- **29 of those 42** were *mandatory* verification holds (genuine bank changes, first payments to new mandates); discretionary false alarms were **1.5 %**. The burden therefore falls mostly on suppliers who change their bank details or are paid for the first time, by design.
- At the corpus volume of about 55 invoices a month, 5 % would be two or three extra call-backs a month. That is cheap for Harbourside, but not for the supplier waiting on one of them.
- Since the first security review a payee change, or a first payment, needs **two** call-backs by different people (F4). That makes each such hold slower to clear, which is why the service level below matters.

**Decision (built).** A hold **never rejects**. Rejection always needs a human act (`INVOICE_TRANSITIONS`; `DPIA.md` §4.3). A NO_ANSWER call-back keeps the invoice HELD rather than failing it.

**Recommended.**
- **(a)** A hold-resolution service level: call back on the same working day; escalate after 2 working days.
- **(b)** Tell the supplier, through the normal payables channel, that verification is pending, without reasons that would help a fraudster.
- **(c)** Count hold age as a key risk indicator (`RISK_ASSESSMENT_ISO27005.md` §9).
- **(d)** Report the FP-hold rate split into *policy-mandated* and *model-driven* holds, because they have different justifications.

### 4.2 Transparency and explainability

**Conceptual.** *Explicability* requires that affected people and operators can understand and contest a flag. Full transparency to suppliers, however, would teach fraudsters the thresholds. Model trees are kept confidential: files are 0640 because "a tree dump is a recipe for evasion" (`docs/handoff/serving.md` §2).

**Built.** The ICO and Alan Turing Institute's six explanation types (ICO, n.d.) map onto PayCheck as follows:

| Explanation type | In PayCheck |
|---|---|
| **Rationale** | 48 PII-free reason codes with plain-English titles and descriptions (`REASON_CATALOG`, `paycheck/contracts.py`). Rule hits shown before model reasons. Saabas feature contributions with a **polarity guard** so that, for example, "DKIM missing" is never shown for signed mail (`paycheck/ml/explain.py`; `tests/ml_serving/test_explain.py::test_polarity_guard_suppresses_contradictory_reasons`) |
| **Responsibility** | Who signed what: Ed25519 statements and the audit trail |
| **Data** | 49 documented features (`FEATURE_SPECS`) |
| **Safety and performance** | Model card (`GET /api/analytics/model`); `reports/EVALUATION.md`, labelled as synthetic |
| **Impact** | `DPIA.md` |
| **Fairness** | **Gap**: §4.3 |

**Decision.** Layered transparency. Operators get the full rationale. Suppliers get a process-level explanation ("payments to changed bank details are verified by calling a number we already hold") and a route to representations (`DPIA.md` §4.3c). Thresholds and trees are never disclosed.

### 4.3 Fairness: are new or small suppliers held more often? How to measure it

**Conceptual.** Several signals are legitimate fraud indicators but also **proxies for being small or new**:

| Signal | Why it can correlate with size or newness |
|---|---|
| `NEW_SUPPLIER` / `history_count_log` | A short history is, by definition, what new suppliers have |
| `NO_ACTIVE_MANDATE` (R2 hold) | New suppliers have no verified mandate yet |
| `SUPPLIER_UNMATCHED` (R10 hold) | Unmatched suppliers are often new ones |
| `FREE_WEBMAIL` | Sole traders often invoice from webmail. Matching by exact verified address exists for this reason (`0003_workflow.sql` (9)) |
| `OFF_HOURS` | The corpus models sole traders invoicing in the evening (`docs/handoff/corpus.md`) |
| `DMARC_WEAK_POLICY` / `NEW_DOMAIN` | Small firms rarely publish `p=reject` |
| `OCR_LOW_CONFIDENCE` | Scanned invoices |
| `URGENCY_LANGUAGE` | The lexicon is English-only (`docs/handoff/provenance.md` §6) |

This is a *justice* concern and engages ACM 1.4 and BCS 1(c). The Equality Act's services provisions probably do not govern Harbourside's treatment of its suppliers (`LEGAL_OBLIGATIONS_REGISTER.md` §3.7), but the ethical duty stands regardless.

**Empirical.** The evidence so far is thin. In the synthetic evaluation, test invoices from suppliers **unseen in training** had a false-positive hold rate of **33.3 %**, against **3.7 %** for seen suppliers. The unseen group was only **4 invoices** (`reports/EVALUATION.md` §3), so this is suggestive, not conclusive. The corpus has only 4 sole traders among 42 suppliers (`data/fixtures/ledger_seed.json`).

**Measurement protocol.** This uses the existing evaluation data and code.

1. **Data.**
   - Use the corpus replay's `features.csv`, which has a `supplier` key per row, and the system's decision at analysis (`decisions_at_analysis` in `replay_summary.json`; `docs/handoff/workflow.md` §9).
   - Use ground-truth labels from `manifest.jsonl`.
   - Use supplier attributes from the ledger: `is_sole_trader`; tenure band (number of prior invoices: 0, 1–5, 6–20, more than 20); mail infrastructure (`profile.mail_infrastructure`: own, office suite, ESP, webmail); scanned versus digital document; published DMARC policy.
   - Only *final human decisions* are oracle-driven in replay, so fairness must use the system's own hold decision at analysis (`docs/handoff/workflow.md` §9).
2. **Metrics per segment.**
   - **False-positive hold rate** among benign invoices. Parity of this rate is *predictive equality*, the false-positive half of equalised odds (Hardt, Price and Srebro, 2016).
   - **Recall** among frauds (equal opportunity), so that small suppliers' customers are not *less* protected.
   - **Median hold-to-release time** (magnitude of harm; real deployment only).
   - Report the policy-mandated / model-driven split for each.
3. **Uncertainty.** Wilson 95 % intervals, already implemented and tested in the evaluation harness (`paycheck/ml/evaluate.py`; `tests/ml/test_ml_evaluate.py::test_wilson_interval_known_values`). Segments with fewer than 30 benign invoices are reported as *inconclusive*, not as fair.
4. **Decision rule** (internal heuristic, not a legal test). Investigate when a segment's FP-hold rate is above 1.25 times the overall rate *and* the intervals do not overlap. Then use the ablation and permutation-importance tooling (`reports/EVALUATION.md` §4–5) to find the driving features. For a proxy feature with little fraud signal, the remedies are: (i) drop it; (ii) make its reason informational only; or (iii) add a supplier-specific baseline, for example learning each supplier's normal sending hours instead of a global 07:00–19:00 window.
5. **Cadence.** Run before production on real, consented data, then monthly as a key risk indicator.

### 4.4 Human oversight

**Conceptual.** Human review protects *autonomy* (a person decides) and supports explicability, but only if it is real.
- The ICO describes meaningful involvement as "active and not just a token gesture", by people with "discretion and authority to alter the decision" (ICO, 2026a).
- *Peebles* shows the opposite failure: an untrained human placed in the chain becomes the scapegoat. Elish (2019) calls this the **moral crumple zone**, where responsibility is wrongly attributed to the human operator of a complex system.

**Built.** PayCheck spreads responsibility across the *system* instead of concentrating it on one person:
- the call-back is enforced by the database, not left to memory (DB-3);
- two different signers are required, and the checker cannot be the uploader or the person who made the call-back (DB-2);
- every critical reason must be acknowledged explicitly (DB-10);
- each signature needs a password and a fresh TOTP code (step-up);
- the evidence is shown side by side with the request (mandate diff, previews).

**Residual.** Automation bias (T42, R07). **Recommended:** fraud-typology training; monthly sampling of approved held invoices; monitoring time-to-approve.

### 4.5 Insider monitoring proportionality: auditing staff reveals

**Conceptual.** Logging who revealed which bank details, and why, deters snooping and supports investigations (*beneficence* towards suppliers). It also monitors staff (*autonomy*, privacy at work). The ICO expects employers to make workers aware of "the nature, extent and reasons for monitoring", to use "the least intrusive means", and to keep only relevant information (ICO, 2023).

**Built.**
- Only security-relevant **events** are logged: reveals with their purpose, approvals, call-backs, logins, refused access. There is no keystroke, screen or productivity monitoring.
- The audit chain records the client **network** (/24 or /48), never the full IP (`docs/handoff/security-core.md` decision 14).
- Reveal rate limits count events; they do not profile behaviour.
- Only the Security Auditor role reads the audit log (`docs/specs/API.md`).

**Gaps.**
- The proxy access log records the client network and the User-Agent (`deploy/nginx/nginx.conf`, `log_format paycheck_json`), unbounded once shipped to a SIEM.
- There is no staff privacy notice yet.

**Recommended.**
- A staff privacy notice.
- Aggregated monthly review rather than continuous surveillance.
- A 90-day bound on proxy logs (`RETENTION_SCHEDULE.md` R-11).

**Judgement.** Proportionate, given that the asset protected (suppliers' bank details) is a fraud toolkit if leaked.

### 4.6 The choice of synthetic data

**Benefits.** No real person's data is processed during development. This is data minimisation (ACM 1.6). Every identifier is fictional: Ofcom drama telephone ranges, RFC 5737 IP addresses, `.example` infrastructure (`CORPUS_CARD.md`, disclaimer).

**Costs.**
- *Validity.* The corpus card lists its own biases: 15 % fraud prevalence against far rarer real fraud; one PDF generator; templated text; exact ground truth (`CORPUS_CARD.md` §5). Results are "upper bounds" (`docs/handoff/ml.md` §6).
- *Honesty.* The professional risk is overclaiming. ACM 1.3 asks members to "Be honest and trustworthy" (ACM, 2018); BCS duty 2 says not to claim competence one does not possess.
- *Resemblance.* A fictional supplier name or domain may coincide with a real business (acknowledged in the corpus disclaimer).

**Built and decided.**
- Every synthetic report carries a warning banner (`reports/EVALUATION.md`).
- Precision is re-weighted to realistic prevalence (`docs/handoff/ml.md` §3.7).
- This pack states targets as met *on synthetic data only*, not demonstrated on real data (`docs/REQUIREMENTS.md` §5).
- The threat model's residual-risk table requires retraining on consented, de-identified real data before production (`THREAT_MODEL.md` §8).

### 4.7 Dual use of the red-team work

**Conceptual.** Semester-2 artefacts could help real fraudsters:
- hostile PDFs and fuzzers;
- adaptive evasion strategies (14 attacker moves, `docs/handoff/ml.md` §3.8);
- knowledge of which features the model ignores.

Supplying articles "likely to be used" for Computer Misuse Act offences is an offence under s.3A, and the CPS weighs who the tool is supplied to (CPS, 2025). Making or supplying articles for use in fraud carries up to 10 years under the Fraud Act 2006 s.7 (CPS, n.d.). ACM 2.8 limits access to authorised systems; BCS 1 puts the public interest first.

**Decision.**
- Offensive artefacts stay in the private repository and are shared only with the team and assessors.
- Reports publish *aggregate* evasion rates and the defensive lesson, never a working evasion recipe for a named model build.
- Vulnerabilities found in third-party libraries are disclosed upstream under coordinated disclosure (`SECURITY.md`).
- All testing stays inside signed Rules of Engagement (`RULES_OF_ENGAGEMENT.md` §8).

**Benefit.** The evasion study measures how much protection survives an adaptive attacker. In the synthetic study, the full system's detection fell from 97.0 % to 91.0 % under attack, against a fall from 94.0 % to 82.1 % for the model alone. This justifies the design rule that rule floors never depend on the model (`docs/handoff/ml.md` §5; C53). That knowledge is the public-interest case for doing the work.

### 4.8 Accountability for an AI-assisted build

Substantial portions of PayCheck's code and documentation were produced with an AI coding assistant under the team's direction (`docs/REUSE_DECLARATION.md` §5). Ethically this engages **honesty** (ACM 1.3; academic integrity) and **competence** (BCS 2): the team must be able to explain, test and take responsibility for what it submits. The extensive automated tests and the handoff notes recording what was verified, and what was not, are the means of meeting that responsibility.

## 5. Synthesis

| Issue | Principles in tension | Decision | Residual | Owner |
|---|---|---|---|---|
| False-positive holds | Non-maleficence vs beneficence; justice | Holds never reject. Recommended: service level and supplier notice | Moderate (R21) | Harbourside Finance Manager |
| Fairness to small or new suppliers | Justice | Measurement protocol (§4.3) before production | Unknown on synthetic data | Cameron, then Harbourside |
| Explainability vs evasion | Explicability vs non-maleficence | Layered transparency | Low | Finnian |
| Human oversight | Autonomy; accountability | System-level controls, not blame | Moderate (R07) | Harbourside Finance Director |
| Staff monitoring | Autonomy/privacy vs beneficence | Event logging only, network not IP, notice | Low | Harbourside DP lead |
| Synthetic data | Privacy vs validity / honesty | Synthetic now; real-data re-evaluation before production | Moderate (R15) | Finnian |
| Dual use | Public interest vs harm | Private artefacts, aggregate reporting, RoE | Low | Cameron, Finnian |

## References

Accessed 25 November 2026 where online.

- ACM (2018) *ACM Code of Ethics and Professional Conduct*. New York: Association for Computing Machinery. Copy available at: https://people.cs.umass.edu/~phaas/INFO150/acm-code-of-ethics-and-professional-conduct.pdf
- BCS (n.d.) *BCS Code of Conduct*. Available at: https://www.bcs.org/membership-and-registrations/become-a-member/bcs-code-of-conduct/
- Beauchamp, T.L. and Childress, J.F. (2019) *Principles of Biomedical Ethics*. 8th edn. New York: Oxford University Press.
- CPS (2025) *Computer Misuse Act*. Available at: https://www.cps.gov.uk/legal-guidance/computer-misuse-act
- CPS (n.d.) *Fraud Act 2006*. Available at: https://www.cps.gov.uk/legal-guidance/fraud-act-2006
- Elish, M.C. (2019) 'Moral crumple zones: cautionary tales in human-robot interaction', *Engaging Science, Technology, and Society*, 5, pp. 40–60.
- Floridi, L. and Cowls, J. (2019) 'A unified framework of five principles for AI in society', *Harvard Data Science Review*, 1(1).
- Friedman, B. and Hendry, D.G. (2019) *Value Sensitive Design: Shaping Technology with Moral Imagination*. Cambridge, MA: MIT Press.
- GOV.UK (n.d.) *Late commercial payments: charging interest and debt recovery*. Available at: https://www.gov.uk/late-commercial-payments-interest-debt-recovery/charging-interest-commercial-debt
- Hardt, M., Price, E. and Srebro, N. (2016) 'Equality of opportunity in supervised learning', *Advances in Neural Information Processing Systems*, 29.
- ICO (2023) *ICO publishes guidance to ensure lawful monitoring in the workplace*, 3 October. Available at: https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2023/10/ico-publishes-guidance-to-ensure-lawful-monitoring-in-the-workplace
- ICO (2025a) *Capita fined £14m for data breach affecting over 6m people*. Available at: https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/10/capita-fined-14m-for-data-breach-affecting-over-6m-people
- ICO (2025b) *Law firm fined £60,000 following cyber attack*. Available at: https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/04/law-firm-fined-60-000-following-cyber-attack
- ICO (2026a) *What does the UK GDPR say about ADM?* (draft). Available at: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/individual-rights/automated-decision-making/what-does-the-uk-gdpr-say-about-adm/
- ICO (n.d.) *Explaining decisions made with AI: what goes into an explanation?* Available at: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/artificial-intelligence/explaining-decisions-made-with-artificial-intelligence/part-1-the-basics-of-explaining-ai/what-goes-into-an-explanation/
- Nacha (2025) *FBI's IC3 finds almost $8.5 billion lost to business email compromise in last three years*, 24 April. Available at: https://www.nacha.org/news/fbis-ic3-finds-almost-85-billion-lost-business-email-compromise-last-three-years
- PSR (2024) *APP fraud reimbursement protections*. Available at: https://www.psr.org.uk/information-for-consumers/app-fraud-reimbursement-protections
- Scottish Legal News (2021) *Publishing company defrauded of over £193,000 fail to appeal decision that ex-employee was not liable for damages*, 5 May. Available at: https://www.scottishlegal.com/article/publishing-company-defrauded-of-over-193-000-fail-to-appeal-decision-that-ex-employee-was-not-liable-for-damages
- SecurityWeek (2019) *Lithuanian man sentenced to prison over BEC scheme targeting Facebook, Google*, 19 December. Available at: https://www.securityweek.com/lithuanian-man-sentenced-prison-over-bec-scheme-targeting-facebook-google/
- UK Finance (2024) *Criminal sentenced after stealing £867,000 from luxury hotel*. Available at: https://www.ukfinance.org.uk/news-and-insight/press-release/criminal-sentenced-after-stealing-ps867000-luxury-hotel
- UK Finance (2026) *Annual Fraud Report 2026*. Available at: https://www.ukfinance.org.uk/system/files/2026-06/UK%20Finance%20Fraud%20Report%202026.pdf
