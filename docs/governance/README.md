# PayCheck governance, legal, privacy and assurance pack

This folder is Team Sentinel's governance pack for **PayCheck**. It covers CITY2162 *Ethics, Legal and Management* and the governance deliverables of CITY2165 *Team Project*.

**Ground rules for every document:**
- Grounded in the code as of 25 November 2026. Every control claim names the file, migration or test that implements it. Anything not implemented is labelled **Recommendation**.
- Every legal statement cites its source, checked on that date.
- Written in British English, with a Harvard reference list at the end of each document.
- Owner (per the proposal's role table): Security Lead, governance (Cameron). Reviewers: Finnian and Dawid.

## 1. Documents

| Document | What it is | CITY2162 component | CITY2165 deliverable |
|---|---|---|---|
| [`LEGAL_OBLIGATIONS_REGISTER.md`](LEGAL_OBLIGATIONS_REGISTER.md) | Obligations register per law. Covers: UK GDPR / DPA 2018 / DUAA 2025, PECR, Computer Misuse Act, Fraud Act, NIS and the Cyber Security and Resilience Bill, CDPA and licences, Equality Act, DSE Regulations, MLR 2017, VAT record keeping, and payment-scam rules. For each: how PayCheck complies, regulator, maximum penalty, verified enforcement examples, implications for Harbourside, and a check of the proposal's legal claims | **C1** (LO1, LO2): core | 3 (legal requirements); 2 (input to the risk register) |
| [`DPIA.md`](DPIA.md) | Data Protection Impact Assessment following the ICO template's Steps 1–7. Includes: lawful basis (Art. 6(1)(f) with LIA, and why not the new (ea)); Art. 10; Art. 22 analysis; minimisation; retention; Art. 32 mapping; rights, including erasure versus the immutable audit chain; risks; measures; and the decision on DPO and prior consultation | **C1** (UK GDPR compliance); also C2 (privacy risk) | 3, 4 (security and privacy evidence) |
| [`ROPA.md`](ROPA.md) | Art. 30 record of processing activities (PA1–PA9) | **C1** | 3 |
| [`RETENTION_SCHEDULE.md`](RETENTION_SCHEDULE.md) | Retention rules R-1 to R-5, matching the `retention_rule` seed and `paycheck/retention/service.py`, each with its justification and source. Also R-6 to R-13: data classes not yet covered | **C1** (storage limitation, HMRC) | 3, 4 |
| [`RISK_ASSESSMENT_ISO27005.md`](RISK_ASSESSMENT_ISO27005.md) | ISO/IEC 27005:2022 risk assessment of PayCheck. Method justification; context and risk criteria on NIST SP 800-30 Rev. 1 scales; 23 risk scenarios traced to threat IDs; analysis; evaluation and heat map; treatment plan with owners; ISO/IEC 27001:2022 Annex A and Cyber Essentials v3.3 mapping; residual-risk acceptance sign-off; key risk indicators | **C2** ("design and implement a cyber risk assessment… risk register, heat map, treatment plan and evidence") | **2** (ISO 27005 risk register) |
| [`risk_register.csv`](risk_register.csv) | Machine-readable risk register: the single source of truth for the risk assessment | **C2** | 2 |
| [`scripts/heatmap.py`](scripts/heatmap.py) → [`figures/risk_heatmap.png`](figures/risk_heatmap.png) | Generates the before/after heat map. Recomputes NIST Table I-2 levels and **fails if the CSV disagrees** | **C2** (implemented assessment) | 2 |
| [`ETHICS_ANALYSIS.md`](ETHICS_ANALYSIS.md) | Verified industry case studies with costs (Peebles Media, the hotel mandate fraud, Facebook/Google, Capita, DPP Law, UK Finance and IC3 aggregates). Ethical analysis using the BCS and ACM codes with principlism and Value Sensitive Design: false-positive harm, a fairness measurement protocol, explainability, human oversight, staff-monitoring proportionality, synthetic data, dual use | **C2** (LO3, LO4): core | 3; 7 (reflection material) |
| [`RULES_OF_ENGAGEMENT.md`](RULES_OF_ENGAGEMENT.md) | PTES pre-engagement for the Semester-2 penetration test. Scope and out-of-scope list; Computer Misuse Act s.1, s.3, s.3ZA and s.3A analysis; signatures; windows; stop conditions; evidence handling; reporting format | **C1** (Computer Misuse Act compliance in practice) | 4 (security report); CITY2164 |
| [`DSE_ASSESSMENT.md`](DSE_ASSESSMENT.md) | DSE workstation checklist; session protocol for development and red-team work; the console's ergonomic measures, linked to `frontend/ACCESSIBILITY.md` | **C1** (health and safety content area) | 3 |
| [`../REQUIREMENTS.md`](../REQUIREMENTS.md) | SRS in ISO/IEC/IEEE 29148:2018 style (which supersedes the IEEE 830 named in the proposal). FR, NFR, SEC and PRIV requirements, each with rationale, priority, source and the test files that verify it, including the three measurable goals and an honest status for each | Supports C1 and C2 traceability | **3** (numbered requirements) |
| [`../REUSE_DECLARATION.md`](../REUSE_DECLARATION.md) | WBS 1.7 signed reuse table: third-party components with versions and licences (copyleft flagged), standards and test vectors, and the **AI-assistance disclosure** with signature blanks | **C1** (CDPA 1988 and licensing) | 1 (WBS 1.7 output); 7 (integrity) |

**Module record.** CITY2162 C1 and C2 are each worth 50 %.
- **C1**: a report on the legal and regulatory requirements to be followed and the implications of failure to comply.
- **C2**: a report on the ethical impact and repercussions, and the design and implementation of a cyber risk assessment.

Source: the proposal, §2.

## 2. How the documents connect

```
THREAT_MODEL.md (T01–T43, C01–C57, DB-1..DB-10)
        │ threat IDs                         │ controls / tests
        ▼                                    ▼
risk_register.csv ──► RISK_ASSESSMENT_ISO27005.md ──► heatmap.py ──► figures/risk_heatmap.png
        │ R19, R20, R21, R23                 ▲ legal context
        ▼                                    │
DPIA.md ◄──── LEGAL_OBLIGATIONS_REGISTER.md ─┴──► RULES_OF_ENGAGEMENT.md (Computer Misuse Act), DSE_ASSESSMENT.md
   │ purposes, retention                     │ licences
   ▼                                         ▼
ROPA.md, RETENTION_SCHEDULE.md        ../REUSE_DECLARATION.md
                 └──────── all requirements traced in ../REQUIREMENTS.md ────────┘
```

**Regenerating the heat map** (after editing `risk_register.csv`):

```bash
python docs/governance/scripts/heatmap.py   # matplotlib (Agg); prints counts before / after / target
```

## 3. Key findings for the team

1. **Legal timeline corrected.**
   - DUAA 2025: most UK GDPR changes commenced on **5 February 2026** (SI 2026/82). Complaints commenced on **19 June 2026**.
   - The regulator became the **Information Commission** on **30 September 2026** (SI 2026/1015).
   - The Cyber Security and Resilience Bill had **no Royal Assent** on the official record at 25 November 2026.
2. **Art. 22.** PayCheck holds; it does not decide. Every payment decision is taken by two people. We nevertheless rely on Art. 6(1)(f), not the new recognised legitimate interests (ea), because Art. 22B(4) would make any future automated rejection unlawful under (ea).
3. **Gaps found in the code, recorded as recommendations, not fixed here:**
   - no backups (R19);
   - no retention for invoice rows, extracted fields, ledger, staff accounts, **plaintext export files** or proxy logs (`RETENTION_SCHEDULE.md` R-7 to R-12);
   - no SAR export or staff-anonymisation command;
   - Pillow is imported by the API-side redaction but is **missing from `requirements/api.txt`** (`REUSE_DECLARATION.md` §4);
   - a PECR storage notice for UI preferences.
4. **Measurable goals.**
   - < 3 s: **met** under normal load.
   - ≥ 95 % detection: **supported but not yet demonstrated** on the corpus.
   - < 5 % false-positive holds: **not met** on synthetic data (9.1 %). Before the corpus evaluation, the team must decide with the client whether a mandatory call-back for a genuine bank change counts as a false positive.
5. **Eleven Moderate residual risks need signatures** from Harbourside's risk owners (`RISK_ASSESSMENT_ISO27005.md` §8). No High or Very High risk remains.

## 4. Items that could not be verified (stated, not assumed)

- Cyber Security and Resilience Bill: any stage after Lords committee (1 September 2026). A commercial source reports Lords third reading on 2 November 2026; this could not be confirmed officially.
- The maximum PECR penalty after the DUAA amendments.
- The maximum penalty under POCA 2002 s.334.
- The licences of the upstream ShellCheck and hadolint binaries, and of face and peewee in the Semgrep lock.
- The Unicode licence text, and the exact source lists of the password blocklist.
- Proposal figures not repeated anywhere in the pack: "£2.3 billion" annual cyber-crime losses, "over £170 million" phishing/smishing, "87 % financially motivated".
- No published NIS penalty notice and no DSE-specific prosecution were found in our searches.

## 5. Review

Review the whole pack:
- at go-live;
- after the Semester-2 PTES report;
- whenever holds, the model, retention, hosting or the law change;
- at least annually.
