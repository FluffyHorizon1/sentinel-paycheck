# Legal and regulatory obligations register: PayCheck at Harbourside Accountancy Ltd

| Item | Value |
|---|---|
| Document | `docs/governance/LEGAL_OBLIGATIONS_REGISTER.md`, version 1.1 (26 November 2026) |
| Module mapping | CITY2162 component C1 (LO1 laws and regulations for organisations that store information digitally; LO2 implications of non-compliance). Also feeds CITY2165 deliverables 2 and 3. |
| Owner (per the proposal's role table) | Security Lead: governance, data modelling and risk (Cameron). Reviewers: Offensive Lead (Finnian) and Lead Developer (Dawid). |
| System version assessed | Repository state of 26 November 2026: migrations `0001`–`0007`, `0010`–`0016` and `0020`, and the handoff notes in `docs/handoff/` (version 1.0 assessed migrations `0001`–`0004` and `0010`; the later migrations add no new legal obligation, and the one retention gap they create — supplier contact data cannot be purged, `RETENTION_SCHEDULE.md` R-12 — is recorded as an open action) |
| Status | Draft for client review. **Not legal advice.** Harbourside should confirm the conclusions with its own adviser before production use. |
| Law stated as at | 25 November 2026. Every legal statement was checked against the source cited next to it on that date. |

## 1. Purpose, scope and method

**Organisation.** Harbourside Accountancy Ltd ("Harbourside") is the fictional client used throughout the project. It is a Plymouth accountancy practice that uses PayCheck to verify **its own supplier invoices** (accounts payable) before paying them. It is the client named in the corpus (`data/corpus/CORPUS_CARD.md` §2), and its boundary mail server is `mx.harbourside-accounts.example` (`paycheck/config.py`, `trusted_authserv_ids`). For this register we assume a private limited company with **fewer than 50 staff**. Harbourside is the **controller** for PayCheck's processing. If Team Sentinel or a host operated PayCheck on Harbourside's behalf, they would be **processors**. Today PayCheck runs only on the team's isolated staging stack, with synthetic data (`SECURITY.md`, "Scope").

**Method.** Each relevant law gets an entry with the following parts:
1. The concrete obligations it places on Harbourside or the team.
2. How PayCheck meets each obligation, with the file, migration or test that proves it. Anything that is not implemented is marked **Recommendation**.
3. The regulator.
4. The maximum penalty.
5. Enforcement examples, verified at source.
6. What non-compliance would mean for Harbourside specifically.

Threat and control IDs (`T..`, `C..`) refer to `docs/THREAT_MODEL.md`. Database invariants (`DB-1`…`DB-12`) are listed in `docs/THREAT_MODEL.md` §7 and enforced by the migrations in `db/migrations/` (mainly `0001_core.sql`, `0003_workflow.sql`, `0006`, `0007`, `0011` and `0020`).

**Relationship to the other documents.** `DPIA.md` covers the data-protection analysis. `ROPA.md` and `RETENTION_SCHEDULE.md` are the Art. 30 and storage-limitation records. `RISK_ASSESSMENT_ISO27005.md` contains the risk register. `RULES_OF_ENGAGEMENT.md` operationalises the Computer Misuse Act entry and `DSE_ASSESSMENT.md` the DSE entry.

## 2. Summary register

| # | Instrument | Applies to Harbourside? | Regulator / enforcer | Maximum exposure | PayCheck status |
|---|---|---|---|---|---|
| L1 | UK GDPR and Data Protection Act 2018, as amended by the Data (Use and Access) Act 2025 | **Yes, core.** Supplier contacts, sole traders' names and bank details, staff accounts, audit logs | Information Commission ("ICO") | £17.5m or 4 % of worldwide turnover, whichever is higher; £8.7m / 2 % tier (DPA 2018 s.157) | Strong technical controls. Documentation in this pack. Gaps listed in §5 |
| L2 | Privacy and Electronic Communications Regulations 2003 (PECR) | **Marginal.** Browser storage only, no marketing | ICO | Not stated: the DUAA replaced the regime and we did not verify the new maximum | One recommendation (§3.2) |
| L3 | Computer Misuse Act 1990 | **Yes.** Team testing in Semester 2. Insider misuse at the client | Police, CPS | s.1: 2 years; s.2: 5; s.3: 10; s.3ZA: 14 years or life; s.3A: 2 years | RoE, loopback staging, `SECURITY.md` safe harbour |
| L4 | Fraud Act 2006 | **Yes.** The offences PayCheck exists to stop. Evidence for prosecutions | Police / Action Fraud, CPS | 10 years (ss.1, 7); 5 years (s.6) | Evidence-grade audit chain, signed approvals |
| L5 | NIS Regulations 2018 and the Cyber Security and Resilience Bill | **No** for Harbourside under the 2018 Regulations. **Possible** for a future hosted PayCheck service (as an MSP) | Sector competent authorities. ICO for digital and managed services | £17m (2018 Regulations, reg 18). Bill: £17m or 4 % | Scope analysis only |
| L6 | Copyright, Designs and Patents Act 1988 and open-source licences | **Yes** for the team (authorship, reuse) and for any distribution of PayCheck | Civil courts. Criminal courts for s.107 | Injunction, damages or account of profits. s.107: up to 10 years | `docs/REUSE_DECLARATION.md`, SBOMs |
| L7 | Equality Act 2010 | **Yes.** Harbourside as employer of console users | EHRC; employment tribunals | Injury-to-feelings bands up to £62,900 and above in exceptional cases. Discrimination compensation is uncapped | WCAG 2.2 AA work (`frontend/ACCESSIBILITY.md`) |
| L8 | Health and Safety (Display Screen Equipment) Regulations 1992 | **Yes** for Harbourside's finance users. Good practice for the student team | HSE | Unlimited fine. Up to 2 years' imprisonment on indictment | `DSE_ASSESSMENT.md`. Low-fatigue UI |
| L9 | Money Laundering Regulations 2017 (and POCA 2002 s.330) | **Yes** to Harbourside's client services. **Indirect** to PayCheck's own-AP use | Professional body supervisor or HMRC; OPBAS | Civil penalties (see §3.9) | Not a PayCheck function. Interface noted |
| L10 | VAT record-keeping (VATA 1994 Sch 11; VAT Notice 700/21) | **Yes.** Purchase invoices are VAT records | HMRC | £500 for failing to preserve records. Input-tax claims at risk | 6-year document retention (`retention_rule`) |
| L11 | Payment-scam rules (PSR reimbursement; Confirmation of Payee) | **Context.** Determines who bears a loss | Payment Systems Regulator | Not a penalty regime for Harbourside | Informs residual-risk acceptance |

## 3. Register entries

### 3.1 L1: UK GDPR and DPA 2018, as amended by the Data (Use and Access) Act 2025

**Status of the law.** The Data (Use and Access) Act 2025 (DUAA) received Royal Assent on 19 June 2025 (DSIT, 2026). It has been commenced in stages:

| Date | What came into force |
|---|---|
| 19 June 2025 (Royal Assent) | s.78 ("reasonable and proportionate search" for subject access, new Art. 15(1A)), treated as in force from 1 January 2024 (Data (Use and Access) Act 2025, s.78) |
| 5 February 2026 (SI 2026/82, reg 2) | **The bulk of the data-protection changes**: s.70 and Sch 4 (lawfulness and *recognised legitimate interests*), s.80 and Sch 6 (automated decision-making, new Arts 22A–22D), s.112 (storage in terminal equipment), s.115 and Sch 13 (PECR enforcement) |
| 19 June 2026 (SI 2026/82, reg 3) | s.103 and Sch 10 (complaints by data subjects) |
| 30 September 2026 (SI 2026/1015) | ss.118–119: the office of Information Commissioner is abolished and its functions pass to the **Information Commission** |

Sources: The Data (Use and Access) Act 2025 (Commencement No. 6 and Transitional and Saving Provisions) Regulations 2026 and Commencement No. 9 Regulations 2026.

The ICO's own summary, updated 19 June 2026, states that "all data protection provisions" of the DUAA are now in force (ICO, 2026a). The regulator keeps the "ICO" name, which now stands for the Information Commission's Office (Lewis Silkin, 2026). UK GDPR Art. 33 now refers to notifying "the Commission" (UK GDPR, Art. 33).

> **Correction to the proposal.** §7 of the proposal says the DUAA "came fully into force on 19 June 2026 via the Commencement No. 6 Regulations". This is partly right: the last data-protection provision (complaints) did commence on 19 June 2026 under those Regulations. But most UK GDPR changes took effect on **5 February 2026**, and the regulator's governance changed on **30 September 2026**. The Act as a whole is not shown as fully commenced: DSIT's tracker lists no commencement regulations for Parts 3–4 (DSIT, 2026).

**Obligations and how PayCheck meets them**

| Obligation (source) | How PayCheck meets it | Evidence | Gap / recommendation |
|---|---|---|---|
| Lawful basis for each purpose (Art. 6). Options: Art. 6(1)(b) contract with sole-trader suppliers; (c) legal obligation (VAT records); (f) legitimate interests; and, since 5 Feb 2026, (ea) recognised legitimate interests, whose Annex 1 para 5 "crime" condition covers detecting and preventing crime (UK GDPR, Art. 6 and Annex 1) | Purposes and bases are set per processing activity in `ROPA.md`. The DPIA (§4.2) selects Art. 6(1)(f), backed by a documented legitimate interests assessment (LIA), for fraud scoring, and explains why (ea) is held in reserve (Art. 22B(4)) | `DPIA.md` §4.2, Annex A (LIA) | Harbourside must adopt the LIA and the privacy notice before go-live |
| Criminal offence data: "suspicion or allegations" need Art. 10 compliance as well as a lawful basis (ICO, 2026b) | Fraud findings are stored as PII-free reason codes. Allegations about named people are never written to the immutable chain (`paycheck/audit/pii.py`). Free text is encrypted (`0004_encrypted_free_text.sql`) | `tests/audit/test_audit_pii_guard.py`; `tests/workflow/test_free_text_encryption.py` | **Recommendation:** an appropriate policy document (DPA 2018 Sch 1 Pt 2 para 5; Pt 3 para 36). See DPIA §2.5 |
| Data minimisation and storage limitation (Art. 5(1)(c), (e)) | Evidence snapshots omit sender identity and field values (`ingest/analysis.py` `provenance_evidence`, `document_evidence`). Retention job `paycheck retention run` (90-day raw email, 6-year documents, 30-day sessions, 2-year rejected-mandate plaintext) | `tests/workflow/test_ingest.py::test_email_evidence_is_stored_without_sender_identity`; `tests/workflow/test_retention.py` | Retention rules are missing for invoice rows, extracted fields, suppliers and staff accounts (`RETENTION_SCHEDULE.md` §4) |
| Security of processing (Arts 5(1)(f), 32) | AES-256-GCM field encryption with row-bound AAD (C21), payment files encrypted at rest (C68). Keyed blind indexes (C31). TOTP MFA (C09). Least-privilege database roles (C46). Masked-by-default, purpose-bound, audited reveals (C32) and redacted page previews. Hostile-document sandbox (C44). Tamper-evident audit chain with an HMAC on every event (C22–C24, C60). Signed and encrypted backups with an authenticated restore test | `paycheck/crypto/aead.py`; `paycheck/policy/reveal.py`; `paycheck/document/redact.py` (sandbox-rendered redacted previews); `paycheck/export/service.py`; `scripts/backup.sh`; `tests/foundation/test_crypto_canonical.py`; `tests/api/test_invoices_pages.py`; `tests/audit/test_audit_tamper.py`; `tests/audit/test_audit_authenticity.py` | Demonstrated restore and off-site backup copy, KMS/HSM keys, FIDO2: see risks R19, R23 and R08 in `RISK_ASSESSMENT_ISO27005.md` |
| Data protection by design and default (Art. 25) | Masked views by default. Raw PDFs are never served (C37). Fictional corpus (`CORPUS_CARD.md` §1). No personal data in logs or error messages (C33) | `tests/api/test_auth_transport.py::test_validation_errors_never_echo_submitted_values` | None |
| Records of processing (Art. 30). The under-250 exemption does not apply when processing "is not occasional" or includes Art. 10 data (UK GDPR, Art. 30(5)) | `ROPA.md` | n/a | Harbourside to adopt |
| DPIA where processing is likely to be high risk (Art. 35). The ICO's list names data matching for **fraud prevention**, and innovative technology including **machine learning** combined with another criterion (ICO, 2026c) | `DPIA.md` | n/a | DPO / ICO consultation decision in DPIA Step 7 |
| Automated decision-making (Arts 22A–22D, in force 5 Feb 2026) | No payment is made or refused without two human decisions (DB-2). Holds route an invoice to more human verification. They never reject it (`INVOICE_TRANSITIONS` in `paycheck/contracts.py`) | `tests/workflow/test_workflow_flows.py`; `tests/e2e/` | Hold-resolution service level (DPIA §5, R21) |
| Breach notification to the Commission without undue delay and, where feasible, within 72 hours (Art. 33(1)). Processors notify controllers (Art. 33(2)) | Audit chain plus `paycheck audit verify` gives evidence of scope. Retention of `access.denied` and authentication events with `client_net` | `tests/audit/*`; `tests/api/test_auth_proxies.py::test_audit_records_the_client_network_never_the_address` | **Recommendation:** incident-response runbook naming who decides and notifies |
| Data subject rights, including the complaints process (DPA 2018 s.164A via DUAA s.103, in force 19 June 2026). Organisations must facilitate complaints and "acknowledge complaints within 30 days" (ICO, 2026a) | Rights handling is designed in DPIA §6. Erasure is compatible with the immutable chain by construction (PII guard) | `tests/audit/test_audit_pii_guard.py` | **Recommendation:** complaints form and log at Harbourside |
| DPO only if core activities involve large-scale monitoring or large-scale special-category / Art. 10 data (Art. 37(1)) | Harbourside's core activity is accountancy. PayCheck processing is not "large scale" | `DPIA.md` Step 7 | Name a data protection lead instead |

**Regulator.** The Information Commission (ICO). It took over from the Information Commissioner on 30 September 2026 (SI 2026/1015).

**Maximum penalty.** The higher maximum is £17,500,000 or 4 % of total annual worldwide turnover, whichever is higher. The standard maximum is £8,700,000 or 2 %. DUAA amended s.157 but not these amounts (Data Protection Act 2018, s.157).

**Enforcement examples (verified)**

| Case | Facts | Relevance to PayCheck / Harbourside |
|---|---|---|
| **Capita plc / Capita Pension Solutions: £14m**, announced 15 October 2025 (ICO, 2025a) | 6.6 million people affected. A high-priority alert fired within ten minutes, but the device was not quarantined for 58 hours against a one-hour target. There was no tiering for administrative accounts. Penetration-test findings were never retested. The ICO had proposed £45m | Security alerts must be acted on. PayCheck's `security.signature_invalid` and `security.callback_denied` events need an owner and a response time (§5, action 5) |
| **Advanced Computer Software Group: £3,076,320**, 27 March 2025 (ICO, 2025b) | First processor fine. Ransomware entered through a customer account without MFA. Patching and vulnerability scanning were inadequate | Any hosted PayCheck operator would be a processor with its own liability. MFA must cover every route in (C09 covers the console; the database and administrative paths are covered in `deploy/README.md`) |
| **British Airways: £20m**, penalty notice 16 October 2020 (Bird & Bird, 2020) | 429,612 people affected. Breach of Art. 5(1)(f). MFA was missing on a remote-access route despite BA's own policy. A debugging script left card data in plaintext. Code changes were not monitored | Mirrors PayCheck's T05 (phished credentials) and the "test code in production" class (C51 strict models, C33 sanitised errors, `test_openapi_and_docs_only_outside_production`) |
| **DPP Law Ltd: £60,000**, 16 April 2025 (ICO, 2025c) | Merseyside law firm. A brute-forced, rarely used administrator account had no MFA. 32 GB of data was stolen and appeared on the dark web. The firm reported the breach **43 days** after becoming aware of it | The closest analogue to Harbourside: a small regulated professional practice. Shows that the ICO fines small firms, and fines late notification |

**Implications of non-compliance for Harbourside.** PayCheck concentrates the bank details of every supplier, including sole traders' personal accounts, in one database.
- **Fine and remediation.** A breach would be "a fraud toolkit" (`THREAT_MODEL.md` A2). Enforcement would assess Art. 32 against the controls in this register. DPP Law shows the realistic scale for a small professional firm: a five-figure fine plus remediation.
- **Professional consequences.** A data-protection failure at an accountancy practice also risks professional-body scrutiny and loss of client trust. We did not research professional-body sanctions and make no claim about them.
- **Reputation.** Under s.164A, unacknowledged complaints are now themselves a compliance failure. The standard maximum applies to s.164A infringements (Data Protection Act 2018, s.157(4A)).

### 3.2 L2: PECR (storage in terminal equipment)

| Obligation | PayCheck | Evidence | Gap |
|---|---|---|---|
| Since 5 Feb 2026, reg 6(1) prohibits storing information in a user's terminal equipment "subject to Schedule A1" (PECR, reg 6). Sch A1 para 4 exempts storage "strictly necessary" for a requested service, including to "prevent or detect fraud". Para 6 exempts storage whose sole purpose is to adapt the website's appearance or functioning to the user's preferences, **provided** the user gets clear and comprehensive information and a simple, free means of objecting (PECR, Sch A1) | The session cookie `__Host-paycheck_session` is strictly necessary (para 4). So is the device cookie `__Host-paycheck_device` added in the second security review (B1): it only tells the login throttle that this browser completed a sign-in of the account, a security measure of the requested service (HttpOnly, 90 days, voided by a password change; `paycheck/auth/devices.py`); the ICO lists "authentication, security" among the DUAA's examples of strictly necessary purposes (ICO, 2025d). `frontend/src/lib/preferences.ts` stores only `theme` and `shortcuts` in `localStorage` (para 6) | `frontend/src/lib/preferences.test.ts` | **Recommendation:** add a sentence to the Help/Accessibility page saying that display preferences are stored in this browser, with a "reset to defaults" control. No such text exists in `HelpPage.tsx` or `AccountPage.tsx` today. Whether an internal staff console is an "information society service" is debatable; the fix is cheap either way |

**Regulator:** ICO. **Penalty.** DUAA s.115 and Sch 13 (in force 5 February 2026) replaced PECR's enforcement regime (SI 2026/82, reg 2(y), (z14)). We did not verify the new maximum and state none. **No marketing** is performed, so the e-mail marketing rules do not apply.

### 3.3 L3: Computer Misuse Act 1990

| Obligation | How the team / PayCheck complies | Evidence |
|---|---|---|
| Access is unauthorised unless the person is entitled to control it, or has consent from someone entitled (s.17(5)). Acts on a computer are unauthorised without consent from the person responsible for it (s.17(8)) (Computer Misuse Act 1990, s.17) | All Semester-2 testing targets only the team's own staging stack, under signed written consent from the people entitled to control it | `RULES_OF_ENGAGEMENT.md`; `SECURITY.md` "Safe harbour" |
| s.3A: "making, supplying or obtaining articles" for CMA offences. The CPS treats tools as dual-use and weighs who they are supplied to (CPS, 2025a) | Fuzzers, hostile PDFs and evasion scripts stay in the private repository and are shared only with the team and assessors (RoE §8) | `RULES_OF_ENGAGEMENT.md` §8 |
| Prevent insider misuse at the client: an employee exceeding their authority can commit s.1. The CPS guidance draws on *DPP v Bignell* and *R v Bow Street Magistrates, ex p Allison* on the limits of authority (CPS, 2025a) | Deny-by-default RBAC (C47). Reveals are purpose-bound and audited (C32). Every refused access is audited (`access.denied`). These give Harbourside clear, documented limits of authority, which the CPS identifies as decisive for insider cases | `tests/api/test_auth_rbac_matrix.py`; `tests/api/test_invoices_api.py::test_reveal_is_masked_by_default_audited_with_purpose_and_rate_limited` |

**Enforcer:** police and CPS. **Maximum penalties on indictment** (CPS, 2025a):
- s.1: 2 years
- s.2: 5 years
- s.3: 10 years
- s.3ZA: 14 years, or life where there is serious damage to human welfare or national security
- s.3A: 2 years

**Enforcement.** The authorisation case law above is what matters for this project. We did not research a recent prosecution and cite none.

**Implications.** For the team, a test that strays to a university or third-party system, including live DNS lookups of real domains, could be an s.1/s.3 offence and a university disciplinary matter. The default configuration closes the obvious paths: the stack is bound to `127.0.0.1` (`deploy/docker-compose.yml`, `PAYCHECK_BIND_ADDRESS`), and DNS runs in fixture mode (`PAYCHECK_DNS_MODE: fixture`). For Harbourside, the audit chain supports both an internal disciplinary process and a prosecution.

### 3.4 L4: Fraud Act 2006

| Relevance | PayCheck response | Evidence |
|---|---|---|
| Mandate and invoice-redirection fraud is fraud by false representation (s.2). The CPS notes that "a representation can be made to a machine" (s.2(5)), so a forged invoice fed into PayCheck's automated pipeline is still a representation (CPS, 2025b) | PayCheck detects the representation: provenance (C01–C05), document forensics (C17, C18, R13) and the behavioural model. It then forces human verification (C06) | `tests/provenance/*`; `tests/document/*`; `tests/risk/test_rules.py` |
| Abuse of position (s.4) by an insider | Dual control with separation of duties enforced in the database (DB-2, DB-7, DB-8) | `tests/workflow/test_workflow_security.py`; `tests/db/test_schema_invariants.py` |
| Evidence must stand up in an investigation | Approvals are Ed25519 signatures over canonical statements (C15, C20). The audit trail is hash-chained, with signed checkpoints and a witness (C22–C24). Exports are signed (C27) | `tests/audit/test_audit_tamper.py`; `tests/security/test_signing_service.py`; `tests/api/test_exports_api.py` |

**Enforcer:** police (report via Action Fraud) and CPS. **Maximum penalties** (CPS, 2025b):
- s.1: 10 years on indictment
- s.6 (possession of articles for use in fraud): 5 years
- s.7 (making or supplying articles): 10 years

**Enforcement example.** In 2024 the Dedicated Card and Payment Crime Unit secured a sentence of **7 years 10 months** at Isleworth Crown Court against Zaheer Abbas. He diverted **£867,299** from a five-star London hotel by changing its banking details with its payment service. When the payment service rang to verify the change, he answered on landlines he had set up to mimic the hotel's switchboard (UK Finance, 2024; reported 2 April 2024 by Credit Connect, 2024).

This is exactly threat **T07** (verification call to a number supplied by the fraudster). It is why PayCheck's database refuses a call-back to any number that is not a verified number already on file (`callback_guard`, C13; `tests/workflow/test_workflow_flows.py::test_callback_must_use_a_number_on_file`).

**Implications.** Harbourside is the likely *victim*, not the offender. The legal exposure is civil: a loss it cannot recover (§3.11) and possible professional liability to clients. The *Peebles Media* case (`ETHICS_ANALYSIS.md` §2) shows that suing the employee who made the payment is unlikely to recover the loss.

### 3.5 L5: NIS Regulations 2018 and the Cyber Security and Resilience Bill

| Question | Analysis |
|---|---|
| Is Harbourside an operator of essential services or a relevant digital service provider under the 2018 Regulations? | **No.** The regime covers designated essential services and digital services. The Bill factsheet's regulator table lists energy, transport, health, drinking water, digital infrastructure and digital services (DSIT, 2025a). An accountancy practice paying its own suppliers is in none of these |
| Would a **hosted PayCheck service** be in scope under the Bill? | Possibly. The Bill brings "medium and large managed service providers" into scope with the ICO as their regulator. It also introduces 24-hour initial and 72-hour full incident reports, and lets regulators **designate critical suppliers** (DSIT, 2025a). A small student-run service would probably fall below the size thresholds, which secondary legislation will set |
| Bill status (verified 25 Nov 2026) | Commons first reading 12 November 2025. Carried over and reintroduced 14 May 2026. Commons report and third reading 16 June 2026. Lords first reading 17 June 2026, second reading 14 July 2026, committee from 1 September 2026 (UK Parliament, 2026). The official page shows **no Royal Assent**. A commercial secondary source reports Lords third reading on 2 November 2026 with ping-pong under way (Precursor Security, 2026). **We could not confirm that later stage from an official source.** The proposal's statement that the Bill was "moving through the House of Lords in autumn 2026" is consistent with the record |

**Maximum penalties.**
- 2018 Regulations: £1m for non-material contraventions, £8.5m for material contraventions, and £17m where there is a significant risk to or impact on service provision (NIS Regulations 2018, reg 18(6)).
- Bill: up to £17m or 4 % of worldwide turnover, whichever is higher, for more serious breaches, and £10m or 2 % for less serious breaches (DSIT, 2025b).

**Enforcement.** We found no published NIS penalty notice in our searches. Regulators publish enforcement and penalty policies, for example Ofgem's NIS Enforcement Guidelines and Penalty Policy (Ofgem, 2022).

**Implications.** None for Harbourside today. If the team ever offered PayCheck as a managed service, it would have to reassess scope, incident reporting (24h/72h) and supplier-security obligations once the Bill and its regulations are in force.

### 3.6 L6: Copyright, Designs and Patents Act 1988 and software licences

| Obligation | PayCheck | Evidence | Gap |
|---|---|---|---|
| A computer program and its preparatory design material are literary works (s.3(1)(b), (c)). Reusing code needs the owner's licence (CDPA 1988, s.3) | Third-party components are used only under their licences. Inventory and licences are in `docs/REUSE_DECLARATION.md`. CycloneDX SBOMs are produced in CI (`supply-chain` job) | `requirements/*.txt`; `frontend/package-lock.json`; `.github/workflows/ci.yml` | NOTICE file and licence texts to be collected **before any distribution** |
| Copyleft obligations are triggered on distribution. Weak copyleft components identified: **psycopg / psycopg-binary / psycopg-pool (LGPL-3.0-only)** and **certifi (MPL-2.0)** in the API image; the **Public Suffix List snapshot inside tldextract (MPL-2.0)**; **libgfortran inside the numpy wheel (GPL-3.0-or-later WITH GCC-exception-3.1)**. Dev/CI-only: Semgrep (LGPL-2.1-or-later), hypothesis and pathspec (MPL-2.0), axe-core and lightningcss (MPL-2.0) | No modification of these components. Dynamic use only. Container images are not distributed outside the team | `REUSE_DECLARATION.md` §2 | If images are ever published: provide licence texts, and for LGPL components allow replacement of the library and make source available |
| Authorship of AI-assisted output. A computer-generated work, meaning one with "no human author", is authored by the person who made "the arrangements necessary" (ss.9(3), 178) (CDPA 1988, ss.9, 178) | AI assistance is disclosed (`REUSE_DECLARATION.md` §5) | — | The team must also follow the university's academic-integrity policy |

**Enforcement and penalties.**
- Civil remedies are available to rights holders.
- Criminal dealing in infringing copies, or communicating a work to the public in breach of copyright, carries up to **10 years** on indictment (CDPA 1988, s.107).
- Open-source licence example (US): in *Artifex Software v Hancom* (N.D. Cal., 25 April 2017) the court let claims proceed on the basis that the GPL is enforceable both as a contract and as a copyright licence. Hancom had shipped GPL-licensed Ghostscript without notices or source (WSGR, 2017). It is persuasive only, but it illustrates the risk.

**Implications.** For the team, an undeclared reuse is an academic-misconduct risk as well as a legal one. For Harbourside, the LGPL and MPL notices only matter if it redistributes the software. Internal use alone does not trigger them.

### 3.7 L7: Equality Act 2010

| Obligation | PayCheck | Evidence | Gap |
|---|---|---|---|
| Duty to make reasonable adjustments: provisions, criteria and practices (PCPs); physical features; auxiliary aids; information "in an accessible format" (s.20(3)–(6)) (Equality Act 2010, s.20). For employers the duty is owed to the particular disabled employee or applicant and is **not anticipatory** (Equality Act 2010 Explanatory Notes, paras 782, 784) | The console targets WCAG 2.2 AA: axe-core gate (30 views, 0 serious or critical issues); token contrast proof (51 pairs, both themes); reflow at 320 px; keyboard operation; high-contrast theme; shortcuts can be disabled; no CAPTCHA | `frontend/ACCESSIBILITY.md`; `frontend/src/test/a11y.test.tsx`; `frontend/tests/design/token-contrast.test.ts`; `frontend/tests/e2e/smoke.test.ts` | **Recommendation:** a manual screen-reader pass (NVDA, JAWS, VoiceOver), which is still outstanding per `ACCESSIBILITY.md`, before any user who relies on one is onboarded |
| Avoid indirect discrimination (s.19) in how PayCheck treats people | Supplier-facing effects are analysed ethically in `ETHICS_ANALYSIS.md` §4. The Act's services provisions protect *users* of a service, so whether they reach Harbourside's treatment of its suppliers is doubtful. We present this as an ethical risk, not as a legal duty we have verified | `ETHICS_ANALYSIS.md` | Fairness monitoring (R21) |

**Enforcement.** The EHRC enforces the Act. Disability-discrimination claims by employees go to employment tribunals. Injury-to-feelings awards for claims presented on or after 6 April 2026 are:
- £1,300–£12,600 (lower band)
- £12,600–£37,700 (middle band)
- £37,700–£62,900 (upper band)
- more than that in the most exceptional cases

(Employment Tribunals, 2026.) Compensation is "uncapped": there is no statutory maximum (Working Families, n.d.).

**Example.** In *Lambert v Lewisham and Southwark College* (employment tribunal, reported 2 June 2015), a blind employee could not use the college databases his role required because they were incompatible with his screen reader. The tribunal found a failure to make reasonable adjustments, saying the college had failed to take "obvious steps" (Tes, 2015).

**Implications.** If Harbourside deploys a console its visually impaired accounts staff cannot operate with a screen reader, it faces the *Lambert* scenario. The manual screen-reader pass is therefore a go-live condition, not a nicety.

### 3.8 L8: Health and Safety (Display Screen Equipment) Regulations 1992

| Obligation (HSE, n.d.; HSE, 2013) | PayCheck / pack | Gap |
|---|---|---|
| Applies to "DSE users", meaning workers who use DSE "daily, for continuous periods of an hour or more". Employers must assess workstations, reduce risks (including breaks or changes of activity), provide eye tests on request, and give training and information. "Short, frequent breaks are better than longer, infrequent ones" | `DSE_ASSESSMENT.md` contains the workstation checklist and the console's ergonomic measures: idle warning, no time pressure on reading, high contrast, keyboard-first queue, reduced motion | Harbourside to run assessments for its finance users, especially in month-end peaks. Students are not employees: for the team the checklist is university-policy good practice |

**Regulator:** HSE. **Penalties** for health and safety offences committed on or after 12 March 2015 are an unlimited fine and/or up to 6 months' imprisonment in the magistrates' court, and an unlimited fine and/or up to 2 years' imprisonment in the Crown Court (HSE, n.d.-b).

**Enforcement context.** We found no published DSE-specific prosecution in our searches. The harm is real, however: HSE estimates **477,000** workers had work-related musculoskeletal disorders in 2025/26, with **7.5 million** working days lost (HSE, 2026).

**Implications.** For Harbourside, it means accepting extra MSD and eye-strain risk across the people who use the console through long month-end runs, and failing to meet a clear statutory duty.

### 3.9 L9: Money Laundering Regulations 2017 (and POCA 2002 s.330)

| Question | Analysis |
|---|---|
| Is Harbourside a "relevant person"? | Yes for its client work: an "external accountant" is a firm that "by way of business provides accountancy services to other persons" (MLR 2017, reg 11) |
| Does PayCheck process MLR data? | **No.** PayCheck processes Harbourside's *own* accounts payable, not client due diligence. MLR record-keeping (five years after the end of the business relationship, then deletion of the personal data, subject to exceptions) applies to CDD records (MLR 2017, reg 40). It is therefore **not** used to justify PayCheck's retention periods |
| Interface | If PayCheck surfaces a mule account (R7) and Harbourside's staff come to know or suspect money laundering through information obtained "in the course of a business in the regulated sector", a disclosure duty could arise (POCA 2002, s.330(3)). Whether own-AP fraud attempts fall inside that test is a question for Harbourside's money-laundering reporting officer. We give no view. PayCheck's `security.callback_denied` event is the natural trigger for that review |

**Supervisor and enforcement.** Harbourside's professional body (or HMRC). HMRC's published list for 1 April – 30 September 2025 includes these accountancy service providers (HMRC, 2026):

| Firm | Penalty | Reason |
|---|---|---|
| TAG Accountants (N.I.) Ltd | £10,000 | Risk-assessment and notification failures |
| Churchill Knight Umbrella Ltd | £52,000 | Late registration |
| Time Accounts Ltd | £2,500 | Failure to notify a material change |

**Implications.** A careless reuse of PayCheck data for AML purposes would breach purpose limitation (Art. 5(1)(b)). The ROPA keeps the purposes separate.

### 3.10 L10: VAT record keeping, and limitation periods

| Obligation | PayCheck | Evidence |
|---|---|---|
| "Generally, you must keep all your business records for VAT purposes for at least 6 years". Purchase invoices are among them. VAT account records are kept digitally (HMRC, 2024, ss.2.3, 2.4, 7) | Rule `invoice_document` keeps stored invoices and page previews for 2190 days (6 × 365) after last use, then purges them | `db/migrations/0001_core.sql` (`retention_rule`); `paycheck/retention/service.py`; `tests/workflow/test_retention.py` |
| Contract claims: 6 years from accrual (Limitation Act 1980, s.5). For fraud, time does not run until the fraud "could with reasonable diligence" have been discovered (s.32(1)) | Approval and call-back evidence is kept as long as the invoice (`callback_notes`: names and notes are removed at 6 years while the verification record stays). The PII-free audit chain is kept indefinitely | `RETENTION_SCHEDULE.md` |

**Penalty.** A person who fails to preserve records as required under Sch 11 para 6(3) is liable to a **£500** penalty (s.69(2)) (HMRC, n.d.). The larger practical exposure is losing evidence for input-tax claims and in disputes.

**Gap.** 2190 days is 1.5 days short of six calendar years across leap years. That is harmless because the clock starts at *last use*, which is after the end of the VAT period. Still, **Recommendation:** change it to 2192 days, or measure from the end of the VAT period (`RETENTION_SCHEDULE.md` §3).

### 3.11 L11: Payment-scam reimbursement and Confirmation of Payee (context for loss allocation)

**APP reimbursement scope.** Since 7 October 2024, the PSR's reimbursement protections apply to "individuals, microenterprises and charities". They cover payments made over **Faster Payments or CHAPS**, up to **£85,000** per claim (PSR, 2024a). The PSR states that "payments which take place across other payment systems" are excluded (PSR, 2024b). "Micro-enterprise" is defined by reference to Commission Recommendation 2003/361/EC (Payment Services Regulations 2017, reg 2).

**Implications for Harbourside.**
1. If Harbourside is larger than a micro-enterprise, it has **no mandatory reimbursement** for a payment it authorised to a fraudster.
2. Even a micro-enterprise is outside the scheme if its bulk-payment file is settled over a payment system other than Faster Payments or CHAPS. This is our inference from the PSR's exclusion; it depends on how Harbourside's bank settles uploaded batches.
3. UK Finance reports that only 48 % of invoice and mandate scam losses were returned to victims in 2025 (UK Finance, 2026).

This is the economic justification for PayCheck's *preventive* controls, and for the recommended bank-side Confirmation of Payee check (`THREAT_MODEL.md` §8).

## 4. Facts from the proposal that were checked

| Proposal statement (§7) | Verification result |
|---|---|
| DUAA "came fully into force on 19 June 2026 via the Commencement No. 6 Regulations" | **Partly correct.** See §3.1: bulk on 5 Feb 2026, complaints on 19 June 2026, regulator change on 30 Sept 2026 |
| DUAA introduces "recognised legitimate interests for fraud prevention and network security" | **Imprecise.** Annex 1's *crime* condition covers fraud (ICO, 2026b). Network and information security is only an *example* of a legitimate interest under Art. 6(11), still subject to the balancing test (UK GDPR, Art. 6) |
| Complaints to be acknowledged "within 30 days" | **Correct** (ICO, 2026a); in force 19 June 2026 |
| Capita fined £14m in October 2025 after a 58-hour delay | **Correct** (ICO, 2025a) |
| Advanced fined £3.07m in March 2025 | **Correct** (£3,076,320; ICO, 2025b) |
| BA fined £20m following authentication and payment-data failures | **Correct in substance** (Bird & Bird, 2020) |
| CSBS 2025/26 (published 30 April 2026): 43 % of businesses (~612,000), 65 % medium, 69 % large; 30 % had a cyber risk assessment | **Correct** (DSIT and Home Office, 2026) |
| CSRB "Bill 4035" in the Lords in autumn 2026 | **Consistent with the record.** 4035 is the Parliament website's bill identifier, not a printed bill number (the current print is Bill 002 2026-27) |
| UK GDPR maximum £17.5m or 4 % | **Correct** (DPA 2018, s.157) |
| CMA maxima 2 / 5 / 10 years / life | **Correct.** Note that s.3ZA is 14 years, rising to life only in the aggravated case (CPS, 2025a) |
| NIS 2018 maximum £17m. "Higher under the 2026 Bill" | **Correct.** The Bill's higher band is £17m or 4 % (DSIT, 2025b) |
| "£2.3 billion" annual UK cyber-crime losses; "over £170 million" phishing / smishing (attributed to UK Finance); "87 % of targeted cyber incidents financially motivated" | **Not verified.** We could not trace these figures to a primary source, and they are not repeated in this pack. Verified UK Finance figures for 2025: total fraud losses £1.28bn (£1,279.8m); APP losses £576.4m; invoice and mandate scams 2,305 cases and £41.3m (UK Finance, 2026) |

## 5. Consolidated compliance actions

| # | Action | Law | Owner | Priority |
|---|---|---|---|---|
| 1 | Adopt the DPIA, LIA and ROPA. Publish a supplier privacy notice covering fraud screening, call-backs and retention | L1 | Harbourside data protection lead | Before go-live |
| 2 | Appropriate policy document for criminal-offence data | L1 | Harbourside DP lead, with Cameron drafting | Before go-live |
| 3 | Add retention rules for `invoice` / `extracted_field` / `field_correction` rows, the supplier ledger and staff accounts (`RETENTION_SCHEDULE.md` §4). For supplier contact data the rule cannot be executed at all today — `supplier_contact` rows can be neither deleted nor purged, even by the owner role: build the owner-run purge of retired call-back numbers designed in `RETENTION_SCHEDULE.md` R-12 (open action) | L1, L10 | Workflow / schema owner | High |
| 4 | Complaints procedure: facilitate, acknowledge within 30 days, log | L1 (s.164A) | Harbourside | Before go-live |
| 5 | Incident-response runbook: owners for `security.*` events, the 72-hour notification decision and evidence export | L1 | Harbourside IT, Finnian | High |
| 6 | Manual screen-reader pass | L7 | Dawid | Before onboarding users who need it |
| 7 | DSE assessments for finance users | L8 | Harbourside | Before go-live |
| 8 | Signed RoE before every Semester-2 window | L3 | Cameron and Finnian; module lead signs | Before testing |
| 9 | NOTICE file and licence texts. Psycopg (LGPL) handling if images are distributed | L6 | Finnian | Before any distribution |
| 10 | PECR para 6 storage notice and reset control | L2 | Dawid | Low |
| 11 | Retention constant 2190 → 2192 days (or measure from the end of the VAT period) | L10 | Schema owner | Low |

## 6. References

All online sources were accessed on 25 November 2026.

- Bird & Bird (2020) *Information Commissioner fines British Airways plc £20 million in relation to its 2018 data breach*. Available at: https://www.twobirds.com/en/insights/2020/global/information-commissioner-fines-british-airways-plc-20-million-in-relation-to-its-2018-data-breach
- Computer Misuse Act 1990, c. 18, s. 17. Available at: https://www.legislation.gov.uk/ukpga/1990/18/section/17
- Copyright, Designs and Patents Act 1988, c. 48, ss. 3, 9, 107, 178. Available at: https://www.legislation.gov.uk/ukpga/1988/48/section/3 ; https://www.legislation.gov.uk/ukpga/1988/48/section/9 ; https://www.legislation.gov.uk/ukpga/1988/48/section/107 ; https://www.legislation.gov.uk/ukpga/1988/48/section/178
- CPS (2025a) *Computer Misuse Act*. Legal guidance. Available at: https://www.cps.gov.uk/legal-guidance/computer-misuse-act
- CPS (2025b) *Fraud Act 2006*. Legal guidance. Available at: https://www.cps.gov.uk/legal-guidance/fraud-act-2006
- Credit Connect (2024) *Criminal sentenced after stealing £867,000 from hotel*, 2 April. Available at: https://www.credit-connect.co.uk/news/criminal-sentenced-after-stealing-867000-from-hotel/
- Data Protection Act 2018, c. 12, s. 157; Sch. 1 Pts 2–3. Available at: https://www.legislation.gov.uk/ukpga/2018/12/section/157 ; https://www.legislation.gov.uk/ukpga/2018/12/schedule/1/part/2 ; https://www.legislation.gov.uk/ukpga/2018/12/schedule/1/part/3
- Data (Use and Access) Act 2025, c. 18, s. 78. Available at: https://www.legislation.gov.uk/ukpga/2025/18/section/78
- Data (Use and Access) Act 2025 (Commencement No. 6 and Transitional and Saving Provisions) Regulations 2026, SI 2026/82. Available at: https://www.legislation.gov.uk/uksi/2026/82/made
- Data (Use and Access) Act 2025 (Commencement No. 9 and Transitional and Saving Provisions) Regulations 2026, SI 2026/1015. Available at: https://www.legislation.gov.uk/uksi/2026/1015/made
- DSIT (2025a) *Cyber Security and Resilience (Network and Information Systems) Bill factsheets: summary of the Bill* (updated 3 November 2026). Available at: https://www.gov.uk/government/publications/cyber-security-and-resilience-network-and-information-systems-bill-factsheets/summary-of-the-bill
- DSIT (2025b) *Cyber Security and Resilience Bill factsheets: enforcement* (updated 3 November 2026). Available at: https://www.gov.uk/government/publications/cyber-security-and-resilience-network-and-information-systems-bill-factsheets/enforcement
- DSIT (2026) *Data (Use and Access) Act 2025: plans for commencement*. Available at: https://www.gov.uk/guidance/data-use-and-access-act-2025-plans-for-commencement
- DSIT and Home Office (2026) *Cyber security breaches survey 2025/2026*, 30 April. Available at: https://www.gov.uk/government/statistics/cyber-security-breaches-survey-20252026/cyber-security-breaches-survey-20252026
- Employment Tribunals (2026) *Presidential Guidance on Vento bands: eighth addendum*, 25 March. Available at: https://www.judiciary.uk/wp-content/uploads/2026/03/Vento-bands-presidential-guidance-April-2026-addendum.pdf
- Equality Act 2010, c. 15, s. 20; Explanatory Notes to Sch. 8. Available at: https://www.legislation.gov.uk/ukpga/2010/15/section/20 ; https://www.legislation.gov.uk/ukpga/2010/15/schedule/8/notes
- HMRC (2024) *Record keeping (VAT Notice 700/21)*, updated 18 March. Available at: https://www.gov.uk/guidance/record-keeping-for-vat-notice-70021
- HMRC (2026) *Businesses that have not complied with the money laundering regulations (2025 to 2026)*. Available at: https://www.gov.uk/government/publications/businesses-not-complying-with-money-laundering-regulations/businesses-that-have-not-complied-with-the-money-laundering-regulations-2025-to-2026
- HMRC (n.d.) *VAT Civil Penalties manual VCP11133*. Available at: https://www.gov.uk/hmrc-internal-manuals/vat-civil-penalties/vcp11133
- HSE (2013) *Working with display screen equipment (DSE)*, INDG36 (rev4). Available at: https://www.hse.gov.uk/pubns/indg36.pdf
- HSE (2026) *Health and safety at work: summary statistics for Great Britain 2026*. Available at: https://www.hse.gov.uk/STATISTICS/assets/docs/hssh2526.pdf
- HSE (n.d.) *Display screen equipment (DSE) workstation*. Available at: https://www.hse.gov.uk/msd/dse/
- HSE (n.d.-b) *Sentencing and penalties*. Enforcement guide. Available at: https://hse.gov.uk/enforce/enforcementguide/court/sentencing-penalties.htm
- ICO (2025a) *Capita fined £14m for data breach affecting over 6m people*, 15 October. Available at: https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/10/capita-fined-14m-for-data-breach-affecting-over-6m-people
- ICO (2025b) *Software provider fined £3m following 2022 ransomware attack*, 27 March. Available at: https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/03/software-provider-fined-3m-following-2022-ransomware-attack/
- ICO (2025c) *Law firm fined £60,000 following cyber attack*, 16 April. Available at: https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/04/law-firm-fined-60-000-following-cyber-attack
- ICO (2025d) *Fact vs fiction: ICO debunks myths on storage and access technologies*, 11 September. Available at: https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/09/fact-vs-fiction-ico-debunks-myths-on-storage-and-access-technologies
- ICO (2026a) *The Data Use and Access Act 2025 (DUAA): what does it mean for organisations?* (updated 19 June 2026). Available at: https://ico.org.uk/about-the-ico/what-we-do/legislation-we-cover/data-use-and-access-act-2025/the-data-use-and-access-act-2025-what-does-it-mean-for-organisations/
- ICO (2026b) *Recognised legitimate interest: crime condition*. Available at: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/lawful-basis/recognised-legitimate-interest-detailed/what-are-the-recognised-legitimate-interest-conditions/crime-condition/
- ICO (2026c) *Examples of processing likely to result in high risk*. Available at: https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/accountability-and-governance/data-protection-impact-assessments-dpias/examples-of-processing-likely-to-result-in-high-risk
- Lewis Silkin (2026) *What the ICO's transformation into the Information Commission means for your organisation*, 29 September. Available at: https://www.lewissilkin.com/insights/2026/09/29/what-the-icos-transformation-into-the-information-commission-means-for-your-orga-102o3ni
- Limitation Act 1980, c. 58, ss. 5, 32. Available at: https://www.legislation.gov.uk/ukpga/1980/58/section/5 ; https://www.legislation.gov.uk/ukpga/1980/58/section/32
- Money Laundering, Terrorist Financing and Transfer of Funds (Information on the Payer) Regulations 2017, SI 2017/692, regs 11, 40. Available at: https://www.legislation.gov.uk/uksi/2017/692/regulation/11 ; https://www.legislation.gov.uk/uksi/2017/692/regulation/40
- Network and Information Systems Regulations 2018, SI 2018/506, reg 18. Available at: https://www.legislation.gov.uk/uksi/2018/506/regulation/18
- Ofgem (2022) *NIS Enforcement Guidelines and Penalty Policy*. Available at: https://www.ofgem.gov.uk/guidance/network-and-information-systems-enforcement-guidelines-and-penalty-policy
- Payment Services Regulations 2017, SI 2017/752, reg 2. Available at: https://www.legislation.gov.uk/uksi/2017/752/regulation/2
- Precursor Security (2026) *Cyber Security and Resilience Bill clears the Lords* (updated 10 November 2026). Secondary, commercial source. Available at: https://cybersecurityandresiliencebill.com/blog/cyber-security-resilience-bill-clears-lords-ping-pong
- Privacy and Electronic Communications (EC Directive) Regulations 2003, SI 2003/2426, reg 6 and Sch A1. Available at: https://www.legislation.gov.uk/uksi/2003/2426/regulation/6 ; https://www.legislation.gov.uk/uksi/2003/2426/schedules
- Proceeds of Crime Act 2002, c. 29, s. 330. Available at: https://www.legislation.gov.uk/ukpga/2002/29/section/330
- PSR (2024a) *APP fraud reimbursement protections*. Available at: https://www.psr.org.uk/information-for-consumers/app-fraud-reimbursement-protections
- PSR (2024b) *APP scams reimbursement: information sheet for PSPs* (v3). Available at: https://www.psr.org.uk/media/x4tji2en/psr-app-scams-psp-information-sheet-v3.pdf
- Tes (2015) *College discriminated against blind employee, tribunal rules*, 2 June. Available at: https://www.tes.com/magazine/archive/college-discriminated-against-blind-employee-tribunal-rules
- UK Finance (2024) *Criminal sentenced after stealing £867,000 from luxury hotel*. Available at: https://www.ukfinance.org.uk/news-and-insight/press-release/criminal-sentenced-after-stealing-ps867000-luxury-hotel
- UK Finance (2026) *Annual Fraud Report 2026*. Available at: https://www.ukfinance.org.uk/system/files/2026-06/UK%20Finance%20Fraud%20Report%202026.pdf
- UK GDPR (Regulation (EU) 2016/679 as retained and amended), Arts 6, 17, 22A–22C, 30, 33, 37 and Annex 1. Available at: https://www.legislation.gov.uk/eur/2016/679/article/6 (and the corresponding `/article/...` and `/annex/1` pages)
- UK Parliament (2026) *Cyber Security and Resilience (Network and Information Systems) Bill: stages*. Available at: https://bills.parliament.uk/bills/4035/stages
- Working Families (n.d.) *Calculating damages/compensation in the employment tribunal*. Available at: https://workingfamilies.org.uk/articles/calculating-damages-and-compensation/
- WSGR (2017) *Court ruling supports contractual and statutory enforcement of open source software licenses*. Available at: https://www.wsgr.com/en/insights/court-ruling-supports-contractual-and-statutory-enforcement-of-open-source-software-licenses.html
