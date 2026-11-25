# Rules of Engagement: Semester-2 penetration test of PayCheck (PTES)

| Item | Value |
|---|---|
| Engagement | Authorised security testing of PayCheck's isolated staging environment by Team Sentinel (CITY2164 C1/P1; CITY2165). Phase 7 of the project plan |
| Standard | Penetration Testing Execution Standard (PTES). Its seven sections are pre-engagement interactions, intelligence gathering, threat modelling, vulnerability analysis, exploitation, post-exploitation and reporting (PTES, n.d.). **This document is the pre-engagement output** |
| Relationship to `SECURITY.md` | `SECURITY.md` ("Rules of Engagement for Semester 2 security testing" and "Safe harbour") is the public policy. This document is the signed, engagement-specific RoE that policy refers to. Where the two differ, the stricter rule applies |
| Version | 1.0, 25 November 2026. A new version, with fresh signatures, is required for any change to scope or windows |

## 1. Objectives

The test checks the assumptions that the risk assessment relies on most (`RISK_ASSESSMENT_ISO27005.md` §7):

| Objective | Risk / threat | Example techniques |
|---|---|---|
| O1 Hostile documents cannot escape the parser sandbox or exhaust the host | R12; T33, T28 | PDF/PNG/JPEG fuzzing; decompression and pixel bombs; polyglots; attempts to reach the network or read secrets from the worker |
| O2 Dual control cannot be raced, bypassed or forged | T16, T08, T41, T44; DB-1 to DB-12 | Concurrent stage-2 approvals; replayed signatures; changing payment terms after sign-off; direct API calls in the wrong state |
| O3 Access control holds | R13; T35, T23, T38 | Role-matrix testing with every test account; IDOR on UUIDs; mass assignment; CSRF and Origin bypass |
| O4 Authentication and session controls hold | R08; T05, T06, T30 | Credential stuffing within the rate limits; TOTP replay; session fixation; forced-password-change bypass |
| O5 The fraud scorer is evaded only within the measured bounds | R15; T40 | Adaptive invoices and e-mails built from the corpus generator; check that rule floors (C53) hold |
| O6 Audit tampering is detected | R11; T12 | Database-superuser tampering on the staging database, then `paycheck audit verify` |
| O7 Retention and redaction do not leak | R10, R20; T21 | Unredacted previews outside the reveal window; purged files still reachable |

## 2. Parties and authorisation

Access to a computer is authorised only if the person is entitled to control that access, or has consent from someone so entitled (Computer Misuse Act 1990, s.17(5)). The same applies to acts done in relation to a computer (s.17(8)). This RoE therefore records consent from **everyone entitled to control the systems tested**. Team Sentinel cannot authorise access to anything it does not own and control (`SECURITY.md`, "Safe harbour").

| Role | Who | Responsibility |
|---|---|---|
| System owner (application and staging stack) | Team Sentinel, represented by the Offensive Lead (Finnian) as the proposal's architecture and DevSecOps owner | Grants consent for the PayCheck stack; resets the environment |
| Host owner | The person or organisation controlling the physical or virtual host the staging stack runs on (the proposal's "existing server fleet", Debian 12 isolated segment) | Grants consent for the host and its network segment. **If the host owner does not sign, the host is out of scope** |
| Test lead and reporting | Security Lead (Cameron), who owns PTES reporting in the proposal | Runs the windows, keeps the evidence log, writes the report |
| Testers | Team Sentinel members (Finnian, Cameron, Dawid) and module assessors named below | Comply with this RoE |
| Academic authority | CITY2164 / CITY2165 module lead | Approves the engagement; is the escalation point |

### 2.1 Signatures

By signing, each party confirms that they have read this RoE, that they are entitled to give the consent stated, or that they agree to test only within it.

| Party | Name | Signature | Date |
|---|---|---|---|
| System owner (Team Sentinel) | ______________________ | ______________________ | __________ |
| Host owner | ______________________ | ______________________ | __________ |
| Test lead | ______________________ | ______________________ | __________ |
| Tester | ______________________ | ______________________ | __________ |
| Tester | ______________________ | ______________________ | __________ |
| Assessor (if testing) | ______________________ | ______________________ | __________ |
| Module lead (approval) | ______________________ | ______________________ | __________ |

## 3. Scope

### 3.1 In scope

| Target | Details |
|---|---|
| PayCheck staging stack | The containers defined in `deploy/docker-compose.yml` with `deploy/docker-compose.staging.yml`: `proxy`, `api`, `parser`, `db`, `migrate`, at the commit recorded in the window log. Default exposure is `127.0.0.1:8443` (`PAYCHECK_BIND_ADDRESS`). Exposure on a lab segment requires the host owner's signature *and* a written list of IP addresses below |
| Lab-segment addresses (only if exposed) | Recorded in the window log before the window opens and agreed by the host owner. No other address is in scope |
| Source code, build and CI configuration | White-box review of this repository. CI jobs may be run **only** on the team's own repository and runners |
| Accounts | Accounts created for testing by `paycheck seed` or `paycheck user create` in staging only. Never a real person's account |
| Data | **Synthetic only**: `data/corpus` (regenerated with `python -m tools.corpus.generate`) and test fixtures. All identifiers are fictional (`data/corpus/CORPUS_CARD.md`, disclaimer) |
| Techniques | Manual testing; scanners and proxies (e.g. OWASP ZAP) against in-scope addresses; fuzzing; database-superuser tampering on the staging database (O6); resource exhaustion **inside** the container limits (§5) |

### 3.2 Out of scope (never test, scan, resolve or contact)

1. **Every third-party mail server, DNS server and domain.** This includes every supplier, lookalike and webmail domain named in the corpus, any real domain that resembles one, and the real webmail providers named in corpus Reply-To headers. The stack must run with `PAYCHECK_DNS_MODE=fixture` and registry mode `fixture` or `off` (`paycheck/config.py`). **Live DNS or RDAP mode is forbidden during test windows.**
2. **The university network and IT services.** No scanning or exploitation of university hosts, Wi-Fi, VPN, lab infrastructure beyond the designated host, identity systems or learning platforms. The university's acceptable use policy continues to apply (`SECURITY.md`).
3. **GitHub, cloud providers, package registries and container registries.** No publishing of test packages and no attacks on CI infrastructure. Supply-chain tests (R16) use local mirrors or forks.
4. **Banks and payment systems.** PayCheck never connects to a bank. Exported files are never uploaded anywhere.
5. **People.** No social engineering or phishing of team members, university staff, students or anyone else (`SECURITY.md`, "Out of scope").
6. **Physical attacks**, and anyone's personal devices.
7. **Denial-of-service** against shared infrastructure, and volume testing outside the container limits.
8. **Harbourside Accountancy Ltd** is fictional. There are no client systems to test.

## 4. Legal considerations: Computer Misuse Act 1990

| Provision | Maximum penalty on indictment (CPS, 2025) | How this RoE avoids the offence |
|---|---|---|
| s.1 Unauthorised access to computer material | 2 years | Written consent from everyone entitled to control the targets (§2); strict address scope (§3) |
| s.3 Unauthorised acts impairing, or recklessly impairing, a computer's operation | 10 years | Resource exhaustion only inside container limits on an isolated host; stop conditions (§7). Shared infrastructure is out of scope |
| s.3ZA Acts causing or risking serious damage | 14 years, or life in the most serious cases | Not reachable: no critical national infrastructure or human-welfare systems are involved |
| s.3A Making, supplying or obtaining articles for use in offences | 2 years | Offensive tools and artefacts stay private (§8). The CPS assesses the likelihood of misuse by the article's functionality and its intended recipients (CPS, 2025) |

Two further points:
- **Insider-style tests** (O6) are authorised because the system owner and the host owner consent to them. They are performed only on the staging database.
- **UK GDPR.** Only synthetic data is processed. Encountering real personal data is a stop condition (§7). Such data must not be accessed further, copied or kept (`SECURITY.md`).

This RoE is not legal advice. **If in doubt, ask the test lead before acting.**

## 5. Testing windows and operational limits

| Item | Rule |
|---|---|
| Season | Sprints 6–8 of the proposal schedule (25 February – 16 April 2027). Earlier windows need a new signature |
| Default hours | Monday to Friday, 09:00–18:00 UK time, when a second team member is reachable |
| Individual windows | Each window is recorded **before** it starts: date, start and end time, testers, commit, objectives, addresses |
| Resource limits | Respect the container limits in `deploy/docker-compose.yml` (parser 64 pids and 1 GiB; API 256 pids). Do not raise them to make an attack work without recording the change and its justification |
| High-impact tests (O1 bombs, O4 lockout, O6 tampering) | Announce in the team channel before starting. Snapshot the database and volumes first |
| Clean-up | Rebuild or restore the stack at the end of each window. Remove test accounts and artefacts from the host. **Never** leave persistence, backdoors or modified binaries |

| Window | Date | Hours | Testers | Commit | Objectives | Test lead signature |
|---|---|---|---|---|---|---|
| W1 | __________ | __________ | __________ | __________ | __________ | __________ |
| W2 | __________ | __________ | __________ | __________ | __________ | __________ |
| W3 | __________ | __________ | __________ | __________ | __________ | __________ |

## 6. Rules of conduct during testing

1. Test only from devices the tester controls, with clocks synchronised, so that evidence timestamps line up with the audit chain.
2. Do not pivot from the staging host to any other host or network, and do not copy data off the staging host except evidence under §9.
3. Do not tamper with or delete logs and audit evidence *beyond the test case*. For O6, record exactly what was altered so the verifier's result can be checked.
4. Do not disable PayCheck's safety settings (fixture DNS, loopback binding) without the host owner's written agreement for that window.
5. Never point a test at production-like configuration or real secrets. Use `scripts/gen-dev-secrets.sh` material only.

## 7. Stop conditions

**Stop immediately, preserve the evidence, and notify the test lead and the module lead** (within 1 hour during a window, or 24 hours at most) if any of the following happens:

1. Real personal or financial data is encountered.
2. Any access, response or traffic involves a system outside §3.1 (e.g. an unexpected DNS query to the internet, or a host outside the address list).
3. Instability affects anything beyond the staging stack (host, other virtual machines, network segment).
4. A vulnerability is found in a third-party component that could affect other users. Pause, then follow coordinated disclosure (`SECURITY.md`).
5. A tester is unsure whether an action is authorised, or a legal or ethical concern arises.
6. A signatory withdraws consent.

Testing resumes only after the test lead and the module lead have recorded the cause and their decision.

## 8. Data handling and dual-use artefacts

- **Data.** Synthetic data only (§3.1). Never real invoices, e-mails, bank details or anyone's credentials.
- **Offensive artefacts** (hostile documents, fuzzers, evasion scripts, exploit code) stay in the private repository or encrypted evidence storage. They are shared only with the team and assessors (`SECURITY.md`). They are **not** uploaded to public scanners or paste sites, and not published.
- **Reports** publish aggregate results and defensive lessons, not working evasion recipes for a specific model build (`ETHICS_ANALYSIS.md` §4.7).
- **Retention.** Evidence is deleted at the end of the module, except what is embedded in the submitted report (`SECURITY.md`, rule 7).

## 9. Evidence handling

1. **Log.** For every action: UTC timestamp, tester, target, tool and version, command or request, result.
2. **Integrity.** Each captured artefact gets a SHA-256 digest at capture time. Digests are listed in the report appendix.
3. **PayCheck's own evidence.** Run `paycheck audit verify` (exit code 3 on any problem) and `paycheck audit checkpoint` before and after each window. This makes the system's hash-chained audit trail an independent record of what the testers did (`docs/handoff/security-core.md` §2.8).
4. **Storage.** Encrypted at rest, shared only within the team and with assessors (`SECURITY.md`, rule 7).
5. **Custody.** The test lead keeps the evidence index. Any hand-over is recorded.

## 10. Communication and escalation

| Severity (CVSS v4.0, as in `SECURITY.md`) | Notify | When |
|---|---|---|
| Critical / High, or any stop condition | Test lead, then the whole team and the module lead | Immediately, and within 24 hours at most |
| Medium | Test lead | Same day |
| Low / informational | Window log | End of window |

**Channels.** The team's private channel during windows, and the escalation path in the signed project charter (WBS 1.1). Findings are tracked in the private tracker (`SECURITY.md`, rule 7).

## 11. Reporting format (PTES "Reporting")

1. **Executive summary.** Scope, dates, overall posture, and the top risks in business terms for Harbourside.
2. **Methodology.** The PTES phases as performed; intelligence gathering (white-box); threat model used (`docs/THREAT_MODEL.md`); tools and versions.
3. **Findings**, one per issue:
   - ID and title;
   - CVSS v4.0 vector and score;
   - affected component and commit;
   - threat ID and risk-register ID (R01–R23);
   - reproduction steps on synthetic data;
   - evidence digests;
   - impact;
   - remediation;
   - **retest result**.
4. **Risk-register update.** Revised likelihood and impact for affected R-IDs, then a re-run of `docs/governance/scripts/heatmap.py`.
5. **Evasion study (O5).** Aggregate detection retained under attack, compared with `reports/EVALUATION.md` §6.
6. **Appendices.** Window log, signed RoE, evidence index, out-of-scope incidents (if any).

## References

Accessed 25 November 2026.

- Computer Misuse Act 1990, c. 18, s. 17. Available at: https://www.legislation.gov.uk/ukpga/1990/18/section/17
- CPS (2025) *Computer Misuse Act*. Legal guidance. Available at: https://www.cps.gov.uk/legal-guidance/computer-misuse-act
- PTES (n.d.) *The Penetration Testing Execution Standard*. Available at: https://pentest-standard.readthedocs.io/en/latest/index.html
