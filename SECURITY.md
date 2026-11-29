# Security policy — PayCheck

PayCheck is owned by **Secured Cyber Solutions Ltd**. It is an invoice mandate-fraud detection and dual-control payment approval platform. The corpus in this repository is **synthetic data only** — every organisation, person, domain, bank account and phone number is fictional (`docs/specs/FIXTURES.md`). We treat security reports with the same seriousness we would for a production system.

This file is the vulnerability disclosure policy. The security architecture is described in `docs/THREAT_MODEL.md` and `deploy/README.md`.

## Supported versions

| Version | Supported |
|---|---|
| `main` / 0.9.x | Yes |
| anything older | No — upgrade to `main` |

## Reporting a vulnerability

Please report privately. **Do not open a public issue, pull request or discussion** for a suspected vulnerability.

* E-mail **`finnian.bond@sc-solutions.co.uk`**.
* GitHub **private vulnerability reporting** ("Report a vulnerability" on the repository's Security tab) may also be used if that feature is enabled on the repository.

Please include: the affected component and commit, steps to reproduce, the impact you observed or expect, any proof-of-concept, and how you would like to be credited. Use synthetic data in reports — never real personal or financial data.

### What you can expect

| Stage | Target |
|---|---|
| Acknowledgement | within 3 working days |
| Initial assessment and severity (CVSS v4.0) | within 10 working days |
| Progress updates | at least every 14 days until resolved |
| Fix — critical / high | 7 / 30 days from assessment |
| Fix — medium / low | 60 days / next planned release |

Targets are best effort. Replies may take longer outside ordinary working periods. There is no bug bounty.

### Coordinated disclosure

We follow coordinated vulnerability disclosure (ISO/IEC 29147, handled per ISO/IEC 30111). We ask you to keep details confidential until a fix is available or **90 days** after your report, whichever comes first; we may ask to extend that window by agreement if a fix is in progress. We publish an advisory for every confirmed vulnerability and credit the reporter unless you prefer to remain anonymous.

## Scope

**In scope**

* Source code in this repository: `paycheck/`, `frontend/`, `native/`, `tools/`, `db/`.
* Build, supply-chain and deployment configuration: `deploy/`, `.github/`, `scripts/`, `requirements/`.
* An **isolated staging environment** — the `deploy/docker-compose.yml` stack running on hosts Secured Cyber Solutions Ltd controls — only within the security-testing arrangements below.

**Out of scope**

* Any system Secured Cyber Solutions Ltd does not own and operate: GitHub, cloud providers, package registries, anyone's personal devices, and the (fictional) organisations and domains named in the corpus.
* Vulnerabilities in third-party dependencies: report them upstream; tell us if PayCheck is affected.
* Denial-of-service and volume testing against shared infrastructure, social engineering or phishing of company staff, and physical attacks.
* Findings that need an already-compromised host, root on the host, or a malicious browser extension.

## Rules of engagement for security testing

Active testing (penetration testing, fuzzing, hostile-document testing of the parser sandbox) is limited to:

1. **Who:** people authorised in writing by Secured Cyber Solutions Ltd.
2. **What:** only an isolated staging environment the company owns and operates. By default it listens on `127.0.0.1` only (`PAYCHECK_BIND_ADDRESS`); exposing it on a network needs prior written agreement from Secured Cyber Solutions Ltd, recorded in writing.
3. **When:** within the testing windows agreed in those arrangements.
4. **How:** with accounts created for testing and synthetic data from `tools/corpus` — never real personal or financial data.
5. **Never:** test or scan anything outside the staging environment, pivot from it to other hosts or networks, copy data off the staging host, install persistence, or tamper with or delete logs and audit evidence beyond the test case.
6. **Stop and report** to the security contact immediately if you encounter real personal data, gain unexpected access to anything outside scope, or see instability beyond the staging environment.
7. **Evidence:** findings go to the company's private tracker; captured artefacts are stored encrypted, shared only with authorised personnel, and retained only as long as needed to investigate and remediate.

## Safe harbour

Secured Cyber Solutions Ltd authorises good-faith security research that stays within the scope and rules of engagement above, for the purposes of the **Computer Misuse Act 1990** in respect of systems the company owns and controls. Under s.17(5) of the Act, access is authorised when it is given by a person entitled to control access; for the in-scope systems above, that consent is given by this policy. It covers the offences of unauthorised access (s.1), access with intent (s.2) and unauthorised acts impairing operation (s.3) as they would otherwise apply to those systems. We will not pursue or support legal action against anyone whose research complies with this policy, and we will say so if a third party asks.

This authorisation has limits we cannot remove:

* The company can only authorise access to systems it owns and operates. It **cannot** authorise testing of GitHub, cloud-provider or any other third-party systems — that requires their owners' permission.
* Personal data you come across must not be accessed further, copied or retained: stop and report it (UK GDPR / Data Protection Act 2018).
* This statement is not legal advice. If you are unsure whether an activity is in scope, ask before you test.

## Machine-readable contact

The staging proxy serves `/.well-known/security.txt` (RFC 9116), pointing to this policy (`deploy/nginx/security.txt`).
