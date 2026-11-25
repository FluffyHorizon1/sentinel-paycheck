# Security policy - PayCheck (Team Sentinel, CITY2165)

PayCheck is a university project: an invoice mandate-fraud detection and dual-control payment approval
platform built for the CITY2165 module. It is **not deployed in production** and processes **synthetic data
only** - every organisation, person, domain, bank account and phone number in the corpus is fictional
(`docs/specs/FIXTURES.md`). We still treat security reports exactly as a production team would, because
handling them well is part of what the project demonstrates.

This file is the vulnerability disclosure policy. The security architecture is described in
`docs/THREAT_MODEL.md` and `deploy/README.md`.

## Supported versions

| Version | Supported |
|---|---|
| `main` / 0.9.x (current academic year) | Yes |
| anything older | No - upgrade to `main` |

## Reporting a vulnerability

Please report privately. **Do not open a public issue, pull request or discussion** for a suspected vulnerability.

* Preferred: GitHub **private vulnerability reporting** ("Report a vulnerability" on the repository's Security tab).
* Or e-mail **`security-contact@example.invalid`** - *placeholder: the team replaces this with its monitored
  address before the repository or the staging environment is shared outside the team.*

Please include: the affected component and commit, steps to reproduce, the impact you observed or expect, any
proof-of-concept, and how you would like to be credited. Use synthetic data in reports - never real personal or
financial data.

### What you can expect

| Stage | Target |
|---|---|
| Acknowledgement | within 3 working days |
| Initial assessment and severity (CVSS v4.0) | within 10 working days |
| Progress updates | at least every 14 days until resolved |
| Fix - critical / high | 7 / 30 days from assessment |
| Fix - medium / low | 60 days / next planned release |

Targets are best effort during university vacations, when replies may take longer. There is no bug bounty.

### Coordinated disclosure

We follow coordinated vulnerability disclosure (ISO/IEC 29147, handled per ISO/IEC 30111). We ask you to keep
details confidential until a fix is available or **90 days** after your report, whichever comes first; we may ask
to extend that window by agreement if a fix is in progress. We publish an advisory for every confirmed
vulnerability and credit the reporter unless you prefer to remain anonymous.

## Scope

**In scope**

* Source code in this repository: `paycheck/`, `frontend/`, `native/`, `tools/`, `db/`.
* Build, supply-chain and deployment configuration: `deploy/`, `.github/`, `scripts/`, `requirements/`.
* The team's own **isolated staging environment** - the `deploy/docker-compose.yml` stack running on hosts the
  team controls - **only** within the Semester 2 testing arrangements below.

**Out of scope**

* Any system the team does not own and operate: university networks and IT services, GitHub, cloud providers,
  package registries, anyone's personal devices, and the (fictional) organisations and domains named in the corpus.
* Vulnerabilities in third-party dependencies: report them upstream; tell us if PayCheck is affected.
* Denial-of-service and volume testing against shared infrastructure, social engineering or phishing of team
  members, university staff or students, and physical attacks.
* Findings that need an already-compromised host, root on the host, or a malicious browser extension.

## Rules of Engagement for Semester 2 security testing

Active testing (penetration testing, fuzzing, hostile-document testing of the parser sandbox) is limited to:

1. **Who:** Team Sentinel members and the module's assessors named in the team's Rules of Engagement document.
2. **What:** only the team's own isolated staging environment. By default it listens on `127.0.0.1` only
   (`PAYCHECK_BIND_ADDRESS`); exposing it on a lab network needs the agreement of the whole team and the module
   lead, recorded in the RoE document.
3. **When:** within the testing windows agreed in the RoE document.
4. **How:** with accounts the team created for testing and synthetic data from `tools/corpus` - never real
   personal or financial data.
5. **Never:** test or scan anything outside the staging environment, pivot from it to other hosts or networks,
   copy data off the staging host, install persistence, tamper with or delete logs and audit evidence beyond the
   test case, or degrade shared university infrastructure.
6. **Stop and report** to the security contact and the module lead immediately if you encounter real personal
   data, gain unexpected access to anything outside scope, or see instability beyond the staging environment.
7. **Evidence:** findings go to the team's private tracker; captured artefacts are stored encrypted, shared only
   within the team and assessors, and deleted at the end of the module.

## Safe harbour

Team Sentinel authorises good-faith security research that stays within the scope and Rules of Engagement above,
for the purposes of the **Computer Misuse Act 1990** in respect of systems the team owns and controls. Under
s.17(5) of the Act, access is authorised when it is given by a person entitled to control access; for the
in-scope systems above, that consent is given by this policy. It covers the offences of unauthorised access
(s.1), access with intent (s.2) and unauthorised acts impairing operation (s.3) as they would otherwise apply to
those systems. We will not pursue or support legal or disciplinary action against anyone whose research complies
with this policy, and we will say so if a third party asks.

This authorisation has limits we cannot remove:

* The team can only authorise access to systems it owns and operates. It **cannot** authorise testing of
  university, GitHub, cloud-provider or any other third-party systems - that requires their owners' permission,
  and the university's acceptable use policy continues to apply on its networks.
* Personal data you come across must not be accessed further, copied or retained: stop and report it (UK GDPR /
  Data Protection Act 2018).
* This statement is not legal advice. If you are unsure whether an activity is in scope, ask before you test.

## Machine-readable contact

The staging proxy serves `/.well-known/security.txt` (RFC 9116), pointing to this policy
(`deploy/nginx/security.txt`; update its placeholders together with this file).
