# Architecture decision records

Each record follows Nygard's format (*Documenting Architecture Decisions*, 2011): **Context**, **Decision**,
**Status** and **Consequences**, plus the **Alternatives considered**. Records are immutable once accepted; a change
of decision is a new record that supersedes the old one, and a clarification is noted in the record's status line.
Threat (T), control (C) and invariant (DB) identifiers refer to [`THREAT_MODEL.md`](../THREAT_MODEL.md).

| ADR | Decision | Status | Main threats |
|---|---|---|---|
| [ADR-001](ADR-001-stack.md) | Python/FastAPI, PostgreSQL 16 and a React/TypeScript console | Accepted, amended | T25, T34, T37, T38 |
| [ADR-002](ADR-002-database-enforced-invariants.md) | Workflow invariants enforced by the database as well as the application | Accepted, amended | T10, T16, T35, T36, T41 |
| [ADR-003](ADR-003-field-encryption-blind-indexes.md) | Field-level AES-256-GCM with context-bound AAD; keyed blind indexes (instead of TDE or pgcrypto) | Accepted, amended | T11, T20 |
| [ADR-004](ADR-004-document-sandbox-previews-only.md) | Hostile-document sandbox; only sandbox-rendered (and sandbox-redacted) previews reach browsers | Accepted, amended | T21, T26, T28, T33 |
| [ADR-005](ADR-005-password-bound-approval-keys.md) | Password-bound per-user Ed25519 approval keys (instead of WebAuthn or server-only signing) | Accepted, amended | T08, T10, T17 |
| [ADR-006](ADR-006-tamper-evident-audit.md) | Database-verified hash chain, signed checkpoints and a witness (instead of a blockchain or WORM alone) | Accepted, amended | T12, T17–T19, T24 |
| [ADR-007](ADR-007-signed-pctree-native-scorer.md) | Signed PCTREE/1 model bundles and a C++17 scorer instead of pickle | Accepted | T13, T37, T39 |
| [ADR-008](ADR-008-hybrid-risk-engine.md) | Hybrid risk engine: monotone rule floors plus a calibrated model | Accepted, amended | T01–T03, T09, T40, T42 |
| [ADR-009](ADR-009-mandatory-callback.md) | Mandatory out-of-band call-back to the number on file for every payee change | Accepted | T03, T07, T41 |
| [ADR-010](ADR-010-independent-email-authentication-arc.md) | Independent SPF/DKIM/DMARC evaluation with ARC-based trust modes | Accepted, amended | T01, T04, T31, T43 |
| [ADR-011](ADR-011-signed-callbacks-and-verified-numbers.md) | Call-backs are signed attestations through numbers verified by two independent approvers; sign-offs commit to them; only provable payments count | Accepted, amended | T03, T07, T08, T09, T17, T41, T45, T58, T59 |
| [ADR-012](ADR-012-webauthn-approver-mfa.md) | WebAuthn/passkeys as the required second factor for approvers and administrators (TOTP remains for other roles; ADR-005 approval keys unchanged) | Proposed | T05, T08, T63 |

How the decisions fit together: ADR-004 keeps hostile content away from the keys of ADR-003 and ADR-005; ADR-002 and
ADR-005 give prevention in the database and detection at payment; ADR-008 and ADR-009 make sure that no payment
control depends on the machine-learning model or on e-mail authentication (ADR-010); ADR-011 makes the call-back of
ADR-009 a signed act through a number someone else verified; ADR-006 records all of it. ADR-012, if accepted,
replaces TOTP with WebAuthn for approver and administrator second-factor and step-up, and leaves the approval keys of
ADR-005 in place until a later record.
