# Changelog

All notable changes to PayCheck are recorded in this file.

The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/). The project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). References like (#57) are pull requests in this
repository. Security fixes are listed by pull request only. Details of a vulnerability are published in an advisory
under [SECURITY.md](SECURITY.md), not here.

Version numbers, tags and releases are decided by the repository owner.

## [Unreleased]

### Added

- CI test that fails when the application version declarations disagree across the nine files that carry it (#89).
- This changelog.

### Changed

- Dependencies: GitHub Actions `actions/setup-node` 7.1.0 → 7.2.0 (#80); frontend `minimatch` 11.0.9 → 11.0.12
  (#83); frontend npm minor and patch group (#81); Python minor and patch group, 8 updates (#82).

## [0.9.0] - 2026-12-03 (pre-release)

First tagged pre-release (tag `v0.9.0` at `8f80a49`). It was published as a GitHub pre-release with no artefacts
attached. The signed-image and SBOM release workflow is tracked in #50. The models in this repository are trained on
synthetic data only.

This section covers the pull requests merged up to `8f80a49`. The application code before #13 is the initial import,
described in `README.md`, `docs/ARCHITECTURE.md` and `docs/adr/`.

### Added

- Licence (all rights reserved, Secured Cyber Solutions Ltd) and the initial CI pipeline (#13).
- Governance documents: `SECURITY.md`, `CONTRIBUTING.md` and issue templates (#16).
- Pinned CodeQL workflow for Python, JavaScript/TypeScript, C/C++ and GitHub Actions (#35).
- Frontend coverage reporting with the Vitest v8 provider (#60).
- Python branch-coverage collection and line/branch coverage gates in CI (#62, #71). The floors were raised to 94.1% lines and 85.8% branches (#77).
- Documentation of the synthetic, test-only fixture keys (#59).
- Tests for ledger owner DSN resolution and role connection (#64), `paycheck replay` (#65), the document worker's
  fail-closed paths (#69) and `paycheck.ml.native` without the shared library (#73).
- Dependabot fences that hold runtime and base-image major updates until each upgrade is planned (#66).

### Changed

- mypy is now a blocking CI check (#57).
- ESLint upgraded to v10 (#61).
- Staging Compose bind-mounts only the fixture files the API reads (#32).
- Corpus incremental updates are compatible with pypdf 7.2 (#33).
- Dependencies (minor/patch): npm group (#15); Python groups (#31, #36, #40); `react-router` 8 (#10); GitHub Actions
  group and `actions/checkout` 7 (#5, #39); nginx 1.31 (#2).
- Runtime major bumps to PostgreSQL 19, Python 3.15, Node 26, `@types/node` 26 and TypeScript 7 (#1, #3, #4, #9, #12),
  and ESLint 10 / `@eslint/js` 10 (#7, #8), were merged and then reverted to the tested toolchain: PostgreSQL 16,
  Python 3.12, Node 22, TypeScript 6 (#37). ESLint 10 was later adopted properly in #61. The runtime upgrades are
  planned under milestone M2.

### Fixed

- CI failures after the licence merge (#14).
- The Dependabot pip update job, which now excludes non-manifest files (#17).
- Main CI restored with a resolvable frontend lockfile and runtime images matching the tested versions (#37).
- Main CI restored by updating the transitive `cross-spawn` to 7.1.2 (#58).

### Security

- CodeQL code scanning with a pinned configuration, and a test that keeps third-party actions pinned to commit SHAs
  and scanner images pinned to digests (#35, #63).

[Unreleased]: https://github.com/FluffyHorizon1/sentinel-paycheck/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/FluffyHorizon1/sentinel-paycheck/releases/tag/v0.9.0
