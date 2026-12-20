# Changelog

## Unreleased — 0.1.0-dev

- Canonical JPEG/PNG/WebP decoder, raw SHA-256 and PDQ-256 CLI profile.
- Private candidate preview, explicit single-report submission, reviewed shards,
  permanent withdrawals and a synthetic evaluation suite.
- SIHDB001 offline tables, detached minisign verification, anti-rollback store,
  emergency controls and a local stream for shadow matching.
- Initial public registry is empty. No production data or key has been issued.

CLI tags follow SemVer (`vMAJOR.MINOR.PATCH`); incompatible public interfaces
require a major bump after 1.0. Data versions (`db-vN`) and control revisions
are independent integers, not CLI versions. Never reuse published numbers.
