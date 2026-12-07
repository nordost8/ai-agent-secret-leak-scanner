# Changelog

## 0.1.0 — 2026-12-07

Phase A: workstation secret hygiene for find, verify, report, export, redact,
passwords, runs, and doctor.

- Stdlib-only package with optional `xlsx` and `zip` extras.
- Agent and editor location catalog, masked findings, and same-length redaction
  with an encrypted backup.
- Provider checks are opt-in. Refresh tokens are never sent.
