# Changelog

## 0.1.0 — 2026-12-07

Phase A: workstation secret hygiene for find, verify, report, export, redact,
passwords, runs, and doctor.

- Stdlib-only package with optional `xlsx` and `zip` extras.
- Agent and editor location catalog, masked findings, and same-length redaction
  with an encrypted backup.
- Provider checks are opt-in. Refresh tokens are never sent.

Phase B: audit, fix, guard, sweep, Claude Code plugin, and docs.

- `keysweep audit` runs one module per check. Missing tools are skipped with
  an install hint. Parsers are pure; commands go through an injectable runner.
  rkhunter package-verify and chkrootkit heuristics are triaged.
  `--root` prompts for sudo in the terminal and never uses `sudo -S`.
  `--quick` skips ClamAV, maldet, and Loki. `--detach` uses
  `systemd-run --user`. `audit pause` sends STOP.
- `keysweep fix docker-lan-block` and `ufw-enable` print the change, require
  `--yes`, verify afterwards, and can be repeated. The Docker rules can be
  removed with `--remove`.
- `keysweep guard` installs a Claude Code prompt hook, a chained pre-commit
  hook, and a weekly user timer. The hook blocks a prompt that contains a
  secret (exit 2, masked stderr).
- `keysweep sweep` scans, optionally verifies, writes a report, and appends
  a quick audit. It never redacts.
- Claude Code plugin (skill, slash command, prompt hook) and the docs and
  CI workflow described in the spec.
