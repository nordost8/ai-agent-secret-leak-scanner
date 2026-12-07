# keysweep v0.1 — specification

Status: approved by the owner (2026-12-07). Built from a real cleanup of the owner's workstation
(Dec 2026): 216 unique secrets in 371k files, 48 live; one OpenAI key had 50 copies, one Telegram
bot token ~380 copies — almost all in **AI coding agent transcripts and editor history**.

## 1. Product in one paragraph

**keysweep** is an end-to-end hygiene sweep for a developer workstation: it **finds** API keys and
tokens everywhere (with special knowledge of where AI agents and editors silently persist them),
**verifies** which are still live using each provider's own free read-only endpoint, **exports** an
encrypted inventory, **redacts** them safely in place (with an encrypted backup and restore), runs a
**malware/compromise audit** with false-positive triage, **fixes** common exposure (Docker ports
bypassing ufw), and installs **guards** so it does not happen again. CLI + Claude Code plugin (skill).

## 2. Market position

- gitleaks / trufflehog / kingfisher / noseyparker: repo- and CI-centric scanners. trufflehog and
  kingfisher verify keys; none knows agent-transcript locations, none redacts in place, none audits the box.
- agent-leaks, agent-transcript-secrets (2026): narrow — scan/redact Claude Code transcripts only.
- Apiiro (Nov 2026): thousands of secrets leaked via `.claude/settings.local.json` "don't ask again"
  permission rules and agent transcripts committed to repos.
- **keysweep = the whole loop on the whole machine**: find → verify → inventory → redact → audit →
  fix → guard. Cheap extras that nobody bundles: same-length redaction that keeps SQLite/binary files
  intact, provider guessing from the variable name before any network call, rkhunter/chkrootkit
  false-positive triage, Claude Code `UserPromptSubmit` guard hook, scan of Claude Code
  `settings*.json` permission rules.

## 3. Reference implementation

Working prototype scripts (from the real cleanup) are in `/home/nordost/security-scan/`:
`secretscan.py`, `validate.py`, `export.py`, `redact.py`, `pwscan.py`, `audit2.sh`, `run.sh`.
They are the behavioural reference. **Do not copy personal data** from them (paths with the owner's
username, the archive password, interface names like `wlo1`, router helper names). Never read
`*.zip`, `*.json` result files or anything else in that folder except those scripts.

## 4. Architecture (`src/keysweep/`)

- `patterns.py` — rule table: `id`, `name`, `provider`, `regex` (bytes), `verifier` id or None,
  `kind` (api_key | oauth_access | refresh_token | pat | bot_token | webhook | private_key | password),
  `risk` (critical/high/medium/low), `rotate_url` (where the user revokes it). Port all ~45 prototype
  rules + add: Anthropic admin/OAuth/refresh, OpenAI svcacct/admin, OpenRouter, xAI, Groq, Mistral
  (only with var-name context), Gemini (AIza), Google OAuth client secret/refresh token, HF, Replicate,
  GitHub (ghp/gho/ghu/ghs/ghr/github_pat), GitLab, npm, PyPI (`pypi-AgEIcHlwaS5vcmc`), Docker Hub PAT
  (`dckr_pat_`), AWS AKIA/ASIA (+ pair secret detection when `aws_secret_access_key` is nearby),
  Slack, Stripe, Telegram bot, Discord bot/webhook, Supabase, Vercel, Netlify, Figma, PostHog,
  Notion, Linear, SendGrid, Cloudflare, DigitalOcean (`dop_v1_`), Sentry (`sntrys_`), Twilio,
  Cursor (`crsr_`?? only if prefix is documented — else skip), PEM/SSH private keys, JWT (low risk,
  report-only), database URLs with passwords (`postgres://u:p@h`).
  Placeholder filter (xxxx, 0000…, your/example/placeholder, `REDACTED`).
- `locations.py` — **agent & editor persistence catalog** per OS (Linux + macOS paths):
  Claude Code (`~/.claude/projects/**.jsonl`, `history.jsonl`, `file-history/`, `todos/`,
  `shell-snapshots/`, `.claude/settings*.json` in every repo + `~/.claude/settings*.json`),
  Codex (`~/.codex/sessions`, `history.jsonl`), Cursor (`~/.cursor/projects/*/agent-transcripts`,
  `~/.cursor/chats/*/store.db`, `~/.config/Cursor/User/History`, `workspaceStorage/*.vscdb`),
  VS Code `User/History`, Windsurf, Cline (`~/.cline/data/secrets.json`), Grok CLI sessions,
  Gemini CLI `~/.gemini`, Aider `.aider.chat.history.md`, Continue, Copilot CLI, shell histories,
  Jupyter checkpoints, Downloads. Each entry: glob, agent name, category (transcript | history |
  config | credential-store), `safe_to_redact` bool. Default skip lists (node_modules, site-packages,
  caches, media extensions, >15 MB). **Default KEEP list** (never redacted): live credential stores
  (`~/.claude/.credentials.json`, gcloud, `~/.ssh`, gh hosts, docker config, keyrings), browser
  LevelDB/IndexedDB (block CRCs break), installed extensions, package caches.
- `scan.py` — walker (os.walk, no symlink follow, size limit, ext skip), single combined prefilter
  regex then per-rule regex, dedupe by sha256 of value, capture variable/field name from the same
  line (never the value), record file list + agent/location tag. **Raw values are never written to
  normal outputs**; a run keeps only masked values (`prefix…last4 (len N)`) + sha256.
  `--agents-only` fast mode (just the catalog), progress on stderr, idle IO/CPU priority by default
  (`os.nice(19)` + ioprio idle via `ionice` if available). Runs stored under
  `~/.local/state/keysweep/runs/<timestamp>/` with 0700 perms.
- `verify.py` — opt-in network (`keysweep verify` or `sweep --verify`); per-provider free
  read-only calls (port prototype: Anthropic models / OAuth profile, OpenAI models (+org/project
  headers), OpenRouter key, DeepSeek balance, Moonshot, DashScope, xAI api-key, Groq, Gemini,
  HF whoami, Replicate account, GitHub user (+scopes, expiry), GitLab PAT self, npm whoami, Slack
  auth.test, Stripe account, Telegram getMe, Discord webhook GET, Supabase projects, Vercel user,
  Figma me, PostHog @me (us/eu), Notion me, Linear viewer, SendGrid scopes, Cloudflare verify,
  DigitalOcean account, Sentry, Docker Hub). **Never** use refresh tokens. **Never** send an
  ambiguous key to a provider unless the variable name / path names that provider. Rate-limit,
  timeouts, results: LIVE / DEAD / UNKNOWN / NOT_CHECKED with account info + rotate_url.
  Raw values are re-read from the files at verify time (not stored).
- `report.py` — Markdown + self-contained HTML report (masked), grouped by priority: live critical →
  live → not checked → public/noise → dead; per key: provider, account, scopes, var names, file
  count, top locations (agent-tagged), rotate link. `--csv`, `--xlsx` (openpyxl optional).
- `export.py` — encrypted inventory with **raw** values: requires `--include-raw`, password from
  `getpass` or `KEYSWEEP_PASSWORD`, AES-256 zip via `pyzipper` (optional dep) or `7z` CLI fallback;
  optionally copies private-key files. Verifies the archive with the password before reporting OK.
- `redact.py` — `plan` (default, dry run, prints counts and file list), `apply` (requires
  `--yes`), `restore <backup>`. Scope: `--scope history` (default: only agent/editor transcripts and
  histories — safe, nothing that runs breaks) or `--scope all` (also `.env`, configs, sources).
  Same-length replacement `REDACTED_…` (keeps SQLite/binary structure). Encrypted backup of every
  non-history file before editing + JSON manifest (path, sha256 before/after) for `restore`.
  Respects KEEP list. Optional `--delete-key-files` for stray private-key files outside `~/.ssh`.
- `passwords.py` — password assignments in config-like files, credentials inside URLs,
  `--needle` user-supplied strings / regexes (e.g. a password the user reuses), masked output.
- `audit/` — orchestrator + one module per check; each returns `Finding(severity, check, title,
  detail, fix)`; missing tools → `skipped` with install hint; root steps use `sudo` (the user types
  the password; nothing stored). Checks: ClamAV (`clamscan`, optional freshclam), maldet, Loki
  (optional, if installed), rkhunter + **triage** (every "file properties changed" verified with
  `dpkg --verify`/`rpm -V` → if package checksum matches, mark false positive), chkrootkit +
  **triage** (BPFDoor heuristic on Chrome/Electron `unix_seqpacket_recvmsg`, ifpromisc on
  NetworkManager/wpa_supplicant, Xor.DDoS on scripts in /tmp → explain), unhide, osv-scanner on
  lockfiles (report only `MAL-` advisories; note macOS-only `fsevents` MAL-2023-462 as low),
  miners (process names, pool ports, cron/systemd/autostart strings, GPU compute apps),
  persistence (crontabs, systemd user/system units not from packages, autostart .desktop,
  shell rc `curl|sh`/base64/`/dev/tcp`, `/etc/ld.so.preload`, LD_PRELOAD), credentials hygiene
  (`sudo -S` with inline password in crontab/scripts, world-readable `.env`/keys, SSH
  `authorized_keys` inventory), browser/editor extensions inventory with a warning when a crypto
  wallet shares a profile with non-store / risky extensions, network (listening sockets on
  non-loopback, Docker published ports on 0.0.0.0 + whether ufw/firewalld is active and whether
  DOCKER-USER restricts them), pending security updates.
- `fix.py` — `docker-lan-block` (systemd oneshot adding DOCKER-USER drops for physical
  interfaces, auto-detected), `ufw-enable` (deny in / allow out), each prints exactly what it will
  run and requires `--yes`.
- `guard.py` — `guard install --claude-hook` (adds a `UserPromptSubmit` hook to
  `~/.claude/settings.json` that blocks prompts containing secrets, with a message telling the user
  to put the key in `.env`), `--git` (pre-commit hook for the current repo), `--timer` (systemd user
  timer: weekly `keysweep scan --agents-only` + `notify-send` if new live-looking secrets);
  `guard uninstall`. Must merge JSON settings without clobbering existing hooks.
- `cli.py` — `keysweep sweep` (scan → [verify] → report → audit summary; never redacts),
  `scan`, `verify`, `report`, `export`, `redact plan|apply|restore`, `passwords`, `audit`, `fix`,
  `guard`, `doctor` (which optional tools exist), `runs list|show`. Exit codes: 0 clean,
  1 findings, 2 error.

## 5. Claude Code plugin
Repo root is also a plugin + single-plugin marketplace:
`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`,
`skills/keysweep/SKILL.md` (when to use; the exact workflow: doctor → scan → verify (ask before
network) → report → export (ask password) → redact plan → user confirms → apply → audit → fix with
consent → guard; safety rules: never print raw keys, never verify refresh tokens, idle priority,
detached long runs via `systemd-run --user`, pause instead of kill when the machine lags, treat
rkhunter/chkrootkit hits with triage), `commands/keysweep.md` (slash command), and
`hooks/hooks.json` + `hooks/prompt_guard.py` (stdlib-only, imports patterns from the plugin's
`src/`) for the optional prompt guard. Must pass `claude plugin validate .`.

## 6. Non-functional
Python ≥ 3.10, **zero required dependencies** (stdlib); extras `[xlsx]` openpyxl, `[zip]` pyzipper,
`[dev]` pytest, mypy, ruff. `mypy --strict` clean, `ruff` clean, pytest suite. Tests must build
fake secrets at runtime (string concatenation) so the repo never contains secret-shaped literals
(GitHub push protection) — also add a test that greps the repo for that. MIT license.
Docs: README (problem with sources, quickstart, pipeline diagram (mermaid), command reference,
safety guarantees, comparison table, FAQ, roadmap), `docs/PROVIDERS.md` (generated table),
`docs/AGENT-LOCATIONS.md`, `docs/THREAT-MODEL.md`, `SECURITY.md`, `CONTRIBUTING.md`,
`CHANGELOG.md`, `.github/workflows/ci.yml` (3.10–3.13, ruff, mypy, pytest).
