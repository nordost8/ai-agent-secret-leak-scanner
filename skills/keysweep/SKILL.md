---
name: keysweep
description: >
  Use when the user mentions leaked keys, secrets on my machine, clean up API
  keys, or a security sweep. Also use when they want to find API keys left by
  a coding agent, check which secrets are still live, redact copies, audit the
  workstation, close Docker ports that bypass the firewall, or install a
  prompt, git, or weekly guard.
---

# keysweep

Run this workflow in order. Stop and ask when a step needs consent. Read the
command output; do not invent findings. Never print a raw key, token, password,
or private key. Quote the masked form the tool already printed.

## Workflow

1. **doctor.** Run `keysweep doctor`. Missing optional tools are not a failure.
   Note which audit tools are absent so later skips are expected.
2. **scan.** Run `keysweep scan` for the whole home directory, or
   `keysweep scan --agents-only` when the user only wants agent and editor
   files. Pass extra paths when the user names them. This step does not use
   the network.
3. **verify.** Ask before any network call. Run `keysweep verify` only after
   the user agrees. The check sends each supported key to that provider's own
   read-only endpoint. Never verify a refresh token. keysweep already returns
   `NOT_CHECKED` for those and does not send them. Do not add `--verify` to
   sweep unless the user agreed.
4. **report.** Run `keysweep report`. Add `--csv` or `--xlsx` only if the user
   asked for that file. The report is masked.
5. **export.** Ask for a password (or confirm `KEYSWEEP_PASSWORD` is already
   set). Run `keysweep export --include-raw` only after that. Do not choose a
   password yourself. Do not print archive contents.
6. **redact plan.** Run `keysweep redact plan`. The default scope is `history`
   (agent transcripts and editor history). Say what would change. Do not edit
   files in this step.
7. **user confirms.** Wait. Do not apply because the plan looked reasonable.
8. **apply.** After an explicit yes, run `keysweep redact apply --yes`. Use
   `--scope all` only when the user asked to edit configs and source as well.
   Live credential stores stay untouched either way.
9. **audit.** Run `keysweep audit`. It uses idle CPU and I/O priority unless
   the user passed `--no-idle`. For ClamAV, maldet, or Loki, offer
   `keysweep audit --detach`, which wraps the run in
   `systemd-run --user --unit keysweep-audit-<timestamp>` so it survives the
   terminal. Do not combine `--detach` with `--root`. Without `--root`, report
   the skipped root-only checks and do not prompt for sudo. If the machine
   lags, run `keysweep audit pause` (a `STOP` signal) instead of killing the
   unit, then `keysweep audit resume`. Read `keysweep audit status` for
   progress. Treat rkhunter and chkrootkit hits with the triage keysweep
   already applied: a package checksum match is a false positive, and the
   known Chrome, NetworkManager, wpa_supplicant, and `/tmp` script heuristics
   are explanations. Do not call a triaged line a compromise.
   `keysweep audit --quick` skips ClamAV, maldet, and Loki.
10. **fix.** Only with consent. Run `keysweep fix docker-lan-block` or
    `keysweep fix ufw-enable` first so the user sees the exact commands.
    Pass `--yes` only after they agree. `docker-lan-block --remove` is also
    a change and needs the same consent. Never pipe a password into `sudo -S`.
    Never store a sudo password.
11. **repos.** Run `keysweep repos` (default root: home). It is read-only.
    A tracked `.claude/settings.local.json` or `.env` with a secret is the
    leak Apiiro measured in public repositories: tell the user which repos
    and that the fix is `git rm --cached`, an ignore entry, and rotating the
    key, because the old commit still holds it. Do not rewrite history.
12. **guard.** Offer the four installs and enable only what the user wants:
    `keysweep guard install --claude-hook`, `--git`, `--timer`, and
    `--gitignore`.
    `--claude-hook` merges a `UserPromptSubmit` hook and does not remove other
    hooks. `--git` chains an existing pre-commit hook. `--timer` is a weekly
    agents-only scan that notifies when a new live-looking secret appears.
    `--gitignore` adds a marked block to git's global ignore file so new
    `.env` and Claude settings files are never picked up by `git add -A`.

`keysweep sweep` may replace steps 2, 4, and a quick audit. It never redacts.
Verification still requires the user to agree, via `keysweep sweep --verify`.

## Safety

- Never print raw keys. Masks look like `prefix…last4 (len N)`.
- Never verify refresh tokens, and never send an ambiguous key to a provider
  the variable name or path does not name.
- Keep idle priority on long scans and audits.
- Detach long audits with `systemd-run --user`. Pause instead of kill when
  the machine lags.
- Trust the rkhunter and chkrootkit triage. Re-read a hit before recommending
  a reinstall or a wipe.
- `redact apply` and `fix` require a confirmed `--yes`. A plan is not a yes.
- Do not put a secret in the chat to "test" the hook. Describe the shape.
