# keysweep

keysweep is a workstation hygiene loop for API keys and tokens that coding
agents leave on disk. It finds them, checks which are still live, writes a
masked report, exports an encrypted inventory, redacts copies in place, audits
the machine, and can install a guard so the next prompt does not paste another
key.

## The problem

Coding agents store the session. A command the user approved with "don't ask
again", a tool result that printed an environment file, and the transcript of
that session can all outlive the chat. In November 2026 Apiiro reported that
those files were reaching public GitHub repositories. InfoQ's write-up of that
research is
[Claude Code Has Been Leaking Secrets through its "Don't Ask Again" Feature](https://www.infoq.com/news/2026/11/claude-code-leaking-secrets/).
Apiiro, as reported there, found 1,122 secrets in `.claude/settings.local.json`
files and another 1,160 across git history, shared settings, and agent chat
transcripts. The same article reports a GitGuardian follow-up that found
31,088 secrets in public copies of that settings file, 5,343 of them still
valid at detection time.

Repo scanners were built for commits. They do not know the home-directory
layout of Claude Code, Codex, Cursor, and the other agents in
[docs/AGENT-LOCATIONS.md](docs/AGENT-LOCATIONS.md). Two tools that do start
from those stores:

- [agentleaks](https://github.com/Thomas-l-1/agentleaks) scans and scrubs agent
  session logs and configs. Its README says it does not use the network.
- [agent-transcript-secrets](https://github.com/kamilkaczmareksolutions/agent-transcript-secrets)
  (`agent-secrets`) scans Claude Code, Codex, and Cursor transcripts and
  settings, prints a masked report, and can redact. It does not call providers
  and does not rotate a key.

keysweep covers that transcript problem and the rest of the loop on one
machine: find, verify, inventory, redact, audit, fix, guard.

## Install

Python 3.10 or newer. The base install has no required third-party packages.
From a checkout:

```bash
pipx install '.[xlsx,zip]'
# or
uv tool install --from . 'keysweep[xlsx,zip]'
```

For development:

```bash
uv venv .venv
uv pip install -e '.[dev,xlsx,zip]'
```

`xlsx` adds openpyxl. `zip` adds pyzipper (AES-256 archives). Without
pyzipper, export and backup use the `7z` command when it is on `PATH`.
The password is then a process argument, which other users on the machine
can see.

## Pipeline

```mermaid
flowchart LR
  doctor[doctor] --> scan[scan]
  scan --> verify["verify (ask first)"]
  verify --> report[report]
  report --> export["export (ask password)"]
  export --> plan[redact plan]
  plan --> confirm[user confirms]
  confirm --> apply[redact apply]
  apply --> audit[audit]
  audit --> fix["fix (consent)"]
  fix --> guard[guard]
```

`keysweep sweep` runs scan, an optional verify, the report, and a quick audit.
It never redacts.

## Command reference

Exit codes: `0` clean, `1` findings, `2` error. `doctor` returns 0 even when
an optional tool is missing.

| Command | What it does |
| --- | --- |
| `keysweep doctor` | Version, state directory, and which optional tools exist. |
| `keysweep scan [paths]` | Search. Default root is the home directory. `--agents-only` reads the catalog only. `--json` prints masked findings. |
| `keysweep verify [run]` | Send supported keys to each provider's read-only API. Refresh tokens are not sent. |
| `keysweep report [run]` | Masked Markdown. `--html`, `--csv`, `--xlsx`. |
| `keysweep export [run] --include-raw` | Encrypted zip of raw values. Refuses to run without `--include-raw`. |
| `keysweep redact plan [run]` | Print what would change. Default `--scope history`. |
| `keysweep redact apply [run] --yes` | Same-length redact after an encrypted backup of non-history files. |
| `keysweep redact restore <backup> --yes` | Write backed-up files back. Does not undo history edits. |
| `keysweep passwords [paths]` | Password assignments and URL credentials. `--needle` for a reused string. |
| `keysweep runs list` / `runs show` | Saved runs under the state directory, mode `0700`. |
| `keysweep sweep [paths]` | Scan, optional `--verify`, report, quick audit. Never redacts. `--full` includes ClamAV, maldet, and Loki. |
| `keysweep audit` | Host checks. `--quick` skips the three long scanners. `--root` asks for sudo in the terminal. `--detach` uses `systemd-run --user`. `audit status`, `audit pause`, `audit resume`. |
| `keysweep fix docker-lan-block` | Print DOCKER-USER drops for physical interfaces. `--yes` applies. `--remove` deletes them. |
| `keysweep fix ufw-enable` | Print `ufw` deny-in / allow-out. `--yes` applies. |
| `keysweep repos [paths]` | Every git repo under the roots (default: home): tracked `.claude/settings.local.json`, `.env`, keys and key stores, rated by whether a secret is in the current copy; such files that are not ignored; tokens inside remote URLs. Read-only, history is not scanned. `--json`. |
| `keysweep guard install` | `--claude-hook`, `--git`, `--timer`, `--gitignore` (a marked block in git's global ignore file for `.claude/settings.local.json`, `.env*` except templates, `*.pem`, `*.key`, `.git-credentials`). `guard uninstall` and `guard status`. |

Runs live in `${XDG_STATE_HOME:-~/.local/state}/keysweep/runs/`.
`KEYSWEEP_HOME` and `KEYSWEEP_STATE_DIR` override the home and state paths.
`KEYSWEEP_IDLE=0` or `--no-idle` keeps normal CPU and I/O priority.

## Safety guarantees

- Scan, verify, report, and run files store a mask (`prefix…last4 (len N)`)
  and a sha256. They do not store the raw secret.
- `export` writes raw values only inside an encrypted archive, and only with
  `--include-raw`. The archive is opened with the password before success is
  reported.
- `redact plan` does not modify files. `apply` and `restore` require `--yes`.
- `--scope history` edits agent transcripts and editor history only. Live
  credential stores (SSH, gcloud, gh, Docker, keyrings, browser LevelDB,
  editor extensions) are never redacted. See [docs/DECISIONS.md](docs/DECISIONS.md).
- Replacement is the same length (`REDACTED_…`), so SQLite and other binary
  files keep their structure.
- Refresh tokens are never sent. A generic `sk-` key is sent only when its
  variable name or path names a provider.
- Scanning and auditing run at idle CPU and I/O priority unless `--no-idle`
  is set. Long audits can be detached with `systemd-run --user`. Pause sends
  `STOP`; it does not kill the unit.
- `sudo` is used only for `keysweep audit --root` and for `keysweep fix`
  after `--yes`. The prompt is interactive. The password is not passed with
  `-S` and is not stored.
- A fix is printed in full before it runs, then checked afterwards
  (`iptables -S DOCKER-USER`, `ufw status verbose`). Repeating it is safe.
- The Claude Code hook and the git hook mask any secret they mention. An
  allow-list is `KEYSWEEP_HOOK_ALLOW`, a comma-separated list of sha256
  prefixes of at least 8 hex characters.

## Comparison

Facts below are from each project's own description. No detection counts are
claimed for keysweep or for the other tools.

| | Where it looks | Calls the provider | Rewrites copies | Agent stores | Host audit, firewall, prompt guard |
| --- | --- | --- | --- | --- | --- |
| [gitleaks](https://github.com/gitleaks/gitleaks) | Git history, directories (`gitleaks dir`), and stdin; often run in CI | No | No | No | No |
| [trufflehog](https://github.com/trufflesecurity/trufflehog) | Git, filesystems, and other sources it documents | Yes | No | No | No |
| [kingfisher](https://github.com/mongodb/kingfisher) | Repositories, git history, and filesystems. Can revoke some credentials | Yes | No | No | No |
| [agentleaks](https://github.com/Thomas-l-1/agentleaks) | Agent logs and configs listed in its README (Claude Code, Codex, Gemini CLI, aider, Cursor, and others). No network | No | Yes, with backups | Those stores | No |
| [agent-transcript-secrets](https://github.com/kamilkaczmareksolutions/agent-transcript-secrets) | Claude Code, Codex, and Cursor transcripts and settings | No | Yes, with a `.bak` copy | Those three | No |
| keysweep | Home directory, with the catalog in [docs/AGENT-LOCATIONS.md](docs/AGENT-LOCATIONS.md) | Yes, only when you run `verify` | Yes, same length; history scope by default | The catalog | Yes |

Provider rules and rotate links are generated in
[docs/PROVIDERS.md](docs/PROVIDERS.md).

## FAQ

**Does `scan` send anything?**
No. `verify` and `sweep --verify` do, and only to the provider that issued the key.

**Will redact break a SQLite history file?**
The replacement is the same number of bytes as the secret, so the surrounding
record layout stays valid. History files are not copied into the backup,
because the backup would keep the secret.

**Why did rkhunter say a file changed?**
keysweep runs `dpkg --verify` or `rpm -V` on that path. A package checksum
match is recorded as a false positive. An unowned path stays open.

**Why does chkrootkit mention Chrome or NetworkManager?**
Those lines match known heuristics (BPFDoor on Chrome or Electron
`unix_seqpacket_recvmsg`, promiscuous mode on NetworkManager or
wpa_supplicant, Xor.DDoS on a script under `/tmp`). keysweep explains them.
A different process on a promiscuous interface stays open.

**Docker published a port and ufw is on. Is the port exposed?**
Docker can accept traffic in the `DOCKER-USER` chain before ufw sees it.
`keysweep audit` reports publishes on `0.0.0.0` and whether that chain drops
the physical interfaces. `keysweep fix docker-lan-block` adds those drops
after you pass `--yes`.

**Do I need root?**
No for the secret scan and for most of the audit. `unhide`, freshclam, and
reading some firewall state need `keysweep audit --root`, which prompts in
the terminal. Without `--root` those checks are listed as skipped.

**Where did my interface name come from?**
Physical interfaces are read from sysfs. Loopback and virtual prefixes
(`docker`, `veth`, `br-`, and the rest in `keysweep.netiface`) are skipped.
Names are not hardcoded.

## Roadmap

Not in 0.1.0: scanning `.git` packfiles and history, Windows paths, a PyPI
or AWS SigV4 verifier, revoking a key at the provider, and a published
package index. The decisions that are already fixed are in
[docs/DECISIONS.md](docs/DECISIONS.md). The threat model is in
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## License

MIT. See [LICENSE](LICENSE).
