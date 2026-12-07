# Decisions for v0.1

Where the specification left a choice, the safer one is recorded here.

## Refresh tokens are never sent, and they are redacted

Anthropic `sk-ant-ort…`, Google `1//0…`, and GitHub `ghr_` have no verifier.
`ghr_` is its own rule. The prototype matched `gh[usr]_` and would have sent a
refresh token to GitHub. Verify returns `NOT_CHECKED` before any HTTP call.
Redaction still replaces refresh tokens. Leaving them in transcripts keeps the
leak.

## Ambiguous keys are not sent

A generic `sk-` value (32 hex characters, or 48 alphanumeric characters) is
sent only when the variable name or path contains, in order: `DEEPSEEK`,
`MOONSHOT`, `KIMI`, `DASHSCOPE`, `QWEN`, `OPENAI`, `MISTRAL`. Otherwise the
status is `NOT_CHECKED` and the value stays on disk.

`secret_` plus exactly 43 characters is a Notion integration token only when
`NOTION` appears in the variable name or path. `ntn_` tokens are not gated.

Mistral, AWS secret access keys, Twilio SIDs and auth tokens, and Discord bot
tokens are matched only when the variable name is in the same expression.
The captured value is the secret, not the variable name.

## Cursor `crsr_` is omitted

Cursor's documented setup uses the user's own OpenAI, Anthropic, or Google
keys. A `crsr_` prefix is not documented, so there is no rule for it.

## Status values

Stored statuses are exactly `LIVE`, `DEAD`, `UNKNOWN`, and `NOT_CHECKED`.
HTTP 429 is `UNKNOWN` with info `http 429 rate-limited`, not a live key.
Stripe HTTP 403 is `LIVE` with info `restricted key`. A Google key that is
rejected by Gemini but otherwise valid (HTTP 403 without an invalid/expired
reason) is `LIVE` and marked noise, so it sits in the public/noise report
group. A GitHub `ghs_` token that returns HTTP 403 is `LIVE` with info
`app installation token`.

## Docker Hub

Verification is `GET https://hub.docker.com/v2/user/self` with a bearer
header. The PAT is not POSTed to mint a session, because that call needs a
username. A PAT that Hub only accepts through the username exchange can come
back `DEAD` or `UNKNOWN`.

## What is detected but not sent

No read-only check is implemented for PyPI, Perplexity, Twilio (the SID and
the auth token have to be a pair), AWS (no SigV4 client), Supabase secret
keys, or Google OAuth client secrets. JWT values are low risk and report-only.
Database URL passwords (minimum 4 characters) are detected and redacted, and
the password is never sent to the host. The password is the captured value,
not the whole URL.

## Hugging Face and Netlify

Hugging Face tokens may contain digits. The prototype allowed letters only.
Netlify accepts the prefixes `nfp_`, `nfc_`, `nfo_`, `nfu_`, and `nfb_`.
The token must not be preceded by a letter, a digit, or a backslash. A JSON
`\n` escape followed by an `fc_` id would otherwise be read as `nfc_`.

## KEEP list

Never redacted, even with `--scope all`: `~/.claude/.credentials.json`,
`~/.ssh`, `~/.config/gcloud`, `~/.config/gh`, the whole `~/.docker` directory,
keyrings, GnuPG, `~/.password-store`, `.netrc`, `.pgpass`, git credentials,
Gemini OAuth files, Cline `secrets.json`, browser profile trees, every
LevelDB or IndexedDB directory and every `.ldb` file, editor extension
trees, package caches, and system prefixes (`/etc`, `/usr`, `/opt`, and the
other prefixes in `locations.py`). Whole-directory keeps are broader than a
single config file so a sibling credential file is not rewritten by mistake.
Cline `secrets.json` is still scanned.

`--delete-key-files` removes only a stray `.pem` or `.key` outside `~/.ssh`,
at most 1 MB, and never a KEEP path. The prototype's personal delete list is
not included.

## History scope and backups

`--scope history` edits paths whose catalog entry has `safe_to_redact`, and
still skips KEEP. Downloads are in the catalog (so `--agents-only` reads
them) and are not safe to redact.

Non-history files are copied into an AES zip, with a manifest of path and
sha256, before any edit. The archive is read back before edits start.
History files are redacted without that backup, because the backup would
keep the secret. `restore` writes the archived bytes back and is
byte-identical for those backed-up files. It does not undo history edits.
Restore accepts only absolute manifest paths and rejects `..`.

Replacement is `REDACTED_` plus underscores, the same length as the secret.
`plan` does not write. `apply` and `restore` require `--yes`.

## Password search

The scanner looks for password assignments in config-like text and for
credentials inside URLs. The prototype's personal password-family expression
is not included. The user passes `--needle` or `--needle-regex` instead.
Needles must be at least 4 characters. They are not dropped by the
placeholder filter. Assignments and URL passwords still are. Output is
masked.

## Archives

AES-256 via pyzipper is preferred. If it is not installed, `7z` is used and
the password is a process argument, which other users on the machine can
see. The password is at least 8 characters, from the prompt or from
`KEYSWEEP_PASSWORD`. Export refuses to run without `--include-raw`. The CSV
of raw values exists only inside the archive.

## Runs, home, and idle priority

`KEYSWEEP_HOME` overrides the home directory. `KEYSWEEP_STATE_DIR` overrides
the state directory. Otherwise the state directory is
`${XDG_STATE_HOME:-~/.local/state}/keysweep`, mode `0700`.

The CLI lowers priority with `os.nice(19)` and `ionice -c 3` unless
`--no-idle` or `KEYSWEEP_IDLE=0` is set. The library does not change
priority by itself.

## Masking

Findings store `prefix…last4 (len N)` and a sha256. Values of 8 characters
or fewer are `*** (len N)`. PEM blocks are `PEM:LABEL… (len N)`. URL-shaped
values keep the scheme and host. The raw value is not a substring of the
mask. Private keys are deduped by the sha256 of the block from `BEGIN`
through `END`, capped at 128 KiB.

## What this version does not scan

`.git` is skipped, so packfiles and git history are not scanned. Files
larger than 15 MB are skipped. Symlinks are not followed.

## Exit codes

`scan`, `passwords`, and `report` return 1 when there is at least one
finding. `verify` returns 1 only when a result is `LIVE` and not noise.
`redact plan` returns 1 when it would edit or delete something. `redact
apply` returns 0 after a successful edit and 2 when `--yes` is missing or
another error is raised. `export` returns 0 when the archive verifies and 2
without `--include-raw` or on error. `doctor` returns 0 even when an
optional tool is missing. Missing tools are not an error.

`audit` returns 1 only for an open finding whose severity is not `info`.
A skip, a false positive, an explained heuristic, and an info inventory
(extensions, authorized_keys, GPU apps) do not change the exit code.
`fix` returns 2 when `--yes` is missing and 0 after a verified apply.
`guard` returns 0 after install, uninstall, or status. The weekly timer
command returns 1 when it notifies about a new live-looking secret.
`sweep` returns 1 when the scan has a finding or the audit is actionable.
It returns 2 on a raised error. It never redacts.

## Audit

Sudo is interactive. The runner prefixes
`sudo --prompt "[keysweep] sudo password: " --` and never `-S` or `--stdin`.
The password is not read from a pipe and is not stored. `--root` is required
for the privileged subset. Without it, those checks are skipped and named
in the summary. `--detach` refuses `--root` because the unit has no terminal.

`--quick` skips ClamAV, maldet, and Loki. `unhide` runs only with `--root`.
freshclam runs only with `--root`. rkhunter and chkrootkit are attempted as
the user. If the tool itself says it must be root, the check is skipped and
named, not recorded as clean. A chkrootkit run that says a test was not run
is also a skip when the audit is not root.

`--detach` starts
`systemd-run --user --collect --unit keysweep-audit-<UTC timestamp>`
with `Nice=19` and `IOSchedulingClass=idle`. The progress file is
`audit/current.json` under the state directory, mode `0600`.
`keysweep audit status` prints it. `pause` and `resume` send `STOP` and
`CONT` to a unit whose name matches that pattern. The signal is not `KILL`.

osv-scanner is invoked with `--offline` only. A failure that mentions offline
and contains no `MAL-` id is a skip, not a reason to try the network. Only
`MAL-` ids are reported. `MAL-2023-462` (fsevents) is low and is described
as macOS-only, not as a Linux compromise. Other vulnerability ids are ignored.

rkhunter "file properties have changed" is checked with `dpkg --verify` or
`rpm -V`. A package checksum that does not mention the path is a false
positive. Output that mentions the path is an open mismatch. A path the
package manager does not own stays open.

chkrootkit triage: BPFDoor on Chrome or Electron `unix_seqpacket_recvmsg`,
promiscuous mode on NetworkManager or wpa_supplicant, and Xor.DDoS on a
script under `/tmp` are explained. A different sniffer, a hidden process,
and a deleted wtmp entry stay open.

Physical interfaces come from sysfs. Loopback and the virtual prefixes in
`keysweep.netiface` are skipped. `bond` and `team` are kept. Interface names
are not hardcoded.

Long scanners use a six-hour timeout. rkhunter and chkrootkit use 15 minutes.
A missing binary is a skipped finding with an install hint, not an exception.

## Fixes

`docker-lan-block` prints the unit, the script, and the iptables commands,
then requires `--yes`. Rules carry the comment `keysweep-docker-lan-block`.
The script inserts a rule only when `iptables -C` says it is absent.
Order is established traffic, `docker0`, bridge interfaces, then a drop for
each physical interface. `--remove` deletes comment lines, disables the unit,
and checks that the comment is gone. Apply checks `iptables -S DOCKER-USER`.

`ufw-enable` sets the default incoming policy to deny, the default outgoing
policy to allow, and runs `ufw --force enable`. It then checks
`ufw status verbose`. The plan notes that SSH is denied until an allow rule
is added.

Without `--yes` the plan is printed and the process exits 2. Nothing is
written.

## Guards

`--claude-hook` merges a `UserPromptSubmit` hook whose command is
`python3 -m keysweep.hook` into `KEYSWEEP_HOME/.claude/settings.json`
(normally `~/.claude/settings.json`). Other events, other hooks, and other
top-level keys stay. A non-object JSON file is refused. The previous file is
copied to `settings.json.bak-<timestamp>` when the hook is not already there.
The hook reads up to 1 MiB from stdin, exits 2, and writes a masked reason
to stderr. `KEYSWEEP_HOOK_ALLOW` is a comma-separated list of sha256 hex
prefixes of length 8 or more.

`--git` installs `sys.executable -m keysweep.githook` as `.git/hooks/pre-commit`,
marked `keysweep-guard`. An existing hook is renamed to
`pre-commit.keysweep-chain` and run afterwards. Install refuses to overwrite
a chain file that is already there. Uninstall restores the chain. The hook
scans `git show :path` blobs, skips objects over 15 MB, prints masks, and
exits 1 when it finds a secret.

`--timer` writes `~/.config/systemd/user/keysweep-scan.service` and
`keysweep-scan.timer`. The service is `Nice=19` and `IOSchedulingClass=idle`.
`ExecStart` is `sys.executable -m keysweep guard run-timer`. The timer is
`OnCalendar=weekly` and `Persistent=true`. The run scans agent locations
only, compares sha256 sets with `state/guard/seen.json`, and calls
`notify-send` when a new critical or high finding appears, including on the
first run. The message does not include a raw value. If `systemctl` is
missing, the units are still written and are not enabled.

## Sweep

`keysweep sweep` scans, verifies only with `--verify`, writes `report.md`
and `report.html` (mode `0600`) into the run directory, and runs an audit.
The audit is `--quick` unless `--full` is set. Sweep never redacts. It prints
that, and points at `keysweep redact plan`.

## Plugin

The repository root is a Claude Code plugin and a one-entry marketplace
(`source` `./`). The skill is the workflow in SPEC §5. The plugin hook runs
`hooks/prompt_guard.py`, which puts `${CLAUDE_PLUGIN_ROOT}/src` on
`sys.path` and calls `keysweep.hook`. If that import fails, the prompt is
allowed. The user-level guard installed by `keysweep guard` is a different
command (`python3 -m keysweep.hook`) and does not depend on the plugin root.

## Scanner precision and speed (after the first real run)

- **Hugging Face tokens are exactly `hf_` + 34 characters** with boundaries on both sides. The open
  `{34,}` form matched base64 runs inside Cursor `store.db` blobs (26 false hits on one machine).
- **Templates are not secrets.** A `value_group` match whose full text contains `${`, `{{`, `}}`
  or `%(` is dropped, and so is a value that is a whole `[...]`, `<...>`, `{...}`, `$VAR`, or a
  shell default tail like `-secret}`.
- **Documentation-style database passwords are dropped:** a password equal to the user name,
  a short stop-list (`postgres`, `secret`, `pass`, `root`, …), and anything containing
  `password`, `change_me`, or `пароль`, also when it appears JSON-escaped (`п…`).
  Weak but real passwords such as `postgres:postgres` on a public host are therefore not
  reported; the target of this tool is leaked credentials, not password policy.
- **Masks are decoded as UTF-8** when the bytes are valid UTF-8, so Cyrillic values do not show as
  mojibake. Hashing and redaction still work on the raw bytes.
- **Literal hints replace the combined prefilter.** One alternation of all 56 rules ran at about
  5 MB/s in Python `re` because of leading look-behinds and case-insensitive groups. Each rule now
  has literal needles (derived from the pattern prefix or set explicitly). The rule regex runs
  only in windows around needle hits; if a match touches a window edge the whole buffer is
  rescanned. On 4,000 real agent files the windowed and full scans returned identical spans;
  the agents-only scan went from 9 min 29 s to 1 min 42 s.
