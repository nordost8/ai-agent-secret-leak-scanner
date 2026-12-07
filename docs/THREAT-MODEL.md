# Threat model

keysweep is a local hygiene tool for one developer workstation. It is not a
network scanner, a managed EDR product, or a guarantee that a key never left
the machine.

## Assets

- API keys, personal access tokens, OAuth access tokens, refresh tokens,
  bot tokens, webhooks, private keys, and passwords sitting in files the
  user can read.
- Agent transcripts and editor history, which often hold a second or third
  copy of a value that also lives in a credential store.
- The credential stores themselves (`~/.ssh`, cloud CLIs, keyrings, browser
  profiles). keysweep inventories some of them and does not rewrite them.
- The host's listening sockets, Docker port publishes, firewall policy, and
  persistence (cron, user and system units, autostart, shell startup).

## Actors

- The workstation user, who may paste a live key into an agent prompt or
  approve a command that prints one.
- Another local user, who can read a world-readable `.env` or a `7z` password
  on a process command line.
- Malware or a malicious extension already running as the user: miners,
  persistence, a wallet extension beside an unreviewed browser extension.
- Someone who later clones a repository that contains `.claude/settings.local.json`
  or a transcript. keysweep does not watch GitHub. It cleans the files that
  would be committed and can block a commit that still contains a secret.
- A prompt that asks the agent to repeat a key. The optional Claude Code hook
  rejects the prompt when the text matches a rule. It does not see tool output
  from later in the turn.

## What a run covers

1. **Find.** Walk files the user can read, with a catalog of agent and editor
   locations. Skip symlinks, `.git`, files over 15 MB, and the usual caches.
2. **Verify.** Opt-in. Each supported value is sent only to that provider's
   read-only endpoint. Refresh tokens are not sent. Ambiguous keys are not
   sent unless the variable name or path names the provider.
3. **Report and export.** Reports and run records are masked. Raw values are
   written only into an encrypted archive when `--include-raw` is set, and
   the archive is opened with the password before the command succeeds.
4. **Redact.** Same-length replacement. History scope by default. Live
   credential stores are on the KEEP list even with `--scope all`.
5. **Audit.** Local commands only. Missing tools are skipped with an install
   hint. rkhunter "file properties have changed" is checked against the
   package manager. chkrootkit lines that match the known Chrome, NetworkManager,
   wpa_supplicant, and `/tmp` script heuristics are explained rather than
   treated as a compromise. osv-scanner runs offline and only `MAL-` ids are
   reported.
6. **Fix.** Two changes, both printed first and applied only with `--yes`:
   DOCKER-USER drops for physical interfaces, and ufw deny-incoming /
   allow-outgoing. Removal of the Docker rules is the same kind of change.
7. **Guard.** A prompt hook, a pre-commit hook, and a weekly agents-only scan
   that notifies when a new critical or high finding appears.

## What a run does not cover

- Git history, packfiles, and other people's remotes. `.git` is skipped.
- Files the user cannot read. Root-only audit steps run only with
  `keysweep audit --root`.
- Memory, swap, and the live agent context window.
- Whether a key was already copied off the machine. A `DEAD` result means the
  provider rejected it. A `LIVE` result means it still authenticates. Neither
  result says who else has used it.
- A rootkit that looks like a packaged binary whose checksum still matches,
  or a chkrootkit hit that matches an explained heuristic and is also real.
  Triage reduces false alarms. It is not a proof of cleanliness.
- Docker publishes bound to loopback. Those are not reported as LAN exposure.
- Windows. Paths in the catalog are Linux and macOS.
- Revocation. Rotate links are printed. keysweep does not call a revoke API.

## Trust and privileges

- The person who runs the command is trusted to read the files they point at
  and to decide when a key may be sent to its provider.
- `sudo` is an interactive prompt. keysweep does not pass `-S`, does not read
  the password from a file, and does not store it. `--detach` refuses
  `--root` because the detached unit has no terminal for that prompt.
- Fix commands run as root only after `--yes`. The script and the systemd
  unit for the Docker drops are written under `/usr/local/libexec/keysweep`
  and `/etc/systemd/system`. The iptables rules carry the comment
  `keysweep-docker-lan-block`, and `--remove` deletes rules with that comment.
- The weekly timer is a systemd *user* unit. It scans agent locations and
  calls `notify-send`. The notification does not include a raw value.
- The prompt hook exits 2 and writes a masked reason to stderr, which is the
  Claude Code convention for blocking a prompt. `KEYSWEEP_HOOK_ALLOW` skips
  a value whose sha256 starts with one of the listed prefixes (8 hex
  characters or more).

## Residual risk

- Verification discloses the key to the provider that already issued it, from
  this machine's address.
- Without pyzipper, `7z` receives the archive password as an argument.
- History redaction has no backup, on purpose. A bad replacement is not
  reversible from the keysweep archive. Non-history files are restored from
  that archive and history edits are not.
- A secret split across lines, or a format with no rule, is not found.
- Placeholders and documentation passwords are dropped. A weak real password
  that looks like a placeholder is also dropped.
- The hook sees the prompt text, up to 1 MiB. It does not see a secret that
  the model only reads from disk later.
- Offline osv-scanner cannot report an advisory that is not in the local
  database. A normal vulnerability id that is not `MAL-` is ignored on
  purpose. `MAL-2023-462` is recorded as low because it is the macOS-only
  fsevents report, not evidence of a Linux compromise.
- Pausing an audit freezes it. It does not roll back a scanner that already
  wrote into its own database.
