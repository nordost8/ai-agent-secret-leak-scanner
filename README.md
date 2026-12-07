# keysweep

keysweep searches a developer workstation for API keys and tokens, with extra
knowledge of where coding agents and editors keep transcripts and history.
It can check whether a key is still live, write a masked report, export an
encrypted inventory, and redact copies in place.

This README is the short Phase A guide. A longer guide (pipeline diagram,
comparison, FAQ) comes later.

## Install

```bash
uv venv .venv
uv pip install -e '.[dev,xlsx,zip]'
```

Python 3.10 or newer. The base install has no required third-party packages.
`xlsx` adds openpyxl. `zip` adds pyzipper (AES-256 archives). Without
pyzipper, export and backup fall back to the `7z` command if it is on `PATH`.

## Commands

```bash
keysweep doctor
keysweep scan --agents-only
keysweep scan
keysweep verify              # network; asks nothing, but does send keys
keysweep report --csv report.csv
keysweep export --include-raw --out inventory.zip
keysweep redact plan
keysweep redact apply --yes
keysweep redact restore backup.zip --yes
keysweep passwords --needle 'a reused password'
keysweep runs list
keysweep runs show
```

`scan` defaults to your home directory. Pass extra paths as arguments.
`--agents-only` reads only the agent and editor catalog. Runs are stored under
`${XDG_STATE_HOME:-~/.local/state}/keysweep/runs/` with mode `0700`.

Exit codes: `0` clean, `1` findings, `2` error.

## Safety

- Normal scan, verify, report, and run files store masked values
  (`prefix…last4 (len N)`) and a sha256. They do not store the raw secret.
- `export` writes raw values only inside an encrypted archive, and only when
  you pass `--include-raw`. The archive is opened with the password before
  keysweep reports success.
- `redact plan` does not modify files. `apply` requires `--yes`.
- `--scope history` (the default) edits agent transcripts and editor history
  only. Live credential stores (SSH, gcloud, gh, Docker, keyrings, browser
  LevelDB, editor extensions) are never redacted.
- Replacement is the same length (`REDACTED_…`), so SQLite and other binary
  files keep their structure.
- Refresh tokens are never sent to a provider. A generic `sk-` key is sent
  only when its variable name or path names a provider.
- Scanning runs at idle CPU and I/O priority unless you pass `--no-idle`.

Do not run `verify` unless you intend to send keys to their own providers.
Do not run `redact apply` on a tree you have not reviewed with `plan`.
