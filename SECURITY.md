# Security

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.0 | Yes |

## Reporting a vulnerability

Do not open a public issue that contains a live key, a token, a password, or
a private key. Describe the bug with the masked form (`prefix…last4 (len N)`)
or with a value you built by concatenation in a private copy.

There is no security mailbox configured for this tree. Send the report to the
maintainer out of band, or open a private advisory on the forge that hosts
the repository once one exists. Include the keysweep version (`keysweep
doctor`), the command you ran, and what you expected. Leave out the raw secret
and leave out any sudo password.

## What is in scope

- A scan, report, hook, or log that prints or stores a raw secret when the
  user did not pass `--include-raw`.
- Redaction that rewrites a KEEP path (SSH, cloud CLI credentials, keyrings,
  browser profiles, editor extensions).
- `verify` sending a refresh token, or sending an ambiguous key to a provider
  the variable name and path do not name.
- `fix` or `audit` invoking `sudo -S` / `--stdin`, or storing the sudo password.
- The Claude Code settings merge dropping other hooks, or the git hook
  replacing an existing pre-commit hook without chaining it.
- A command-injection bug in the audit runner, the fix scripts, or the hooks.

## Safe use

- Run `verify` only when you intend to send keys to their own providers.
- Treat `redact apply` and `fix --yes` as the edits they are. Read the plan.
- Prefer pyzipper over the `7z` fallback so the archive password is not on
  the process command line.
- Rotate a key that was ever live. Deleting the local copy does not revoke it.
- The audit can miss a compromise and can still explain a line that deserves
  a second look. Read the triage section before you ignore a hit, and do not
  treat a false-positive line as proof the file is intact beyond the package
  checksum that was checked.
