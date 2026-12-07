# Contributing

## Setup

Python 3.10 or newer.

```bash
uv venv .venv
uv pip install -e '.[dev,xlsx,zip]'
```

## Gates

All of these must pass before a change is committed:

```bash
ruff check
ruff format --check
mypy --strict src
pytest -q
```

CI runs the same four commands on Ubuntu for Python 3.10, 3.11, 3.12, and 3.13.

## Generated docs

[docs/PROVIDERS.md](docs/PROVIDERS.md) and
[docs/AGENT-LOCATIONS.md](docs/AGENT-LOCATIONS.md) are written from the rule
table and the location catalog.

```bash
python -m keysweep.tools.gen_docs
```

A test fails when the committed files differ. Do not edit them by hand.

## Tests

- Build secret-shaped strings at runtime by concatenation. A literal that the
  scanner would flag cannot live in the tree. `tests/test_repo_clean.py`
  scans the repository.
- Audit parsers are pure functions. Put sample tool output in
  `tests/fixtures/` and drive commands through the fake runner in
  `tests/fakes.py`.
- Guard tests use a fake home directory and a temporary git repository.
  They must not write `~/.claude/settings.json` or the system firewall.
- Do not call the network. The test suite stubs it.

## Style

The package is stdlib only. Optional extras are openpyxl and pyzipper.
Type the public functions. Keep modules small. Do not leave a `TODO` in place
of a behaviour the spec requires.

Commit messages are short imperative sentences. Do not add an AI attribution
line or a `Co-Authored-By` trailer.

## Plugin

The repository root is also a Claude Code plugin. After a change to
`.claude-plugin/`, `skills/`, `commands/`, or `hooks/`, run:

```bash
claude plugin validate .
```

`hooks/prompt_guard.py` stays on the standard library. It finds the package
at `${CLAUDE_PLUGIN_ROOT}/src` and allows the prompt if that import fails.
