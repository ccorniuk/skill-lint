# Repository Guide (`skill-lint`)

`skill-lint` is a zero-dependency Python 3.9+ CLI for linting AI agent skills and always-loaded instruction files.

## Engineering Rules

- **Zero runtime dependencies:** Use only the Python standard library inside `src/skill_lint/`.
- **Deterministic & read-only:** Never require LLM API keys and never mutate scanned skill directories.
- **Cross-platform safety:** Keep terminal output ASCII-safe (no crashes on legacy Windows codepages) and preserve case-exact `SKILL.md` checks on Windows/macOS.

## Common Commands

- Install editable: `python -m pip install --no-deps -e .`
- Run test suite: `python -m unittest discover -s tests -v`
- Dogfood linter on this repo: `python -m skill_lint . --strict`

## Verification

Before committing changes, run both the unit test suite and `python -m skill_lint . --strict` and confirm both exit `0`.
