# Contributing to Gaara

Thanks for helping. Gaara is a defensive security skill for AI agents; the most useful contributions are clearer explanations, better evidence handling and new reviewed playbooks.

## Before you start

- Read [`SKILL.md`](SKILL.md) for the router, safety rules and output contract.
- Read [`references/EXTENDING.md`](references/EXTENDING.md) before adding a playbook or a reference module.
- For a security issue, follow [`SECURITY.md`](SECURITY.md) instead of opening a public issue.
- For a behavior change, open an issue first so the scope and the evidence model can be agreed.

## Development setup

```bash
git clone https://github.com/matheFontenele/gaara-skill.git
cd gaara-skill
python3 -m venv .venv
. .venv/bin/activate
python -m pip install pytest
python -m pytest -q
```

The analysis scripts use only the Python standard library on 3.11+. On 3.10, install `tomli` for the TOML manifests. No network access is required for the test suite, and no test starts Docker. The optional sandbox is documented in [`docs/technical-guide.md`](docs/technical-guide.md).

Run a focused file while you work:

```bash
python -m pytest -q tests/test_log_triage.py
```

## Code style

- Python 3.10+, standard library only on 3.11+. Do not add a runtime dependency; `tomli` is the documented optional backport for 3.10.
- Match the existing style: type hints on public functions, `from __future__ import annotations`, small functions, explicit exit codes and messages on stderr.
- Tests use `unittest` classes and run under `pytest`; add a regression test for every behavior change.
- Analysis scripts stay **read-only** unless the change is inside the guarded Fail2ban path. Never add an implicit write, a network call without `--online`, or a destructive default.
- Preserve evidence: do not print secrets, raw cookies, tokens, Authorization headers, JWTs or e-mail addresses. If a match is needed, report its location and a redacted form.
- External claims need a primary-source URL and a retrieval date. An identifier alone is not a citation.
- Keep documentation in English. User-facing responses follow the user's language; Portuguese is supported.

## Adding a playbook

Playbooks live in `references/`. Follow [`references/EXTENDING.md`](references/EXTENDING.md):

1. State the question the playbook answers and what it explicitly does not answer.
2. Name the primary source, the retrieval date and the affected range.
3. Separate confirmed evidence, inference and unknowns.
4. Define the safe next step, including when no safe automated action exists.
5. Add fixtures and tests under `tests/`; do not use real customer data.

## Pull requests

- Keep the change focused; one behavior change per pull request.
- Include the test command you ran and its result in the description.
- Update `CHANGELOG.md` for user-visible changes.
- Do not rewrite published history, force-push a shared branch, or include generated archives.
- By contributing, you agree that your contribution is licensed under the repository's MIT license.

## Review checklist

- [ ] Read-only default and human-approval gate preserved.
- [ ] No new runtime dependency beyond the optional `tomli` backport on 3.10; Python 3.10+ compatible.
- [ ] Tests added or updated, and `python -m pytest -q` passes.
- [ ] No secrets, real logs, personal data or customer names in code, tests or fixtures.
- [ ] Sources and retrieval dates present for external claims.
- [ ] Documentation updated where behavior changed.
