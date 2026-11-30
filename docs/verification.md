# Verification

Evidence for the current release. Documentation-only changes do not alter the test count; rerun the commands below on the commit you are reviewing.

## Current suite

- **Date:** 2026-11-30
- **Gaara:** 3.8.0
- **Code commit:** `9662f9b` (`fix: support Python 3.10 with the tomli backport`)
- **Local Python:** 3.12.3
- **Command:** `python -m pytest -q`
- **Result:** `479 passed, 37 subtests passed`, exit code `0`
- **Collection:** `python -m pytest --collect-only -q` → `479 tests collected`

Reproduce:

```bash
git clone https://github.com/matheFontenele/gaara-skill.git
cd gaara-skill
python3 -m venv .venv
. .venv/bin/activate
python -m pip install pytest
python -m pytest -q
```

On Python 3.10, also install the TOML backport before running the suite:

```bash
python -m pip install tomli
```

## GitHub Actions

- **Run:** [46445222343](https://github.com/matheFontenele/gaara-skill/actions/runs/46445222343)
- **Commit:** `9662f9b`
- **Result:** green
- **Jobs:** `test (3.10)` and `test (3.12)`

The workflow installs `tomli` only on Python 3.10; Python 3.11+ uses the standard library `tomllib`. It does not start Docker. The `tests/sandbox/Dockerfile` is an optional manual harness, not part of the automated suite.

## Why 479 and not 525

The `525` in the 3.7.2 changelog was the count for that release. Version 3.8.0 removed the commercial-licensing and legal-page surface, and with it:

- `tests/test_license_check.py`;
- `tests/test_legal_pages.py`;
- the license-specific cases in `tests/test_package_build.py`.

That accounts for the 46-test difference. The historical entry is preserved; the current number is **479**.

## What this does not prove

The suite proves the behavior covered by the tests and fixtures. It does not prove that every supported harness enforces its approval prompt, that a host is secure, or that a dependency inventory is complete. Those limits are declared in the README and in each report's `not_evaluated`/`unknown` fields.
