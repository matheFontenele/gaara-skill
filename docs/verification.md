# Verification

Evidence for the current release. Documentation-only changes do not alter the test count; rerun the commands below on the commit you are reviewing.

## Current suite

- **Date:** 2026-11-30
- **Gaara:** 3.9.0 (pre-release)
- **Code commits:** `6c86297` (npm workspace) and `747d43f` (taint), both on `main`
- **Local Python:** 3.12.3
- **Command:** `python -m pytest -q`
- **Result:** `495 passed, 37 subtests passed`, exit code `0`
- **Collection:** `python -m pytest --collect-only -q` → `495 tests collected`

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

- **Run:** [46484379066](https://github.com/matheFontenele/gaara-skill/actions/runs/46484379066) (PR #2)
- **Commit:** `463803d`
- **Result:** green
- **Jobs:** `test (3.10)` and `test (3.12)`

The run covers `8825b20`, the head of `feat/php-taint-analysis` when the PR was opened. The code under test is `747d43f`; the second commit only adds documentation and the 3.8.0 baseline, so the test count is unchanged.

The workflow installs `tomli` only on Python 3.10; Python 3.11+ uses the standard library `tomllib`. It does not start Docker. The `tests/sandbox/Dockerfile` is an optional manual harness, not part of the automated suite.

## npm workspace regression

`deps_audit.py` reported every range declared in an npm workspace member as unpinned, because only pnpm importers were resolved. The regression is covered by three tests in `tests/test_deps_audit_npm.py` (resolved member, member missing from the lock, workspace directory outside the declared globs).

The same target, before and after (`firefly-iii` at `cb8f968da72ac11d177986ca8d7028b66fcb209e`, offline inventory):

| Coverage | Before | After |
|---|---|---|
| `dependencies` (entries) | 229 | 229 |
| `dependencies_unique` | not reported | 211 |
| `dependencies_unpinned` | 33 | 0 |
| `dependencies_resolved_by_workspace_lock` | 0 | 33 |
| verdict | attention (1 medium) | stable (0 findings) |

A minimal two-file fixture (`/tmp/npm-ws-demo`) reproduces the same defect in isolation: one range, one lockfile entry, `dependencies_unpinned` 1 → 0.

## Taint analysis

`php_audit.py` now follows request data from an assignment to a sink inside the same file. The 13 cases in `tests/test_php_audit_taint.py` cover the positive flows (SQL through interpolation, command through concatenation, a second hop, include) and the negative ones (`(int)`, `intval`, `escapeshellarg`, `mysqli_real_escape_string`, single quotes, reassignment, a numeric guard, a prepared statement).

Measured on two public repositories, read-only:

| Target | Findings before | Findings after | New in `code/injection` or `code/rce` |
|---|---|---|---|
| DVWA `502ac150` (169 files) | 19 | 34 | 15, each read and confirmed |
| Firefly III `cb8f968` (1,749 files) | 6 | 6 | 0 |

`tests/corpus/php-vulnerable` keeps the same counts (`4/11/5/12`), so the pass adds no duplicate for a superglobal already inside the sink. The per-file verdicts and the vulnerable/fixed pairs are in `docs/taint-analysis.md`.

## Why 495 and not 525

The `525` in the 3.7.2 changelog was the count for that release. Version 3.8.0 removed the commercial-licensing and legal-page surface, and with it:

- `tests/test_license_check.py`;
- `tests/test_legal_pages.py`;
- the license-specific cases in `tests/test_package_build.py`.

That accounts for the 46-test difference (479). The npm workspace fix adds 3 tests in `tests/test_deps_audit_npm.py` and the taint pass adds 13 in `tests/test_php_audit_taint.py`, for **495**.

## What this does not prove

The suite proves the behavior covered by the tests and fixtures. It does not prove that every supported harness enforces its approval prompt, that a host is secure, or that a dependency inventory is complete. Those limits are declared in the README and in each report's `not_evaluated`/`unknown` fields.

A pattern finding is not an execution. `docs/triage-notes.md` records four cases where the code was read to decide between "fixed in the tool", "placeholder", "latent and configuration-dependent" and "flow confirmed, exploit not demonstrated".
