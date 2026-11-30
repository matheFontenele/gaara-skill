# Verification

Evidence for the current release. Documentation-only changes do not alter the test count; rerun the commands below on the commit you are reviewing.

## Current suite

- **Date:** 2026-11-30
- **Gaara:** 3.8.0
- **Code commit:** `6c86297` (`fix(deps): resolve npm workspace ranges with the ancestor package-lock.json`, branch `fix/npm-workspace-resolution`)
- **Local Python:** 3.12.3
- **Command:** `python -m pytest -q`
- **Result:** `482 passed, 37 subtests passed`, exit code `0`
- **Collection:** `python -m pytest --collect-only -q` → `482 tests collected`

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

- **Run:** [46460547321](https://github.com/matheFontenele/gaara-skill/actions/runs/46460547321) (PR #1)
- **Commit:** `cb750c3`
- **Result:** green
- **Jobs:** `test (3.10)` and `test (3.12)`

The run covers `cb750c3`, the head of `fix/npm-workspace-resolution` when the PR was opened. A later commit that only edits Markdown does not change the test count; rerun the commands above on the commit you are reviewing.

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

## Why 482 and not 525

The `525` in the 3.7.2 changelog was the count for that release. Version 3.8.0 removed the commercial-licensing and legal-page surface, and with it:

- `tests/test_license_check.py`;
- `tests/test_legal_pages.py`;
- the license-specific cases in `tests/test_package_build.py`.

That accounts for the 46-test difference (479). The three npm workspace tests in this branch bring the current number to **482**.

## What this does not prove

The suite proves the behavior covered by the tests and fixtures. It does not prove that every supported harness enforces its approval prompt, that a host is secure, or that a dependency inventory is complete. Those limits are declared in the README and in each report's `not_evaluated`/`unknown` fields.
