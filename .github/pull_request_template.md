## What changed

<!-- One paragraph. Link the issue if there is one. -->

## Why

<!-- The defensive question this answers, or the bug it fixes. -->

## Safety

- [ ] Read-only default and human-approval gate preserved.
- [ ] No implicit write, destructive default or network call without `--online`.
- [ ] External claims carry a primary-source URL and a retrieval date.

## Tests

```text
python -m pytest -q
<!-- paste the result -->
```

## Checklist

- [ ] Focused change; one behavior change per pull request.
- [ ] Tests added or updated for the new behavior.
- [ ] No secrets, real logs, personal data or customer names.
- [ ] `CHANGELOG.md` updated for user-visible changes.
- [ ] Documentation updated where behavior changed.
