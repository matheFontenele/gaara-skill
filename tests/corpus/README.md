# Test corpus

Fixtures used by the test suite. Everything here is fictitious: hosts use
`.invalid` (RFC 2606), credentials are shapes without a working value, and the
logs contain no real traffic.

| Directory | What it exercises |
|---|---|
| `auth-sample.log`, `web-access-sample.log`, `php-fpm-sample.log`, `injection.log` | `log_triage.py` and `ir_triage.sh`; generated deterministically by `generate.py` |
| `php-vulnerable`, `php-clean` | `php_audit.py` |
| `deps-app`, `deps-broken` | `deps_audit.py` inventories and parse failures |
| `next-app-vulnerable`, `next-app-clean` | the same Next.js + Supabase app in two states: `deps_audit.py`, `secrets_scan.py`, `app_surface.py` and `data_exposure.py` run on both, and `assessment_report.py --audience developer` summarizes the four reports |

The Next.js pair is the closest thing to a worked example of the app profile.
The vulnerable project leaks a connection string, writes to the database from a
route with no login, renders raw HTML, and ships its `service_role` key to the
browser; its migration also creates a table without row level security and a
policy that hands every row to the anonymous public. The clean project is the
same app with each of those answered, and the point of putting them side by side
is that the second one shows how a finding looks when it has been fixed — not
that it is safe.

Run one of them through the whole set:

```bash
python3 scripts/deps_audit.py tests/corpus/next-app-vulnerable --format md
python3 scripts/secrets_scan.py tests/corpus/next-app-vulnerable --format md
python3 scripts/app_surface.py tests/corpus/next-app-vulnerable --format md
python3 scripts/data_exposure.py tests/corpus/next-app-vulnerable --format md
```
