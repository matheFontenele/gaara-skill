<!-- gaara-module
id: advisory-playbooks
version: 1.0.0
requires: [emergency-cve, vuln-sources, finding-schema, severity-matrix, safe-operations]
scripts: [advisory_check]
-->

# Advisory Playbooks

> Routine for **"is this host running vulnerable code, and is the vulnerable path reachable?"** when the answer has to be reproducible tomorrow.
> A playbook is a reviewed data file, not prose: the range, the configuration conditions and the sources live in `references/advisories/*.json`, and `scripts/advisory_check.py` decides from them.

---

## 1. When to use it

- A CVE dropped in a component the host actually runs (nginx today) and the user asks "am I affected?".
- The same question arrives twice, weeks apart, and the answer must not depend on what the agent remembers.
- A finding needs to be defensible after the fact: which range, which condition, which source, read when.

## 2. When **not** to use it

- The component is not covered by a published playbook → `references/emergency-cve.md` §10.1 by hand, and say the playbook does not exist yet.
- The question is about a **dependency** in a repository → `scripts/deps_audit.py`.
- The question is about a **PHP interpreter** → `scripts/runtime_check.py`.
- There is a sign of compromise → `references/incident-response.md` first. A playbook decides exposure, not whether an attack already happened.

---

## 3. What a playbook is, and what it is not

A playbook states four things and nothing else:

| Field group | What it answers |
|---|---|
| `affected[].ranges` | Which versions contain the vulnerable code |
| `applicability` | Whether the binary even contains that code |
| `conditions` | Whether the configuration reaches it |
| `sources` | Where each of the above was read, and when |

It is **not** an exploit, a scanner signature, or a substitute for the vendor bulletin. It never carries a command the script executes: `mitigations[].suggested_change` and `verification[].command` are text that a human reads and approves before running.

---

## 4. The verdict set

Seven strings. The middle three all mean "vulnerable code present" and differ only in whether the path is reachable — folding them into `not affected` is the mistake this module exists to prevent, because a host with the code and the path closed still needs the patch.

| Verdict | Means | Finding? |
|---|---|---|
| `affected` | Version in range and every condition met | Yes, at the declared severity |
| `affected, attack path disabled` | Version in range, at least one condition evaluated **false** | Yes, at most `high` |
| `affected, reachability unknown` | Version in range, at least one condition could not be decided | Yes, `medium` confidence |
| `fixed` | Version at or beyond the fixed range | No |
| `not affected` | Version below the introduction **or** the build-level applicability gate is false (module not compiled in) | No |
| `not applicable` | No nginx here, or the playbook does not cover this product (OSS vs Plus) | No |
| `unknown` | The data cannot answer: expired playbook, distro backport gap, missing fact, unparseable range | No — and never read as clean |

Rules that follow from the table:

- `unknown` is a result, not an error. It names the missing fact or the untrusted range in `unknown_reasons`, and that text goes to the reader.
- `summary.verdict` is `attention` when there is **any finding or any `unknown`**. A host with three `unknown` rows is not `stable`; it is undecided, and saying so is the product.
- `not affected` requires a **positive fact**: a version below the introduction, or a module that is not in the binary. "No condition matched" gives `unknown`, never `not affected`.

---

## 5. Freshness

Every playbook carries `verified_at` (a date) and `max_age_days` (90 for the published nginx set). The age is checked **before** anything else; past the limit the row is `unknown` with the age in the reason.

An expired playbook cannot say a host is clear. That is the whole point: advisory data ages even when the CVE does not, because fixed versions ship, distributions backport, and KEV changes.

`exploitation.as_of` is the date the KEV claim was checked. The script does **not** re-query KEV at run time — it reports the recorded date so the reader can judge it.

---

## 6. Distribution packages (the backport rule)

On a host whose nginx comes from a distribution, `nginx -v` is not the patch state. Ubuntu ships 1.24.0 with a fix backported and the version string unchanged.

The script therefore:

1. Detects the distro family from `/etc/os-release` (`debian`, `rhel` and their derivatives).
2. Checks whether the installed package version carries a distro marker — `ubuntu`, `+deb`, `~deb`, `.el`, `.fc`, `.amzn`, `.ol`, `+b`. A plain `-1` is that distribution packaging the upstream release, not patching an older one, so the upstream range still decides.
3. If there is a marker and `backport_risk` is true, it looks for `distro_backports.<family>` in the playbook.

| Recorded state | Verdict |
|---|---|
| `not_backported` | The upstream range decides normally |
| `unknown` or absent | `unknown`, naming the family and the last check date |
| `fixed` | **Rejected at load time** |

`fixed` is refused deliberately. Deciding that a distribution package contains the fix needs that distribution's version ordering and its advisory, and a wrong `fixed` is the one error that hides a vulnerable host — the failure mode the whole product is built against.

Consequence: **a distributed host reports `unknown` for all three nginx CVEs by design.** That is the honest answer today, and the reader must be told it means "we cannot decide from here", not "you are fine".

### 6.1 "These CVEs are patched" is not "the package has no pending update"

A distribution host is decided per **package**, not per CVE, and the package's advisory list moves independently of this playbook set:

- The fixed version in a USN can be **newer** than the one that closes the CVEs you were asked about. A package at `1.24.0-2ubuntu7.20` contains the HTTP/2 fixes; the `try_files`/`alias` fix shipped as `…7.21` the next day. The first fact does not imply the second.
- A USN can publish **the same day** as the one you read. `apt-cache policy` showing `Installed == Candidate` describes the mirror at that instant, and without a preceding `apt update` it describes nothing at all.
- The authority for a Debian/Ubuntu package is that **package's** security page (`ubuntu.com/security/cves?package=nginx`) and its USNs — not the CVE pages opened along the way.

The report may say "the installed package contains the fix for A, B and C, confirmed against USN-… on <date>". It must not say "no pending update", "the batch is complete" or "nothing to do" unless it enumerated the package's advisory list **in the same session**; when it did not, that becomes a named gap in `not_observed`: "the package's full advisory list was not enumerated; later advisories for the same package may still be pending".

The same rule applies to a container image: `nginx:1.31.9` is fixed for these playbooks and can still be behind on a later advisory. State which ranges were checked and when, never "the image is current".

Reading one USN is enough to close the CVEs it names. It is not enough to declare a host patched.

---

## 7. Playbook field reference (schema `1.0`)

`schema_version` is `"1.0"` — the **data format**, not the report schema. Reports stay in the version `log_triage.SCHEMA_VERSION` declares.

| Field | Type | Rule |
|---|---|---|
| `schema_version` | string | exactly `"1.0"` |
| `id` | string | `CVE-YYYY-NNNN` |
| `aliases` | list | optional, e.g. `nginx2root` |
| `title`, `summary` | string | `summary` becomes the finding's `impact` |
| `products` | list | `nginx-oss`, `nginx-plus` |
| `playbook_version` | string | date + revision, e.g. `2026-11-20-r1` |
| `verified_at` | date | the day the ranges were re-read from the sources |
| `max_age_days` | int > 0 | expiry window |
| `status` | enum | `draft`, `reviewed`, `published`, `superseded` — only `published` is evaluated |
| `severity.finding` | enum | `critical`, `high`, `medium`, `low` |
| `severity.cvss_v40`, `cvss_v31`, `vendor_label` | number/string | recorded, never derived at run time |
| `severity.rationale` | string | why the finding severity differs from the CVSS label |
| `exploitation.kev` + `as_of` | bool + date | the KEV claim and the day it was checked |
| `applicability` | condition tree | build-level gate; `{}` means "no gate" |
| `affected[].product` | string | must match `products` |
| `affected[].ranges[]` | `{from, to}` | inclusive `from`, **exclusive** `to`; `from < to` |
| `affected[].range_confidence` | enum | `confirmed` or `sources_differ` |
| `conditions` | condition tree | configuration gate, evaluated with three-valued logic |
| `requires_restart` | bool | a reload is not a restart; the binary does not change |
| `backport_risk` | bool | enables §6 on distro hosts |
| `distro_backports.<family>` | `{state, checked_at}` | `not_backported` or `unknown` |
| `mitigations[]` | objects | `id`, `description`, `suggested_change`, `side_effects`, `requires_approval` (bool) |
| `verification[]` | objects | `id`, `description`, `command`, `read_only` |
| `exploitation_indicators` | list | what to look for in logs; the script does not look |
| `exposure_notes` | list | conditions under which the path is not exposed |
| `sources[]` | objects | `kind` (`vendor`, `cve`, `research`, `aggregator`), `url`, `retrieved_at`, `quote` |

**Publication gates, enforced at load time:** a published playbook needs `retrieved_at` on **every** source, at least one `vendor` source, a parsed `verified_at` date, and a positive `max_age_days`. A malformed published playbook **stops the run** rather than degrading to `unknown`: a packaging defect should not hide behind a verdict that looks considered. A `draft` is skipped with a note.

### The condition language

Three-valued: every leaf returns true, false, or **`None` when the fact was not collected**. `None` propagates through `all`/`any`/`not` and can only leave the evaluator as a verdict through the rules in §4 — so a missing fact can never become `not affected`.

| Operator | Use |
|---|---|
| `is_true`, `is_false` | booleans, e.g. `nginx.config.http2` |
| `eq`, `ne`, `in` | strings |
| `contains` | substring or list membership |
| `exists` | the fact is present |
| `in_affected_range` | compares the version against the playbook's own ranges |

Combinators: `{"all": [...]}`, `{"any": [...]}`, `{"not": {...}}`. An empty tree is true — an empty `applicability` imposes no gate; an empty `conditions` would be a playbook defect.

---

## 8. Running the script

```bash
python3 scripts/advisory_check.py                     # collect from this host, JSON
python3 scripts/advisory_check.py --format md          # the same, for a human
python3 scripts/advisory_check.py --only CVE-2026-123007
python3 scripts/advisory_check.py --facts facts.json   # replay a recorded host
python3 scripts/advisory_check.py --behind-cdn         # record the exposure premise
```

`--facts` is the support path: a recorded facts file reproduces a verdict on another machine without touching it, and every test uses it. The report declares `scan.limits.facts_file` so a replayed verdict is never mistaken for a fresh collection.

Findings use the shared report schema: `origin: script`, category `cve/cve-2026-123007`, `requires_approval: true`, a `rollback`, and the advisory's evidence with its `retrieved_at`. The report validates with `scripts/validate_report.py` and is accepted by `scripts/assessment_report.py`.

---

## 9. Review checklist for adding a playbook

1. Read the **vendor** page in this session. `/references/advisories/` is data, not memory.
2. Copy the range exactly, then convert it: `Vulnerable: 1.19.7-1.31.8` becomes `from 1.19.7, to 1.31.9` — `to` is exclusive.
3. Record NVD's score, the vendor's label and the **difference**, with a rationale. Never let one masquerade as the other.
4. Check KEV and record `as_of`. Absence is not a guarantee; it is a date.
5. Decide `applicability` — does the vulnerable code exist in a build without the module? If yes, leave it `{}`.
6. Write `conditions` from the advisory's own "affected configuration" paragraph, and only facts the collector actually produces. A condition on a fact nobody collects yields `unknown` forever, which is worse than a coarser condition.
7. Name the source of each fact in `sources[].quote`; quote, do not paraphrase into certainty.
8. For every mitigation: `requires_approval: true`, a `side_effects` sentence, and a stated scope. Never write a mitigation that reads as a fix.
9. Run `--facts` against a vulnerable fixture and a fixed one **before** setting `status: published`.
10. Set `verified_at` to today and `max_age_days` to the shortest interval you are willing to re-review.
11. If the response will speak about a distribution package's overall patch state, enumerate that package's advisory list and cite the USN with its date. A per-CVE verdict is not a per-package verdict (§6.1).

---

## 10. What the script never does

- Executes anything from a playbook. The only commands it runs are its own fixed collector list (`nginx -v`, `-V`, `-T`, the package query, `pgrep`, `lsmod`).
- Fetches at run time. No NVD, no KEV, no OSV, no feed sync. The data is the reviewed file.
- Reads logs. "Affected" is not "exploited"; exploitation indicators are listed for the reader, never concluded.
- Tests reachability from the internet. A CDN in front changes what the internet sees, not what the origin runs.
- Reports `fixed` for a distribution package. See §6.
- Extends beyond nginx, or beyond the published playbooks. Today that is three CVEs: CVE-2026-123007, CVE-2026-123633, CVE-2026-123634.
- Decides a distribution package's **overall** patch state. It answers per CVE; a package one version behind can still carry a later fix (§6.1).

Every limit above is repeated in the report's `not_evaluated` and `not_observed` blocks, because a reader who sees three clean rows must also see what was not looked at.
