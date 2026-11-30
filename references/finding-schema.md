<!-- gaara-module
id: finding-schema
version: 3.2.0
requires: []
scripts: []
-->

# Finding Schema

> Gaara's single output contract. Every script — present or future — emits **this** format. It is what lets new tools be plugged in without rewriting the report, severity or action logic.

---

## 1. Why it exists

Without a schema, each script becomes a dialect: one uses "high", another "High", another only free text. Then the agent has to reinterpret case by case — and gets it wrong.

With a schema:

- the severity matrix applies the same way to everything;
- the report is generated once, for any source;
- tests compare JSON, not text;
- adding a tool = adding an adapter, not touching the core.

---

## 2. Structure

```json
{
  "schema_version": "1.0",
  "scan": {
    "id": "gaara-20261024-0001",
    "tool": "log_triage",
    "host": "legacy-srv",
    "started_at": "2026-10-24T02:00:00Z",
    "finished_at": "2026-10-24T02:03:12Z",
    "window": { "from": "2026-10-23T02:00:00Z", "to": "2026-10-24T02:00:00Z" },
    "sources": ["/var/log/auth.log"],
    "limits": { "bytes_read": 262144, "lines_read": 8123, "truncated": false }
  },
  "findings": [
    {
      "id": "F-001",
      "title": "SSH brute force with spraying",
      "category": "detection/ssh-brute-force",
      "severity": "high",
      "confidence": "high",
      "origin": "script",
      "mitre": ["T1110.001", "T1110.003"],
      "frameworks": [],
      "evidence": [
        {
          "source": "auth.log",
          "locator": "lines 120-260",
          "excerpt": "Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2",
          "redacted": true
        }
      ],
      "observations": {
        "count": 130,
        "window_start": "2026-10-24T02:10:00Z",
        "window_end": "2026-10-24T02:41:00Z",
        "actors": ["203.0.113.45"],
        "distinct_users": 8
      },
      "impact": "Attempted unauthorized SSH access. No success observed.",
      "recommendation": {
        "action": "ban",
        "target": "203.0.113.45",
        "ttl_seconds": 86400,
        "command": "fail2ban-client set sshd banip 203.0.113.45",
        "rollback": "fail2ban-client set sshd unbanip 203.0.113.45",
        "requires_approval": true
      },
      "false_positive_notes": "Corporate NAT can concentrate several users on the same IP.",
      "not_observed": ["no Accepted for this IP in the window"]
    }
  ],
  "summary": {
    "verdict": "attention",
    "counts": { "critical": 0, "high": 1, "medium": 0, "low": 0 },
    "correlations": [
      {
        "key": "203.0.113.45",
        "findings": ["F-001"],
        "note": "the IP also appears in a path scan"
      }
    ],
    "not_observed": ["no outbound connection attributed to the web account"]
  }
}
```

---

## 3. Mandatory fields

### 3.1 `scan`

| Field | Type | Rule |
|---|---|---|
| `id` | string | `gaara-YYYYMMDD-NNNN`, unique per run |
| `tool` | string | Name of the script that produced it |
| `project` | string | Optional; name of the project/directory analyzed |
| `host` | string | Hostname or identifier |
| `started_at` / `finished_at` | ISO 8601 UTC | Mandatory |
| `window.from` / `window.to` | ISO 8601 UTC | Window analyzed |
| `sources` | array | Files, commands or APIs consulted |
| `limits` | object | Volume read, whether truncation occurred, and the scope choices that change what is counted |

#### 3.1.1 `scan.artifacts` (optional, collector/audit)

A host collector or static auditor may record the files whose hashes were computed **before** any action:

```json
"artifacts": [
  { "path": "/var/www/html/uploads/photo.php.jpg",
    "sha256": "badec688…",
    "bytes": "43",
    "mtime": "2026-10-24T22:24:03Z" }
]
```

Optional field; when present, each `path` appears exactly once and the hash matches the original file. The `<output>.sha256` manifest (e.g. `report.json.sha256`) is the plain-text version for verification outside the host.

#### 3.1.2 `scan.limits` — what the run chose to see

`limits` starts as a volume record and grows into the place where a scope choice is declared, because a choice that changes the count and is not written down makes two reports of the same tree look contradictory:

```json
"limits": {
  "bytes_read": 389764, "manifests_visited": 1, "truncated": false,
  "max_findings": 200,
  "include_dev": false, "include_examples": false, "include_tests": false,
  "since": null, "online": true
}
```

Rules:

- A flag that changes which artifacts or packages are evaluated belongs here, and the effect belongs in `coverage` and `not_evaluated` with a real number — never only in the command line that produced the file.
- `deps_audit.py` reports `coverage.dependencies_dev_excluded` (packages inventoried and then dropped by the default dev filter) and a matching `not_evaluated` note. Two dependency reports are comparable only when `limits.include_dev`, `limits.include_examples` and `limits.include_tests` agree.
- `limits.since` is the advisory window that was requested; when no source was queried the window filtered nothing, and `not_evaluated` says so instead of letting the run look clean.
- `limits.online` says whether any external source was consulted. The same flag is recoverable from `coverage.sources`, and a reader should not have to infer it from an empty `counts`.

### 3.2 `findings[]`

| Field | Type | Rule |
|---|---|---|
| `id` | string | `F-NNN`, sequential within the scan |
| `title` | string | Short, specific, no sensationalism |
| `category` | string | From the closed list (§4) |
| `severity` | enum | `critical` \| `high` \| `medium` \| `low` |
| `confidence` | enum | `high` \| `medium` \| `low` |
| `origin` | enum | `script` \| `agent-confirmed` (1.3) \| `inferred` — mandatory from 1.2 (see §3.2.1) |
| `finding_type` | enum | What the finding claims, independent of severity — mandatory from 1.4 (see §3.2.3) |
| `validation_status` | enum | `unvalidated` \| `evidence_backed` \| `confirmed` — mandatory from 1.4 |
| `exploitability` | enum | `not_assessed` (default) \| `plausible` \| `constrained` \| `demonstrated` |
| `environment_scope` | enum | Where the claim applies — mandatory from 1.4 (see §3.2.3) |
| `evidence` | array | **Minimum 1** item |
| `impact` | string | What the attacker can achieve, in practice |
| `recommendation.action` | enum | §5 |
| `recommendation.requires_approval` | bool | `true` if it changes the system |
| `false_positive_notes` | string | When applicable |
| `not_observed` | array | Absences relevant to the decision |

Optional: `mitre`, `frameworks`, `observations`, `recommendation.command/rollback/ttl_seconds/target`.

#### 3.2.1 `origin` — who produced the finding

`schema_version 1.2` makes the origin mandatory, and `1.3` adds the value that was missing: an observation the agent made by opening the file. It is the field that separates an observation from an opinion:

| Value | Meaning | Enters `summary.counts` | May change the system |
|---|---|---|---|
| `script` | produced by a scanner over an artifact | Yes | Yes, with approval |
| `agent-confirmed` | read by the agent in the artifact itself, at a locator that can be re-opened (schema 1.3) | Yes | Yes, with approval |
| `inferred` | produced by the agent's reasoning | **No** | **No** — at most `investigate` |

Rules:

- A finding produced by a script is always `script`, even when the agent rewrote the title.
- `agent-confirmed` is a **fact**, not a conclusion: a line the agent read, quoted, and located. The finding must carry at least one evidence item with `source_type: code` or `command`, a line in the `locator` (`app/Http/Kernel.php:88`), and an `excerpt` taken from those lines. Redaction applies as everywhere: the value is masked, the surrounding statement is kept (`'password' => '***',`).
- `validate_report.py --root <project>` re-reads every cited line and fails when the quote is not there, when the path is absolute, or when the line is outside the file. Without `--root` the validator says how many quotes it did not re-read. That is what makes this origin auditable by the client, not taken on trust. What it proves is that the line exists and was quoted as written — not that the line means what the finding says. That judgment is the reader's, which is why the excerpt travels with the finding.
- What the agent **concluded** from reading stays `inferred` until the decisive line is quoted next to it: "this route is unauthenticated because the middleware is disabled" is `inferred`; the disabled line is `agent-confirmed`.
- Anything the agent noticed by reasoning — a suspicion of exfiltration, a guess about an exposed port — is `inferred` and lives in its own section, outside the severity counts.
- `inferred` never carries `ban`, `isolate`, `patch`, `migrate` or `rotate-credential`. The correct action is `investigate`: collect evidence first.
- An `agent-confirmed` finding follows the action rules of `script`: `patch` and `rotate-credential` are allowed with approval and rollback, because a committed key that was actually read is as actionable as one a scanner matched.
- A report with zero observed findings and several `inferred` ones is not an assessment; it is a hypothesis list. Label it as such.

```json
{
  "id": "F-004",
  "title": "Database password committed in config/database.php",
  "category": "code/secret-committed",
  "severity": "high",
  "confidence": "high",
  "origin": "agent-confirmed",
  "evidence": [{
    "source": "config/database.php",
    "locator": "line 42",
    "excerpt": "'password' => '********',",
    "redacted": true,
    "source_type": "code"
  }],
  "impact": "The repository reader obtains a credential for the production database.",
  "recommendation": { "action": "rotate-credential", "requires_approval": true,
                      "rollback": "restore the previous credential if the rotation breaks a consumer" }
}
```

Without `origin`, a hand-written finding and a scanner result look identical in the report. That is the failure this field closes.

#### 3.2.2 `observations.credential_type` — what kind of credential

`observations` is an open object for classification data that does not fit the mandatory fields. For a credential finding (`posture/secrets`, `code/secret-committed`), `secrets_scan.py` sets `credential_type` so the report says *what kind* of credential it is without changing severity:

| Value | Meaning |
|---|---|
| `provider_secret` | a provider-specific format (AWS, Stripe, GitHub, Slack, PEM, a connection string) |
| `generic_credential` | a literal value assigned to a credential-named variable; the shape matches, the provider is unknown |
| `default_credential` | a documented/default pair for a product or lab (`dvwa`, `p@ssw0rd`, `root`, `admin`, `changeme`) |
| `placeholder` | an illustrative value (`changeme`, `<your-key>`, `${VAR}`) — normally not emitted |
| `test_credential` | a credential restricted to tests or fixtures |

The field is additive: `schema_version` stays `1.3`, and a report without it remains valid. It is independent of `severity` and `confidence` — the same `low` line can be `default_credential` in an isolated Compose lab or `generic_credential` in production configuration, and the impact text carries the context. `default_credential` is not a safe value; it is a value whose risk depends on reachability, so it must not be reused outside an isolated lab.

#### 3.2.3 `finding_type` — what the finding claims

`schema_version 1.4` separates the *nature* of a result from its severity. A `low` lab default, a confirmed injection flow and a gap in coverage are not the same kind of claim, even when they share a severity color. The four fields are mandatory from 1.4 and additive for older readers.

| Field | Values |
|---|---|
| `finding_type` | `vulnerability_finding`, `potential_vulnerability`, `environment_observation`, `credential_finding`, `default_credential`, `informational`, `intentional_vulnerability`, `coverage_gap`, `not_applicable` |
| `validation_status` | `unvalidated` (pattern/manifest only), `evidence_backed` (the cited line supports the claim, not reproduced), `confirmed` (condition reproduced or directly observed) |
| `exploitability` | `not_assessed` (default), `plausible`, `constrained` (a mitigation or path blocks it), `demonstrated` |
| `environment_scope` | `repository`, `declared_deployment`, `container_image`, `deployed_host`, `runtime_process`, `agent_runtime`, `unknown` |

Rules that keep the values honest:

- A taint flow is a `potential_vulnerability` at `evidence_backed`: the path is a fact, the exploit is not. A sink is not an execution.
- `coverage_gap` is an unresolved identity (unpinned version, manifest not read, image not scanned), never a clean result and never a `patch` action.
- A `posture/secrets` weak-hash finding is `potential_vulnerability`; the HIBP lookup is `informational`, because the hash is correct for the protocol and the risk is conditional on debug logging. A literal credential is `credential_finding`; a documented lab default is `default_credential`.
- `intentional_vulnerability` is never inferred from a path or a repository name. It requires `scan.context: "intentional-lab"`; without it, DVWA-style code stays a `vulnerability_finding`/`potential_vulnerability` in `repository` scope.
- `origin: inferred` can be `potential_vulnerability`, `environment_observation`, `coverage_gap` or `informational`; it can never be a confirmed vulnerability.
- Severity and confidence are unchanged by this field. A `critical` `potential_vulnerability` is a serious path whose exploitability was not demonstrated.

```json
{
  "finding_type": "potential_vulnerability",
  "validation_status": "evidence_backed",
  "exploitability": "not_assessed",
  "environment_scope": "repository"
}
```

#### 3.2.4 `summary.runtime` — declared, simulated, image and observed

`runtime_check.py` (1.4) separates four questions that a manifest alone cannot answer:

```json
"runtime": {
  "declared_runtime": [{"version": "^8.4", "source": "composer.json", "line": 12,
                        "locator": "require.php", "scope": "constraint",
                        "confidence": "low", "pinned": false}],
  "composer_platform_runtime": [{"version": "8.4", "source": "composer.json", "line": 14,
                                 "locator": "config.platform.php", "scope": "deploy",
                                 "confidence": "medium", "pinned": true}],
  "image_runtime": [{"reference": "php:8-apache", "tag": "8-apache", "version": "8",
                     "version_basis": "tag", "digest": null, "source": "Dockerfile",
                     "line": 1, "pinned": false, "pinned_by": "tag"}],
  "observed_runtime": {"version": "8.3.14", "source": "--observed-php",
                       "provenance": "operator-supplied", "recorded_at": "..."},
  "runtime_verification_status": "verified",
  "verification_note": "optional: why the status is unverified"
}
```

| Situation | `declared_runtime` | `composer_platform_runtime` | `image_runtime` | `observed_runtime` | status |
|---|---|---|---|---|---|
| manifest only | constraint entry | `[]` | `[]` | `null` | `unverified` |
| `config.platform.php` | as above | entry | `[]` | `null` | `unverified` |
| floating tag `php:8-apache` | from manifest | `[]` | version `8`, `pinned: false` | `null` | `unverified` |
| digest `php:8.3@sha256:…` | from manifest | `[]` | version only from the tag; `digest`, `pinned: true` | `null` | `unverified` |
| `--observed-php 8.3.14` | from manifest | as present | as present | operator-supplied | `verified` if consistent with a pinned declaration/tag; mismatch or unparseable → `unverified` |
| nothing found | `[]` | `[]` | `[]` | `null` | `not_running` |

What the tool can and cannot claim: it can report what a file declares, with `file:line`; what the caller observed, with `provenance: operator-supplied`; and whether the two agree. It cannot claim that a digest proves a PHP version, that a tag resolved to a digest, that the host runs the declared version, or that a `verified` runtime is patched. `verified` means *consistent with the declaration*, not *host-confirmed by the tool*.

### 3.3 `evidence[]`

| Field | Rule |
|---|---|
| `source` | File (log or code), command, API or bulletin |
| `locator` | Line, range, timestamp or ID |
| `excerpt` | **≤ 500 characters, always redacted** |
| `redacted` | `false` only when there is provably no secret |
| `source_type` | `log` \| `code` \| `command` \| `api` \| `advisory` |
| `url` | **Mandatory when `source_type = advisory`** |
| `retrieved_at` | Date the external source was consulted (ISO 8601) |

Without `locator`, the evidence is not verifiable — and an unverifiable finding is not a finding.

`redacted: false` is acceptable only in an authorized forensic setting (`--redact off --redact-off-reason`). In that case the report **does not circulate** and custody follows `safe-operations.md`.

### 3.4 `summary`

| Field | Rule |
|---|---|
| `verdict` | `stable` \| `attention` \| `incident` |
| `counts` | Must add up exactly to the total of `findings`; with `listing`, to `listing.total` |
| `correlations[]` | Each internal `findings[]` must exist |
| `not_observed` | List of relevant absences |
| `coverage` | Optional (schema 1.1). Declared coverage — see §3.4.1 |

#### 3.4.1 `summary.coverage` (optional, schema 1.1)

A dependency audit must declare what it was able to look at. Without that, "no findings" is indistinguishable from "nothing was read".

```json
"coverage": {
  "manifests_found": 5,
  "manifests_parsed": 4,
  "manifests_failed": 1,
  "dependencies": 118,
  "dependencies_unpinned": 2,
  "docker_images": 1,
  "inventory": [
    { "type": "library", "ecosystem": "npm", "name": "lodash",
      "version": "4.17.20", "scope": "runtime", "pinned": true,
      "sources": ["package-lock.json"] }
  ],
  "queried": 116,
  "with_advisory": 4,
  "skipped_ecosystems": ["rpm"],
  "sources": [
    { "name": "OSV.dev", "url": "https://api.osv.dev/v1/querybatch",
      "retrieved_at": "2026-10-29T14:02:00Z", "stale": false,
      "cached": false, "error": null }
  ],
  "not_evaluated": ["OWASP A01 and A06", "non-PHP code"]
}
```

Rules:

- `manifests_parsed + manifests_failed == manifests_found`.
- `dependencies_dev_excluded` is the number of packages inventoried and then removed by the default dev filter; the same number appears in `not_evaluated`. It exists so a count that dropped scope is explained by the file, not by the command line.
- `sources[]` lists **every** source attempted, including the one that failed (`error` filled in). An unavailable source does not disappear from the report.
- `stale: true` means an expired cache; the finding that depends on it cannot be presented as current.
- `not_evaluated[]` is mandatory when coverage is partial, and it is what allows answering "I found nothing" without lying.
- `inventory[]` (additive in 1.1) stores only observed identity/version/scope/origin; it enables the SBOM and comparison. Unobserved hashes, licenses and edges must not be inferred.

#### 3.4.2 `summary.listing` (optional, additive)

A scanner may cap how many findings it writes while still counting every one it produced. Without a declaration, the reader takes the row count for the total. When the list is capped, the report states it:

```json
"listing": { "total": 1022, "shown": 200, "truncated": true }
```

Rules:

- `shown` equals the number of findings in the file; `total` is everything the scan found; `shown <= total`.
- The severity counts cover `total`, not `shown`. A report whose counts add up to `shown` is understating the scan.
- `not_observed` repeats the two numbers in prose, so a reader who only skips to the end still learns the list was cut.
- Without `listing`, the rule is unchanged: the counts must add up to the findings in the file.

#### 3.4.3 Accepted versions

`schema_version` `1.0`, `1.1`, `1.2`, `1.3` and `1.4` are valid. `1.1` is **additive**: it accepts the `supply-chain/` prefix in `category`, `coverage` in `summary` and `retrieved_at` in any API evidence. `1.2` adds the mandatory `findings[].origin`; `counts` covers only `script` findings. `1.3` adds `origin: agent-confirmed` — an observation the agent made by reading the cited line — and includes it in `counts`, because a committed key that was read is not a hypothesis. `1.4` adds the mandatory `finding_type`, `validation_status` and `environment_scope`, the optional `exploitability`, and the optional `summary.runtime` block. `1.0`–`1.3` reports remain valid and do not need to be migrated; a validator must not require the 1.4 fields of them.

#### 3.4.4 Verdict in a dependency audit

`incident` means observed compromise. A known vulnerability is **not** a compromise: `deps_audit.py` never declares `incident`, at most `attention`. The log/IR routine is what supports `incident`.

---

## 4. Categories (closed list)

The prefix indicates the nature of the finding:

| Prefix | Use | Examples |
|---|---|---|
| `detection/` | activity observed in a log | `ssh-brute-force`, `credential-stuffing`, `scan-enumeration`, `path-traversal`, `rce-runtime`, `sql-injection`, `upload-webshell`, `cryptomining`, `exfiltration-c2`, `api-abuse`, `prompt-injection` |
| `posture/` | host configuration | `ssh-config`, `firewall`, `permissions`, `tls`, `secrets`, `docker`, `updates` |
| `cve/` | known vulnerability with a CVE | `cve-2026-109618` (lowercase ID), `exposure`, `patch-state` |
| `supply-chain/` | dependency, inventory and supply chain | `known-vulnerability`, `inventory-gap`, `unpinned-dependency`, `docker-base-image`, `os-package`, `image-vulnerability` |
| `legacy/` | EOL stack | `eol-runtime`, `unsupported-dependency`, `migration-blocker` |
| `code/` | static weakness in code | `rce`, `injection`, `upload`, `secret-committed`, `missing-auth`, `insecure-config`, `data-exposure` |
| `ir/` | incident response | `persistence`, `lateral-movement`, `evidence-integrity` |
| `meta/` | about the agent itself | `prompt-injection-attempt`, `baseline-poisoning` |

A category outside the list → the schema is invalid. That prevents a taxonomy invented anew in each module.

---

## 5. Allowed actions

| `action` | Effect | Approval |
|---|---|---|
| `none` | Record only | No |
| `monitor` | Watch in the next window | No |
| `investigate` | Collect more evidence | No |
| `escalate` | Hand to a human | No |
| `ban` | Block an IP | **Yes** |
| `unban` | Unblock an IP | **Yes** |
| `isolate` | Restrict network/host | **Yes** |
| `patch` | Update a component | **Yes** |
| `migrate` | Migration plan | **Yes** |
| `rotate-credential` | Revoke a credential | **Yes** |

Hard rule: `requires_approval` is `true` for everything that is not `none`, `monitor`, `investigate` or `escalate`. A validator must reject the JSON if that rule is violated.

---

## 6. Validation rules

A result is accepted only if **all** of these are true:

- [ ] `schema_version` present and supported
- [ ] Every `finding` declares `origin` (`script`, `agent-confirmed` or `inferred`), and only observed findings (`script` + `agent-confirmed`) appear in `counts`
- [ ] Every `finding` has ≥ 1 evidence item with a `locator`
- [ ] `severity` and `confidence` within the enum
- [ ] `category` within the closed list
- [ ] `excerpt` ≤ 500 characters
- [ ] No secret in any field (see `safe-operations.md` §10)
- [ ] `counts` matches the observed findings, level by level
- [ ] `correlations[].findings` references existing IDs
- [ ] `source_type = advisory` has `url` and `retrieved_at`
- [ ] In `1.4`, every finding declares a valid `finding_type`, `validation_status` and `environment_scope`; `exploitability`, when present, is valid
- [ ] `potential_vulnerability` is never `confirmed`; `vulnerability_finding` with `exploitability: demonstrated` is `confirmed`
- [ ] `coverage_gap` carries only `none`, `monitor`, `investigate` or `escalate` — never `patch`, `migrate` or `rotate-credential`
- [ ] `intentional_vulnerability` requires `scan.context: "intentional-lab"`, `environment_scope: repository` and `none`/`monitor`/`escalate`
- [ ] `informational` carries only `none`, `monitor`, `investigate` or `migrate`; `not_applicable` carries only `none`
- [ ] `origin: inferred` is `potential_vulnerability`, `environment_observation`, `coverage_gap`, `informational` or `not_applicable`
- [ ] `summary.runtime.runtime_verification_status: verified` requires `observed_runtime.version` and `provenance`; a digest-only image has no `version`
- [ ] Evidence with `source_type = api` has `url` and `retrieved_at`
- [ ] `coverage.manifests_parsed + coverage.manifests_failed == coverage.manifests_found`
- [ ] No CVE number cited without being in the evidence
- [ ] An action that changes the system has `requires_approval: true` and `rollback`
- [ ] An `inferred` finding carries no action that changes the system
- [ ] An `agent-confirmed` finding has a code or command evidence item, a line in the locator and a non-empty excerpt
- [ ] With `--root`, every `agent-confirmed` code excerpt matches the text at `source:locator`

Validation failure = result discarded, not "fixed in the report".

### 6.1 Mechanical validation

The checklist above is executed by a script, not by memory:

```bash
python3 scripts/validate_report.py report.json
python3 scripts/validate_report.py --input a.json --input b.json --json
python3 scripts/validate_report.py report.json --root /path/to/project
```

`--root` is what turns `agent-confirmed` into a checkable claim: the validator opens each cited file, reads the lines in the locator and matches the excerpt, masking included. Without it, the report validates but states in the warnings how many quotes were not re-read — a declared gap, not a silent one.

Exit codes: `0` valid, `1` invalid, `2` usage or unreadable file. `save_log_report.py --report report.json` runs the same check and refuses to save when it fails.

The validator is deliberately independent of the producer: it re-derives the taxonomy, the enums and the token comparison instead of importing the scanner's constants. A producer that stops complying is caught by validation, not by convention.

---

## 7. Script interface

Every script that produces findings follows the same command line:

```bash
./script.py --help
./script.py --format json          # default: json
./script.py --format md            # human-readable report
./script.py --output /tmp/out.json
./script.py --since 24h
./script.py --redact on|off        # default: on; "off" requires justification
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Ran, no high/critical finding |
| `1` | Execution error |
| `2` | Incorrect usage |
| `3` | Ran and found a high or critical finding |

Code `3` lets the skill be used in CI or cron with alerting.

### Implementation rules

- `--help` always present and useful.
- Output on `stdout`; errors on `stderr`.
- Never write outside `--output` (read-only scripts).
- Stdlib when possible; an extra dependency only if justified.
- Timeout on any external call.
- A script with network access is **offline by default**: it only queries with `--online`, and `--offline` uses the cache only.
- Determinism: same input → same JSON (stable ordering). With `--online`, determinism holds per cache snapshot; `retrieved_at` records the difference.

---

## 8. Mapping to the report

| Finding field | Where it appears in the report |
|---|---|
| `severity` + `confidence` | First columns of the findings table |
| `title` | Title of the finding |
| `evidence[]` | "Evidence" block, with source and locator |
| `impact` | "Impact" block |
| `recommendation` | "Recommendation" block, with a copyable command |
| `not_observed` | "Not observed" section |
| `correlations` | "Correlation" section |
| `false_positive_notes` | Footnote of the finding |

See `report-templates.md` for the final layout.

---

## 9. Minimal valid example

```json
{
  "schema_version": "1.0",
  "scan": {
    "id": "gaara-20261024-0002",
    "tool": "harden_check",
    "host": "legacy-srv",
    "started_at": "2026-10-24T21:00:00Z",
    "finished_at": "2026-10-24T21:00:04Z",
    "window": { "from": "2026-10-24T21:00:00Z", "to": "2026-10-24T21:00:04Z" },
    "sources": ["sshd -T"],
    "limits": { "bytes_read": 4096, "lines_read": 120, "truncated": false }
  },
  "findings": [
    {
      "id": "F-001",
      "title": "Root login by password enabled",
      "category": "posture/ssh-config",
      "severity": "high",
      "confidence": "high",
      "evidence": [
        { "source": "sshd -T", "locator": "permitrootlogin", "excerpt": "permitrootlogin yes", "redacted": true }
      ],
      "impact": "Allows a brute-force attack directly against the most privileged account.",
      "recommendation": {
        "action": "patch",
        "command": "sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd",
        "rollback": "revert from the /etc/ssh/sshd_config.bak backup",
        "requires_approval": true
      },
      "not_observed": ["PasswordAuthentication is already disabled"]
    }
  ],
  "summary": {
    "verdict": "attention",
    "counts": { "critical": 0, "high": 1, "medium": 0, "low": 0 },
    "correlations": [],
    "not_observed": []
  }
}
```
