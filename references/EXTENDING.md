<!-- gaara-module
id: extending
version: 2.0.0
requires: [finding-schema]
scripts: []
-->

# How to Extend Gaara

> Guide for adding routines, tools and patterns **after** the skill already exists. The goal is that adding a module is filling in a form, not deciding architecture.

---

## 1. Golden rule

**One module = one capability.**

Do not create a module per framework (`nist.md`, `iso.md`, `cis.md`) or per redundant tool. Create one per capability (`hardening-linux.md`, `incident-response.md`) and treat framework/tool as a **label** inside it.

Why: two modules talking about SSH end up with different thresholds — and the agent answers inconsistently.

---

## 2. Decide the extension type

| Situation | Type | Deliverable |
|---|---|---|
| Standard, framework, best practice | **Reference** | 1 `.md` file |
| Tool that only reads data | **Reference + reader** | `.md` + read-only script |
| Tool that changes the system | **Reference + action** | `.md` + script with an action gate |
| Only wants to improve the existing judgment | **Edit** | Change an existing module |

If you cannot name the capability in two words, it is probably an edit, not a new module.

---

## 3. Recipe (7 steps)

### Step 1 — Create the reference

`references/<capability>.md`, with the module header:

```markdown
<!-- gaara-module
id: clamav
version: 1.0
requires: [safe-operations]
scripts: [clamav_scan.py]
-->

# ClamAV
```

### Step 2 — Fill in the mandatory skeleton

```markdown
## When to use
## Prerequisites      (version, access, required permission)
## Collection         (read-only commands)
## Interpretation     (how it becomes a finding)
## Thresholds and false positives
## Allowed actions
## Limitations
```

Without `Limitations`, the module is rejected. Every module lies a little if it does not declare where it fails.

### Step 3 — Categorize the findings

Use only categories from the closed list in `finding-schema.md` §4. If none fits:

1. Check whether it is really new.
2. If it is, add the category to the schema **first**, with a justification.
3. Only then use it.

A category invented in the script breaks the contract.

### Step 4 — Write the script (if there is one)

**Reader (read-only):**

```
--help / --format json|md / --output / --since / --redact
output: findings in the schema
exit: 0 ok, 1 error, 2 usage, 3 high/critical finding
never writes outside --output
timeout on any external call
```

Every finding emitted by a script is `origin: script` — reuse `log_triage.mark_origin(findings)` when the script already imports the shared module. The agent never adds findings to a scanner report by hand; anything it infers goes in its own `inferred` finding, outside the counts. A fact the agent read directly in the code is `agent-confirmed` (schema 1.3, `finding-schema.md` §3.2.1): it needs a code evidence item with `file:line` and the quoted excerpt, enters the counts, and `validate_report.py --root` re-reads the line. Before the report is delivered, `validate_report.py` must accept it.

**Action (changes the system):** in addition to everything above, mandatorily:

- `--dry-run` by default; `--apply` to execute;
- `--reason` and `--evidence` required;
- allowlist **fail-closed**;
- mandatory TTL;
- append-only audit with a `correlation_id`;
- rollback printed before execution;
- never `flush`, `--all`, `rm`, editing a service config.

Reuse the gate described in `safe-operations.md` — do not reimplement it.

### Step 5 — Register it in the router

Add **one line** to the Routes table in `SKILL.md`:

```markdown
| "is there a virus on the server", "malware", "suspicious file" | `references/clamav.md` |
```

Rules for the line:

- Trigger in the user's language, not in technical jargon.
- At most ~3 trigger phrases per line.
- If the router goes past ~20 lines, it is time to split the skill (§7).

### Step 6 — Create the test

Every module comes with **two** files:

| File | Content |
|---|---|
| `tests/corpus/<module>-sample.*` | Realistic input, including a benign case |
| `tests/expected/<module>-triage.md` | Gold standard: which findings, with which severity |

Without a gold standard, there is no way to know whether the next change broke something.

### Step 7 — Validate

- [ ] `--help` works
- [ ] JSON validates against the schema
- [ ] The benign fixture produces no high false positive
- [ ] The malicious fixture produces the expected finding
- [ ] No secret in the output
- [ ] The router opens the right file
- [ ] Trigger tested in a new session

---

## 4. Complete example — ClamAV

**1. `references/clamav.md`**

```markdown
<!-- gaara-module
id: clamav
version: 1.0
requires: [safe-operations]
scripts: [clamav_scan.py]
-->

# ClamAV

## When to use
Suspected webshell, file sent by upload, malware in an upload directory.

## Prerequisites
`clamscan` installed; read access on the target path. Updated database (`freshclam`).

## Collection
```bash
clamscan -r --infected --no-summary /var/www/uploads
```

## Interpretation
Each infected file becomes a `detection/upload-webshell` finding, severity
`critical` if it is in the webroot, `high` if it is in quarantine.

## Thresholds and false positives
A generic signature (`PHP.Shell.*`) may match legitimate obfuscated code.
Always correlate with the modification date and HTTP access.

## Allowed actions
Move to quarantine (with approval). Never delete before collecting the hash.

## Limitations
It does not detect a custom obfuscated webshell. It does not replace code review.
It does not see files in memory.
```

**2. `scripts/clamav_scan.py`** — runs `clamscan`, converts the output into findings.

**3. Router:**

```markdown
| "is there a virus on the server", "malware", "suspicious file" | `references/clamav.md` |
```

**4. Test:** `tests/corpus/clamav-sample.txt` (simulated output) + gold standard.

---

## 5. Adding standards and frameworks

Do not create a module. Add a **label** to the control that already exists:

```yaml
- id: ssh-permit-root
  framework: [CIS-5.2.8, NIST-AC-6, ISO-A.9.2.3]
  check: sshd -T | grep -q '^permitrootlogin no'
  severity: high
```

| Framework | Where it fits |
|---|---|
| CIS Benchmark | `hardening-linux.md` + the `harden_check.py` registry |
| NIST 800-61 | `incident-response.md` (phases) |
| NIST 800-53 | labels on the hardening controls |
| ISO 27001 | labels on the controls + evidence section |
| OWASP ASVS | application review |
| OWASP Top 10:2025 | `frameworks` labels in `appsec-assessment.md` (A01–A10) |
| OWASP LLM Top 10 | `legacy-stacks.md` / app with AI |
| MITRE ATT&CK | `mitre` field of each finding |
| GDPR / LGPD | `safe-operations.md` §8 |

That way you answer an audit without fragmenting knowledge.

---

## 6. Naming rules

| Item | Pattern | Example |
|---|---|---|
| Reference | `kebab-case.md` | `hardening-linux.md` |
| Reader script | `<source>_<verb>.py` | `wazuh_pull.py` |
| Action script | `<target>_guard.py` | `f2b_guard.py` |
| Category | `<prefix>/<kebab>` | `detection/ssh-brute-force` |
| Fixture | `<module>-sample.<ext>` | `wazuh-sample.json` |
| Gold standard | `<module>-triage.md` | `wazuh-triage.md` |

---

## 7. When to split the skill

Signs that Gaara has become too big:

- a router with more than ~20 lines;
- more than ~15 references;
- `SKILL.md` above ~200 lines;
- two modules with > 30% overlap.

Then split it into sibling skills by domain, keeping the core:

```
gaara            → scope, rules, router, severity, schema
gaara-forensics  → heavy IR, memory, disk
gaara-compliance → CIS, ISO, audit evidence
gaara-appsec     → code review, OWASP
```

They can reference each other. While you are below the limit, a single skill with a router is simpler — and more reliable.

---

## 8. Anti-patterns

| Anti-pattern | Consequence |
|---|---|
| Putting content in `SKILL.md` | Inflates the context and worsens the decision |
| A module without a limitations section | Promises more than it delivers |
| A script that dumps raw output | The model hallucinates the interpretation |
| An action without an approval gate | Breaks the security model |
| A new category without updating the schema | Breaks the contract |
| Two modules with different thresholds | Inconsistent answer |
| A tool you do not use | Dead weight that was never tested |
| An offensive module | Out of scope — refuse |

---

## 9. Versioning

- Content change: `version: 1.1` in the module header.
- Contract change (schema, fields): a new `schema_version` and migration of the scripts.
- Change to the `description` in `SKILL.md`: **always** re-run the trigger test — it is what decides when the skill loads.
- Record every change in the decision history of the planning document.

---

## 10. Acceptance checklist for a new module

- [ ] `gaara-module` header filled in
- [ ] Complete skeleton, including limitations
- [ ] Categories from the closed list
- [ ] Script follows the common interface
- [ ] Actions go through the gate (if there is an action)
- [ ] One line in the router
- [ ] Benign fixture + malicious fixture
- [ ] Gold standard written
- [ ] JSON validates against the schema
- [ ] No secret in the output
- [ ] Trigger tested in a new session
