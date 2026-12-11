# Gaara — Technical Guide

This guide covers installation, permissions, manual script usage, portability and troubleshooting. For the product overview, start with the [README](../README.md).

---

## 1. What the skill covers

Gaara is a defensive security copilot for Linux servers and web applications. It combines on-demand references with standard-library Python scripts:

- log triage (`auth.log`, web access logs, PHP-FPM);
- Linux posture, score and drift;
- static PHP auditing and 5→8 migration blockers;
- dependency inventory, CVE correlation, SBOM and SARIF;
- guided consolidation of saved reports;
- read-only incident-response collection;
- guarded Fail2ban operations;
- redacted report generation.

It does not perform offensive work, scan third parties or run a patch you did not authorize.

---

## 2. Requirements

- An agent that consumes `SKILL.md` — OpenCode, Claude Code, Codex, Cursor, Hermes Agent, Gemini/Antigravity — or a generic agent with file access and, optionally, shell access.

> **Verification status:** the approval adapters for OpenCode, Claude Code and Codex are covered by tests. Cursor, Gemini CLI, Hermes Agent and generic harnesses have documented installation paths, but their permission behavior was not verified in this repository.
- Git to clone and update the repository.
- Python **3.10+** (3.12+ recommended). On 3.11+ the analysis scripts use only the standard library. On 3.10, install the `tomli` backport (`python -m pip install tomli`) so `poetry.lock` and `Cargo.lock` can be parsed with the same code path as `tomllib`.
- Bash for `scripts/ir_triage.sh`.
- Optional: `NVD_API_KEY` to enrich CVSS in batches without hitting the NIST rate limit.
- Optional: Fail2ban, Docker, `sshd`, `ufw`, `nft`, `iptables` and `ss`, depending on what you want to audit.

No `pip` dependencies. No `sudo` is required for the read-only analysis scripts. Incident response and host posture assume Linux; log triage and PHP auditing are portable to other systems with Python.

---

## 3. Installation

### 3.1 Download

Gaara is a public repository. Clone it and use the checkout as `$GAARA_REPO`:

```bash
git clone https://github.com/matheFontenele/gaara-skill.git
cd gaara-skill
export GAARA_REPO="$PWD"
printf 'Skill at: %s\n' "$GAARA_REPO"
```

The folder can have any name and live anywhere; the commands below use `$GAARA_REPO`. In a new terminal, set the variable again or `cd` into the folder.

Update with `git pull --ff-only`; a clone is a snapshot of `main` until you pull.

Examples use POSIX/bash syntax. In **fish**, `${VAR:-default}` and `export` do not work; use `set -gx GAARA_REPO (pwd)` and the fish block in §3.3.

### 3.2 Where to install

The repository **is** the skill: the entry point is `SKILL.md`, and references load on demand. Keep one source of truth and point each harness at it.

| Harness | Destination | How |
|---|---|---|
| OpenCode | `~/.config/opencode/skills/gaara` | symlink or copy |
| Claude Code | `~/.claude/skills/gaara` or `.claude/skills/gaara` | symlink or copy |
| Codex | `~/.codex/skills/gaara` | symlink or copy |
| Hermes Agent | `~/.hermes/skills/security/gaara` | symlink or copy |
| Gemini CLI | `~/.gemini/skills/gaara` | symlink or copy |
| Cursor | `~/.cursor/skills/gaara` | symlink or copy |
| Generic chat/API | prompt + files | attach `SKILL.md` plus the route reference |

The destination must end in `gaara`, because the frontmatter `name` must match the directory. If the destination already exists, remove the old link (`rm <destination>`) instead of overwriting a real directory; `ln -s` fails when the path exists.

Only the OpenCode, Claude Code and Codex adapters are tested. The Cursor and Gemini CLI entries are documented paths, not a claim that every version of those harnesses loads skills from that location.

### 3.3 OpenCode

```bash
cd "$GAARA_REPO"
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/skills"
ln -s "$GAARA_REPO" "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/skills/gaara"
readlink -f "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/skills/gaara"
```

The last command must point to the repository root. Open a new OpenCode session.

If an old symlink exists, remove only the link:

```bash
rm "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/skills/gaara"
```

Do not overwrite a real directory.

**Fish:**

```fish
set -gx GAARA_REPO (pwd)

set -l config_home $HOME/.config
if set -q XDG_CONFIG_HOME
    set config_home $XDG_CONFIG_HOME
end

mkdir -p $config_home/opencode/skills
if test -L $config_home/opencode/skills/gaara
    rm $config_home/opencode/skills/gaara
end
ln -s $GAARA_REPO $config_home/opencode/skills/gaara
readlink -f $config_home/opencode/skills/gaara
```

#### Skill permission

In OpenCode, the symlink alone does not guarantee the skill is loaded. The `skill` permission must allow Gaara. **In OpenCode V2**, permissions are an array in `~/.config/opencode/opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "permissions": [
    { "action": "skill", "resource": "*", "effect": "allow" }
  ]
}
```

If your version uses the keyed format:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "permission": {
    "skill": {
      "gaara": "allow"
    }
  }
}
```

Use the format supported by your version. A `deny` rule prevents the skill from loading even when the file is installed correctly.

### 3.4 Hermes Agent

```bash
cd "$GAARA_REPO"
mkdir -p ~/.hermes/skills/security
ln -s "$GAARA_REPO" ~/.hermes/skills/security/gaara
hermes skills list | grep -i gaara
```

In `~/.hermes/config.yaml`, expose the directory and enable write approval:

```yaml
# ~/.hermes/config.yaml
skills:
  external_dirs:
    - ~/.agents/skills
  write_approval: true
```

`write_approval: true` is recommended: Hermes can create and modify skills, and a writable symlink would let the agent modify the source. That gate does not replace Gaara's approval gate for actions on the system.

### 3.5 Codex

```bash
cd "$GAARA_REPO"
mkdir -p ~/.codex/skills
ln -s "$GAARA_REPO" ~/.codex/skills/gaara
```

Codex also reads `AGENTS.md` for project instructions, but that is not required to load a skill. The entry point remains `SKILL.md`.

### 3.6 Claude Code

Personal install:

```bash
cd "$GAARA_REPO"
mkdir -p ~/.claude/skills
ln -s "$GAARA_REPO" ~/.claude/skills/gaara
```

Project install (run at the root of the project that will use the skill, not in the clone):

```bash
mkdir -p .claude/skills
ln -s "$GAARA_REPO" .claude/skills/gaara
```

Open a new session and invoke `/gaara` or ask in natural language.

### 3.7 Gemini/Antigravity and other harnesses

If your version installs skills in `~/.gemini/skills`:

```bash
mkdir -p ~/.gemini/skills
ln -s "$GAARA_REPO" ~/.gemini/skills/gaara
```

If it only accepts `GEMINI.md`, create a short project pointer:

```markdown
# Gaara

Read `/path/to/gaara-skill/SKILL.md` before answering about defensive security.
Load the route reference from `references/`. Scripts are in `scripts/`.
Do not assume root, shell or network access.
```

For **Cursor/Cline**, use a rule file (`.cursor/rules/gaara.mdc` or `.clinerules`) pointing to `SKILL.md`, the references and the scripts when the installed version does not load `~/.cursor/skills`.

For **chat/API without filesystem**, attach `SKILL.md` and the route reference; deliver commands for human execution instead of simulating tool output.

These harness instructions are manual in this version. The tested surface is the Python suite and the OpenCode, Claude Code and Codex permission adapters. `AGENTS.md`, `manifest.json`, `references/agent-contract.md` and `scripts/install.py` are on the portability roadmap but are not in the repository yet. The `adapters/` directory holds *permission* adapters (§3.9); `adapters/always-on.md` documents per-harness activation instructions — an instruction to the model, not a hook.

### 3.8 Copy and minimal runtime

For a static install, copy only what is needed to run:

```bash
cd "$GAARA_REPO"
DEST="$HOME/.hermes/skills/security/gaara"
mkdir -p "$DEST"
cp -a SKILL.md references scripts assets adapters "$DEST/"
```

Do not copy `tests/`, `docs/` or acceptance records into an agent runtime. That reduces context, prevents the agent from reading historical planning and stops scanners from flagging the fake "secrets" in fixtures.

### 3.9 Environment check

Run the doctor before the first audit, and again after changing any harness configuration:

```bash
python3 "$GAARA_HOME/scripts/doctor.py"                 # human-readable
python3 "$GAARA_HOME/scripts/doctor.py" --format json   # machine-readable
```

It reports the Python version, whether the state directory is writable (approval records live there), the version of each tool it finds, which log paths are readable, and — for each harness it detects — whether that harness forces a human decision before `f2b_guard.py` runs.

The harness answer is deliberately conservative. `configured` means a visible rule, or a documented default, makes the guard ask; `not_configured` means a rule (or OpenCode's documented base policy, which allows shell commands when no rule matches) lets it run unasked; `unknown` means the file is missing, could not be parsed, a hook was not inspected, or the harness has no documented per-command policy. `unknown` never counts as approval. The verdict is `ready` (exit 0) or `attention` (exit 1, with the failing check named). The doctor prints no configuration values, only booleans, key names and paths.

`adapters/` holds the minimal configuration per harness: `opencode-v2.jsonc`, `opencode-v1.jsonc`, `claude-code-settings.json` plus `claude-pretooluse-ask.py`, and `codex-config.toml`. `adapters/README.md` explains installation and the limits that remain — "allow always" turns an `ask` rule into a durable `allow`, Codex approves globally rather than per command, and a hook is a decision rule, not authentication.

### 3.10 Permissions

```bash
cd "$GAARA_REPO"
chmod +x scripts/*.py scripts/*.sh
```

The analysis scripts are read-only. `f2b_guard.py` changes Fail2ban only when it receives `--execute` with a single-use nonce minted by `scripts/approve.py` in an interactive terminal; `--approved-by` alone authorizes nothing. `doctor.py` is read-only.

### 3.11 Evidence before delivery

A report is a claim about someone's system, so it is checked before it circulates:

```bash
python3 "$GAARA_HOME/scripts/validate_report.py" report.json
```

Every finding declares `origin`: `script` when a scanner produced it, `agent-confirmed` (schema 1.3) when the agent read the cited `file:line` and quoted it, `inferred` when the agent reasoned about it. Observed findings (`script` + `agent-confirmed`) enter the severity counts; an `inferred` finding never does and never carries an action that changes the system. The validator also refuses an `agent-confirmed` finding without a line locator and an excerpt, and with `--root` it re-reads each quoted line; it refuses a CVE cited in the prose that does not appear in the evidence, evidence without a `locator`, an advisory without a URL and a retrieval date, and counts that do not match the findings. `save_log_report.py --report report.json` runs the same check before writing.

### 3.12 Release packaging

The release archive is produced by a script, because a digest that cannot be reproduced is not evidence:

```bash
python3 scripts/package_build.py
python3 scripts/package_build.py --output dist --allow-dirty
```

The version is read from `SKILL.md`. Entries are sorted, the mtime is fixed at the 1980 epoch, the owner is `root:root` and the gzip header carries no timestamp, so two builds of the same commit are byte-identical. `MANIFEST.sha256` inside the archive lists every shipped file in `sha256sum` format.

What ships is an allowlist: `SKILL.md`, `LICENSE`, `README.md`, `CHANGELOG.md`, `references/`, `scripts/`, `assets/`, `adapters/`. `tests/`, `docs/`, `TODO.local.md` and `assets/config.json` never do. The build refuses rather than skips when the checkout is dirty, when a required file is absent, or when the include set contains something that looks like a secret (`credentials.json`, `*.pem`, `*.key`, `.env`, `private-*`, `*.log`) or a symlink.

---

## 4. First steps

### 4.1 Ask in natural language

A reproducible log-triage example, with the real output and the exact command, is in [`demo.md`](demo.md).

In a new session, ask directly:

- "Analyze `/var/log/auth.log` for the last 24 hours and tell me whether there was an attack."
- "Is my server secure? Run a posture audit."
- "I have PHP 5.6 exposed; what do I do about PHP2Shell?"
- "Does this PHP code have `eval` or SQL injection? What breaks on PHP 8?"
- "I have dependency, PHP and log JSONs; summarize what I should investigate first."
- "I want to ban `203.0.113.45` in the `sshd` jail; show me the dry-run."

The skill selects the reference and script; you do not need to memorize commands.

To consolidate saved reports, the guided routine runs no scanners: it reads only the specified JSON files and produces a Markdown or JSON summary. See `references/guided-assessment.md`.

In Hermes, the same request can use `/gaara`:

```bash
hermes chat -q "/gaara I have PHP 5.6 exposed; what do I do about PHP2Shell?"
```

### 4.2 Run the scripts manually

Set the installed skill directory:

```bash
# Choose one harness and keep one line active:
GAARA_HOME="${XDG_CONFIG_HOME:-$HOME/.config}/opencode/skills/gaara"
# GAARA_HOME="$HOME/.hermes/skills/security/gaara"
# GAARA_HOME="$HOME/.codex/skills/gaara"
# GAARA_HOME="$HOME/.claude/skills/gaara"
```

If you run outside the skill directory, point to the Fail2ban config explicitly:

```bash
export GAARA_F2B_CONFIG="$GAARA_HOME/assets/config.json"
```

Log triage:

```bash
python3 "$GAARA_HOME/scripts/log_triage.py" /var/log/auth.log /var/log/nginx/access.log --since 24h
python3 "$GAARA_HOME/scripts/log_triage.py" app.log --format md --output /tmp/triage.md
```

Incident response (read-only):

```bash
sudo "$GAARA_HOME/scripts/ir_triage.sh" --output /root/gaara-ir.json
"$GAARA_HOME/scripts/ir_triage.sh" --root /mnt/image --format md
```

PHP code audit:

```bash
python3 "$GAARA_HOME/scripts/php_audit.py" /var/www/app --format md --output /tmp/php-audit.md
python3 "$GAARA_HOME/scripts/php_audit.py" app/ --include-vendor
```

PHP runtime (the interpreter, not the code):

```bash
# what the project declares, and how it compares with the latest patch release
python3 "$GAARA_HOME/scripts/runtime_check.py" /var/www/app --online --format md

# a CVE that just dropped: does it apply to the declared runtime?
python3 "$GAARA_HOME/scripts/runtime_check.py" /var/www/app --cve CVE-2026-115560 --format md

# air-gapped: a saved CVE 5.x record answers the same question
python3 "$GAARA_HOME/scripts/runtime_check.py" /var/www/app --cve-file cve-2026-115560.json
```

`runtime_check.py` reads what the repository declares (`Dockerfile`, `config.platform.php`, `.php-version`, `.tool-versions`) and never claims to know what is loaded on the host. A version range such as `^8.1` yields `unknown`, not `not affected`, because the running patch level is what decides. A declared series without a patch level is `runtime_version_unverified`: severity `low`, confidence `medium`, action `investigate`, with `php -v && php-fpm -i` as the next step; it does not assert that a vulnerable version is installed. `config.platform.php` is a Composer resolution hint, not proof of the executed runtime. It queries nothing unless `--online` or `--cve` is given.

nginx advisories (the running binary and its configuration):

```bash
# collect from this host: version, build flags, configuration, package, distro
python3 "$GAARA_HOME/scripts/advisory_check.py" --format md

# one advisory only, or a recorded host replayed elsewhere
python3 "$GAARA_HOME/scripts/advisory_check.py" --only CVE-2026-123007
python3 "$GAARA_HOME/scripts/advisory_check.py" --facts facts.json
```

`advisory_check.py` answers from the playbooks shipped in `references/advisories/`, and it is offline by design: the range, the conditions and the sources were reviewed and dated when the playbook was written, not fetched while the host is being examined. The verdict set separates three states that are easy to conflate — `affected`, `affected, attack path disabled` (a configuration condition evaluated false) and `affected, reachability unknown` (a fact was not collected) — because all three hold vulnerable code and all three need the patch; only `fixed`, `not affected` and `not applicable` are clear, and `unknown` is the fourth answer when the data cannot decide. A distribution package reports `unknown` unless the playbook records that family's backport state, and a playbook past `max_age_days` reports `unknown` instead of a stale range.

Posture and drift:

```bash
python3 "$GAARA_HOME/scripts/harden_check.py" --format md --output /tmp/posture.md
python3 "$GAARA_HOME/scripts/harden_check.py" --write-baseline /tmp/gaara-baseline.json
python3 "$GAARA_HOME/scripts/harden_check.py" --baseline /tmp/gaara-baseline.json --format md
python3 "$GAARA_HOME/scripts/harden_check.py" --app-root /var/www/app
```

Inventory, SBOM, SARIF and comparison:

```bash
python3 "$GAARA_HOME/scripts/deps_audit.py" /var/www/app --online --format json --output /tmp/before.json
python3 "$GAARA_HOME/scripts/deps_audit.py" /var/www/app --format cyclonedx --output /tmp/sbom.cdx.json
python3 "$GAARA_HOME/scripts/deps_audit.py" /var/www/app --format spdx --output /tmp/sbom.spdx.json
python3 "$GAARA_HOME/scripts/deps_audit.py" /var/www/app --online --format sarif --output /tmp/results.sarif
# Next assessment, repeat the same scope/sources, save another JSON and compare:
python3 "$GAARA_HOME/scripts/deps_audit.py" --compare /tmp/before.json /tmp/after.json --format md

# optional: scan the Dockerfile images with an external Trivy binary
python3 "$GAARA_HOME/scripts/deps_audit.py" /var/www/app --trivy --format md
```

The optional `--trivy [PATH]` runs an external Trivy binary per image and turns HIGH/CRITICAL package results into `supply-chain/image-vulnerability`; images that were scanned stop producing the generic "without a layer scan" finding. The binary is not bundled, is never invoked without the flag, and may pull the image into the local Docker cache. A missing binary, a timeout or malformed output is declared in `coverage.not_evaluated` and does not abort the audit.

SBOMs reflect only the recognized inventory; they do not invent hashes, licenses or relationships the scanner did not observe. SARIF exports findings, and the comparison does not prove a change in the deployed environment.

A comparison is only as good as its two scopes matching. Every run writes its choices into `scan.limits` — `include_dev`, `include_examples`, `include_tests`, `since`, `online` — and `--since` and dev exclusion are off by default. When a count falls between two reports of the same tree, read those five fields first: a filter that removed packages or advisories explains the difference, and a report that dropped dev scope carries the number in `coverage.dependencies_dev_excluded`. A count that changes with the same `limits` is a defect worth reporting, not a result to explain away.

Two limits belong with every result. The list of findings is capped (`--max-findings`, 200 by default) while the severity counts are not: `summary.listing` states the total, how many rows are shown and whether the list was truncated, so read the counts, not the row count. And for Go, the inventory comes from `go.mod` (the build list); `go.sum` is read only when no `go.mod` sits beside it, because it records every version ever downloaded.

A third limit is scope, and it used to be silent. The four code scanners (`secrets_scan.py`, `deps_audit.py`, `app_surface.py`, `data_exposure.py`) now skip `examples/`, `samples/`, `test/`, `spec/`, `e2e/`, `cypress/` and fixture directories by default, because a finding there does not describe the deployed application, and each one declares how many files or manifests it left out. `--include-examples` and `--include-tests` read them; a restored finding is reported at `low` by `secrets_scan.py`, `app_surface.py` and `data_exposure.py`, while `deps_audit.py` keeps the advisory severity and marks the finding as coming from an example or test manifest. In a pnpm or npm workspace a `package.json` range is resolved by the nearest ancestor lockfile before it can be called unpinned — the pnpm `importers:` section, or the `workspaces` declaration plus `node_modules/<name>` entry of a `package-lock.json`: on `supabase/supabase` that alone took 1,346 declared ranges down to 0 (812 resolved by the root `pnpm-lock.yaml`, 513 left in the `examples/` tree and reported in one line). A repository that ships examples should expect fewer findings with these defaults, not a quieter scanner.

Fail2ban (dry-run by default):

```bash
python3 "$GAARA_HOME/scripts/f2b_guard.py" check --jail sshd --ip 203.0.113.45
python3 "$GAARA_HOME/scripts/f2b_guard.py" ban --ip 203.0.113.45 --jail sshd \
  --severity high --confidence high \
  --reason "312 SSH failures in 31 min" --evidence "auth.log:1234-1560"
```

Execute only after review. The dry-run writes the request; the human approves it in their own terminal; the execution consumes the nonce:

```bash
python3 "$GAARA_HOME/scripts/f2b_guard.py" --request-out /tmp/ban.json ban ... 
python3 "$GAARA_HOME/scripts/approve.py" /tmp/ban.json      # human types yes
python3 "$GAARA_HOME/scripts/f2b_guard.py" ban ... --execute --approval <nonce>

python3 "$GAARA_HOME/scripts/f2b_guard.py" --request-out /tmp/unban.json unban \
  --ip 203.0.113.45 --jail sshd --reason "false positive"
python3 "$GAARA_HOME/scripts/approve.py" /tmp/unban.json
python3 "$GAARA_HOME/scripts/f2b_guard.py" unban ... --execute --approval <nonce>
```

`sweep` also works as a plain dry-run. A scheduled `sweep --execute` cannot mint a nonce, so it needs `"allow_unattended_sweep": true` in `assets/config.json`; it then records `approved_by: "unattended-sweep"` and removes nothing but expired bans this tool created. A nonce, when supplied, always takes precedence.

### 4.3 Configure Fail2ban

`f2b_guard.py` does not create a jail or a firewall. It operates on an existing Fail2ban installation.

```bash
cd "$GAARA_REPO"
cp assets/config.example.json assets/config.json
chmod 600 assets/config.json
```

If you installed a copy, the config lives in the copy directory. Edit `assets/config.json` and review:

- `allowed_jails`: only the jails you want to allow;
- `allowlist`: ranges that can never be banned;
- `protected_ips`: management/console IPs;
- `audit_path`: path to the audit JSONL;
- `ttl`: default TTLs and the global ceiling;
- `allow_unattended_sweep`: leave `false` unless a timer/cron must remove expired bans without a human.

The default path is `assets/config.json`; use `--config` or `GAARA_F2B_CONFIG` for another file. The script fails closed if the file is missing, invalid or unreadable.

---

## 5. Portability and tool contract

### 5.1 Core and adapter

The core is portable and should not be rewritten per harness:

- `SKILL.md` — router and rules;
- `references/` — on-demand knowledge;
- `scripts/` — standard-library tools;
- `assets/` — config and baseline.

The adapter is harness-specific: install path, file-read tool name, shell tool name and approval policy.

### 5.2 Capabilities and degradation

| Capability | Expected behavior |
|---|---|
| Reads files | Analyzes logs, code and configuration normally |
| Has shell/terminal | May run the scripts, but changes nothing without approval |
| Has network | May use `--online` for CVE sources; otherwise works offline |
| Has no shell | Provides commands for human execution; never invents output |
| Has no write access | Reports and recommendations only |

The skill must declare what it could not do. "Not executed" is a valid result; simulated output is not.

---

## 6. Security and limits

- Analysis scripts are read-only and do not use `sudo`.
- `deps_audit.py` is offline by default; only `--online` reaches OSV/NVD/KEV/EPSS. In a pnpm or npm workspace a `package.json` range is resolved by the nearest ancestor lockfile (the pnpm `importers:` section, or the `workspaces` declaration of an npm `package-lock.json`), so a constraint is never counted as an unpinned dependency.
- The four code scanners (`secrets_scan.py`, `deps_audit.py`, `app_surface.py`, `data_exposure.py`) skip `examples/`, `samples/`, `test/`, `spec/`, `e2e/` and `cypress/` directories by default, because a finding there does not describe the deployed application. Each one declares how many files or manifests it left out; `--include-examples` and `--include-tests` read them.
- `secrets_scan.py` makes no network call, never writes a matched value and reads only the files git would publish; ignored files are not opened.
- `php_audit.py` distinguishes a tracked environment file (`high`: the value is in the repository and its history) from a local, untracked one (`medium`: exposure limited to that host). It runs only the local, read-only `git ls-files`; when git is unavailable or the path is not a repository, the finding stays `high` and `observations.tracked` is `"unknown"`.
- `app_surface.py` reads source code only, sends no request and recognizes the Next.js App Router alone; on any other framework it performs no application check and says so first.
- `data_exposure.py` reads migrations and source only, never queries the database and only runs when Supabase is detected; on any other stack it performs no database check and says so first. Tables in schemas PostgREST does not expose are counted but never reported as missing RLS.
- `advisory_check.py` never uses the network, never reads logs, never executes a command taken from a playbook and never tests reachability from the internet. It runs a fixed collector list (`nginx -v`, `-V`, `-T`, a package query, `pgrep`, `lsmod`) and answers from the playbooks shipped with the release. An expired playbook, an unrecorded distribution backport state or a missing fact yields `unknown`; a host with any `unknown` row is reported as `attention`, not `stable`.
- Secrets are redacted by default in `php_audit.py`, `log_triage.py`, `secrets_scan.py` and reports. Redaction is an extra protection, not a guarantee.
- Changes require explicit approval in the same session, minimal scope, audit and rollback, and that approval is a single-use nonce, not a flag. The only write path is `f2b_guard.py`.
- Gaara never installs tools, edits `sshd_config`, flushes jails, disables firewalls, deletes logs or runs destructive commands.
- `harden_check.py` marks controls it cannot inspect as `unknown`, not as compliant. A score is computed only with sufficient coverage.

---

## 7. Tests

Full suite:

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

No-network sandbox:

```bash
docker build -f tests/sandbox/Dockerfile -t gaara-sandbox .
docker run --rm --network none gaara-sandbox
```

The suite has **569 tests** covering log triage/redaction, incident response, PHP auditing (including the credential false positives and the conditional RCE wording), dependencies (including the optional Trivy path and the offline `--stack` technology map), committed secrets and Compose credentials, report comparison, finding classification and schema-1.4 validation, runtime provenance, application surface, database exposure, a two-project Next.js corpus, developer-audience rendering, Fail2ban, the approval nonce, the environment doctor and its harness rules, hardening, assessment reports, report validation, saved reports and the precision gate. The sandbox uses `python:3.12-slim`, with no real Fail2ban and no access to the host. Commands, Python version and the current CI run are recorded in [`verification.md`](verification.md).

Hermes smoke test, after installation:

```bash
hermes skills list | grep -i gaara
hermes chat -q "/gaara analyze /var/log/auth.log and tell me whether there was an attack"
```

In OpenCode, open a new session and ask:

```text
use the gaara skill to analyze tests/corpus/auth-sample.log and tell me whether there was an attack
```

Confirm in the transcript that the `skill` tool was called and `SKILL.md`/`references/...` were read.

The public-repo precision gate needs two clones and is run before a release:

```bash
python3 scripts/precision_gate.py --dvwa /tmp/DVWA --firefly /tmp/firefly
```

It fails when DVWA stops producing its known flows (sensitivity) or Firefly III gains an injection/RCE finding or new high/medium noise (precision). The expectations are pinned in the script and documented in [`verification.md`](verification.md).

Acceptance records live in `tests/expected/`:

- `triage-2026-10-24.md`
- `ir-2026-10-24.md`
- `php-audit-2026-10-24.md`
- `f2b-2026-10-24.md`
- `harden-2026-10-25.md`
- `appsec-2026-10-29.md`
- `trigger-2026-10-24.md`

---

## 8. Structure

```
SKILL.md                     skill entry point and router
references/                  knowledge loaded on demand
scripts/                     standard-library tools
dist/                        built archives and their .sha256 (git-ignored)
assets/                      example config and baseline
adapters/                    harness permission adapters (OpenCode, Claude Code, Codex)
tests/                       deterministic suite and fixtures
LICENSE                      MIT license
.gitignore                   protection for config, secrets and caches
.dockerignore                minimal build context
docs/                        technical guide, demo, architecture and verification
```

Planned portability layer:

```
AGENTS.md                    universal entry for harnesses that read AGENTS.md
manifest.json                metadata and capabilities
references/agent-contract.md tool contract and degradation
scripts/install.py           install/symlink per target
scripts/check_portability.py automated checks
tests/test_portability.py    frontmatter, links, stdlib and install tests
```

Main references:

- `references/finding-schema.md` — finding contract;
- `references/safe-operations.md` — action policy;
- `references/hardening-linux.md` — posture, score and drift;
- `references/legacy-stacks.md` — PHP 5/EOL;
- `references/emergency-cve.md` — emergency CVE;
- `references/appsec-assessment.md` — project vulnerabilities and OWASP Top 10:2025 mapping;
- `references/security-communication.md` — plain explanations, fact vs. hypothesis and non-specialist recommendations;
- `references/plain-language.md` — report contract for readers who cannot audit the output (gaps first, no safety claim);
- `references/vulnerability-standard.md` — three-answer standard for explaining vulnerabilities;
- `references/vuln-sources.md` — OSV, NVD, KEV, EPSS: endpoints, cache and citation;
- `references/advisory-playbooks.md` — reviewed advisory data: verdict set, freshness, distribution backports and the publication checklist;
- `references/incident-response.md` — incident response;
- `references/EXTENDING.md` — how to add a module.

---

## 9. Troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| Skill does not load in OpenCode | broken symlink, `SKILL.md` outside the root or `permissions` set to `deny` | `readlink -f`; check `SKILL.md`; adjust `permissions` (§3.3); `/reload` |
| OpenCode does not show the skill | session started before installation or `deny` permission | check `permissions[].action: "skill"`; `/reload`; open a new session |
| Skill loads but is not used | trigger not recognized or stale session | ask explicitly "use the gaara skill" and check the transcript |
| Guide command fails in fish | POSIX syntax (`${VAR:-default}`, `export`) | use the fish equivalents in §3.3 or run with `bash` |
| Codex/Claude does not load it | wrong directory | check `~/.codex/skills/gaara` or `~/.claude/skills/gaara` |
| Hermes does not list Gaara | wrong destination or stale session | check `~/.hermes/skills/security/gaara/SKILL.md` and open a new session |
| `/gaara` is missing in Hermes | skill installed after the session started | `/reset` or a new session |
| Hermes modifies skill files | `skill_manage` with a writable symlink | `skills.write_approval: true` or use a copy |
| `ufw status` fails | requires root | the script does not use `sudo`; treat it as `unknown` and confirm in the console |
| SSH controls missing | no `sshd`/`sshd_config` | expected; the report marks `unknown` |
| Docker not audited | no socket permission | run as a user in the correct group or accept `unknown` |
| Score looks low or odd | partial coverage | read `Coverage` and `Not observed`; do not compare different hosts |
| Unexpected drift | baseline from another host or a real change | check `baseline_host`, `score_delta` and the changed item |
| Fail2ban refuses a ban | IP in allowlist, CIDR, invalid jail or missing approval | read the message; the script fails closed |
| `deps_audit.py` finds everything clean | no manifest, or `--online` was not used | check `coverage` in the report: `queried: 0` means nothing was queried |
| `deps_audit.py` misses a package | unrecognized manifest or unresolved version | `--list-parsers`; generate the lockfile (`composer install`, `npm install`, `pip-compile`); a manifest with no parser is named in `not_evaluated` |
| `deps_audit.py` says `0 resolved dependencies, N declared` | `package.json`/`composer.json` without a lockfile | expected: ranges are not installed versions. Generate the lockfile to get a CVE correlation |
| Fewer finding rows than the severity counts | list truncated at `--max-findings` | expected: read `summary.listing` (`total`, `shown`, `truncated`); the counts cover every finding |
| The same CVE appears twice | older version, or two advisories without a shared CVE | advisories that share a CVE are merged in the current version; unrelated records stay separate on purpose |
| `deps_audit.py` fails with 429 | NVD rate limit | use `NVD_API_KEY`, `--nvd off` or `--offline` with cache |
| Dependency report says "not assessed" | source unavailable, Docker image or non-PHP code | correct behavior; see `coverage.sources[].error` |
| Comparison lists no components | old reports without `summary.coverage.inventory` | generate both reports in JSON with the current version |
| Two runs over the same tree disagree on the dependency count | different scope or window, not a parser defect | compare `scan.limits.include_dev`, `include_examples`, `include_tests`, `since` and `online` before comparing `counts`; a run that dropped dev scope declares it in `coverage.dependencies_dev_excluded` and in `not_evaluated` |
| Baseline refused | invalid JSON, wrong version or symlink | regenerate with `--write-baseline` into a regular file |
| Agent without shell does not execute | harness without a terminal | receive the command and run it manually; do not accept simulated output |
| `validate_report.py` says `agent-confirmed requires schema 1.3` | a 1.2 report carrying the new origin | set `schema_version` to `1.3`, or file the item as `inferred` if it was reasoning |
| `validate_report.py` warns "quote(s) not re-read" | no `--root` was given | pass `--root <project>`; the warning is the declared gap, not a failure |
| `agent-confirmed` quote "does not match the file text" | wrong line, edited file, or a paraphrase | quote the line as it is; a conclusion drawn from it belongs in `inferred` |

---

## 10. Uninstall

Remove only the installation links; the repository is not changed.

```bash
rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/skills/gaara"
rm -f "$HOME/.hermes/skills/security/gaara"
rm -f "$HOME/.agents/skills/gaara"
rm -f "$HOME/.codex/skills/gaara"
rm -f "$HOME/.claude/skills/gaara"
rm -f "$HOME/.gemini/skills/gaara"
```

If you used a copy instead of a symlink, remove the corresponding directory. Remove Fail2ban config/audit only after reviewing:

```bash
# review audit_path before deleting any JSONL
```

---

## 11. Distribution and contributions

Before shipping a change:

- the full suite must be green;
- no real secret in code, tests or fixtures;
- no offensive code or third-party scanning;
- documentation and examples must be reproducible;
- scope changes must be discussed before implementation.

Versioning follows `MAJOR.MINOR.PATCH` in `SKILL.md`. Reference modules carry their own version in the HTML frontmatter.

---

## 12. License

Gaara is distributed under the **MIT license**. Use, modify, distribute and sell copies of the software, provided the copyright notice and permission notice are retained. See [`LICENSE`](../LICENSE).
