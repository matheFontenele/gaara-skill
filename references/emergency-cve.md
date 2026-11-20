<!-- gaara-module
id: emergency-cve
version: 2.1.0
requires: [severity-matrix, safe-operations, legacy-stacks]
scripts: []
-->

# Emergency CVE Response

> Routine for when a critical vulnerability drops and you need to decide fast: **am I affected? what do I do in the next few hours?**
> Goal: get from "scary news" to a "recorded decision" in under 30 minutes.

---

## 1. When to use it

- A critical CVE (CVSS ≥ 9) in a component you use.
- A disclosure with confirmed active exploitation.
- A notice from a vendor, CERT or distribution.
- Suspected compromise consistent with a recently disclosed CVE.

## 2. When **not** to use it

- A CVE with no matching component in your inventory → record it and close.
- A vulnerability that requires already privileged access, on a system that is not exposed → handle it in the normal cycle.
- A bulletin with no primary source (random blog, Telegram group) → confirm before acting.

---

## 2.1 Rules for external evidence

This routine lives on facts that are **not on your host**: the CVE number, the fixed version, the date, the attribution, the official mitigation. Getting this wrong is worse than getting a log wrong, because the next decision costs money and availability.

### Source hierarchy

1. **Vendor bulletin** (e.g. `php.net/archive`).
2. **Official record** (NVD/CVE, national CERT).
3. **Distribution** (Debian/Ubuntu/RHEL advisory).
4. **LTS/backport vendor** (where applicable).
5. **Specialist press** — context only, never a basis for a decision.

If the information is not in 1–3, it is not a fact yet.

Endpoints, rate limits, cache and citation rules are in `vuln-sources.md`. Do not improvise a URL or an API parameter: this module decides **what to do**, that one says **where to look**.

### Rules

- **Never cite a CVE number you have not read.** If you are not sure, say: "I have no source for that CVE".
- **Separate what is stated from what is inference.** "The vendor states X" ≠ "I infer X".
- **A mitigation only counts if it is in the bulletin.** And even then, label it as damage reduction.
- **Never turn a mitigation into a fix.** If the vendor says "no configuration mitigates it", say exactly that.
- **Declare the date of the information.** The reader needs to know whether you read the bulletin today or last week.
- **An affected version needs certainty.** "Probably affected" is low confidence, not fact.

### Forbidden sentences and what to say instead

| Do not say | Say |
|---|---|
| "Disabling X closes the exploitation." (without scope) | "Disabling X blocks the confirmed {CVE} paths, according to {source}; it does not cover variants and does not replace the fix." |
| "There is no mitigation." | "There is no **fix**. Documented partial mitigations: X, Y. None of them makes the installation safe." |
| "CVE-2026-XXXXX also exists." | "I have no source for that CVE; I will verify before citing it." |
| "Exploitation has been happening since before the patch." | "Exploitation confirmed from {date}, according to {source}." |
| "Apply the patch on PHP 5." | "There is no patch for PHP 5 and there will not be one." |
| "The CERT recommends..." | "The CERT published {recommendation} on {date} — {URL}." |
| "It is probably exploitable." | "Medium confidence: the vendor does not test that branch; the inference comes from the request-cycle code." |

---

## 3. Phases and deadlines

| Phase | Deadline | Goal |
|---|---|---|
| **I. Inventory** | 0–30 min | Where does this exist? |
| **II. Exposure** | 0–30 min | Who can reach it? |
| **III. Containment** | 0–2 h | Reduce the risk window |
| **IV. Verification** | 0–4 h | Have we already been exploited? |
| **V. Fix/Migration** | 1–30 days | Close the vector |
| **VI. Record** | continuous | Traceable decision |

---

## 4. Phase I — Inventory

You cannot protect what you do not know you have.

The fastest path from a headline to a defensible answer is the CVE record itself,
not the article about it. `runtime_check.py` reads the CNA record, compares the
affected ranges with the version the project declares, and prints a verdict with
the URL and the retrieval date:

```bash
# does this CVE apply to the PHP version this project declares?
python3 scripts/runtime_check.py /var/www/app --cve CVE-2026-115560 --format md

# no network: a saved CVE 5.x record answers the same question
python3 scripts/runtime_check.py /var/www/app --cve-file cve-2026-115560.json
```

A verdict of `not affected` is a delivered answer and belongs in the record; a
constraint such as `^8.1` yields `unknown`, because the patch level that runs is
the one that decides. The record tells you the ranges and the reporter's
preconditions — whether *your* application has the gadget chain, the exposed
endpoint or the directive enabled is a question for Phase II, not for the score.

`not affected` answers only the question that was asked. On a series that has
reached end of life the honest answer has two halves: this record does not cover
your version, **and** the series receives no security fixes at all, so the next
record may. The script emits `legacy/eol-runtime` alongside the CVE check for
exactly that reason; report both or the first half becomes reassurance.

```bash
# PHP (host)
php -v 2>/dev/null
php -i 2>/dev/null | grep -i "Server API"
dpkg -l 2>/dev/null | grep -iE "php|libapache2-mod-php" \
  || rpm -qa 2>/dev/null | grep -i php

# Project: declared and locked dependencies
python3 scripts/deps_audit.py /var/www/app --format md
python3 scripts/deps_audit.py /var/www/app --offline   # cache only, if the network is restricted

# Containers
docker ps --format '{{.Names}}\t{{.Image}}' 2>/dev/null
docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null

# Running processes
ps -eo user,pid,cmd | grep -Ei "php|httpd|apache|nginx" | grep -v grep

# Version inside a specific container
docker exec <container> php -v
```

**Do not forget:** staging environments, cron, queue workers, internal APIs, appliances with embedded PHP (panels, NAS, cameras), and the developer laptop running the same stack.

`deps_audit.py` correlates CVEs only for what a lockfile resolved. A declared range in `composer.json` or `package.json` without a lockfile beside it is counted and reported as unresolved, never checked. If the deployment does not use the lockfile, compare with what is running: `composer show` / `npm ls --depth=0` on the host, or the version inside the container.

For **nginx**, the inventory is not a declaration in a repository but the binary and the configuration on the host, and the question is not only "which version" but "does this build and this configuration contain the vulnerable path". `scripts/advisory_check.py` answers that from reviewed playbooks (`references/advisories/`), and `references/advisory-playbooks.md` explains the verdict set, the freshness rule and why a distribution package answers `unknown`. Use it before writing a range by hand: a range quoted from memory is unverified by construction, and a distribution version string does not describe the package's patch state.

### 4.1 Inventory worksheet

| Host | Component | Version | SAPI/Mode | Exposed? | Owner | Action |
|---|---|---|---|---|---|---|

---

## 5. Phase II — Exposure

For each affected asset, determine:

1. **Reachable from the internet?** (public IP, port forward, CDN)
2. **Does it require authentication?** (most critical RCE CVEs do not)
3. **Does it need a specific configuration?** (module, `mod_php`, extension)
4. **Who uses it?** (external client, internal, a bot only)

The combination **"exposed + no authentication + no patch"** is the scenario that requires action the same day.

---

## 6. Phase III — Containment

Order by effectiveness, not by ease.

### 6.1 If an official fix exists

1. Apply the patch.
2. **Restart the service** — a patch on disk without a restart is worth nothing.
3. Verify the version after the restart.
4. Confirm that the running process is the new binary (not an old leftover worker).

```bash
# Example: verify that the worker really restarted
systemctl status php8.3-fpm --no-pager
ps -eo pid,lstart,cmd | grep php-fpm
php -v
```

### 6.2 If there is no fix (EOL stack)

There is no configuration that **fixes** it. There are partial mitigations documented by the vendor — they block known attack paths, not the entire class. CERT-EU is explicit: they reduce exposure to specific paths but "do not make an installation safe".

| Order | Action | Effect |
|---|---|---|
| 1 | Restrict access by IP / VPN / authentication at the edge | Eliminates the exposure — the strongest control |
| 2 | Take it offline | Eliminates the risk; availability cost |
| 3 | Partial mitigation documented by the vendor (e.g. `session.upload_progress.enabled=0`) | Blocks confirmed paths; does not cover variants |
| 4 | WAF with virtual rules | Reduces, does not eliminate |
| 5 | Isolation (container, no egress, read-only) | Limits post-exploitation damage |
| 6 | Intensified monitoring | Detects, does not prevent |

**Never** present items 3–6 as equivalent to a patch. They are damage reduction — and the difference between "blocks this path" and "covers the class" must be written down.

### 6.3 What not to do

- Download a patch from an unofficial source.
- Compile a random fork.
- "Disable the vulnerable function" when the flaw is in the core.
- Trust a CDN as the solution.
- Restart and consider it resolved without verifying exploitation.

---

## 7. Phase IV — Exploitation verification

Assume it may have been exploited. Look for **two kinds** of signal.

### 7.1 Direct signals of the flaw type

| CVE type | Signal |
|---|---|
| Memory corruption / interpreter RCE | `SIGSEGV`, `AH00051`, sudden OOM, worker restarting |
| Command injection | shell child process of the web server |
| Deserialization | strange object in the log, class error |
| Path traversal | 200 on a traversal payload |
| Authentication bypass | access to a protected route without a prior login |

### 7.2 Indirect post-exploitation signals

```bash
# Child processes of the web server
ps -ef --forest | grep -EA3 "apache2|httpd|php-fpm|php-cgi|nginx"

# Outbound connections from the service account
ss -tunp state established | grep -Ei "php|apache|www-data|nginx"

# New files in the webroot
find /var/www -type f -newermt "-7 days" -printf "%TY-%Tm-%Td %TH:%TM  %p\n" | sort

# Executables in temporary directories
find /tmp /var/tmp /dev/shm -type f -perm -u+x 2>/dev/null

# Persistence
crontab -l 2>/dev/null; ls -la /etc/cron.* 2>/dev/null
ls -la ~/.ssh /var/www/.ssh 2>/dev/null
```

### 7.3 Interpretation

| Result | Conclusion |
|---|---|
| No signal + intact logs | Exploitation not observed (not proof of absence) |
| Attempts without success | Containment is working; keep it |
| Any post-exploitation signal | **Compromise.** Move to incident response |
| Missing or truncated logs | Treat as suspicious; possible anti-forensics |

**Important:** absence of a signal does not prove absence of compromise. If there was no adequate logging, the honest answer is "it is not possible to state".

---

## 8. Phase V — Fix or migration

| Situation | Path |
|---|---|
| Official patch available | Apply and verify |
| EOL version with a distribution backport | Evaluate; document the origin |
| EOL version without a backport | Contain + migration plan with a deadline |
| System without source code | Replace it; there is no possible fix |

See `legacy-stacks.md` for the migration path.

---

## 9. Phase VI — Record

Every decision becomes a record. Minimum:

```markdown
# CVE-{year}-{number} — Decision

- **Analysis date:**
- **Component / version:**
- **Affected?** yes / no / partially
- **Exposed?** internet / VPN / internal / offline
- **Fix available?** yes / no / backport
- **Action taken:** {containment, patch, isolation}
- **Exploitation observed?** yes / no / inconclusive
- **Confidence:** high / medium / low
- **Residual risk:**
- **Deadline for the definitive fix:**
- **Owner:**
```

---

## 10. Worked example — PHP2Shell (CVE-2026-109618 / CVE-2026-109619)

| Item | Value |
|---|---|
| Disclosure | 2026-10-21 |
| Type | Unauthenticated RCE in the PHP core |
| CVSS | 9.2 |
| Mechanism | 109618: memory corruption during request setup. 109619: global state that survives the request and is used by the next worker |
| Affected | Every PHP installation serving a request: `mod_php`, PHP-FPM, `php-cgi`, LiteSpeed, FrankenPHP |
| PHP 5 | **Affected, no fix and no backport** |
| PHP 7.4 / 8.0 / 8.1 | EOL, but PHP published a **minimal source-code** backport for this flaw. It requires compiling; it is not a release or a package |
| Fixed in | 8.2.35, 8.3.36, 8.4.27, 8.5.12 |
| Configuration mitigation | None **fixes** it. Partial mitigations with limited scope are documented (see 10.1) |
| Highest risk | `mod_php`, because exploitation happens before the application code |
| Third CVE | CVE-2026-115560, disclosed on 2026-10-23. No patch; requires an unusual session configuration |

### 10.1 Documented partial mitigations

Source: CERT-EU Security Advisory 2026-018 (v1.2, 2026-10-23) and the PHP bulletin.
CERT-EU's own sentence: *"Only an update fully fixes these vulnerabilities. The measures below reduce exposure to specific attack paths but do not make an installation safe."*

| CVE | Mitigation | Real scope |
|---|---|---|
| 109618 (OOM) | `memory_limit=-1` via `php_admin_value`, preventing an application override | Removes the controllable OOM trigger; the underlying allocation failure can still reach the vulnerable code |
| 109618 | Low `post_max_size` (8M without upload, 32M with) and a smaller `upload_max_filesize` | Reduces the multipart parsing surface |
| 109618 | Size, field and part limits at the proxy | Complements, does not replace |
| 109619 | `session.upload_progress.enabled=0` + restart of all workers | Blocks the confirmed session paths, **not other variants** |
| 109619 | `fatal_error_backtraces=0` (PHP 8.5) | Blocks only the confirmed backtrace path |
| 115560 | `session.upload_progress.enabled=0` until the next regular release | Complete protection for that specific vector |

Application rules:

- Use `php_admin_flag` / `php_admin_value`. `ini_set()` will not do — and in 115560 it is precisely part of the vector.
- **Restart** all workers. A reload is not enough.
- Verify in the SAPI that serves requests, not in the CLI. See 10.3.
- For availability, use a cgroup/container limit. Do **not** use `RLIMIT_AS`/`RLIMIT_DATA`, which can trigger the vulnerable allocation failure.
- None of these measures means "resolved". The fix is 8.2.35+, 8.3.36+, 8.4.27+ or 8.5.12+.

### 10.2 SAPI: the risk is not the same everywhere

Source: GHSA-w8hw-w9fx-j79w (PHP), retrieved on 2026-10-25.

| SAPI | Situation for 109618 | Why |
|---|---|---|
| `mod_php` (Apache) | **Full exploit validated** | Apache calls the request shutdown even when startup failed; the invalid state is processed before any application code |
| PHP-FPM | Susceptible by code analysis; **no full exploit demonstrated** | FPM terminates the child when startup fails, cutting the path |
| FrankenPHP | **Probably susceptible** | Calls shutdown unconditionally, like `mod_php` |
| `php-cgi` / LiteSpeed (LSAPI) | Mirrors FPM; exploit depends on the application | Specific path, not validated |

Practical consequence: in `mod_php`, internet exposure is an hours-level urgency. In FPM it remains critical, but the known path is not demonstrated end to end — which does **not** authorize relaxing.

### 10.3 How to find the SAPI without fooling yourself

`php -i` on the CLI **always** answers `Command Line Interface`. It reports the SAPI of the binary itself, not that of the process serving requests.

```bash
# Debian/Ubuntu: which SAPIs exist for the version
phpquery -v 5.6 -s apache2; phpquery -v 5.6 -s fpm

# FPM
php-fpm5.6 -i | grep -i "Server API"

# Apache with mod_php
apache2ctl -M 2>/dev/null | grep -i php

# what is actually running
ps -eo user,pid,cmd | grep -Ei "php-fpm|apache2|httpd" | grep -v grep
```

In a container, run it **inside** the container that serves requests — not on the host.

### Applying the routine

1. **Inventory:** version in the running process + real SAPI (10.3). In `mod_php`, maximum priority.
2. **Affected:** any version below the fixed one for your branch; PHP 5 always.
3. **Exposure:** open internet → containment today.
4. **Containment (PHP 5):** IP allowlist or authentication at the edge; egress blocked; FPM instead of `mod_php` if possible.
5. **Verification:** `SIGSEGV` spike starting 2026-10-21; child processes; outbound connections; new files.
6. **Decision:** migrate to 8.x within a defined deadline; record the accepted risk in the interval.

**Sentence that must appear in the response to the user:** *"There is no fix for PHP 5 and there will not be one. What reduces risk is removing it from exposure and isolating it; what resolves it is migrating."*

---

## 11. Final checklist

- [ ] Inventory assembled (hosts, containers, staging, project dependencies)
- [ ] Versions confirmed in the **running** process, not only on disk
- [ ] Exposure classified
- [ ] Official fix verified
- [ ] If EOL: containment applied and deadline defined
- [ ] Exploitation verified on two fronts (direct and indirect)
- [ ] Evidence preserved
- [ ] Decision record written
- [ ] Owner and deadline named
