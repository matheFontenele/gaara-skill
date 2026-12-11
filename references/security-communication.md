<!-- gaara-module
id: security-communication
version: 2.3.0
requires: [finding-schema, severity-matrix]
scripts: []
-->

# Security Communication in Plain Language

> Response standard for people responsible for a project or server who do not work with security every day. The goal is to enable a safe decision — not to simplify until precision is lost.

---

## 1. Principle

Explain first **what this means for the system and which decision is needed**. Then offer evidence and technical detail. Do not assume familiarity with CVE, CVSS, lockfile, KEV, EPSS, SAST, IoC or tool names.

The **default reader does not work with security**. A technical answer is not the neutral option: it moves the whole interpretation cost onto the reader. Lead in plain language, and let the technical layer carry the depth, evidence and identifiers. This is the default behaviour (`SKILL.md` §8.2, R12), not a mode the user has to ask for.

Tone: respectful, direct, without alarmism and without treating the person as incapable. Use short sentences and explain each technical term the first time it appears.

---

## 2. Standard response order

Adapt the size to the request, but preserve this order:

1. **Summary:** what was observed and whether it requires attention now.
2. **Practical meaning:** what could happen, in plain language, without claiming it happened.
3. **What we know / what still needs confirmation:** separate local evidence, possible impact and unknown facts.
4. **Next safe step:** one concrete action, preferably read-only, and what it will confirm.
5. **Technical details:** sources, CVE/CVSS, paths, lines and commands — after the summary or under a subheading.

For multiple findings, show up to three priorities first; say how many additional items exist and make the full list available without omitting relevant findings.

### 2.1 Mandatory pattern for vulnerabilities

When the subject is a vulnerability — CVE, outdated library, code flaw, insecure configuration or exposed service — **always** answer the same three questions, in this order:

1. **What it is** — the flaw in plain language, then how it happens (the input, configuration or condition, the affected part and the exposure). Identifier and source only afterwards; no attack walkthrough.
2. **What it can harm** — the concrete impact, who could cause it and what is still unconfirmed. Separate possible impact from confirmed compromise.
3. **How to fix and prevent** — the fix first (patch, configuration or code), then prevention (process, test, monitoring), with effort, risk and rollback.

In Portuguese: **O que é a falha**, **O que pode prejudicar**, **Como corrigir e prevenir**. The complete model, the patch-first rules and a worked example are in `references/vulnerability-standard.md`. Do not replace the three answers with a list of CVEs, CVSS scores and tool names.

### 2.2 Two layers, plain first

Every answer has a **plain layer** and a **technical layer**, in that order:

1. **Plain layer (first).** One to three short sentences: what was checked, whether it needs action now, what it means for the reader and the one thing to do. No identifier, file path, tool name or severity code. Each finding adds one "so what?" sentence in ordinary words, with the concrete consequence and who could cause it. Severity becomes an action level: solve today / this week / this month / later.
2. **Technical layer (after).** The proof for each item: evidence, `file:line`, CVE/GHSA, CVSS, sources with dates and commands, under a clear subheading. The three answers for a vulnerability stay in plain words; the identifiers and evidence are what move here.

The two layers must agree. The plain layer never hides, softens or adds a finding: the technical layer is delivered in full, and the limits and gaps (`not_evaluated`) are also stated in plain words. When the reader is the developer who can audit the output, `plain-language.md` defines the developer contract — the plain layer still leads the answer. See `SKILL.md` §8.2 and R12.

---

## 3. Translating common terms

| Technical term | Explain it like this |
|---|---|
| CVE | public identifier for a security flaw |
| Dependency | third-party library or package used by the project |
| Lockfile | file that records the exact versions installed by the package manager |
| CVSS / severity | estimate of the technical severity of the flaw, not confirmation of risk to this system |
| Priority | what is worth investigating or fixing first in this environment |
| KEV | CISA catalog of flaws with confirmed exploitation in some context; it does not prove an attack against this system |
| EPSS | estimate of the probability of exploitation; it does not prove the system is affected or was attacked |
| SAST / static analysis | search for suspicious patterns in code without running the application |
| IoC | signal that can help look for suspicious activity, not standalone proof of compromise |
| "Vulnerable" | version/range associated with a flaw; practical exposure still depends on usage, configuration and environment |
| Network port | numbered channel a service uses to receive connections; the port alone does not identify which application is behind it |
| "Listening on `0.0.0.0`" | the service accepts connections on every network interface of the host, not only from the machine itself; this does not prove the internet can reach it |
| Public firewall rule | the firewall you inspected allows connections from that source/port; another network layer may sit in front of the host |
| Development server | service used to build/test an application; it should not be considered ready for public exposure without validation |
| Vite / Node.js | Vite is a common web development tool; Node.js is the program that can run it. Port 5173 suggests Vite, but does not confirm the service identity |
| SSH tunnel | encrypted connection that forwards a local port to a server; it can provide private access without exposing the service to the whole internet |
| SQL | language the application uses to ask the database to read or change information |
| SQL injection | when text received by the application ends up being interpreted by the database as part of the command instead of as data |
| Prepared / parameterized query | way of sending the command and values separately so the database treats the input as data |
| Advisory | notice published by a vendor or security database about a known flaw |
| Token | secret credential that can grant access to a service or API; do not reveal the value in the report |
| `composer.lock` | PHP file that records the exact versions of the libraries selected for the project |
| `^1.36` in Composer | version constraint: allows compatible versions within the 1.x series; it does not mean any fixed version can be used |
| Runtime | version of the program actually running on the server, which may differ from the one recorded in the project |
| Method such as `Carbon::setLocale` | function specific to a library; explain in words what it does and only then show the method name |
| Remote code execution (RCE) | when someone can make the server run commands remotely, without needing an account or password |
| SAPI | the way PHP receives each request (for example, embedded in the web server or in a separate process); in practice, it defines the path an attack would take |
| PHP-FPM / FastCGI | way of running PHP to serve the web server; the "pool" is the set of processes that execute PHP and serve requests |
| Vhost | configuration of a site inside nginx/Apache: domain, ports and where the connection is forwarded |
| Reverse proxy | program (for example, nginx) that receives the public connection and forwards it to the internal service |
| `artisan serve` | Laravel's built-in server, made for development; it lacks the preparation expected of a production service |
| OOM | short for "out of memory": the process consumes all available RAM and the system terminates the service |
| ASLR / SYN cookies | kernel protections against memory exploitation and connection exhaustion; "enabled" means the protection is on |
| Database `bind-address` | address where the database accepts connections; `0.0.0.0` means all interfaces, not just the machine itself |
| XSS (script injected into the page) | when content submitted by one person is displayed on another person's screen without handling and the browser executes it as code |
| JWT | signed credential the site stores to keep the session; if someone else obtains it, they act as the user |
| `localStorage` | browser area where the site stores data; any script running on the page can read it |
| SSRF | when the application is induced to make a request to an address chosen by the attacker, including internal ones |
| ReDoS / denial of service | malformed input that makes processing hang or consume resources until the service stops responding |
| FIM / EDR | tools that record file changes (FIM) or suspicious host behavior (EDR); without them, only what remains in the logs can be proven |

Avoid acronyms in headings. If an acronym is necessary, write its meaning on first mention.

**Do not stack jargon.** Give the consequence in plain language first; leave terms such as bind, interface, proxy, HMR, source map and socket for a technical section, and include only those that help the decision. Do not list a tool's hypothetical capabilities as if they were present: explain that they depend on configuration and propose a check to confirm them.

For external facts (CVE/advisory, fixed version, support or severity), cite a direct link to the source and the retrieval date. An ID such as `CVE-...` or `GHSA-...` alone is not sufficient citation. If you did not verify the source, say so and do not present the claim as confirmed.

**Active exploitation is a claim about the world, not about this host.** "It is in the KEV catalog" means CISA recorded exploitation in some context; it does not mean this server was attacked. Write "there is known active exploitation of this flaw" and keep "there is no sign of attack on this host" separate — when that has not been verified, say it has not been.

---

## 4. Distinguish evidence, hypothesis and conclusion

Use explicit wording:

- **Confirmed in the files analyzed:** the dependency/version/line was found.
- **Possible impact:** what can happen if the described condition is true.
- **Not yet confirmed:** use of the vulnerable feature, public exposure, a real secret, an active account, the production version or exploitation.
- **Not observed:** something the tool looked for and did not find within the declared scope.
- **Not assessed:** something the tool did not check.

Do not convert:

- "the value looks like a secret" into "a secret leaked";
- "CVE associated with the version" into "the application is exploitable";
- "no alert in the log analyzed" into "there was no attack";
- "finding absent from the second report" into "fixed in production";
- "exit code 3" into "the tool failed" — explain that, in this skill, it usually means a high/critical finding.

**A verdict has scope.** "No sign of compromise" applies to the declared window, sources and coverage. Prefer "nothing found in the logs for {window}, with this coverage" over "the server is secure" or "stable". If a known open risk exists — for example, a production flaw still without a fix — it belongs in the same sentence as the verdict, not at the end of the report.

**An IP is not an identity.** The source address shows where the connection came from, not who the person was. Write "consistent with the IPs used by your team" and say what would confirm authorship (key, account, device). Do not write "all from your IPs" as if that proved legitimacy.

---

## 5. Action level instead of a standalone label

If you use critical/high/medium/low, explain what that implies:

| Action level | Explanation to the user |
|---|---|
| Act now | evidence is strong enough and potential impact is high; contain or escalate per the runbook, without deleting evidence |
| Investigate next | there is a relevant risk, but exposure or use still needs confirmation; run the indicated check before changing anything |
| Plan the fix | risk identified without a sign of immediate urgency; test the change and agree on a window/owner |
| Monitor | lower-impact signal or a restricted condition; record the reason and reassess if the context changes |

Do not invent SLA deadlines. If there is no policy or context, propose a relative order ("before the medium items"), not an arbitrary date.

---

## 6. Recommendations for non-specialists

- Give **one main next step**, with its goal and expected result. If there is a choice, recommend one option and put the alternative in a single line.
- Identify whether the command is read-only, uses the network, writes a report or changes a service — and whether it requires root/sudo.
- **State the effort and the horizon:** a fix that takes minutes, a maintenance-window change or a project lasting weeks. Migrating an unsupported runtime is a project, not a same-day fix; do not present the two as equivalent.
- **Every recommendation that removes a protection** needs the side effect and the reversal condition in the same sentence. Example: `memory_limit=-1` avoids the exhaustion predicted by the attack, but allows a single request to consume all RAM and bring the server down — record the previous value and the criterion for reverting.
- Do not offer a dependency upgrade as if it were risk-free. Explain compatibility, testing and rollback; wait for authorization before executing.
- For a suspected secret, first confirm without revealing the value; rotate only after assessing whether it is real and which services depend on it.
- For production, do not confuse the local repository with what is deployed. Say what still needs to be compared.
- If the person needs to involve another team, say which specialty/role and which question to bring — without offloading the entire analysis.

---

## 7. Posture report with many findings

A server audit usually produces 8 to 12 findings. Do not deliver them all with the same weight: a non-specialist needs to know what to do **today**.

1. **Summary for you** — 2–4 lines with the main risk, in plain words, and whether it is urgent.
2. **Priority of fixes** — the §7.1 plan. In a short report, show only the bands that have an item; in a full audit, use P0–P3. It is part of the first answer, not a follow-up the user has to request.

3. **At most three detailed findings** in the §2 pattern.
4. **Remaining findings** in a one-line-per-item table (level, finding, action, evidence), omitting none.
5. **What is working well** — 3 to 6 correct controls, when the audit covered the topic. This calibrates the reading and prevents the conclusion that "everything is wrong".
6. **External sources** — four-column table; without a filled link, the fact leaves the table and becomes "unverified".

| Fact | Source | Link | Retrieved |
|---|---|---|---|

7. **Confirmed, possible and unverified** — and what each gap prevents concluding.
8. **Next safe step** — one main action.

Additional rules:

- If several findings share the same level, say which comes first and why: equal level is not equal priority. Order by exposure and effort.
- Do not use a configuration score as the measure of risk when an unsupported runtime exists: explain what the number measures and what it leaves out.
- If the main risk **has no fix**, say so in the first line and separate containment (today) from migration (project).
- If two numbers seem to contradict each other (for example, 46 banned IPs and none active now), explain it in one sentence — expired bans, a different window, a filter applied. An unexplained number becomes doubt about the rest of the report.

### 7.1 Priority of fixes

A severity list tells the reader what is bad. The priority plan tells them what to do, in what order, starting today. It belongs in the first answer after the analysis — a log triage, an audit or a combined project+server run — and it is built only from findings that passed validation.

**Criterion — real reachability + blast radius + fix effort.** Apply it in that order:

| Factor | Question | Effect |
|---|---|---|
| **Reachability** | Can an attacker outside the trust boundary reach the affected process, route or function *now*? | A confirmed exposed port outranks a critical CVE whose vulnerable function is never called |
| **Blast radius** | If reached, what does it give: host control, account takeover, data, availability? | Sets the ceiling, not the position |
| **Effort** | Minutes, days or a maintenance window; and the risk of the fix itself | Decides the band and whether it needs approval |

Severity is not the sort key. A CVSS 9.2 with a verified disabled path, a build-time toolchain CVE in a static artifact, or a library the code never calls is **not** P0; it is listed under *what I would not prioritize*, with the reason. This is the difference between a risk-ranked plan and a scanner dump.

#### Bands

| Band | Entry condition | Default deadline |
|---|---|---|
| **P0 — today** | Active external exposure to a privileged process, or a credential already usable; fix in minutes; rollback trivial | Same day |
| **P1 — this week** | Surface reduction with no code change | Seven days |
| **P2 — this month** | Structural debt or a hard date: closed major, EOL runtime, pending kernel/reboot, patch batch | The date or a scheduled window |
| **P3 — this quarter** | Robustness, not current exposure | The quarter |

#### Columns

P0 and P1 need a rollback, because the reader is being asked to change a live system:

| # | Action | Why (finding + reachability) | Risk / rollback |
|---|---|---|---|
| 1 | {one imperative action, target named} | {the finding, its origin and the fact that makes it reachable} | {residual risk; how to undo, in one step} |

P2 and P3 need the deadline or the dependency instead:

| # | Action | Why (finding + reachability) | Deadline / observation |
|---|---|---|---|
| 8 | {one action} | {finding; what blocks it} | {date, or "with item N", or the window requirement} |

Rules:

- One action per row, imperative, with the target named. "Fix the server" is not an item.
- The *why* cites the finding's `origin`/`validation_status` and the reachability fact. It does not restate CVSS and does not invent a new finding (R8, R10).
- A change that removes a protection states the side effect and the rollback (R7, §7). "Close the external port" is only safe to recommend when the traffic path was traced and the rollback is one rule.
- An item that needs root, a maintenance window or a vendor is still listed, marked *manual* or *needs window*. Dropping it hides work the reader must schedule.
- No padding: 2 to 12 items, most important first. With one or two findings, collapse to "do this now / then this"; do not emit empty bands. With zero findings, say what was checked and that there is no plan to give.

#### What I would not prioritize

Mandatory whenever a high-severity item is deferred. It is the section that stops a reader from treating CVSS as the order:

| Item | Why not now |
|---|---|
| {CVE / finding, with CVSS if quoted} | {not reached by this code; build-time only; path disabled; already fixed; folded into the {major} migration} |

Follow it with one short paragraph: where the P1/P2 line was drawn and why, and how many items are waiting on a window. If a deferred item is a real risk under a condition, name the condition — do not hide it.

#### Closing

End with one explicit authorization request for the first P0 item: the exact command or change, whether it needs root, the rollback, and the statement that nothing has been executed. If the item is manual, say who must run it. A positive answer authorizes preparing the proposal at the action gate, not executing it.

#### Sanitized example

```markdown
### Priority of fixes

Criterion: real reachability + blast radius + fix effort. A CVSS critical
that is not reachable in this code appears at the end, not first.

**P0 — today**

| # | Action | Why | Risk / rollback |
|---|---|---|---|
| 1 | Close the preview port in the firewall and stop the preview server | A second service, outside the reverse proxy, was reachable from the internet and ran as root; confirmed from outside | Low: the site enters through the proxy, so the external port is not in the path. Rollback: reopen the rule |

**P1 — this week**

| # | Action | Why | Observation |
|---|---|---|---|
| 2 | Add HSTS, X-Content-Type-Options and Referrer-Policy; `server_tokens off` | No HSTS today, so SSL-strip is possible; the banner advertises the exact server version | Start HSTS with a short max-age; it is hard to reverse |

**P2 — this month**

| # | Action | Why | Deadline |
|---|---|---|---|
| 3 | Move the web framework to the next supported major | The installed major left security support; most advisories have no fix in it | Before the next feature |

**What I would not prioritize**

| Item | Why not now |
|---|---|
| CVE-… (CVSS 9.x) | The vulnerable function is not called by this code; folded into item 3 |
| Frontend build-tool CVE | Build-time only; the deployed artifact is static |

The P1/P2 line is the difference between a configuration change and a
migration that needs a test window. One item is waiting on that window.

Nothing has been executed. To start P0 item 1, I need your explicit
authorization to change the firewall and stop the preview process; the
rollback is reopening the rule.
```

---

## 8. Example: turning a finding into a useful explanation

### Form data concatenated into a query

> **In plain terms:** the program takes the text typed into the form and inserts it directly into the instructions it sends to the database. An apostrophe in a name such as "D'Ávila" can break the registration. Malicious input could also be interpreted as part of the instructions — this is called SQL injection.
>
> **What I confirmed:** the code builds the statement this way. I did not try to exploit the flaw; therefore, there is no evidence that anyone changed or read data.
>
> **Next safe step:** change the code to send the form values separately from the command (parameterized query) and review similar operations. This requires testing, because other registration errors may exist.
>
> **Technical detail:** `Cliente.php:54–61`; values concatenated into the `INSERT` without parameters. Exploitation not tested.

### Possible token in the code

> **In plain terms:** I found text that may be an access key for a service. The value was hidden and was not tested; we do not yet know whether it is real or valid.
>
> **Next safe step:** confirm with the service owner, without publishing or sending the value. If it is active, plan the rotation and update where the application uses it.
>
> **Technical detail:** file and line may be cited; never reproduce the token.

### Dependency and external advisory

> **In plain terms:** the file that pins the project's libraries records {library} at version {version}. The vendor published an advisory about a flaw that may affect that version; this does not prove the vulnerable path is used or that the flaw was exploited.
>
> **What still needs confirmation:** whether the application calls the affected feature and whether the same version is running in production. The fixed version must respect the range allowed by the package manager; do not recommend a downgrade or an incompatible upgrade.
>
> **Source:** [{vendor/advisory}]({direct URL}) — retrieved on {date}.
>
> **Technical detail:** {CVE/GHSA}, {file:line or package@version}, affected/fixed range and reachability condition.

### Exposed development port

> **In plain terms:** a network port is an entry channel for a service. On this host, a program is accepting connections on port 5173, and the firewall rule inspected allows that traffic. This increases the access surface, but still does not prove that someone outside can reach it.
>
> **Why it deserves attention:** port 5173 is common on web development servers, which are used to test the site and should not be assumed safe for public use. If that is the case, depending on configuration, the service may reveal parts of the site's internals or expose development features. I have not yet confirmed which application it is, what it serves or whether the external connection works.
>
> **Next safe step:** identify the process and confirm with the owner whether it needs to receive external connections. If not, plan to restrict it to the machine/private network or remove the public rule. Do not stop the process or change the firewall before confirming the impact and approving the change.
>
> **Technical detail (optional):** `0.0.0.0:5173` means listening on all IPv4 interfaces; 5173 is common with Vite, but does not identify the service by itself. Internet reachability also depends on the external firewall/network.

The example must be adapted to the evidence: do not say a rule is public if you only read the local configuration; do not claim external access without an authorized check; do not attribute the port to Vite without identifying the process.

### A whole answer: plain layer first, technical below

A report that opens with identifiers and paths is the common failure. The same findings, reordered:

**Too technical — the reader has to decode everything before knowing whether to worry**

> `composer audit` exit 1; {flaw id} (CVSS 9.2) in `laravel/framework` 11.x; SSRF/RCE in a spreadsheet library; `npm audit` 191 findings (4 critical, 128 high); two routes without `auth`; a stored-XSS sink in a component.

**Plain layer first — same findings, in the order the reader needs**

> Your system has a few serious problems, and one of them is urgent. The token that keeps people logged in runs on a version of its framework that no longer receives security fixes, and a published flaw in it can let someone skip the login. Separately, two addresses that show history answer anyone, with no login. Most of the front-end warnings are in tools used only to build the site and never reach a visitor — four of them do, and those count.
>
> **Do today:** {the first concrete action and its rollback}. **This week:** {the next}. **This month:** {the next}.
>
> **What I did not check:** the production server (not accessed) and the build toolchain (not run).

**Technical layer — proves the plain layer**

> One answer per vulnerability (what it is and how it happens, what it can harm, how to fix and prevent), each with `file:line`, the flaw identifier, CVSS, source and date; the priority plan in §7.1.

The plain layer states the effect and the order; the technical layer proves it. Neither replaces the other, and the findings, counts and gaps are identical in both.

### Too technical

> `GHSA-...`, CVSS 8.9, package X version Y. Upgrade to Z. KEV absent.

### Clear and faithful to the evidence

> **What I found:** the project pins a version of package X that appears in a vendor security advisory. This confirms the version in the dependency file, but does not yet confirm that the affected function is used or that the same version is in production.
>
> **Why it matters:** under certain conditions, the flaw may allow {impact described by the source}. I found no evidence of exploitation in the data analyzed; that does not rule out activity outside that scope.
>
> **Next safe step:** confirm whether the application uses that function and compare the lockfile with the deployment. After that, plan the compatible upgrade with testing and rollback.
>
> **Technical detail:** {CVE/GHSA, affected range, fixed version, CVSS, source and date}.

---

## 9. Checklist before sending

- [ ] Does the first part answer "what does this mean for me?"
- [ ] Does the answer open with a plain-language layer — no CVE, CVSS, file path, tool name or severity code — before any technical detail (§2.2, R12)?
- [ ] Does every finding carry one "so what?" sentence in ordinary words, with the concrete consequence and who could cause it?
- [ ] Is there exactly one recommended action for today, with effort and root requirement?
- [ ] When there are multiple findings, is there a Priority of fixes plan ordered by reachability and effort, not CVSS, with a "what I would not prioritize" table for any deferred high-severity item?
- [ ] Does the plan end with the authorization request for the first P0 item and the statement that nothing has been executed?
- [ ] Does every recommendation that removes a protection state the side effect and how to revert it?
- [ ] Does the report separate containment from the definitive fix when there is no patch?
- [ ] Does the sources table have a link, not just a name and a date?
- [ ] Are observed fact, possible impact and hypothesis separated?
- [ ] Were acronyms explained or moved to technical details?
- [ ] Were database, dependency and credential terms translated without removing the useful identifiers?
- [ ] Do external facts include a direct URL and retrieval date?
- [ ] Was severity not confused with confirmed exploitation?
- [ ] Is the next step specific and safe for someone who may not be a specialist?
- [ ] Is it clear what was not verified?
- [ ] Were secrets, password hashes or unnecessary personal data left out?
