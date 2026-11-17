<!-- gaara-module
id: security-communication
version: 2.0.0
requires: [finding-schema, severity-matrix]
scripts: []
-->

# Security Communication in Plain Language

> Response standard for people responsible for a project or server who do not work with security every day. The goal is to enable a safe decision — not to simplify until precision is lost.

---

## 1. Principle

Explain first **what this means for the system and which decision is needed**. Then offer evidence and technical detail. Do not assume familiarity with CVE, CVSS, lockfile, KEV, EPSS, SAST, IoC or tool names.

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

When the subject is a vulnerability — CVE, outdated library, code flaw, insecure configuration or exposed service — **always** use the four blocks below, in this order:

1. **What it is** — the problem in plain language; identifier and source only afterwards.
2. **How it happens** — required condition, affected part and exposure, without an attack walkthrough.
3. **What the impact is** — what can be affected and what is still unconfirmed.
4. **How to prevent or remediate** — separate prevention from remediation, with effort, risk and rollback.

The complete model, with examples and a checklist, is in `references/vulnerability-standard.md`. Do not replace the four blocks with a list of CVEs, CVSS scores and tool names.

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
2. **Horizon plan** — at most three rows:

| When | Action | What it reduces | Effort / owner |
|---|---|---|---|
| Today | {one containment action} | {concrete risk} | {minutes; needs root?} |
| This week | {…} | {…} | {…} |
| This month or project | {…} | {…} | {weeks; needs a window} |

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
- [ ] Is there exactly one recommended action for today, with effort and root requirement?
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
