---
name: plain-language
description: Response contract for developers without a security background. Load when the audience is app/host profile, vibe-coded or AI-generated code, or when the user asks "is my app safe?".
---

# Plain language for developers

> **Who is reading.** The default reader of a Gaara answer does not work with security (`SKILL.md` §8.2, R12): the plain layer leads and the technical layer follows. This file is the contract for when the reader **can** audit the output — a developer — so the wording rules below apply, but a non-technical reader never gets the developer layout. When the reader cannot audit the output, `security-communication.md` governs the order and the wording; load both.

The reader can code and cannot audit a security report. They will not check your
evidence, so the report itself has to carry its limits. Anything that reads like
a clean bill of health is a defect, even when every finding is correct.

Load this together with the route reference (`appsec-assessment.md` for a
repository, `detection-playbook.md` for logs). It changes **wording and order**,
never the findings, the taxonomy or the evidence rules.

## 1. The order is the product

```
1. What I checked            — two lines, no jargon
2. What I did not check      — before the findings, never after
3. Fix today                 — at most three places, each with file:line and the consequence
4. The rest                  — table, with any urgent row labelled and explained
5. Next step                 — one action, read-only unless approved
```

`not_evaluated` already exists in the schema. In this audience it is not an
annex: it is the **first** substantive section. A report that opens with
findings teaches the reader to stop reading after them.

## 2. One line is one place

Two scanners can describe the same line in different words: `app_surface` calls
it a public variable, `data_exposure` calls it a service role key in the
browser. Count the **line** once and keep both claims under "The same line was
also reported as". Counting the same problem twice inflates the headline and
files the same severity in two sections — one expanded as urgent, one in the
table — which is the fastest way to lose a reader's trust.

The counts must match what the reader sees. If the fix section expands three
places and two more urgent ones are in the table, the table says so.

## 3. Lead with the gap, not the score

| Say | Do not say |
|---|---|
| "Nothing was found in what was checked. That is not the same as safe." | "Your app is secure." / "No risks found." |
| "Git history was not scanned; a key removed in a later commit is still there." | "No secrets in the repository." |
| "No package was checked against public vulnerability lists (offline run)." | "Dependencies are fine." |
| "This policy is absent, so the table has no declared access control." | "Your database is exposed." |
| "Someone with read access to the repo can use this key." | "Potential unauthorized access vector." |
| "Rotate the key at the provider; deleting the line does not revoke it." | "Remediate the finding." |

Severity in plain words:

- **critical** — someone can take over the account or the data with what is public now.
- **high** — same, with one extra step or a narrower condition.
- **medium** — a door is unlocked but the building is not on fire; fix this week.
- **low** — hygiene; batch it.

Do not translate severity into "you are at risk". Translate it into **what
someone would have to do**, and say what is not known.

## 4. Each finding needs a consequence sentence

No finding ships without one plain sentence answering "so what?":

- "Anyone with the repository can charge this Stripe account until the key is revoked."
- "A `.env` that git does not ignore is one `git add .` away from being published."
- "This dependency has a published flaw; whether your code calls the affected function was not checked."

If you cannot write that sentence, the finding is not ready: either the evidence
is missing or the finding is noise. Do not pad it with "may potentially".

## 5. Language rules

- No CVE, CVSS, GHSA, OWASP code or MITRE ID in a title. Put it in the technical line.
- No "attack vector", "threat actor", "exploit chain", "lateral movement" unless the
  user used the term first.
- No sentence that ends in "safe", "secure", "clean" or "protected" without an
  explicit scope: "checked X, not Y".
- Define a term once, in parentheses, then use it. `RLS (row level security — the
  rule that decides which rows each user can read)`.
- One action per finding. Three findings with the same fix become one finding.
- Numbers come from the report. If the report has no number, write "not measured".

## 6. Zero findings

Zero is a valid result and the most dangerous one to report badly:

```
Nothing was found in 412 files checked for committed credentials.
This does not cover git history, files ignored by git, or credentials
that do not match a known format. See the gap list.
```

Never: "all clear", "you can ship", "security approved", "no vulnerabilities".
Ship/no-ship is a decision for the owner, based on scope and risk acceptance.

## 7. Known false positives to avoid in this audience

| Pattern | Why it is not a finding |
|---|---|
| Supabase `anon` key (JWT with `"role":"anon"`) | public by design; it ships to the browser |
| Firebase web API key (`AIza…` in client config) | public by design unless key restrictions are missing |
| `NEXT_PUBLIC_*` variable | compiled into the client on purpose |
| `sk_test_…`, `pk_test_…` | test credentials, no live money |
| `<your-key>`, `changeme`, `xxxx` | placeholder |
| `process.env.X` / `os.environ["X"]` | a reference, not a value |
| `.env.example` with empty values | documentation |

Reporting any of these as a leak destroys trust faster than missing a real key,
because the reader can check it in one search and find you wrong.

## 8. Report shape for `assessment_report.py`

```bash
python3 scripts/assessment_report.py --input repo=secrets.json \
    --input deps=deps.json --audience developer --format md
```

`--audience developer` reorders the Markdown: checked → **not checked** → fix
today → the rest → next step. It also groups claims that point at the same
`file:line` into one place, so "8 findings" never becomes "8 problems" when two
scanners described the same line. `--format json` is unaffected: the JSON stays
audience-neutral so the same report can be validated and then rendered twice.

If the audience is mixed (a founder and a developer), produce the developer
report and keep the analyst report as the annex. Do not merge both voices into
one document: the gap section loses its force.

## 9. Before delivering

1. Every finding has `file:line` (or a named check) and one consequence sentence.
   Two findings on the same line share one heading and one count, and each of
   them is still named.
2. The "what I did not check" section is non-empty and above the first finding.
3. No sentence claims safety, and no CVE appears in a title.
4. Anything written by you, not by a scanner, is labelled as reasoning and left
   out of the counts — unless you read it at a `file:line` and quoted the line,
   in which case it is `agent-confirmed`, enters the counts, and is verified
   with `validate_report.py --root`.
5. The next step is a single action, and it says whether it changes anything.
