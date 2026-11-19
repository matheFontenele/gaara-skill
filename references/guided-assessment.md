<!-- gaara-module
id: guided-assessment
version: 2.0.0
requires: [security-communication, finding-schema, appsec-assessment]
scripts: [assessment_report.py]
-->

# Guided Assessment from Existing Reports

## Goal and limits

Use this routine when the person already has Gaara reports and needs to understand the whole picture: **what was found, what it may mean, what still needs confirmation and where to start**.

`assessment_report.py` is a report assembler, not a scanner. It reads only the specified JSON files, does not open the project or the host, makes no external queries and changes no system. The summary never replaces the original reports.

Findings declared as `origin: inferred` are listed in a separate section, outside the severity counts, and cannot carry an action that changes the system. `origin: agent-confirmed` (schema 1.3) is the middle case: the agent read the file and quoted the line, so the item is a fact and enters the counts — but the summary says so, and `validate_report.py --root` re-reads the quote. The assembler refuses a `1.2`/`1.3` report whose findings do not declare `origin`: without it, a hand-written finding and a scanner result look the same in the summary.

## Scoping

If the context is unclear, ask at most three items, for example:

1. Do the files represent the same project/host and the same assessment?
2. Which reports correspond to code, production or logs — and which environment is relevant?
3. Is the priority to decide what to investigate, plan fixes or prepare a communication?

Do not ask for this if it is already in the reports or the conversation. Do not conclude that reports with different dates, scopes or environments are directly comparable.

## Run the assembler

Pass the JSON files already generated. Labels help identify each input:

```bash
STATE="${XDG_STATE_HOME:-$HOME/.local/state}/gaara/reports"
python3 scripts/assessment_report.py \
  --input deps="$STATE/deps.json" \
  --input php="$STATE/php.json" \
  --input posture="$STATE/posture.json" \
  --input logs="$STATE/logs.json" \
  --format md --output "$STATE/assessment.md"
```

For integration, use `--format json`. `--input` can be repeated and accepts `label=file.json` or just `file.json`. The program exits with code 2 if a file cannot be read or has an invalid basic structure. Do not include paths that expose sensitive names in a shared terminal.

## How to interpret the output

- The summary groups findings and highlights up to three priorities; the rest remain in the JSON appendix and the original reports.
- Dependency findings with the same advisory, package and version are recognized across labels. Unique CVEs, records and occurrences are different counts.
- Findings without a stable public identity are kept by category, title and local reference within each label; they are not assumed to be the same event across sources.
- Priority reflects the severity recorded in the reports. KEV means known exploitation in some context, not that this system was attacked.
- Evidence references may indicate file and location, but the assembler does not copy excerpts. Consult the original JSON for redacted evidence and complete sources.
- Coverage and gaps are presented when structured in the report. "Not observed" does not mean "not assessed".

## Conclusion rules

1. Say "the provided reports record..." and identify the relevant dates/scopes.
2. Separate observed fact, possible impact and pending confirmation.
3. Do not declare compromise, exposure, exploitation, a production fix or global security based only on this summary.
4. Recommend one concrete check before an update, configuration change or secret rotation.
5. If the summary and the JSON disagree, review of the original reports prevails; fix the assembler before relying on it for a decision.

## Response format to the user

Start with the short summary in plain language. Then explain up to three priorities, what has not been assessed and one next safe step. Offer the technical appendix without dumping every record into the first response. Also follow `security-communication.md`.
