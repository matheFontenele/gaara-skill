#!/usr/bin/env python3
"""Compare Gaara JSON reports by stable finding identity."""
import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path


def _first(finding, field):
    evidence = finding.get("evidence") or []
    if not isinstance(evidence, list) or not evidence or not isinstance(evidence[0], dict):
        return ""
    return evidence[0].get(field, "") or ""


def _excerpt(value):
    value = re.sub(r"\[REDACTED[^\]]*\]", "", str(value), flags=re.I)
    return " ".join(value.split())


def stable_key(finding) -> tuple:
    """Identity uses category, whitespace-normalized title, evidence basename/locator, excerpt digest."""
    source = str(_first(finding, "source"))
    excerpt = _excerpt(_first(finding, "excerpt"))
    digest = hashlib.sha256(excerpt.encode("utf-8")).hexdigest()[:12]
    return (finding.get("category", ""), " ".join(str(finding.get("title", "")).split()),
            Path(source).name, _first(finding, "locator"), digest)


def _load(path):
    try:
        with open(path, encoding="utf-8") as stream:
            report = json.load(stream)
        if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
            raise ValueError("report must contain a findings list")
        return report
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"{path}: {exc}") from exc


def _metadata(report):
    scan = report.get("scan") or {}
    return {key: scan.get(key) for key in ("tool", "id", "finished_at", "target_commit") if key in scan}


def _counts(report, key):
    return dict(sorted(Counter(str(f.get(key, "unknown")) for f in report["findings"]).items()))


def compare(before, after):
    b = {stable_key(f): f for f in before["findings"]}
    a = {stable_key(f): f for f in after["findings"]}
    added_keys, removed_keys = a.keys() - b.keys(), b.keys() - a.keys()
    shared = a.keys() & b.keys()
    reclassified = []
    for key in sorted(shared):
        old, new = b[key], a[key]
        if any(old.get(k) != new.get(k) for k in ("severity", "confidence")):
            reclassified.append({"before": old, "after": new,
                                 "before_values": {k: old.get(k) for k in ("severity", "confidence")},
                                 "after_values": {k: new.get(k) for k in ("severity", "confidence")}})
    return {"added": [a[k] for k in sorted(added_keys)], "removed": [b[k] for k in sorted(removed_keys)],
            "reclassified": reclassified, "persistent": len(shared) - len(reclassified),
            "counts": {"before": {"severity": _counts(before, "severity"), "category": _counts(before, "category")},
                       "after": {"severity": _counts(after, "severity"), "category": _counts(after, "category")}},
            "metadata": {"before": _metadata(before), "after": _metadata(after)},
            "limitations": ["Identity uses category, normalized title, evidence file basename, locator, and excerpt hash.",
                            "A removed finding is not thereby proven to be a false positive.",
                            "Different scanner versions or target commits may explain changes; a reduction is not necessarily an improvement."]}


def _source(f):
    return f"{Path(str(_first(f, 'source'))).name}:{_first(f, 'locator')}"


def markdown(result):
    before, after = result["metadata"]["before"], result["metadata"]["after"]
    lines = [f"# Report comparison: {before.get('id', 'unknown')} → {after.get('id', 'unknown')}",
             f"Targets: `{before.get('target_commit', 'unknown')}` → `{after.get('target_commit', 'unknown')}`", "",
             f"Persistent: **{result['persistent']}**", "",
             f"Counts: before severity `{json.dumps(result['counts']['before']['severity'])}`, category `{json.dumps(result['counts']['before']['category'])}`; after severity `{json.dumps(result['counts']['after']['severity'])}`, category `{json.dumps(result['counts']['after']['category'])}`.", ""]
    for name in ("added", "removed"):
        lines += [f"## {name.title()} ({len(result[name])})", "", "| Title | Category | Severity | Source:locator |", "|---|---|---|---|"]
        for f in result[name]:
            lines.append(f"| {f.get('title', '')} | {f.get('category', '')} | {f.get('severity', '')} | {_source(f)} |")
        lines.append("")
    lines += [f"## Reclassified ({len(result['reclassified'])})", "", "| Title | Category | Severity | Source:locator |", "|---|---|---|---|"]
    for item in result["reclassified"]:
        f = item["after"]
        lines.append(f"| {f.get('title', '')} | {f.get('category', '')} | {item['before_values'].get('severity')} → {item['after_values'].get('severity')} | {_source(f)} |")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--format", choices=("json", "md"), default="json")
    args = parser.parse_args()
    try:
        result = compare(_load(args.before), _load(args.after))
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(markdown(result) if args.format == "md" else json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
