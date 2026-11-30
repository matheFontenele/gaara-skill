#!/usr/bin/env python3
"""Public-repo precision gate for ``php_audit.py``.

Runs the auditor against two pinned public trees and fails when the expected
sensitivity or precision changes. Read-only: it runs no scanner of its own,
opens no network connection and writes nothing.

Why these two targets:

* **DVWA** (``digininja/DVWA``) is deliberately vulnerable. It is the
  sensitivity side: a change that stops finding its real flows must fail.
* **Firefly III** (``firefly-iii/firefly-iii``) is a large application that is
  not vulnerable by design. It is the precision side: a change that starts
  reporting its framework code or its example configuration must fail.

The expectations are coupled to a commit, because the counts are a property of
the tree as much as of the tool. Re-pin both when the target moves.

The gate is not part of the automated suite: it needs two clones. Run it before
a release and after a change to the PHP auditor::

    python3 scripts/precision_gate.py \\
        --dvwa /tmp/gaara-baseline/DVWA \\
        --firefly /tmp/firefly-public-check

Exit code 0 means every expectation held; 1 means drift, printed as a diff.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
DEFAULT_AUDIT = ROOT / "php_audit.py"

# DVWA 502ac150: 34 findings in 3.9.0 minus the three label/test-token false
# positives fixed in 3.10.0 (dvwaPage.inc.php:685 and the two `userid:2`
# test tokens). The 5 critical and 12 high are the real flows; 14 medium are
# the intentional md5 password hashes.
EXPECT_DVWA = "31:5:12:14"
# Firefly III cb8f968: one low finding, the HIBP sha1 lookup. The fast hash is
# correct for k-anonymity; the residual log-level risk is why it is kept.
EXPECT_FIREFLY = "1:0:0:0"
FORBID_FIREFLY = "code/injection,code/rce"


def parse_expectation(value: str) -> dict[str, int]:
    """Parse ``total:critical:high:medium`` into named counts."""
    parts = [int(part) for part in value.split(":")]
    if len(parts) != 4:
        raise argparse.ArgumentTypeError(
            "expectation must be total:critical:high:medium")
    total, critical, high, medium = parts
    if total < critical + high + medium:
        raise argparse.ArgumentTypeError(
            "total is smaller than critical + high + medium")
    return {"total": total, "critical": critical, "high": high, "medium": medium}


def run_audit(php_audit: Path, target: Path) -> dict[str, Any]:
    """Run the auditor and return its JSON report.

    Exit 0 (no finding) and 3 (findings) are both success; anything else means
    the gate itself could not run and must not be reported as a pass.
    """
    proc = subprocess.run(
        [sys.executable, str(php_audit), str(target), "--format", "json",
         "--now", "2026-11-30T12:00:00Z", "--scan-id", "precision-gate"],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode not in (0, 3):
        raise RuntimeError(
            f"{php_audit} failed on {target} (exit {proc.returncode}): {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def evaluate(label: str, report: dict[str, Any], expected: dict[str, int],
             forbidden: set[str] | None = None) -> list[str]:
    """Return the list of drift messages; empty means the expectation held."""
    problems: list[str] = []
    counts = report.get("summary", {}).get("counts", {})
    actual = {"critical": int(counts.get("critical", 0)),
              "high": int(counts.get("high", 0)),
              "medium": int(counts.get("medium", 0)),
              "low": int(counts.get("low", 0))}
    actual["total"] = sum(actual.values())
    for key in ("total", "critical", "high", "medium"):
        if actual[key] != expected[key]:
            problems.append(
                f"{label}: {key} is {actual[key]}, expected {expected[key]}")
    if forbidden:
        for category in sorted(forbidden):
            hits = [item for item in report.get("findings", [])
                    if item.get("category") == category]
            if hits:
                problems.append(
                    f"{label}: {len(hits)} finding(s) in forbidden category {category}")
    return problems


def render(label: str, report: dict[str, Any], expected: dict[str, int]) -> str:
    counts = report.get("summary", {}).get("counts", {})
    return (f"{label}: total {sum(counts.values())} "
            f"({counts.get('critical', 0)} critical, {counts.get('high', 0)} high, "
            f"{counts.get('medium', 0)} medium, {counts.get('low', 0)} low); "
            f"expected {expected['total']} "
            f"({expected['critical']}/{expected['high']}/{expected['medium']})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="precision_gate.py",
        description="Fail when php_audit.py loses sensitivity on DVWA or gains false positives on Firefly III.",
    )
    parser.add_argument("--dvwa", required=True, type=Path,
                        help="path to a DVWA checkout at the pinned commit")
    parser.add_argument("--firefly", required=True, type=Path,
                        help="path to a Firefly III checkout at the pinned commit")
    parser.add_argument("--php-audit", type=Path, default=DEFAULT_AUDIT,
                        help=f"path to php_audit.py (default: {DEFAULT_AUDIT})")
    parser.add_argument("--expect-dvwa", type=parse_expectation, default=parse_expectation(EXPECT_DVWA),
                        help=f"total:critical:high:medium (default: {EXPECT_DVWA})")
    parser.add_argument("--expect-firefly", type=parse_expectation, default=parse_expectation(EXPECT_FIREFLY),
                        help=f"total:critical:high:medium (default: {EXPECT_FIREFLY})")
    parser.add_argument("--forbid-firefly", default=FORBID_FIREFLY,
                        help=f"comma-separated categories Firefly must not produce (default: {FORBID_FIREFLY})")
    parser.add_argument("--json", action="store_true", help="machine-readable result")
    args = parser.parse_args(argv)

    problems: list[str] = []
    evidence: list[str] = []
    try:
        dvwa = run_audit(args.php_audit, args.dvwa)
        firefly = run_audit(args.php_audit, args.firefly)
    except (OSError, RuntimeError, json.JSONDecodeError) as exc:
        problems.append(f"the gate could not run the auditor: {exc}")
        dvwa = firefly = None
    if dvwa is not None:
        evidence.append(render("DVWA (sensitivity)", dvwa, args.expect_dvwa))
        problems.extend(evaluate("DVWA", dvwa, args.expect_dvwa))
    if firefly is not None:
        forbidden = {item.strip() for item in args.forbid_firefly.split(",") if item.strip()}
        evidence.append(render("Firefly III (precision)", firefly, args.expect_firefly))
        problems.extend(evaluate("Firefly III", firefly, args.expect_firefly, forbidden))

    result = {"ok": not problems, "evidence": evidence, "problems": problems}
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for line in evidence:
            print(line)
        if problems:
            print("\nFAIL")
            for line in problems:
                print(f"- {line}")
        else:
            print("\nPASS: sensitivity and precision match the pinned expectations.")
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
