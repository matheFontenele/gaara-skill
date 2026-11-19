#!/usr/bin/env python3
"""Save an already-redacted Gaara log summary after explicit user consent."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import secrets
import stat
import sys
from datetime import datetime, timezone


def default_report_dir(env: dict[str, str] | None = None) -> Path:
    env = os.environ if env is None else env
    state_home = env.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(state_home).expanduser() / "gaara" / "reports"


def save_report(markdown: str, report_dir: Path, *, now: datetime | None = None) -> Path:
    if not markdown.strip():
        raise ValueError("the Markdown report is empty")
    if "\x00" in markdown:
        raise ValueError("the report contains a NUL character")

    report_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = report_dir.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise PermissionError("the report folder must be a directory owned by the current user")
    report_dir.chmod(0o700)

    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    prefix = "gaara-log-report-" + stamp.strftime("%Y%m%dT%H%M%SZ")
    payload = markdown.rstrip() + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    for _ in range(10):
        destination = report_dir / f"{prefix}-{secrets.token_hex(4)}.md"
        try:
            fd = os.open(destination, flags, 0o600)
        except FileExistsError:
            continue
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            destination.unlink(missing_ok=True)
            raise
        return destination
    raise FileExistsError("could not reserve a unique name for the report")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Save a Markdown log summary after explicit consent."
    )
    parser.add_argument(
        "--confirmed", action="store_true",
        help="confirms that the user authorized saving this redacted summary",
    )
    parser.add_argument(
        "--report", action="append", default=[], metavar="FILE.json",
        help="JSON report summarized here; refuses to save when it fails validation",
    )
    args = parser.parse_args(argv)
    if not args.confirmed:
        parser.error("saving requires --confirmed after explicit consent")

    if args.report:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from validate_report import load, validate_report  # noqa: PLC0415

        failures: list[str] = []
        for name in args.report:
            try:
                errors, _ = validate_report(load(Path(name)))
            except (OSError, ValueError) as exc:
                failures.append(f"{name}: {exc}")
                continue
            failures.extend(f"{name}: {error}" for error in errors)
        if failures:
            print("error: refusing to save a report that is not backed by evidence:",
                  file=sys.stderr)
            for failure in failures:
                print(f"  {failure}", file=sys.stderr)
            return 3

    try:
        destination = save_report(sys.stdin.read(), default_report_dir())
    except (OSError, ValueError) as exc:
        print(f"error saving report: {exc}", file=sys.stderr)
        return 1
    print(destination)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
