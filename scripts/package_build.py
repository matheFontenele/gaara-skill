#!/usr/bin/env python3
"""package_build.py — builds the archive a buyer receives, byte for byte.

Two builds of the same commit must produce the same file. That is the whole
point: `license_sign.py issue --package` records a sha256 in the license, and a
digest that changes between two builds of identical sources would make the
recorded value worthless. So every piece of metadata that usually varies — the
mtime, the owner, the gzip timestamp, the order of the entries — is fixed here.

What ships is an allowlist, not a denylist. `tests/` and `docs/` never travel
(tests carry fake credentials that trip scanners; docs carry planning), and
`assets/config.json` is excluded by name because it is the one file in the tree
that holds real configuration rather than an example.

A file that looks like a secret stops the build instead of being skipped
quietly: a `buyer.json`, a `.pem`, a `.key`, a `license-private*` file or a log
in the include set is a mistake someone will want to know about, not something
to hide.

Usage:
    python3 package_build.py
    python3 package_build.py --output dist
    python3 package_build.py --allow-dirty --skip-key-check

Exit codes: 0 built | 1 refused (see the message) | 2 usage.
"""

from __future__ import annotations

import argparse
import base64
import fnmatch
import gzip
import hashlib
import io
import os
import re
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import license_check as lc  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

# Shipped as-is. `docs/` and `tests/` are deliberately absent.
INCLUDE = ("SKILL.md", "LICENSE", "README.md", "CHANGELOG.md",
           "references", "scripts", "assets", "adapters")

SILENT_DIRS = {".git", "tests", "docs", "dist", "__pycache__", ".pytest_cache",
               ".venv", "venv", ".mypy_cache"}
SILENT_FILES = {"TODO.local.md"}
SILENT_PATHS = {"assets/config.json"}  # real configuration, not an example
ARTIFACT_GLOBS = ("*.pyc", "*.pyo", "*.swp", ".DS_Store")

# If one of these would ship, the checkout is wrong — stop.
SECRET_GLOBS = ("*.pem", "*.key", "license-private*", "buyer.json",
                ".env", ".env.*", "*.jsonl", "*.log", "id_rsa*")

REQUIRED = ("SKILL.md", "LICENSE", "scripts/license_check.py",
            "scripts/ed25519.py")
KEY_RELATIVE = "assets/license-public-key.txt"
MANIFEST = "MANIFEST.sha256"
# 1980-01-01T00:00:00Z, the epoch zip archives use. A zero mtime renders as
# 1969 in a file listing, which reads as a bug rather than as a decision.
FIXED_MTIME = 315_532_800
EXECUTABLE = 0o755
READABLE = 0o644
DIRECTORY = 0o755


def read_version(root: Path) -> str:
    """Reads `version:` from the frontmatter of SKILL.md, which is the only source."""
    text = (root / "SKILL.md").read_text(encoding="utf-8")
    block = ""
    if text.startswith("---"):
        end = text.find("\n---", 3)
        block = text[3:end] if end != -1 else ""
    match = re.search(r"(?m)^version:[ \t]*([0-9][0-9A-Za-z.\-]*)[ \t]*$", block)
    if not match:
        raise ValueError("SKILL.md has no `version:` line in its frontmatter")
    return match.group(1)


def _matches(name: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(name, pattern) for pattern in patterns)


def collect(root: Path) -> tuple[list[Path], list[str], list[str]]:
    """Returns (files to ship, notes about silent exclusions, reasons to refuse)."""
    files: list[Path] = []
    skipped: list[str] = []
    refusals: list[str] = []

    for entry in INCLUDE:
        path = root / entry
        if not path.exists():
            refusals.append(f"`{entry}` is missing from the checkout")
            continue
        if not path.is_dir():
            files.append(path)
            continue
        for current, dirnames, filenames in os.walk(path):
            dirnames[:] = sorted(name for name in dirnames
                                 if name not in SILENT_DIRS)
            for name in sorted(filenames):
                candidate = Path(current) / name
                relative = candidate.relative_to(root).as_posix()
                if name in SILENT_FILES or relative in SILENT_PATHS:
                    skipped.append(relative)
                    continue
                if _matches(name, ARTIFACT_GLOBS):
                    skipped.append(relative)
                    continue
                if candidate.is_symlink():
                    refusals.append(f"`{relative}` is a symlink; a package must "
                                    f"contain the bytes a buyer runs")
                    continue
                if _matches(name, SECRET_GLOBS):
                    refusals.append(f"`{relative}` looks like a secret and must "
                                    f"not ship; move it out of the checkout")
                    continue
                files.append(candidate)

    relative_names = {path.relative_to(root).as_posix() for path in files}
    for required in REQUIRED:
        if required not in relative_names:
            refusals.append(f"`{required}` would not be in the package")
    return files, skipped, refusals


def _entry(name: str, mode: int, size: int = 0,
           kind: bytes = tarfile.REGTYPE) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = mode
    info.size = size
    info.mtime = FIXED_MTIME
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    return info


def _manifest(files: list[Path], root: Path) -> bytes:
    lines = []
    for path in sorted(files, key=lambda item: item.relative_to(root).as_posix()):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(root).as_posix()}\n")
    return "".join(lines).encode("utf-8")


def build(root: Path, version: str, files: list[Path]) -> bytes:
    """Returns the exact bytes of the archive, with no timestamp and no owner in it."""
    prefix = f"gaara-{version}"
    directories: set[str] = {prefix}
    for path in files:
        parent = path.relative_to(root).parent.as_posix()
        while parent and parent != ".":
            directories.add(f"{prefix}/{parent}")
            parent = Path(parent).parent.as_posix()
            if parent == ".":
                break

    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=FIXED_MTIME,
                       compresslevel=9) as compressed:
        with tarfile.open(fileobj=compressed, mode="w",
                          format=tarfile.GNU_FORMAT) as archive:
            for directory in sorted(directories):
                archive.addfile(_entry(directory + "/", DIRECTORY, kind=tarfile.DIRTYPE))
            for path in sorted(files, key=lambda item: item.relative_to(root).as_posix()):
                data = path.read_bytes()
                executable = bool(stat.S_IMODE(path.stat().st_mode) & 0o111)
                info = _entry(f"{prefix}/{path.relative_to(root).as_posix()}",
                              EXECUTABLE if executable else READABLE, len(data))
                archive.addfile(info, io.BytesIO(data))
            data = _manifest(files, root)
            archive.addfile(_entry(f"{prefix}/{MANIFEST}", READABLE, len(data)),
                            io.BytesIO(data))
    return buffer.getvalue()


def git_state(root: Path) -> tuple[str | None, bool]:
    """Returns (short commit, dirty). A package nobody can rebuild is not deliverable."""
    try:
        commit = subprocess.run(["git", "-C", str(root), "rev-parse", "--short=7", "HEAD"],
                                capture_output=True, text=True, check=True).stdout.strip()
        status = subprocess.run(["git", "-C", str(root), "status", "--porcelain"],
                                capture_output=True, text=True, check=False)
    except (OSError, subprocess.CalledProcessError):
        return None, True
    if status.returncode != 0:
        return None, True
    return commit or None, bool(status.stdout.strip())


def check_key(path: Path) -> str:
    """Validates the public key the package ships and returns a short fingerprint."""
    raw = lc.decode_key(path.read_text(encoding="utf-8"))
    fingerprint = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return fingerprint[:16] + "…"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the versioned Gaara archive a buyer receives.")
    parser.add_argument("--root", default=str(ROOT), help="checkout to package")
    parser.add_argument("--output", default=str(ROOT / "dist"), help="where to write dist/")
    parser.add_argument("--allow-dirty", action="store_true",
                        help="build from a checkout with uncommitted changes")
    parser.add_argument("--skip-key-check", action="store_true",
                        help="build without the seller public key (internal only)")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    try:
        version = read_version(root)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    files, skipped, refusals = collect(root)
    commit, dirty = git_state(root)
    if dirty and not args.allow_dirty:
        refusals.append("the checkout has uncommitted changes, so the archive would "
                        "not match a commit; commit first or pass --allow-dirty")
    key_note = None
    if not args.skip_key_check:
        key_path = root / KEY_RELATIVE
        if not key_path.is_file():
            refusals.append(f"`{KEY_RELATIVE}` is missing: an archive without the "
                            f"public key cannot verify a license. Run "
                            f"`scripts/license_sign.py keygen`, or pass --skip-key-check")
        else:
            try:
                key_note = f"{KEY_RELATIVE}  {check_key(key_path)}"
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                refusals.append(f"`{KEY_RELATIVE}` is not a usable Ed25519 public "
                                f"key: {exc}")
    elif (root / KEY_RELATIVE).is_file():
        # The file still ships — only its verification was skipped. Saying
        # "not included" here would misdescribe the archive the buyer receives.
        key_note = f"{KEY_RELATIVE} shipped, not verified (--skip-key-check)"
    else:
        key_note = "NOT INCLUDED and the check was skipped: this archive cannot verify a license"
    if refusals:
        print("refusing to build:", file=sys.stderr)
        for refusal in refusals:
            print(f"  - {refusal}", file=sys.stderr)
        return 1

    payload = build(root, version, files)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"gaara-{version}.tar.gz"
    archive.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    sidecar = archive.with_name(archive.name + ".sha256")
    sidecar.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")

    print(f"wrote {archive}")
    print(f"  version   {version}  (SKILL.md)")
    print(f"  commit    {commit or 'unknown'}{', dirty' if dirty else ', clean'}")
    print(f"  files     {len(files) + 1}  (+ {MANIFEST})")
    print(f"  size      {len(payload):,} bytes")
    print(f"  sha256    {digest}")
    if key_note:
        print(f"  key       {key_note}")
    else:
        print(f"  key       NOT INCLUDED: this archive cannot verify a license")
    for note in sorted(skipped):
        print(f"  skipped   {note}")
    print("")
    print("Give the buyer the archive and the sha256; the license names the same digest.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
