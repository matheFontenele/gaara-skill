#!/usr/bin/env python3
"""Tests for package_build: the archive a buyer receives, and what it refuses to ship.

The property worth guarding is not "a tarball appears". It is that the same
sources produce the same bytes twice, that a file which looks like a secret
stops the build, and that what is inside the archive is exactly what the
manifest says.
"""

from __future__ import annotations

import base64
import hashlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
SCRIPT = SCRIPTS / "package_build.py"
sys.path.insert(0, str(SCRIPTS))

import ed25519  # noqa: E402
import package_build as pb  # noqa: E402

VERSION = "9.9.9"
SEED = bytes(range(32))


def encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


BASE_FILES = {
    "SKILL.md": f"---\nname: gaara\nversion: {VERSION}\nlicense: Commercial\n---\n\n# body\n",
    "LICENSE": "terms\n",
    "README.md": "readme\n",
    "CHANGELOG.md": "changes\n",
    "references/plain-language.md": "reference\n",
    "scripts/ed25519.py": "print('ed25519')\n",
    "scripts/license_check.py": "print('check')\n",
    "scripts/log_triage.py": "print('triage')\n",
    "assets/baseline.example.json": "{}\n",
    "assets/config.example.json": "{}\n",
    "adapters/opencode-v2.jsonc": '{ "permissions": [] }\n',
}

NEVER_SHIPPED = {
    "tests/test_thing.py": "pass\n",
    "tests/corpus/app/.env": "SECRET=1\n",
    "docs/plan.md": "plan\n",
    "TODO.local.md": "backlog\n",
    "assets/config.json": '{"real": "configuration"}\n',
    "scripts/__pycache__/thing.cpython-312.pyc": b"\x00\x01\x02",
}


def run(*args) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)],
                          capture_output=True, text=True, timeout=180, check=False)


class Fixture(unittest.TestCase):
    """A throwaway checkout that ships what it should and nothing else."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.root = self.base / "repo"
        for name, content in {**BASE_FILES, **NEVER_SHIPPED}.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content, encoding="utf-8")
        self.key = self.root / pb.KEY_RELATIVE
        self.key.parent.mkdir(parents=True, exist_ok=True)
        self.key.write_text("# public\ned25519-public-key: "
                            f"{encode(ed25519.public_key(SEED))}\n", encoding="utf-8")
        self.out = self.base / "dist"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def build(self, *extra: str, output: Path | None = None) -> subprocess.CompletedProcess:
        return run("--root", self.root, "--output", output or self.out,
                   "--allow-dirty", *extra)

    def archive(self, output: Path | None = None) -> Path:
        return (output or self.out) / f"gaara-{VERSION}.tar.gz"

    def names(self, path: Path | None = None) -> list[str]:
        with tarfile.open(path or self.archive()) as handle:
            return handle.getnames()


class ArchiveTests(Fixture):
    def test_a_clean_tree_builds_and_the_sidecar_matches_the_bytes(self) -> None:
        completed = self.build()
        self.assertEqual(completed.returncode, 0, completed.stderr + completed.stdout)
        digest = hashlib.sha256(self.archive().read_bytes()).hexdigest()
        self.assertIn(digest, completed.stdout)
        sidecar = self.archive().with_name(self.archive().name + ".sha256").read_text()
        self.assertEqual(sidecar, f"{digest}  gaara-{VERSION}.tar.gz\n")
        self.assertIn(f"gaara-{VERSION}/scripts/license_check.py", self.names())

    def test_two_builds_of_the_same_tree_are_byte_identical(self) -> None:
        """The license names a sha256; a digest that moves makes the record worthless."""
        other = self.base / "dist2"
        self.assertEqual(self.build().returncode, 0)
        self.assertEqual(self.build(output=other).returncode, 0)
        self.assertEqual(self.archive().read_bytes(), self.archive(other).read_bytes())

    def test_tests_docs_and_the_live_config_never_ship(self) -> None:
        self.assertEqual(self.build().returncode, 0)
        names = self.names()
        for forbidden in ("tests", "docs"):
            self.assertFalse([name for name in names if f"/{forbidden}/" in name],
                             f"{forbidden}/ is in the archive")
        self.assertNotIn(f"gaara-{VERSION}/assets/config.json", names)
        self.assertNotIn(f"gaara-{VERSION}/TODO.local.md", names)
        self.assertFalse([name for name in names if "__pycache__" in name or name.endswith(".pyc")])
        self.assertIn(f"gaara-{VERSION}/assets/config.example.json", names)

    def test_the_archive_unpacks_into_one_versioned_folder(self) -> None:
        self.assertEqual(self.build().returncode, 0)
        names = self.names()
        root = f"gaara-{VERSION}"
        self.assertTrue(all(name == root or name.startswith(root + "/") for name in names))
        self.assertFalse(any(part == ".." or name.startswith("/")
                             for name in names for part in name.split("/")))
        with tarfile.open(self.archive()) as handle:
            first = handle.getmembers()[0]
        self.assertEqual(first.name.rstrip("/"), f"gaara-{VERSION}")
        self.assertTrue(first.isdir())
        self.assertEqual(first.uid, 0)
        self.assertEqual(first.uname, "root")

    def test_every_shipped_file_is_in_the_manifest_and_matches_it(self) -> None:
        self.assertEqual(self.build().returncode, 0)
        extracted = self.base / "extracted"
        with tarfile.open(self.archive()) as handle:
            for member in handle.getmembers():
                target = extracted / member.name
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(handle.extractfile(member).read())

        root = extracted / f"gaara-{VERSION}"
        manifest = (root / "MANIFEST.sha256").read_text().splitlines()
        listed = {}
        for line in manifest:
            digest, name = line.split("  ", 1)
            listed[name] = digest
        present = {path.relative_to(root).as_posix()
                   for path in root.rglob("*") if path.is_file()} - {"MANIFEST.sha256"}
        self.assertEqual(set(listed), present)
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((root / name).read_bytes()).hexdigest(),
                             digest, name)


class RefusalTests(Fixture):
    """A file that looks like a secret is a mistake to report, not a file to skip."""

    def test_a_secret_shaped_file_refuses_the_build(self) -> None:
        planted = {
            "assets/buyer.json": "{}",
            "assets/server.pem": "-----BEGIN PRIVATE KEY-----\n",
            "assets/.env": "TOKEN=1\n",
            "assets/license-private-ed25519.txt": "seed\n",
            "assets/build.log": "log\n",
        }
        for name, content in planted.items():
            with self.subTest(name=name):
                path = self.root / name
                path.write_text(content, encoding="utf-8")
                if self.out.exists():
                    for file in self.out.iterdir():
                        file.unlink()
                completed = self.build()
                self.assertEqual(completed.returncode, 1, completed.stdout)
                self.assertIn(Path(name).name, completed.stderr)
                self.assertFalse(self.archive().exists())
                path.unlink()

    def test_a_missing_public_key_refuses_the_build(self) -> None:
        self.key.unlink()
        completed = self.build()
        self.assertEqual(completed.returncode, 1)
        self.assertIn("license_sign.py keygen", completed.stderr)
        self.assertFalse(self.archive().exists())

    def test_skipping_the_key_check_says_so_on_the_output(self) -> None:
        self.key.unlink()
        completed = self.build("--skip-key-check")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("NOT INCLUDED", completed.stdout)
        self.assertIn("cannot verify a license", completed.stdout)

    def test_skipping_the_key_check_does_not_claim_the_shipped_key_is_absent(self) -> None:
        completed = self.build("--skip-key-check")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("shipped, not verified", completed.stdout)
        self.assertNotIn("NOT INCLUDED", completed.stdout)
        self.assertIn(f"gaara-{VERSION}/{pb.KEY_RELATIVE}", self.names())

    def test_a_malformed_public_key_refuses_the_build(self) -> None:
        self.key.write_text("ed25519-public-key: not-a-key\n", encoding="utf-8")
        completed = self.build()
        self.assertEqual(completed.returncode, 1)
        self.assertIn("not a usable Ed25519 public key", completed.stderr)

    def test_a_symlink_refuses_the_build(self) -> None:
        link = self.root / "assets" / "shortcut.md"
        link.symlink_to(self.root / "LICENSE")
        completed = self.build()
        self.assertEqual(completed.returncode, 1)
        self.assertIn("symlink", completed.stderr)

    def test_a_missing_required_file_refuses_the_build(self) -> None:
        (self.root / "scripts" / "license_check.py").unlink()
        completed = self.build()
        self.assertEqual(completed.returncode, 1)
        self.assertIn("scripts/license_check.py", completed.stderr)

    def test_a_skill_md_without_a_version_is_a_usage_error(self) -> None:
        (self.root / "SKILL.md").write_text("---\nname: gaara\n---\n", encoding="utf-8")
        completed = self.build()
        self.assertEqual(completed.returncode, 2)
        self.assertIn("version", completed.stderr)

    def test_the_version_in_the_archive_name_comes_from_skill_md(self) -> None:
        (self.root / "SKILL.md").write_text("---\nversion: 1.2.3-rc1\n---\n",
                                            encoding="utf-8")
        completed = self.build()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertTrue((self.out / "gaara-1.2.3-rc1.tar.gz").is_file())

    def test_script_permissions_follow_the_checkout(self) -> None:
        (self.root / "scripts" / "log_triage.py").chmod(0o755)
        (self.root / "scripts" / "license_check.py").chmod(0o644)
        self.assertEqual(self.build().returncode, 0)
        with tarfile.open(self.archive()) as handle:
            modes = {member.name.rsplit("/", 1)[-1]: member.mode
                     for member in handle.getmembers() if member.isfile()}
        self.assertEqual(modes["log_triage.py"], 0o755)
        self.assertEqual(modes["license_check.py"], 0o644)
        self.assertEqual(modes["LICENSE"], 0o644)


class GitStateTests(Fixture):
    def test_a_dirty_checkout_needs_the_flag_and_a_clean_one_does_not(self) -> None:
        if not shutil.which("git"):
            self.skipTest("git is not installed")
        git = ["git", "-C", str(self.root)]
        subprocess.run(git + ["init", "-q"], check=True, capture_output=True)
        subprocess.run(git + ["config", "user.email", "seller@example.invalid"], check=True)
        subprocess.run(git + ["config", "user.name", "Seller"], check=True)
        subprocess.run(git + ["add", "-A"], check=True, capture_output=True)
        subprocess.run(git + ["commit", "-qm", "tree"], check=True, capture_output=True)

        clean = run("--root", self.root, "--output", self.out)
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertIn("clean", clean.stdout)

        (self.root / "README.md").write_text("changed\n", encoding="utf-8")
        dirty = run("--root", self.root, "--output", self.base / "dist2")
        self.assertEqual(dirty.returncode, 1)
        self.assertIn("uncommitted changes", dirty.stderr)


class RealCheckoutTests(unittest.TestCase):
    def test_the_real_tree_ships_the_scripts_and_not_the_live_config(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            completed = run("--root", ROOT, "--output", directory,
                            "--allow-dirty", "--skip-key-check")
            self.assertEqual(completed.returncode, 0, completed.stderr)
            archive = Path(directory) / f"gaara-{pb.read_version(ROOT)}.tar.gz"
            with tarfile.open(archive) as handle:
                names = handle.getnames()
        self.assertTrue(any(name.endswith("/scripts/validate_report.py") for name in names))
        self.assertTrue(any(name.endswith("/scripts/license_check.py") for name in names))
        self.assertTrue(any(name.endswith("/references/plain-language.md") for name in names))
        self.assertFalse([name for name in names if name.endswith("/assets/config.json")])


if __name__ == "__main__":
    unittest.main()
