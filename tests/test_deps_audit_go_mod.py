import importlib.util
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("deps_audit", ROOT / "scripts" / "deps_audit.py")
deps = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = deps
SPEC.loader.exec_module(deps)


class GoModTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_go_mod_require_replace_and_language_directive(self):
        path = self.root / "go.mod"
        path.write_text("""module example.com/app
go 1.21
require (
 github.com/a/one v1.2.0 // indirect
 github.com/a/local v1.0.0
)
require github.com/b/two v3.2.0+incompatible
replace github.com/a/one => github.com/fork/one v1.3.0
replace (
 github.com/a/local => ../local
)
""", encoding="utf-8")
        packages = deps.parse_go_mod(path)
        self.assertEqual({(p.name, p.version, p.scope) for p in packages}, {
            ("github.com/fork/one", "v1.3.0", "runtime"),
            ("github.com/b/two", "v3.2.0+incompatible", "runtime"),
        })
        self.assertIn("github.com/a/local replaced by a local path, so its code is not identifiable here",
                      deps.go_mod_local_replacements(path))

    def test_go_mod_suppresses_sibling_sum_and_standalone_sum_is_noted(self):
        mod = self.root / "go.mod"
        mod.write_text("module x\nrequire x/y v1.0.0\n", encoding="utf-8")
        (self.root / "go.sum").write_text("old/module v1.0.0 h1:x\n", encoding="utf-8")
        inv = deps.build_inventory(self.root, [mod, self.root / "go.sum"])
        self.assertFalse(any(Path(p.source).name == "go.sum" for p in inv.packages))
        self.assertFalse(inv.unresolved_manifests)
        (self.root / "go.mod").unlink()
        inv = deps.build_inventory(self.root, [self.root / "go.sum"])
        self.assertEqual(len(inv.packages), 1)
        self.assertIn("go.sum without go.mod: every recorded version was inventoried, including versions no longer in the build", inv.notes)
        self.assertFalse(inv.unresolved_manifests)


if __name__ == "__main__":
    unittest.main()
