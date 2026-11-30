import importlib.util
import json
from pathlib import Path


MODULE = Path(__file__).resolve().parents[1] / "scripts" / "report_compare.py"
spec = importlib.util.spec_from_file_location("report_compare", MODULE)
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)


def finding(title, *, category="posture/secrets", severity="high", source="/one/file.php", locator="line 1", excerpt="secret"):
    return {"title": title, "category": category, "severity": severity, "confidence": "high",
            "evidence": [{"source": source, "locator": locator, "excerpt": excerpt}]}


def report(findings):
    return {"findings": findings, "scan": {"id": "test", "target_commit": "abc"}}


def test_bucket_classification():
    before = report([finding("removed"), finding("changed"), finding("same")])
    after = report([finding("added"), finding("changed", severity="critical"), finding("same")])
    result = rc.compare(before, after)
    assert [f["title"] for f in result["added"]] == ["added"]
    assert [f["title"] for f in result["removed"]] == ["removed"]
    assert len(result["reclassified"]) == 1
    assert result["persistent"] == 1


def test_paths_and_whitespace_do_not_change_identity():
    old = finding("same  title", source="/first/clone/file.php")
    new = finding("same title", source="/second/clone/file.php")
    assert rc.compare(report([old]), report([new]))["persistent"] == 1


def test_excerpt_distinguishes_findings():
    assert rc.stable_key(finding("x", excerpt="alpha")) != rc.stable_key(finding("x", excerpt="beta"))


def test_markdown_has_added_and_removed_titles():
    result = rc.compare(report([finding("gone")]), report([finding("new")]))
    output = rc.markdown(result)
    assert "gone" in output and "new" in output


def test_real_dvwa_baselines():
    root = Path(__file__).resolve().parents[1] / "docs" / "baseline"
    before = rc._load(root / "3.9.0" / "dvwa-full.json")
    after = rc._load(root / "3.10.0" / "dvwa-full.json")
    result = rc.compare(before, after)
    assert len(result["removed"]) == 3
    removed = result["removed"]
    assert {f["title"] for f in removed} == {"Literal credential in the code: MYSQL_PASS", "Literal credential in the code: token"}
    assert {Path(f["evidence"][0]["source"]).name for f in removed if f["title"].endswith("token")} == {"token_library_high.php", "token_library_impossible.php"}
    assert not result["added"]
    assert not result["reclassified"]
    assert result["persistent"] == len(after["findings"]) - len(result["added"])
