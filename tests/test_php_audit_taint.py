import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "scripts" / "php_audit.py"
VALIDATE = ROOT / "scripts" / "validate_report.py"
NOW = "2026-11-30T12:00:00Z"


class TaintAnalysisTest(unittest.TestCase):
    """Request data assigned to a variable before the sink.

    The patterns in php_audit.py only see a superglobal inside the call. These
    cases cover the hop through a variable, which is how real code is written.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.report = self.root / "report.json"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def audit(self, source: str) -> dict:
        (self.root / "index.php").write_text(source, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(AUDIT), str(self.root), "--format", "json",
             "--now", NOW, "--scan-id", "taint-test", "--output", str(self.report)],
            capture_output=True, text=True, check=False,
        )
        self.assertIn(proc.returncode, (0, 3), proc.stderr)
        return json.loads(self.report.read_text(encoding="utf-8"))

    def findings(self, report: dict, category: str) -> list[dict]:
        return [item for item in report["findings"] if item["category"] == category]

    def assert_valid(self) -> None:
        proc = subprocess.run([sys.executable, str(VALIDATE), str(self.report)],
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    # -------------------------------------------------------------- positive

    def test_sql_injection_through_interpolated_variable(self) -> None:
        report = self.audit(
            "<?php\n"
            "$id = $_REQUEST['id'];\n"
            "$query = \"SELECT * FROM users WHERE user_id = '$id'\";\n"
            "$result = mysqli_query($link, $query);\n"
        )
        matches = self.findings(report, "code/injection")
        self.assertEqual(len(matches), 1, report["findings"])
        finding = matches[0]
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["confidence"], "medium")
        self.assertIn("through a variable", finding["title"])
        locators = [item["locator"] for item in finding["evidence"]]
        self.assertIn("line 4", locators)   # the sink
        self.assertIn("line 2", locators)   # where the taint starts
        self.assertEqual(finding["observations"]["variable"], "$id")
        self.assert_valid()

    def test_command_injection_through_concatenated_variable(self) -> None:
        report = self.audit(
            "<?php\n"
            "$target = $_POST['ip'];\n"
            "$cmd = shell_exec('ping -c 4 ' . $target);\n"
        )
        matches = self.findings(report, "code/rce")
        self.assertEqual(len(matches), 1, report["findings"])
        self.assertEqual(matches[0]["severity"], "critical")
        self.assertEqual(matches[0]["observations"]["variable"], "$target")
        self.assert_valid()

    def test_taint_propagates_through_a_second_assignment(self) -> None:
        report = self.audit(
            "<?php\n"
            "$raw = $_GET['q'];\n"
            "$name = trim($raw);\n"
            "$query = \"SELECT * FROM t WHERE name = '$name'\";\n"
            "pg_query($query);\n"
        )
        matches = self.findings(report, "code/injection")
        self.assertEqual(len(matches), 1, report["findings"])
        # The evidence points at where request data entered, not only at the
        # intermediate variable, so the reader can follow the chain.
        self.assertEqual(matches[0]["observations"]["variable"], "$raw")
        self.assertEqual(matches[0]["observations"]["via"], "$query")
        self.assertEqual(matches[0]["observations"]["occurrences"], 1)
        self.assertIn("line 5", [item["locator"] for item in matches[0]["evidence"]])
        self.assertIn("line 2", [item["locator"] for item in matches[0]["evidence"]])

    def test_request_derived_include_is_reported_once(self) -> None:
        report = self.audit(
            "<?php\n"
            "$page = $_GET['page'];\n"
            "include $page;\n"
        )
        matches = self.findings(report, "code/injection")
        self.assertEqual(len(matches), 1, report["findings"])
        self.assertEqual(matches[0]["title"], "Request data reaches a file include through a variable")

    def test_direct_superglobal_and_tainted_variable_do_not_duplicate(self) -> None:
        report = self.audit(
            "<?php\n"
            "$id = $_GET['id'];\n"
            "include($_GET['page']);\n"
            "mysql_query(\"SELECT 1 WHERE id = \" . $id);\n"
        )
        includes = [f for f in report["findings"]
                    if "inclusion" in f["title"].lower() or "include" in f["title"].lower()]
        self.assertEqual(len(includes), 1, includes)
        sql = [f for f in report["findings"] if f["title"].startswith("SQL query")]
        self.assertEqual(len(sql), 1, sql)
        self.assertEqual(sql[0]["observations"]["occurrences"], 1)

    # -------------------------------------------------------------- negative

    def test_numeric_cast_and_intval_stop_the_flow(self) -> None:
        report = self.audit(
            "<?php\n"
            "$id = (int) $_GET['id'];\n"
            "$page = intval($_GET['page']);\n"
            "mysql_query(\"SELECT * FROM users WHERE id = $id\");\n"
            "$q = \"SELECT * FROM t WHERE id = $page\";\n"
            "mysqli_query($link, $q);\n"
        )
        self.assertEqual(self.findings(report, "code/injection"), [])
        self.assertEqual(self.findings(report, "code/rce"), [])

    def test_escapeshellarg_stops_the_flow(self) -> None:
        report = self.audit(
            "<?php\n"
            "$ip = escapeshellarg($_POST['ip']);\n"
            "system('ping -c 1 ' . $ip);\n"
        )
        self.assertEqual(self.findings(report, "code/rce"), [])

    def test_escape_function_stops_the_sql_flow(self) -> None:
        report = self.audit(
            "<?php\n"
            "$name = mysqli_real_escape_string($link, $_POST['name']);\n"
            "$query = \"SELECT * FROM t WHERE name = '$name'\";\n"
            "mysqli_query($link, $query);\n"
        )
        self.assertEqual(self.findings(report, "code/injection"), [])

    def test_single_quotes_do_not_interpolate(self) -> None:
        report = self.audit(
            "<?php\n"
            "$id = $_GET['id'];\n"
            "$query = 'SELECT * FROM users WHERE id = $id';\n"
            "mysqli_query($link, $query);\n"
        )
        self.assertEqual(self.findings(report, "code/injection"), [])

    def test_reassignment_to_a_constant_clears_the_taint(self) -> None:
        report = self.audit(
            "<?php\n"
            "$id = $_GET['id'];\n"
            "$id = 1;\n"
            "$query = \"SELECT * FROM users WHERE id = '$id'\";\n"
            "mysqli_query($link, $query);\n"
        )
        self.assertEqual(self.findings(report, "code/injection"), [])

    def test_numeric_guard_suppresses_the_command_flow(self) -> None:
        report = self.audit(
            "<?php\n"
            "$ip = $_REQUEST['ip'];\n"
            "if (is_numeric(str_replace('.', '', $ip))) {\n"
            "    system('ping -c 1 ' . $ip);\n"
            "}\n"
        )
        # is_numeric on a transformed expression is not the same expression:
        # the flow stays, which is the conservative answer.
        self.assertEqual(len(self.findings(report, "code/rce")), 1)

    def test_preg_match_numeric_guard_stops_a_sql_flow(self) -> None:
        report = self.audit(
            "<?php\n"
            "if (!preg_match('/^\\d+$/', $_GET['user_id'])) { exit; }\n"
            "$id = $_GET['user_id'];\n"
            "$query = \"SELECT * FROM users WHERE user_id = '$id'\";\n"
            "mysqli_query($link, $query);\n"
        )
        self.assertEqual(self.findings(report, "code/injection"), [])

    def test_ctype_digit_guard_stops_a_command_flow(self) -> None:
        report = self.audit(
            "<?php\n"
            "$n = $_GET['n'];\n"
            "if (!ctype_digit($n)) { exit; }\n"
            "system('ping -c 1 ' . $n);\n"
        )
        self.assertEqual(self.findings(report, "code/rce"), [])

    def test_filter_var_int_guard_stops_a_command_flow(self) -> None:
        report = self.audit(
            "<?php\n"
            "$n = $_GET['n'];\n"
            "if (filter_var($n, FILTER_VALIDATE_INT) === false) { exit; }\n"
            "system('ping -c 1 ' . $n);\n"
        )
        self.assertEqual(self.findings(report, "code/rce"), [])

    def test_script_name_is_not_a_taint_source(self) -> None:
        """PHP_SELF and SCRIPT_NAME are server/vhost values, not client input.

        Treating them as request data flags every setup script and include.
        """
        report = self.audit(
            "<?php\n"
            "$page = $_SERVER['SCRIPT_NAME'];\n"
            "include $page;\n"
        )
        self.assertEqual(self.findings(report, "code/injection"), [])
        self.assertEqual(self.findings(report, "code/rce"), [])

    def test_taint_rce_impact_is_conditional(self) -> None:
        report = self.audit(
            "<?php\n"
            "$target = $_POST['ip'];\n"
            "shell_exec('ping -c 1 ' . $target);\n"
        )
        finding = self.findings(report, "code/rce")[0]
        self.assertIn("can lead to code or command execution", finding["impact"])
        self.assertNotIn("an attacker can run", finding["impact"])
        self.assertIn("reachability and authentication were not verified",
                      finding["not_observed"])

    def test_prepared_statement_is_not_a_sink(self) -> None:
        report = self.audit(
            "<?php\n"
            "$id = $_GET['id'];\n"
            "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');\n"
            "$stmt->bindParam(1, $id);\n"
            "$stmt->execute();\n"
        )
        self.assertEqual(self.findings(report, "code/injection"), [])


if __name__ == "__main__":
    unittest.main()
