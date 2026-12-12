import json
import os
import subprocess
import sys
import time
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from protocol import data_smoke


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def script(self, name, contents):
        result = self.root / name
        result.write_text(contents, encoding="utf-8")
        return result

    def test_all_cases_run_and_failed_or_missing_evidence_blocks_success(self):
        cases = {
            "failed": self.script("fail.py", "raise SystemExit(5)"),
            "wrong-case": self.script("other.py", """print('{"case":"other","status":"passed"}')"""),
            "contradiction": self.script("bad.py", """print('{"case":"contradiction","status":"failed"}')"""),
            "empty": self.script("empty.py", ""),
            "passed": self.script("ok.py", """print('{"case":"passed","status":"passed","rows":3}')"""),
        }
        with patch.object(data_smoke, "CHECKS", cases):
            self.assertEqual(data_smoke.run(self.root, "http://localhost", 10), 1)
        report = json.loads((self.root / "summary.json").read_text())
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["checks"]["failed"]["exit_code"], 5)
        self.assertEqual(report["checks"]["wrong-case"]["status"], "invalid-evidence")
        self.assertEqual(report["checks"]["contradiction"]["status"], "invalid-evidence")
        self.assertEqual(report["checks"]["empty"]["status"], "invalid-evidence")
        self.assertEqual(report["checks"]["passed"]["evidence"]["rows"], 3)

    def test_timeout_is_recorded(self):
        script = self.script("wait.py", "import time\ntime.sleep(10)")
        result = data_smoke.run_check(self.root, "wait", script, 0.1)
        self.assertEqual(result["status"], "timeout")

    def test_termination_during_timeout_cleanup_does_not_start_the_next_check(self):
        process = MagicMock()
        process.__enter__.return_value = process
        process.wait.side_effect = [subprocess.TimeoutExpired("worker", 2), KeyboardInterrupt(), 0]
        with patch.object(data_smoke.subprocess, "Popen", return_value=process) as spawn:
            self.assertEqual(data_smoke.run(self.root, "http://localhost", 2), 130)
        spawn.assert_called_once()
        results = json.loads((self.root / "summary.json").read_text())["checks"]
        self.assertCountEqual([case["status"] for case in results.values()], ["interrupted", "pending", "pending"])

    def test_termination_stops_the_worker_and_publishes_interruption(self):
        ready, cleaned = self.root / "ready", self.root / "cleaned"
        worker = self.script("worker.py", f"""from pathlib import Path
import time
try:
    Path({str(ready)!r}).touch()
    time.sleep(30)
finally:
    Path({str(cleaned)!r}).touch()
""")
        command = ("from protocol import data_smoke as d; import sys; "
                   f"d.CHECKS = {{'test': {str(worker)!r}}}; sys.exit(d.main())")
        env = dict(os.environ, S3CHAOS_ENDPOINT="http://localhost", S3CHAOS_TABLE_WAREHOUSE="warehouse",
                   S3CHAOS_VECTOR_BUCKET="vectors", AWS_ACCESS_KEY_ID="fixture", AWS_SECRET_ACCESS_KEY="fixture")
        with subprocess.Popen([sys.executable, "-c", command, "--output", str(self.root)],
                              stdout=subprocess.PIPE, text=True, env=env) as parent:
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists())
                parent.terminate()
                stdout, _ = parent.communicate(timeout=5)
            finally:
                if parent.poll() is None:
                    parent.kill()
        self.assertEqual(parent.returncode, 130)
        self.assertTrue(cleaned.exists())
        summary = json.loads((Path(stdout.strip()) / "summary.json").read_text())
        self.assertEqual(summary["status"], "interrupted")
        self.assertEqual(summary["checks"]["test"]["status"], "interrupted")

    def test_positive_run_publishes_success(self):
        cases = {"ok": self.script("ok.py", """print('{"case":"ok","status":"passed"}')""")}
        with patch.object(data_smoke, "CHECKS", cases):
            self.assertEqual(data_smoke.run(self.root, "http://localhost", 10), 0)
        self.assertEqual(json.loads((self.root / "summary.json").read_text())["status"], "passed")
