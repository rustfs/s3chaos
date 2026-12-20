import json
from contextlib import redirect_stderr, redirect_stdout, suppress
from io import StringIO
import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from protocol import data_smoke
from protocol.tables import buckets, smoke as iceberg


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
        self.assertEqual(report["checks"]["passed"]["status"], "invalid-evidence")

    def test_missing_evidence_or_failed_cleanup_never_passes(self):
        for case in data_smoke.CHECKS:
            result = {"case": case, "status": "passed"}
            worker = self.script("report.py", f"print({json.dumps(result)!r})")
            self.assertEqual(data_smoke.run_check(self.root, case, worker, 5)["status"], "invalid-evidence")
        from protocol.vectors.test_smoke import client_with_vectors
        from protocol.vectors.smoke import run
        vectors = run(client_with_vectors(), "dedicated")
        self.assertFalse(data_smoke.valid_evidence(vectors["case"], vectors))
        vectors["requests"] = [dict(request_id=str(n), outcome="acknowledged", method="POST", path="/" + op,
                                    start_ns=1, end_ns=2, operation=op, http_status=200) for n, op in enumerate(
            ("CreateIndex", "PutVectors", "GetVectors", "ListVectors", "QueryVectors", "DeleteVectors",
             "DeleteIndex", "CreateVectorBucket", "DeleteVectorBucket", "ListTagsForResource"))]
        vectors["requests"][-1].update(method="GET", path="/tags/arn%3Aaws%3As3vectors")
        self.assertTrue(data_smoke.valid_evidence(vectors["case"], vectors))
        self.assertFalse(data_smoke.valid_evidence(vectors["case"], vectors, vector_bucket="another"))
        euclidean = vectors["indexes"]["euclidean"]
        vectors["indexes"]["euclidean"] = vectors["indexes"]["cosine"]
        self.assertFalse(data_smoke.valid_evidence(vectors["case"], vectors))
        vectors["indexes"]["euclidean"] = euclidean
        vectors["indexes"]["cosine"]["cleanup"] = "failed"
        self.assertFalse(data_smoke.valid_evidence(vectors["case"], vectors))
        self.assertFalse(data_smoke.validate_summary({"status": "passed", "checks": {}}))

    def test_timeout_is_recorded(self):
        script = self.script("wait.py", "import time\ntime.sleep(10)")
        result = data_smoke.run_check(self.root, "wait", script, 0.1)
        self.assertEqual(result["status"], "timeout")

    def test_failed_checks_keep_only_matching_failure_reports(self):
        failure = {"case": "sdk", "status": "failed", "failure": {"phase": "create", "http_status": 400}}
        cases = {}
        for case, record in [
            ("sdk", failure), ("wrong-case", failure), ("bad-status", {"case": "bad-status", "status": "passed"}),
        ]:
            cases[case] = self.script(case + ".py", f"import sys\nprint('raw stderr', file=sys.stderr)\n"
                                      f"print('raw stdout')\nprint({json.dumps(record)!r})\nraise SystemExit(3)")
        cases["malformed"] = self.script("malformed.py", "print('raw invalid JSON')\nraise SystemExit(2)")
        with patch.object(data_smoke, "CHECKS", cases):
            self.assertEqual(data_smoke.run(self.root, "http://localhost", 10), 1)
        report = json.loads((self.root / "summary.json").read_text())
        self.assertEqual(report["status"], "failed")
        for message in ("raw stdout", "raw stderr", "raw invalid JSON"):
            self.assertNotIn(message, json.dumps(report))
        for case, result in report["checks"].items():
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["exit_code"], 2 if case == "malformed" else 3)
            if case == "sdk":
                self.assertEqual(result["evidence"], failure)
            else:
                self.assertNotIn("evidence", result)
        self.assertIn("raw stderr", (self.root / "sdk.stderr").read_text())
        self.assertIn("raw stdout", (self.root / "sdk.stdout").read_text())

    def test_table_workers_publish_sanitized_setup_failures(self):
        for worker, case, phase, options in [
            (buckets, "table-bucket-lifecycle", "configure S3 Tables client", []),
            (iceberg, "iceberg-two-snapshot-readback", "load PyIceberg and PyArrow", ["--warehouse", "test"]),
        ]:
            stdout, stderr = StringIO(), StringIO()
            with self.subTest(case=case), patch.dict(sys.modules, {"boto3": None, "pyarrow": None}), \
                    patch.object(sys, "argv", ["smoke", "--endpoint", "http://localhost", *options]), \
                    redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(worker.main(), 1)
                reason = f"{phase} failed (ModuleNotFoundError)"
                self.assertEqual(json.loads(stdout.getvalue()),
                                 {"case": case, "status": "failed", "failure": {"message": reason}})
                self.assertEqual(stderr.getvalue().strip(), reason)

    def run_worker_cli(self, worker, command_prefix="", timeout=30):
        command = ("from protocol import data_smoke as d\nimport os, signal, sys, time\n"
                   f"from pathlib import Path\n{command_prefix}\n"
                   f"d.CHECKS = {{'test': {str(worker)!r}, 'next': 'never.py'}}\nsys.exit(d.main())")
        env = dict(os.environ, S3CHAOS_ENDPOINT="http://localhost", S3CHAOS_TABLE_WAREHOUSE="warehouse",
                   S3CHAOS_VECTOR_BUCKET="vectors", AWS_ACCESS_KEY_ID="fixture", AWS_SECRET_ACCESS_KEY="fixture")
        parent = subprocess.Popen([sys.executable, "-c", command, "--output", str(self.root), "--timeout", str(timeout)],
                                  stdout=subprocess.PIPE, text=True, env=env)
        self.addCleanup(parent.wait, 5)
        self.addCleanup(parent.kill)
        self.addCleanup(parent.stdout.close)
        return parent

    def wait_for_file(self, path):
        deadline = time.monotonic() + 5
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(path.exists())

    def assert_interrupted(self, parent):
        stdout, _ = parent.communicate(timeout=5)
        self.assertEqual(parent.returncode, 130)
        summary = json.loads((Path(stdout.strip()) / "summary.json").read_text())
        self.assertEqual(summary["status"], "interrupted")
        self.assertEqual(summary["checks"]["test"]["status"], "interrupted")
        self.assertEqual(summary["checks"]["next"]["status"], "pending")

    def test_announced_directory_records_interruption_before_the_first_worker(self):
        lookup = self.root / "version-lookup"
        delayed_lookup = f"""
def version(package):
    Path({str(lookup)!r}).touch()
    time.sleep(30)
d.metadata.version = version"""
        for wait_for_lookup in (False, True):
            with self.subTest(wait_for_lookup=wait_for_lookup):
                lookup.unlink(missing_ok=True)
                parent = self.run_worker_cli("never.py", delayed_lookup)
                self.assertTrue(select.select([parent.stdout], [], [], 5)[0])
                directory = Path(parent.stdout.readline().strip())
                report = directory / "summary.json"
                if wait_for_lookup:
                    self.wait_for_file(lookup)
                    self.assertEqual(json.loads(report.read_text())["status"], "pending")
                parent.terminate()
                parent.communicate(timeout=5)
                self.assertEqual(parent.returncode, 130)
                summary = json.loads(report.read_text())
                self.assertEqual(summary["status"], "interrupted")
                self.assertEqual(summary["checks"], {"test": {"status": "pending"}, "next": {"status": "pending"}})

    def test_termination_during_timeout_cleanup_does_not_start_the_next_check(self):
        cleaning = self.root / "cleaning"
        worker = self.script("worker.py", f"""from pathlib import Path
import time
try:
    time.sleep(30)
except KeyboardInterrupt:
    Path({str(cleaning)!r}).touch()
    time.sleep(30)
""")
        parent = self.run_worker_cli(worker, timeout=1)
        self.wait_for_file(cleaning)
        parent.terminate()
        self.assert_interrupted(parent)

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
        parent = self.run_worker_cli(worker)
        self.wait_for_file(ready)
        parent.terminate()
        self.assert_interrupted(parent)
        self.assertTrue(cleaned.exists())

    def test_termination_before_popen_returns_reaps_the_started_worker(self):
        ready = self.root / "worker-pid"
        cleaned = self.root / "cleaned"
        worker = self.script("worker.py", f"""import os, time
from pathlib import Path
try:
    Path({str(ready)!r}).write_text(str(os.getpid()))
    time.sleep(30)
finally:
    Path({str(cleaned)!r}).touch()
""")
        interrupt_during_spawn = f"""
class Popen(d.subprocess.Popen):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        while not Path({str(ready)!r}).exists():
            time.sleep(0.01)
        os.kill(os.getpid(), signal.SIGTERM)
d.subprocess.Popen = Popen"""
        parent = self.run_worker_cli(worker, interrupt_during_spawn)
        try:
            self.assert_interrupted(parent)
            pid = int(ready.read_text())
            self.assertTrue(cleaned.exists())
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)
        finally:
            if ready.exists():
                with suppress(ProcessLookupError):
                    os.killpg(int(ready.read_text()), signal.SIGKILL)

    def test_timeout_stops_descendant_that_ignores_interrupt_after_worker_exits(self):
        import fcntl

        locked = self.root / "locked"
        ready = self.root / "descendant-pid"
        child = self.script("child.py", f"""import fcntl, os, signal, time
from pathlib import Path
signal.signal(signal.SIGINT, signal.SIG_IGN)
with open({str(locked)!r}, 'w') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    Path({str(ready)!r}).write_text(str(os.getpid()))
    time.sleep(30)
""")
        worker = self.script("worker.py", f"""import subprocess, sys, time
subprocess.Popen([sys.executable, {str(child)!r}])
time.sleep(30)
""")
        spawn = subprocess.Popen

        def start_worker(*args, **kwargs):
            process = spawn(*args, **kwargs)
            try:
                self.wait_for_file(ready)
            except BaseException:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise
            return process

        try:
            with patch.object(data_smoke.subprocess, "Popen", side_effect=start_worker):
                result = data_smoke.run_check(self.root, "test", worker, 0.05)
            self.assertEqual(result["status"], "timeout")
            self.assertTrue(ready.exists())
            with locked.open() as lock:
                deadline = time.monotonic() + 2
                while True:
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            self.fail("descendant still held the lock after timeout")
                        time.sleep(0.01)
        finally:
            if ready.exists():
                with suppress(ProcessLookupError):
                    os.kill(int(ready.read_text()), signal.SIGKILL)

    def test_positive_run_publishes_success(self):
        case = "table-bucket-lifecycle"
        arn = "arn:aws:s3tables:us-east-1:123456789012:bucket/test-a"
        result = {"case": case, "status": "passed", "cleanup": "passed", "bucket": "test-a", "arn": arn,
                  "list_pages": 2, "listed_arns_by_page": [[arn], [arn[:-1] + "b"]]}
        self.assertFalse(data_smoke.valid_evidence(case, result, region="another"))
        wrong = json.loads(json.dumps(result).replace("123456789012", "987654321012"))
        self.assertFalse(data_smoke.valid_evidence(case, wrong))
        cases = {case: self.script("ok.py", f"print({json.dumps(result)!r})")}
        versions = ["1.2.3", "2.0", data_smoke.metadata.PackageNotFoundError("pyiceberg"), "4.2"]
        with patch.object(data_smoke, "CHECKS", cases), patch.object(data_smoke.metadata, "version", side_effect=versions):
            self.assertEqual(data_smoke.run(self.root, "http://localhost", 10), 0)
        report = json.loads((self.root / "summary.json").read_text())
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["sdk_versions"], {"boto3": "1.2.3", "botocore": "2.0", "pyiceberg": None, "pyarrow": "4.2"})


class CommitEvidenceTests(unittest.TestCase):
    def test_overlapping_commits_must_match_the_observed_outcomes_and_intervals(self):
        winner = dict(row_id=4, start_ns=10, end_ns=35, outcome="acknowledged")
        loser = dict(row_id=5, start_ns=20, end_ns=40, outcome="conflict", http_status=409)
        case = "iceberg-two-snapshot-readback"
        evidence = dict(case=case, status="passed", namespace="probe", table_uuid="uuid", cleanup="passed",
                        snapshot_ids=[1, 2], historical_rows=2, current_rows=3, stale_commit_http_status=409,
                        concurrent_appends=dict(base_snapshot_id=2, acknowledged_snapshot_id=3, retry_snapshot_id=4,
                                                current_rows=5, overlap_ns=15, retried_row_id=5, commits=[winner, loser]),
                        schema_evolution=dict(schema_ids=[1, 2, 3], before_rename_snapshot_id=5,
                                              after_rename_snapshot_id=6, current_rows=7, tagged_snapshot_id=4))
        self.assertTrue(data_smoke.valid_evidence(case, evidence))
        winner["http_status"] = 503
        self.assertFalse(data_smoke.valid_evidence(case, evidence))
        winner["http_status"] = 200
        loser["start_ns"] = 36
        self.assertFalse(data_smoke.valid_evidence(case, evidence))
