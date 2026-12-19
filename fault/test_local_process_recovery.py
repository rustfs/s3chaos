import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux process signals")
class SupervisorTest(unittest.TestCase):
    def test_interrupt_reaps_stopped_server_without_inheriting_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake = root / "fake-server"
            marker = root / "fake-server.json"
            fake.write_text("#!" + sys.executable + "\n" + """
import json, os, signal
from pathlib import Path
Path(__file__).with_suffix(".json").write_text(json.dumps([os.getpid(), "S3CHAOS_TEST_PRIVATE" in os.environ]))
os.kill(os.getpid(), signal.SIGSTOP)
""")
            fake.chmod(0o700)
            cmd = [sys.executable, "-m", "fault.local_process_recovery", "--binary", str(fake),
                   "--output", str(root / "reports"), "--timeout", "30"]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True,
                                  env={**os.environ, "S3CHAOS_TEST_PRIVATE": "private"}) as proc:
                report = Path(proc.stdout.readline().strip())
                try:
                    deadline = time.monotonic() + 15
                    while not marker.exists() and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertTrue(marker.exists(), "owned server did not start")
                    pid, inherited = json.loads(marker.read_text())
                    self.assertFalse(inherited)
                    proc.terminate()
                    self.assertEqual(proc.wait(timeout=12), 130)
                    self.assertEqual(json.loads(report.read_text())["trials"]["graceful"]["status"], "interrupted")
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=12)

    def test_timeout_is_not_a_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "slow"
            binary.write_text("#!" + sys.executable + "\nimport time\ntime.sleep(30)\n")
            binary.chmod(0o700)
            cmd = [sys.executable, "-m", "fault.local_process_recovery", "--binary", str(binary),
                   "--output", str(root / "reports"), "--scenario", "graceful", "--timeout", "1"]
            result = subprocess.run(cmd, stdout=subprocess.PIPE, text=True, timeout=15)
            self.assertEqual(result.returncode, 1)
            report = json.loads(Path(result.stdout.strip()).read_text())
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["trials"]["graceful"]["status"], "timeout")


class PartialReadbackTests(unittest.TestCase):
    def test_read_and_checkpoint_failures_preserve_first_error_and_next_version(self):
        from contextlib import nullcontext
        from io import BytesIO
        from unittest.mock import Mock, patch
        from fault import local_process_recovery as runner, recovery_data

        def interrupted(endpoint, receipts, discard, callback):
            receipts['object_versions'] = ['v1', 'v2']
            raise TimeoutError('original')

        s3 = Mock()
        s3.get_object.side_effect = [OSError(), {'VersionId': 'v2', 'Body': BytesIO(recovery_data.BODIES[1])}]
        record = {}
        checkpoint = Mock(side_effect=[None, OSError(), None])
        with (tempfile.TemporaryDirectory() as root,
              patch.object(runner, 'server', return_value=nullcontext(Mock(pid=45))),
              patch.object(runner, 'write_fixtures', interrupted),
              patch.object(recovery_data, 'client', return_value=s3)):
            with self.assertRaisesRegex(TimeoutError, 'original'):
                runner.trial(None, Path(root), 'abrupt', record, checkpoint)
        self.assertEqual(['v1', 'v2'], [call.kwargs['VersionId'] for call in s3.get_object.call_args_list])
        self.assertEqual({'status': 'failed', 'error': 'OSError', 'checkpoint_error': 'OSError'},
                         record['partial_readback']['event-0'])
        self.assertEqual({'status': 'passed'}, record['partial_readback']['event-1'])


class ProcessEvidenceTest(unittest.TestCase):
    def test_failed_cleanup_persists_trials_and_never_passes(self):
        from unittest.mock import patch
        from fault.local_process_recovery import scratch

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "result.json"
            report = {"trials": {"pause": {"status": "passed"}}}
            with patch("fault.local_process_recovery.tempfile.TemporaryDirectory") as temp:
                temp.return_value.cleanup.side_effect = PermissionError("cannot remove")
                with self.assertRaises(PermissionError), scratch(output, report):
                    pass
            saved = json.loads(output.read_text())
            self.assertEqual(saved["status"], "cleanup_failed")
            self.assertEqual(saved["cleanup"], "failed")
            self.assertEqual(saved["trials"], report["trials"])

    def test_replication_requires_complete_histories_and_distinct_processes(self):
        from copy import deepcopy
        from fault.local_replication import AFTER, CONTROL, EVENT
        from protocol import qualification as q

        keys = [CONTROL, EVENT, EVENT, EVENT, EVENT, AFTER]
        bodies = ["outside replication rule", "before target outage", None,
                  "written while destination offline", None, "written after destination recovery"]

        def snapshot(*indices):
            return [dict(key=keys[i], version=str(i), delete_marker=bodies[i] is None,
                         latest=i == max(j for j in indices if keys[j] == keys[i])) for i in indices]

        trial = dict(status="passed", phase="complete", duration_seconds=1, source_pid=10, destination_pid=11,
                     restarted_destination_pid=12, source="127.0.0.1:1200", destination="127.0.0.1:1201",
                     source_bucket="src", destination_bucket="dst", target_arn="arn:minio:replication::test:dst",
                     destination_stop=-signal.SIGKILL, offline_replication_status="PENDING",
                     versions=[dict(key=k, body=b, marker=b is None, version=str(i), latest=i in (0, 4, 5),
                                    http=f"HTTP {204 if b is None else 200}, request_id=req-{i}")
                               for i, (k, b) in enumerate(zip(keys, bodies))],
                     verified=dict(healthy_object=snapshot(1), healthy_delete_marker=snapshot(1, 2),
                                   offline_source=snapshot(3, 1, 0, 4, 2), outage_replay=snapshot(3, 1, 4, 2),
                                   final_source=snapshot(5, 3, 1, 0, 4, 2), final_destination=snapshot(5, 3, 1, 4, 2)))
        report = dict(case="process-restart-data-recovery", status="passed", cleanup="passed",
                      binary_sha256="a"*64, trials={"replication-outage": trial})
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "result.json"

            def inspect(data):
                path.write_text(json.dumps(data))
                observed = q.inspect(path, q.catalog())["cases"]
                self.assertEqual([r["id"] for r in observed], ["replication-outage"])
                return observed[0]["status"]

            self.assertEqual(inspect(report), "passed")
            self.assertNotEqual(inspect(dict(report, cleanup="failed")), "passed")
            self.assertNotEqual(inspect(dict(report, cleanup_error="PermissionError")), "passed")
            for mutate in (lambda t: t.update(restarted_destination_pid=11),
                           lambda t: t.update(source=""),
                           lambda t: t.update(target_arn="invalid"),
                           lambda t: t.update(duration_seconds=True),
                           lambda t: t.update(duration_seconds=float("inf")),
                           lambda t: t["versions"][3].update(http=t["versions"][1]["http"]),
                           lambda t: t["verified"]["final_destination"].reverse(),
                           lambda t: t["verified"]["outage_replay"].reverse(),
                           lambda t: t.update(offline_replication_status="COMPLETED"),
                           lambda t: t["versions"][2].update(http="HTTP 200, request_id=req-2"),
                           lambda t: t["versions"][4].update(version="2"),
                           lambda t: t["verified"]["final_destination"].pop(),
                           lambda t: t["verified"]["final_source"][3].update(latest=1),
                           lambda t: t["verified"]["outage_replay"][1].update(latest=True)):
                data = deepcopy(report)
                mutate(data["trials"]["replication-outage"])
                self.assertNotEqual(inspect(data), "passed")
