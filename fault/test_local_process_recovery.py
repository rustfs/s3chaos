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
