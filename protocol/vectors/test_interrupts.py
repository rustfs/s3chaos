import json
import os
import signal
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import Mock, patch

from . import qualification, quality
from .test_smoke import client_with_index, ok


def interrupt_cli(command, signame, phase):
    client = client_with_index()
    client.meta.endpoint_url = "http://localhost"
    argv = [command, "--endpoint", client.meta.endpoint_url, "--bucket", "dedicated"]
    if command == "qualification":
        argv.extend(["--case", {"invalid": "bounds", "race": "race"}.get(phase, "text"), "--case", "pages"])
    else:
        argv.extend(["--dimension", "2", "--rows", "1000"])

    def interrupt(*args, **kwargs):
        os.kill(os.getpid(), getattr(signal, signame))

    if phase in ("create", "lost_reply", "invalid"):
        create = client.create_index.side_effect

        def creating(**params):
            interrupt()
            response = create(**params)
            if phase == "lost_reply":
                raise TimeoutError()
            return response

        client.create_index.side_effect = creating
    elif phase == "race":
        barrier = threading.Barrier(2, action=interrupt, timeout=3)
        completed = []
        delete = client.delete_index.side_effect

        def put(**params):
            barrier.wait()
            # Both writers must still be in flight when the main thread handles SIGTERM.
            time.sleep(0.1)
            completed.append(params["vectors"][0])
            return ok()

        def deleting(**params):
            assert len(completed) == 2
            return delete(**params)

        client.put_vectors.side_effect = put
        client.delete_index.side_effect = deleting
    elif phase == "cleanup":
        client.put_vectors.side_effect = TimeoutError()
        delete = client.delete_index.side_effect

        def deleting(**params):
            interrupt()
            return delete(**params)

        client.delete_index.side_effect = deleting
    else:
        client.put_vectors.side_effect = interrupt
        if phase == "cleanup_failure":
            client.delete_index.side_effect = OSError()
    previous = [signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)]
    with patch.dict(sys.modules, {"boto3": Mock(client=Mock(return_value=client)), "botocore.config": Mock()}), \
            patch.object(sys, "argv", argv):
        if phase == "churn":
            stop, ready = threading.Event(), Mock()
            ready.wait.side_effect = interrupt

            def wait_for_stop(*args):
                if not stop.wait(2):
                    raise TimeoutError()

            def churn(nodes, bucket, report, args, **options):
                with qualification.temporary_index(client, bucket, report, 2, **options) as (target, _):
                    quality.measure(nodes, target, Mock(dimension=2), "cosine", [], 1, "stable", 1, 1, churn=True)

            with patch.object(quality, "trial", churn), patch.object(quality, "write_while_querying", wait_for_stop), \
                    patch.object(quality, "threading", Mock(Event=Mock(side_effect=[stop, ready]))):
                code = quality.main()
            assert stop.is_set()
        else:
            code = (qualification if command == "qualification" else quality).main()
    assert previous == [signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)]
    client.close.assert_called_once()
    client.delete_index.assert_called_once()
    return code


class VectorInterruptTests(unittest.TestCase):
    def test_race_records_both_inflight_writes_before_cleanup(self):
        script = ("from protocol.vectors.test_interrupts import interrupt_cli; import sys; "
                  "sys.exit(interrupt_cli('qualification', 'SIGTERM', 'race'))")
        child = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=10)
        self.assertEqual(child.returncode, 130, child.stderr)
        check = json.loads(child.stdout)["checks"]["race"]
        self.assertEqual(check["status"], "interrupted")
        self.assertEqual([w["outcome"] for w in check["writes"]], ["acknowledged", "acknowledged"])
        self.assertEqual(check["resources"][0]["cleanup"], "passed")

    def test_signals_stop_remaining_cases_and_preserve_cleanup_and_errors(self):
        script = ("from protocol.vectors.test_interrupts import interrupt_cli; import sys; "
                  "sys.exit(interrupt_cli(*sys.argv[1:]))")
        for command in ("qualification", "quality"):
            for signame, phase in (("SIGINT", "put"), ("SIGTERM", "create"), ("SIGINT", "lost_reply"),
                                   ("SIGTERM", "cleanup"), ("SIGTERM", "cleanup_failure"),
                                   ("SIGINT", "invalid" if command == "qualification" else "churn")):
                with self.subTest(command=command, signal=signame, phase=phase):
                    child = subprocess.run([sys.executable, "-c", script, command, signame, phase],
                                           capture_output=True, text=True, timeout=10)
                    self.assertEqual(child.returncode, 130, child.stderr)
                    result = json.loads(child.stdout)
                    self.assertEqual((result["status"], result["signal"]), ("interrupted", signame))
                    if command == "qualification":
                        check, = result["checks"].values()
                        self.assertEqual(check["request_end"], len(result["requests"]))
                    else:
                        check, = result["trials"]
                    self.assertEqual(check["status"], "interrupted")
                    expected = {"lost_reply": "TimeoutError", "cleanup": "TimeoutError", "invalid": "VectorMismatch"}
                    self.assertEqual(check["failure"]["error"], expected.get(phase, "KeyboardInterrupt"))
                    entry = check["invalid_indexes"]["0"] if phase == "invalid" else check["resources"][0]
                    if phase == "cleanup_failure":
                        self.assertEqual((entry["cleanup"], entry["cleanup_failure"]["error"]), ("failed", "OSError"))
                    else:
                        self.assertEqual((entry["cleanup"], entry["deleted_status"]), ("passed", 404))
