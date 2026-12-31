from contextlib import contextmanager
import json
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import Mock, patch

from fault import local_prefix_usage as probe
from fault.local_process_recovery import MODES
from protocol import qualification


def observation(count):
    detail = dict(bucket=probe.BUCKET, prefix="logs" if count else "absent", setsTotal=1, setsReporting=int(bool(count)))
    entries = []
    if count:
        size = [0, 5, 11][count]
        detail["usage"] = dict(objects=count, size=size)
        entries.append(dict(prefix="logs", objects=str(count), sizeBytes=str(size)))
    return dict(name=probe.ROUTE, detail=detail, entries=entries)


def evidence():
    bursts = [dict(paused=True, disconnected=True, peers=[observation(n) for _ in range(probe.PEERS)],
                   control=observation(0), follow_up=observation(n)) for n in (1, 2)]
    trial = dict(pid=20, phase="complete", status="passed", duration_seconds=8, bursts=bursts)
    return dict(case="process-restart-data-recovery", cleanup="passed", status="passed", binary_sha256="a" * 64,
                trials={"prefix-usage": trial})


class PrefixUsageTests(unittest.TestCase):
    def test_qualification_rechecks_every_waiter_after_invalidation(self):
        cases = qualification.catalog()
        case = cases["prefix-usage"]
        self.assertNotIn(case["id"], MODES)
        self.assertNotIn(case, qualification.selected(cases, profile="fault"))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"

            def inspect(doc):
                path.write_text(json.dumps(doc))
                row, = qualification.inspect(path, cases)["cases"]
                self.assertEqual(row["id"], case["id"])
                return row["status"]

            self.assertEqual(inspect(evidence()), "passed")
            for label, change in {
                "missing caller": lambda b: b["peers"].pop(),
                "stale caller": lambda b: b["peers"].__setitem__(2, observation(1)),
                "stale follow up": lambda b: b.update(follow_up=observation(1)),
                "cross-prefix leak": lambda b: b.update(control=observation(2)),
                "missing coverage": lambda b: b["peers"][3]["detail"].update(setsReporting=0),
                "invented size": lambda b: b["peers"][0]["entries"][0].update(sizeBytes="0"),
                "no disconnect": lambda b: b.update(disconnected=False),
                "no pause": lambda b: b.update(paused=False),
            }.items():
                with self.subTest(label):
                    doc = evidence()
                    change(doc["trials"]["prefix-usage"]["bursts"][1])
                    self.assertEqual(inspect(doc), "incomplete")

    def test_scan_probes_do_not_warm_the_burst_key(self):
        with (patch.object(probe.time, "sleep"),
              patch.object(probe, "admin", side_effect=[observation(n) for n in (0, 1, 1, 2)]) as admin):
            probe.wait_for_scan("localhost", 1)
            probe.wait_for_scan("localhost", 2)
        limits = [call.kwargs["maxEntries"] for call in admin.call_args_list]
        self.assertEqual(len(set(limits)), 4)
        self.assertNotIn(1, limits)

    def test_burst_queues_all_peers_before_resume_and_resumes_on_send_failure(self):
        proc = Mock(pid=10)
        proc.poll.return_value = None
        events = []
        proc.send_signal.side_effect = events.append

        @contextmanager
        def send(_address, route, prefix, maxEntries):
            self.assertEqual((route, maxEntries), (probe.ROUTE, 1))
            events.append(prefix)
            try:
                yield prefix
            finally:
                events.append("close")

        def receive(prefix, _route):
            self.assertIn(signal.SIGCONT, events)
            return observation(int(prefix == "logs"))

        with (patch.object(probe.os, "waitpid", return_value=(10, signal.SIGSTOP << 8 | 0x7f)),
              patch.object(probe, "pending_admin", side_effect=send),
              patch.object(probe, "read_admin", side_effect=receive),
              patch.object(probe, "admin", return_value=observation(1))):
            self.assertEqual(probe.burst(proc, "localhost"), evidence()["trials"]["prefix-usage"]["bursts"][0])
            self.assertEqual(events[:probe.PEERS + 5], [signal.SIGSTOP] + ["logs"] * (probe.PEERS + 1)
                             + ["absent", "close", signal.SIGCONT])
            events.clear()
            with patch.object(probe, "pending_admin", side_effect=TimeoutError), self.assertRaises(TimeoutError):
                probe.burst(proc, "localhost")
            self.assertEqual(events, [signal.SIGSTOP, signal.SIGCONT])
