import copy
import json
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import Mock, patch

from fault import local_scanner as scanner
from fault.local_process_recovery import MODES
from fault.local_scanner import HOT, COLD, SEED
from fault.recovery_data import RecoveryFailure
from protocol import qualification


def frame(written, epoch, cycle, objects, seconds, quiet=False):
    clock = {"secs_since_epoch": seconds, "nanos_since_epoch": 123456789}
    updated = seconds * 1000 + 123
    account, measured = {}, {}
    for name, count, size in [(COLD, 1, 4), (HOT, written, written * 1024)]:
        if name == HOT and not quiet:
            account[name] = dict(observed_usage=dict(objects=objects, size=objects * 1024, completed_at=updated))
            continue
        cert = dict(epoch=epoch, cycle=cycle, certified_at=clock)
        measured[name] = dict(objects_count=count, size=size, usage_value_state="certified", usage_certification=cert)
        account[name] = dict(objects=count, size=size, usage_value_state="certified", usage_updated_at=updated,
                             initial_scan=False)
    pending = [] if quiet else [HOT]
    observed = None if quiet else dict(objects=objects, size=objects * 1024, completed_at=clock)
    view = dict(epoch=epoch, cycle=cycle, measured=measured, complete=True, partial=False, observational=False,
                converged=quiet, unmeasured=pending, pending=pending, observed=observed,
                objects=1 + (written if quiet else 0), size=4 + (written * 1024 if quiet else 0))
    return dict(written=written, before=view, after=copy.deepcopy(view), account=account, progress={}, progress_after={})


def scenario():
    pre = [frame(SEED + i, 1, 0, SEED, 100) for i in (1, 2)]
    pre[-1]["progress"] = dict(stage="scanning", partial=True, objects=1023, updated_at=101000)
    pre[-1]["progress_after"] = pre[-1]["progress"].copy()
    after = [frame(SEED + 3, 1, 0, SEED, 100), frame(SEED + 4, 2, 0, SEED, 100),
             frame(SEED + 5, 2, 1, SEED + 3, 110)]
    quiet = frame(SEED + 5, 2, 2, SEED + 5, 120, quiet=True)
    return dict(pid=10, restarted_pid=11, returncode=-signal.SIGKILL, pre_crash=pre, restarted=after, quiet=quiet,
                progress_read_monotonic=100.0, kill_monotonic=100.05, progress_to_kill_seconds=0.05,
                phase="complete", status="passed", duration_seconds=90,
                listed={HOT: dict(objects=SEED + 5, size=(SEED + 5) * 1024), COLD: dict(objects=1, size=4)})


def sample_sequence(frames, stamp=100.0):
    items = iter(frames)

    def fake(_address, _written, on_progress=None):
        if on_progress is not None:
            on_progress(stamp)
        return next(items)

    return fake


def change(frame, **fields):
    for side in ("before", "after"):
        frame[side].update(fields)


def drop_certificate(frame, bucket):
    for side in ("before", "after"):
        frame[side]["measured"][bucket].pop("usage_certification")


class ScannerRestartTests(unittest.TestCase):
    def test_scanner_reads_only_signed_v5_detail_on_management(self):
        with (patch.dict(scanner.os.environ, AWS_ACCESS_KEY_ID="fixture", AWS_SECRET_ACCESS_KEY="fixture-secret"),
              patch.object(scanner.http.client, "HTTPConnection") as connect):
            connection = connect.return_value
            response = connection.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b"{}"
            for route in ("dataUsage", "account/usage"):
                scanner.admin("127.0.0.1:9001", route)
                connect.assert_called_with("127.0.0.1:9001", timeout=10)
                sent = connection.request.call_args
                self.assertEqual(sent.args, ("GET", f"/rustfs/admin/v5/{route}?view=DETAIL"))
                self.assertIn("Authorization", sent.kwargs["headers"])

    def test_qualification_replays_fault_and_timeline_even_if_worker_claims_success(self):
        cases = qualification.catalog()
        case = cases["scanner-restart"]
        for selector in (dict(domain="fault"), dict(profile="fault"), dict(profile="release")):
            self.assertNotIn(case, qualification.selected(cases, **selector))
        self.assertEqual([case], qualification.selected(cases, case=case["id"]))
        self.assertNotIn(case["id"], MODES)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "result.json"

            def inspect(trial):
                report = dict(case="process-restart-data-recovery", status="passed", cleanup="passed",
                              binary_sha256="a" * 64, trials={"scanner-restart": trial})
                path.write_text(json.dumps(report))
                row, = qualification.inspect(path, cases)["cases"]
                self.assertEqual(row["id"], case["id"])
                return row["status"]

            self.assertEqual(inspect(scenario()), "passed")
            mutants = {
                "same process": lambda t: t.update(restarted_pid=t["pid"]),
                "clean exit": lambda t: t.update(returncode=0),
                "missing progress timestamp": lambda t: t.pop("progress_read_monotonic"),
                "missing kill timestamp": lambda t: t.pop("kill_monotonic"),
                "missing kill delay": lambda t: t.pop("progress_to_kill_seconds"),
                "boolean kill delay": lambda t: t.update(progress_to_kill_seconds=True),
                "nan kill delay": lambda t: t.update(progress_to_kill_seconds=float("nan")),
                "inf kill delay": lambda t: t.update(progress_to_kill_seconds=float("inf")),
                "negative kill delay": lambda t: t.update(kill_monotonic=99.9, progress_to_kill_seconds=-0.1),
                "inconsistent kill delay": lambda t: t.update(progress_to_kill_seconds=0.01),
                "delayed kill": lambda t: t.update(
                    kill_monotonic=100.0 + scanner.MAX_PROGRESS_TO_KILL_SECONDS + 0.01,
                    progress_to_kill_seconds=scanner.MAX_PROGRESS_TO_KILL_SECONDS + 0.01),
                "first progress only": lambda t: t["pre_crash"][-1].pop("progress_after"),
                "missing progress reset": lambda t: t["pre_crash"][-1].update(progress_after={}),
                "sweep ended before kill": lambda t: t["pre_crash"][-1]["progress_after"].update(stage="completed"),
                "reset predates observation": lambda t: t["pre_crash"][-1]["progress_after"].update(updated_at=1),
                "lost estimate": lambda t: t["pre_crash"][0]["account"][HOT].pop("observed_usage"),
                "progress replaced estimate": lambda t: t["pre_crash"][1]["account"][HOT]["observed_usage"].update(
                    objects=1023, size=1023 * 1024),
                "estimate became certified": lambda t: t["restarted"][0]["account"][HOT].update(objects=SEED),
                "torn publication": lambda t: t["restarted"][0]["after"].update(epoch=3),
                "lost during recovery": lambda t: change(t["restarted"][0], observed=None),
                "retained only in old epoch": lambda t: t["restarted"].pop(1),
                "replacement first": lambda t: t.update(restarted=[frame(SEED + 3, 2, 0, SEED + 3, 110), t["restarted"][-1]]),
                "changed count at original time": lambda t: t["restarted"][1].update(frame(SEED + 4, 2, 0, SEED + 1, 100)),
                "partial counted as recovery": lambda t: change(t["restarted"][-1], complete=False, partial=True),
                "estimate added to totals": lambda t: change(t["restarted"][-1], objects=SEED + 4),
                "missing cold certificate": lambda t: drop_certificate(t["pre_crash"][0], COLD),
                "no writes after restart": lambda t: t["restarted"][0].update(written=SEED + 2),
                "stale publication": lambda t: change(t["restarted"][-1], epoch=1, cycle=0),
                "boolean cold count": lambda t: t["listed"][COLD].update(objects=True),
                "no new observation": lambda t: t["restarted"].pop(),
                "missing S3 key": lambda t: t["listed"][HOT].update(objects=SEED + 4),
                "wrong account bytes": lambda t: t["quiet"]["account"][HOT].update(size=1),
                "still scanning": lambda t: t["quiet"]["account"][HOT].update(initial_scan=True),
                "missing scan flag": lambda t: t["quiet"]["account"][HOT].pop("initial_scan"),
                "stale estimate after certification": lambda t: t["quiet"]["account"][HOT].update(
                    t["restarted"][-1]["account"][HOT]),
                "missing quiet certificate": lambda t: drop_certificate(t["quiet"], HOT),
                "still pending": lambda t: change(t["quiet"], pending=[HOT]),
            }
            for name, mutate in mutants.items():
                with self.subTest(name=name):
                    trial = scenario()
                    mutate(trial)
                    self.assertEqual(inspect(trial), "incomplete")

    def test_kill_delay_accepts_tight_bound_and_rejects_over_bound(self):
        trial = scenario()
        bound = scanner.MAX_PROGRESS_TO_KILL_SECONDS
        trial.update(progress_read_monotonic=100.0, kill_monotonic=100.0 + bound, progress_to_kill_seconds=bound)
        self.assertTrue(scanner.complete(trial))
        trial.update(kill_monotonic=100.0 + bound + 0.001, progress_to_kill_seconds=bound + 0.001)
        self.assertFalse(scanner.complete(trial))

    def test_epoch_change_requires_the_original_timestamp_even_within_one_millisecond(self):
        trial = scenario()
        for side in ("before", "after"):
            trial["restarted"][1][side]["observed"]["completed_at"]["nanos_since_epoch"] += 1
        self.assertFalse(scanner.complete(trial))

    def test_quiet_display_must_match_a_remaining_observation(self):
        trial = scenario()
        quiet, last = trial["quiet"], trial["restarted"][-1]
        change(quiet, observed=last["before"]["observed"])
        self.assertFalse(scanner.complete(trial))
        quiet["account"][HOT].update(copy.deepcopy(last["account"][HOT]))
        self.assertTrue(scanner.complete(trial))
        quiet["account"][HOT]["observed_usage"]["completed_at"] += 1
        self.assertFalse(scanner.complete(trial))

    def test_partial_recovery_can_advance_cold_certificate_but_must_retain_estimate(self):
        trial = scenario()
        transient = trial["restarted"][1]
        change(transient, complete=False, partial=True)
        for side in ("before", "after"):
            transient[side]["measured"][COLD]["usage_certification"].update(epoch=2, cycle=1)
        self.assertTrue(scanner.complete(trial))
        change(transient, observed=None)
        self.assertFalse(scanner.complete(trial))

    def test_account_snapshot_preserves_only_fixture_fields_during_reset(self):
        expected = scenario()["pre_crash"][-1]
        view = expected["before"]
        usage = dict(snapshot_view=True, scanner_epoch=1, scanner_cycle=0, buckets_usage=view["measured"],
                     usage_snapshot_complete=True, usage_snapshot_partial=False, usage_snapshot_converged=False,
                     usage_snapshot_pending_buckets=[HOT], unmeasured_buckets=[HOT],
                     objects_total_count=1, objects_total_size=4, observed_buckets={HOT: view["observed"]},
                     initial_scan_progress={HOT: expected["progress"]})
        account = dict(buckets=[dict(row, name=name, permissions={}) for name, row in expected["account"].items()])
        with patch.object(scanner, "admin", side_effect=[usage, account, usage]):
            result = scanner.sample("localhost", expected["written"])
        self.assertEqual(result, expected)
        self.assertEqual(scanner.check_frame(result), 100123)

    def test_progress_completing_during_account_read_prevents_a_late_kill(self):
        trial = scenario()
        first, reset = trial["pre_crash"]
        completed = dict(stage="completed", partial=False, objects=SEED, updated_at=102000)
        rows = [dict(row, name=name) for name, row in reset["account"].items()]
        next(row for row in rows if row["name"] == HOT)["scan_progress"] = completed
        with (patch.object(scanner, "usage", side_effect=[(reset["before"], reset["progress"]),
                                                          (reset["after"], completed)]),
              patch.object(scanner, "admin", return_value=dict(buckets=rows))):
            advanced = scanner.sample("localhost", reset["written"])
        self.assertEqual(advanced["progress_after"], completed)
        trial["pre_crash"][-1] = advanced
        self.assertFalse(scanner.complete(trial))
        history = []
        next_sweep = dict(advanced, written=SEED + 3, progress_after=dict(reset["progress_after"], updated_at=103000))
        with (patch.object(scanner.time, "sleep"),
              patch.object(scanner, "sample", side_effect=sample_sequence([first, advanced, next_sweep]))):
            scanner.churn(Mock(), "localhost", history, Mock())
        self.assertEqual([f["written"] for f in history], [SEED + 1, SEED + 2, SEED + 3])

    def test_churn_defers_reset_checkpoint_and_trial_rejects_delayed_sigkill(self):
        trial_data = scenario()
        events = []
        checkpoint = Mock(side_effect=lambda: events.append("checkpoint"))
        history = []
        with (patch.object(scanner.time, "sleep"),
              patch.object(scanner, "sample", side_effect=sample_sequence(trial_data["pre_crash"], 42.5))):
            progress_at = scanner.churn(Mock(), "localhost", history, checkpoint)
        self.assertEqual(progress_at, 42.5)
        self.assertEqual(history, trial_data["pre_crash"])
        self.assertEqual(checkpoint.call_count, 1)

        events.clear()
        proc = Mock(pid=10)
        proc.kill.side_effect = lambda: events.append("kill")
        proc.wait.return_value = -signal.SIGKILL
        seed_server = Mock()
        seed_server.__enter__ = Mock(return_value=Mock())
        seed_server.__exit__ = Mock(return_value=False)
        hot_server = Mock()
        hot_server.__enter__ = Mock(return_value=proc)
        hot_server.__exit__ = Mock(return_value=False)
        s3_ctx = Mock()
        s3_ctx.close = Mock()
        record = {}
        with tempfile.TemporaryDirectory() as tmp:
            with (patch.object(scanner, "server", side_effect=[seed_server, hot_server]),
                  patch.object(scanner, "client", return_value=s3_ctx),
                  patch.object(scanner, "put"),
                  patch.object(scanner, "churn", return_value=100.0),
                  patch.object(scanner.time, "monotonic",
                               return_value=100.0 + scanner.MAX_PROGRESS_TO_KILL_SECONDS + 0.01)):
                with self.assertRaisesRegex(RecoveryFailure, "delayed"):
                    scanner.trial("rustfs", Path(tmp), record, checkpoint)
        self.assertEqual(events[-2:], ["kill", "checkpoint"])
        self.assertGreater(record["progress_to_kill_seconds"], scanner.MAX_PROGRESS_TO_KILL_SECONDS)

    def test_sample_reports_monotonic_time_before_final_progress_read(self):
        expected = scenario()["pre_crash"][-1]
        view = expected["before"]
        usage = dict(snapshot_view=True, scanner_epoch=1, scanner_cycle=0, buckets_usage=view["measured"],
                     usage_snapshot_complete=True, usage_snapshot_partial=False, usage_snapshot_converged=False,
                     usage_snapshot_pending_buckets=[HOT], unmeasured_buckets=[HOT],
                     objects_total_count=1, objects_total_size=4, observed_buckets={HOT: view["observed"]},
                     initial_scan_progress={HOT: expected["progress"]})
        account = dict(buckets=[dict(row, name=name) for name, row in expected["account"].items()])
        events = []

        def fake_admin(_address, route):
            events.append(route)
            return usage if route == "dataUsage" else account

        def fake_monotonic():
            events.append("monotonic")
            return 55.25

        stamps = []
        with (patch.object(scanner, "admin", side_effect=fake_admin),
              patch.object(scanner.time, "monotonic", side_effect=fake_monotonic)):
            scanner.sample("localhost", expected["written"], stamps.append)
        self.assertEqual(events, ["dataUsage", "account/usage", "monotonic", "dataUsage"])
        self.assertEqual(stamps, [55.25])

    def test_sidecar_race_is_not_an_account_regression(self):
        sample = scenario()["pre_crash"][0]
        with (patch.object(scanner, "usage", side_effect=[(sample["before"], {}), (sample["after"], {})]),
              patch.object(scanner, "admin", return_value={"buckets": []})):
            sample["after"]["observed"]["objects"] += 1
            self.assertIsNone(scanner.sample("localhost", SEED + 1))

    def test_churn_keeps_writing_until_a_real_reset_and_a_fresh_post_restart_walk(self):
        trial = scenario()
        s3 = Mock()
        before, after = [], []
        with (patch.object(scanner.time, "sleep"),
              patch.object(scanner, "sample",
                           side_effect=sample_sequence(trial["pre_crash"] + trial["restarted"]))):
            scanner.churn(s3, "localhost", before, Mock())
            scanner.churn(s3, "localhost", after, Mock(), before[-1])
        self.assertEqual([call.kwargs["Key"] for call in s3.put_object.call_args_list],
                         [scanner.key(SEED + i) for i in range(5)])
        self.assertEqual((before, after), (trial["pre_crash"], trial["restarted"]))

    def test_inventory_rejects_replayed_pages_even_if_counts_match(self):
        s3 = Mock()
        page = dict(IsTruncated=True, Contents=[{"Key": scanner.key(0), "Size": 1024}])
        for pages in ([page, dict(page, IsTruncated=False)], [page]):
            with self.subTest(pages=len(pages)), self.assertRaisesRegex(RecoveryFailure, "inventory"):
                s3.get_paginator.return_value.paginate.return_value = pages
                scanner.inventory(s3, HOT)
