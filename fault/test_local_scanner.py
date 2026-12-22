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
        account[name] = dict(objects=count, size=size, usage_value_state="certified", usage_updated_at=updated)
    pending = [] if quiet else [HOT]
    observed = None if quiet else dict(objects=objects, size=objects * 1024, completed_at=clock)
    view = dict(epoch=epoch, cycle=cycle, measured=measured, complete=True, partial=False, observational=False,
                converged=quiet, unmeasured=pending, pending=pending, observed=observed,
                objects=1 + (written if quiet else 0), size=4 + (written * 1024 if quiet else 0))
    return dict(written=written, before=view, after=copy.deepcopy(view), account=account, progress={})


def scenario():
    pre = [frame(SEED + i, 1, 0, SEED, 100) for i in (1, 2)]
    pre[-1]["progress"] = dict(stage="scanning", partial=True, objects=1023, updated_at=101000)
    after = [frame(SEED + 3, 1, 0, SEED, 100), frame(SEED + 4, 2, 1, SEED + 3, 110)]
    quiet = frame(SEED + 4, 2, 2, SEED + 4, 120, quiet=True)
    return dict(pid=10, restarted_pid=11, returncode=-signal.SIGKILL, pre_crash=pre, restarted=after, quiet=quiet,
                phase="complete", status="passed", duration_seconds=90,
                listed={HOT: dict(objects=SEED + 4, size=(SEED + 4) * 1024), COLD: dict(objects=1, size=4)})


def change(frame, **fields):
    for side in ("before", "after"):
        frame[side].update(fields)


def drop_certificate(frame, bucket):
    for side in ("before", "after"):
        frame[side]["measured"][bucket].pop("usage_certification")


class ScannerRestartTests(unittest.TestCase):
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
                "missing progress reset": lambda t: t["pre_crash"][-1].update(progress={}),
                "reset predates observation": lambda t: t["pre_crash"][-1]["progress"].update(updated_at=1),
                "lost estimate": lambda t: t["pre_crash"][0]["account"][HOT].pop("observed_usage"),
                "progress replaced estimate": lambda t: t["pre_crash"][1]["account"][HOT]["observed_usage"].update(
                    objects=1023, size=1023 * 1024),
                "estimate became certified": lambda t: t["restarted"][0]["account"][HOT].update(objects=SEED),
                "torn publication": lambda t: t["restarted"][0]["after"].update(epoch=3),
                "lost during recovery": lambda t: change(t["restarted"][0], observed=None),
                "partial counted as recovery": lambda t: change(t["restarted"][1], complete=False, partial=True),
                "estimate added to totals": lambda t: change(t["restarted"][1], objects=SEED + 4),
                "missing cold certificate": lambda t: drop_certificate(t["pre_crash"][0], COLD),
                "no writes after restart": lambda t: t["restarted"][0].update(written=SEED + 2),
                "stale publication": lambda t: change(t["restarted"][1], epoch=1, cycle=0),
                "boolean cold count": lambda t: t["listed"][COLD].update(objects=True),
                "no new observation": lambda t: t["restarted"].pop(),
                "missing S3 key": lambda t: t["listed"][HOT].update(objects=SEED + 3),
                "wrong account bytes": lambda t: t["quiet"]["account"][HOT].update(size=1),
                "missing quiet certificate": lambda t: drop_certificate(t["quiet"], HOT),
                "still pending": lambda t: change(t["quiet"], pending=[HOT]),
            }
            for name, mutate in mutants.items():
                with self.subTest(name=name):
                    trial = scenario()
                    mutate(trial)
                    self.assertEqual(inspect(trial), "incomplete")

    def test_partial_recovery_can_advance_cold_certificate_but_must_retain_estimate(self):
        trial = scenario()
        transient = trial["restarted"][0]
        change(transient, complete=False, partial=True, epoch=2)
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
              patch.object(scanner, "sample", side_effect=trial["pre_crash"] + trial["restarted"])):
            scanner.churn(s3, "localhost", before, Mock())
            scanner.churn(s3, "localhost", after, Mock(), before[-1])
        self.assertEqual([call.kwargs["Key"] for call in s3.put_object.call_args_list],
                         [scanner.key(SEED + i) for i in range(4)])
        self.assertEqual((before, after), (trial["pre_crash"], trial["restarted"]))

    def test_inventory_rejects_replayed_pages_even_if_counts_match(self):
        s3 = Mock()
        page = dict(IsTruncated=True, Contents=[{"Key": scanner.key(0), "Size": 1024}])
        for pages in ([page, dict(page, IsTruncated=False)], [page]):
            with self.subTest(pages=len(pages)), self.assertRaisesRegex(RecoveryFailure, "inventory"):
                s3.get_paginator.return_value.paginate.return_value = pages
                scanner.inventory(s3, HOT)
