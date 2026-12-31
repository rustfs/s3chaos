"""Check pool identity, completion and the active migration interval."""

from unittest import TestCase
from unittest.mock import patch

from . import migration
from .qualification import VectorMismatch


class MigrationTests(TestCase):
    def test_v5_inventory_checks_slots_endpoint_sets_and_job_identity(self):
        names = migration.PATHS
        hashes = {k: "sha256:" + str(i)*64 for i, k in enumerate(names)}
        rows = [dict(name="pools/" + str(i)*64, state="CONFIGURED", poolIndex=i,
                     endpointSetHash=hashes[k]) for i, k in enumerate(names)]
        page = dict(snapshotEtag='"'+"a"*64+'"', decommissionStatus=dict(state="AVAILABLE"), pools=rows[::-1])
        self.assertEqual([v["path"] for v in migration.pool_rows(page, names, hashes)], list(names))
        for invalid in (dict(nextPageToken="more"), dict(snapshotEtag=None),
                        dict(decommissionStatus=dict(state="UNAVAILABLE")), dict(pools=rows[:1])):
            with self.assertRaises((ValueError, TypeError)):
                migration.pool_rows(page | invalid, names, hashes)
        for change in (dict(poolIndex=True), dict(poolIndex=1), dict(endpointSetHash=hashes[names[1]]),
                       dict(name=rows[1]["name"]), dict(state="UNKNOWN")):
            with self.assertRaises(ValueError):
                migration.pool_rows(page | dict(pools=[rows[0] | change, rows[1]]), names, hashes)
        job = dict(name="decommissions/" + "b"*64, pools=[rows[0]["name"]])
        progress = dict(state="COMPLETE", objectsDecommissioned="24", objectsDecommissionedFailed="0")
        rows[0].update(state="DECOMMISSIONED", decommission=job | dict(progress=progress))
        result = migration.pool_rows(page, names, hashes, job)
        self.assertTrue(result[0]["complete"])
        self.assertEqual(result[0]["moved"], 24)
        for other in (job | dict(name="decommissions/"+"c"*64), job | dict(pools=[rows[1]["name"]])):
            with self.assertRaises(ValueError):
                migration.pool_rows(page, names, hashes, other)
        for change in (dict(state="RUNNING"), dict(state="CANCELLED"), dict(lastError={"reason": "blocked"}),
                       dict(objectsDecommissionedFailed="-1")):
            rows[0]["decommission"]["progress"] = progress | change
            with self.assertRaises(ValueError):
                migration.pool_rows(page, names, hashes, job)

    def test_only_the_expected_pool_can_finish_without_errors(self):
        result = dict(id=0, path=migration.PATHS[0], failed=False, canceled=False, errors=0,
                      complete=True, status="decommissioned", state="complete", moved=24)
        with patch.object(migration, "admin", return_value=[result]) as admin:
            self.assertFalse(migration.moving(None, None, "progress-2"))
            for change in (dict(errors=1), dict(path=migration.PATHS[1]), dict(moved=23), dict(canceled=True),
                           dict(id=1), dict(state="running"), dict(failed=True), dict(status="active")):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    admin.return_value = [result | change]
                    migration.moving(None, None, "progress-2")

    def test_writes_and_pages_are_bracketed_by_running_status(self):
        def observation(start):
            return dict(result=dict(sent_ns=start, finished_ns=start+1, pools=[dict(state="running")]))

        checks = {"moving": observation(1), "progress-0": observation(12)}
        call = dict(sent_ns=3, finished_ns=6)
        migration.live_calls(checks, [call])
        for records in ([], [call | dict(sent_ns=1)], [call, call | dict(finished_ns=13)]):
            with self.assertRaises(VectorMismatch):
                migration.live_calls(checks, records)
        checks["progress-0"]["result"]["pools"][0]["state"] = "complete"
        with self.assertRaises(VectorMismatch):
            migration.live_calls(checks, [call])
