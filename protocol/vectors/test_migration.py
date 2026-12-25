"""Check pool identity, completion and the active migration interval."""

from unittest import TestCase
from unittest.mock import patch

from . import migration
from .qualification import VectorMismatch


class MigrationTests(TestCase):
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
