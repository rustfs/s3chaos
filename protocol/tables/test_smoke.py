import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from protocol.tables.smoke import run, SmokeFailure, step


class TablesSmokeTest(unittest.TestCase):
    def setUp(self):
        self.catalog = Mock()
        self.arrow = Mock()
        self.properties = {}
        self.catalog.create_namespace.side_effect = lambda namespace, properties: self.properties.update(properties)
        self.catalog.namespace_exists.return_value = False
        self.catalog.load_namespace_properties.return_value = self.properties
        self.catalog.table_exists.return_value = False
        first, self.second = Mock(), Mock()
        self.catalog.load_table.side_effect = [first, self.second]
        first.current_snapshot.return_value = SimpleNamespace(snapshot_id=11)
        self.second.current_snapshot.return_value = SimpleNamespace(snapshot_id=12, parent_snapshot_id=11)
        first_rows = [{'id': 1, 'value': 'alpha'}, {'id': 2, 'value': 'beta'}]
        latest_rows = first_rows + [{'id': 3, 'value': 'gamma'}]
        first.scan.return_value.to_arrow.return_value.to_pylist.return_value = first_rows
        self.current = Mock()
        self.historical = Mock()
        self.current.to_arrow.return_value.to_pylist.return_value = list(reversed(latest_rows))
        self.historical.to_arrow.return_value.to_pylist.return_value = first_rows
        self.second.scan.side_effect = lambda snapshot_id: {None: self.current, 11: self.historical}[snapshot_id]

    def test_two_commits_include_exact_current_and_historical_rows(self):
        result = run(self.catalog, self.arrow)
        self.assertEqual(result['snapshot_ids'], [11, 12])
        self.assertEqual(result['current_rows'], 3)
        self.assertEqual(result['historical_rows'], 2)
        self.catalog.drop_table.assert_called_once_with((result['namespace'], 'events'))
        self.catalog.drop_namespace.assert_called_once_with(result['namespace'])

    def test_iceberg_failure_preserves_http_status_without_response_content(self):
        cause = RuntimeError("private server response")
        cause.response = SimpleNamespace(status_code=400)
        with self.assertRaisesRegex(SmokeFailure, r"^create namespace failed \(ValueError, HTTP 400\)$"):
            with step("create namespace"):
                raise ValueError("signed request details") from cause

    def test_same_length_corrupt_historical_rows_fail_and_resources_are_released(self):
        self.historical.to_arrow.return_value.to_pylist.return_value = [{'id': 1, 'value': 'alpha'}] * 2
        with self.assertRaisesRegex(SmokeFailure, 'row values differ for snapshot 11'):
            run(self.catalog, self.arrow)
        self.catalog.drop_namespace.assert_called_once()

    def test_wrong_parent_and_cleanup_failure_are_both_reported(self):
        self.second.current_snapshot.return_value.parent_snapshot_id = 25
        self.catalog.drop_table.side_effect = TimeoutError('sensitive response')
        with self.assertRaisesRegex(SmokeFailure, 'first snapshot / catalog cleanup failed \\(TimeoutError\\)') as failure:
            run(self.catalog, self.arrow)
        self.assertNotIn('sensitive response', str(failure.exception))

    def test_refuses_to_clean_an_unowned_namespace(self):
        self.catalog.create_namespace.side_effect = ValueError('already exists')
        self.catalog.namespace_exists.return_value = True
        with self.assertRaisesRegex(SmokeFailure, 'ownership could not be verified'):
            run(self.catalog, self.arrow)
        self.catalog.drop_namespace.assert_not_called()
        self.catalog.drop_table.assert_not_called()


if __name__ == '__main__':
    unittest.main()
