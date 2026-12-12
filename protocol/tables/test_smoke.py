import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from pyiceberg.exceptions import CommitFailedException
from pyiceberg.table.locations import load_location_provider

from protocol.tables.smoke import run, SmokeFailure, step


class TablesSmokeTest(unittest.TestCase):
    def setUp(self):
        self.catalog = Mock()
        self.endpoint = 'http://localhost:9000'
        self.warehouse = 'sdk-warehouse'
        self.catalog.uri = self.endpoint + '/iceberg'
        self.catalog.properties = {'prefix': self.warehouse, 'warehouse': self.warehouse, 's3.endpoint': self.endpoint}
        self.arrow = Mock()
        self.properties = {}
        self.catalog.create_namespace.side_effect = lambda namespace, properties: self.properties.update(properties)
        self.catalog.namespace_exists.return_value = False
        self.catalog.load_namespace_properties.return_value = self.properties
        self.catalog.table_exists.return_value = False
        first, self.second = Mock(), Mock()
        self.catalog.load_table.side_effect = [first, self.second, self.second]
        for table in (self.catalog.create_table.return_value, first, self.second):
            table.io.properties = {'s3.endpoint': self.endpoint}
            table.location.return_value = 's3://sdk-warehouse/example'
            table.metadata_location = 's3://sdk-warehouse/example/metadata/table.json'
            table.location_provider.return_value = load_location_provider(table.location(), {})
        self.second.properties = {}

        def conditional_commit(table, requirements, updates):
            self.assertEqual(requirements[0].ref, 'main')
            if requirements[0].snapshot_id == self.second.current_snapshot().snapshot_id:
                self.second.properties.update(updates[0].updates)
                return
            cause = RuntimeError()
            cause.response = SimpleNamespace(status_code=409)
            raise CommitFailedException('snapshot conflict') from cause
        self.catalog.commit_table.side_effect = conditional_commit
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
        result = run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.assertEqual(result['snapshot_ids'], [11, 12])
        self.assertEqual(result['current_rows'], 3)
        self.assertEqual(result['historical_rows'], 2)
        self.assertEqual(result['stale_commit_http_status'], 409)
        self.catalog.drop_table.assert_called_once_with((result['namespace'], 'events'))
        self.catalog.drop_namespace.assert_called_once_with(result['namespace'])

    def test_catalog_override_cannot_move_the_check_to_a_different_deployment(self):
        self.catalog.uri = 'http://another-host/iceberg'
        with self.assertRaisesRegex(SmokeFailure, 'catalog selected'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.catalog.create_namespace.assert_not_called()

    def test_file_io_override_fails_before_any_append(self):
        table = self.catalog.create_table.return_value
        table.io.properties['s3.endpoint'] = 'http://another-host'
        with self.assertRaisesRegex(SmokeFailure, 'FileIO selected'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        table.append.assert_not_called()
        self.catalog.drop_namespace.assert_called_once()

    def test_table_reload_cannot_switch_storage_buckets(self):
        self.second.metadata_location = 's3://another-warehouse/metadata/table.json'
        with self.assertRaisesRegex(SmokeFailure, 'outside the dedicated warehouse'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.catalog.commit_table.assert_not_called()

    def test_storage_path_overrides_cannot_redirect_an_append(self):
        table = self.catalog.create_table.return_value
        for key in ('write.data.path', 'write.metadata.path'):
            with self.subTest(key=key):
                table.location_provider.return_value = load_location_provider(table.location(), {key: 's3://elsewhere/files'})
                with self.assertRaisesRegex(SmokeFailure, 'outside the dedicated warehouse'):
                    run(self.catalog, self.arrow, self.endpoint, self.warehouse)
                table.append.assert_not_called()

    def test_catalog_accepting_stale_snapshot_fails(self):
        self.catalog.commit_table.side_effect = None
        with self.assertRaisesRegex(SmokeFailure, 'accepted the stale snapshot'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)

    def test_rejected_commit_must_preserve_the_accepted_property(self):
        self.second.properties = Mock()
        self.second.properties.get.return_value = 'stale'
        with self.assertRaisesRegex(SmokeFailure, 'state changed after'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)

    def test_iceberg_failure_preserves_http_status_without_response_content(self):
        cause = RuntimeError("private server response")
        cause.response = SimpleNamespace(status_code=400)
        with self.assertRaisesRegex(SmokeFailure, r"^create namespace failed \(ValueError, HTTP 400\)$"):
            with step("create namespace"):
                raise ValueError("signed request details") from cause

    def test_failed_sdk_requests_preserve_request_ids_without_response_bodies(self):
        for response, expected in [
            ({'ResponseMetadata': {'HTTPStatusCode': 500, 'RequestId': 'req-001'},
              'Error': {'Code': 'InternalServerException', 'Message': 'private details'}},
             'HTTP 500, code=InternalServerException, request_id=req-001'),
            (SimpleNamespace(status_code=409, headers={'x-amz-request-id': 'req-002'}),
             'HTTP 409, request_id=req-002'),
            (SimpleNamespace(status_code=403, headers={'x-amz-request-id': 'private\nheader'}),
             'HTTP 403'),
        ]:
            with self.subTest(expected=expected):
                error = RuntimeError('private details')
                error.response = response
                with self.assertRaises(SmokeFailure) as observed:
                    with step('SDK request'):
                        raise error
                self.assertEqual(str(observed.exception), f'SDK request failed (RuntimeError, {expected})')

    def test_same_length_corrupt_historical_rows_fail_and_resources_are_released(self):
        self.historical.to_arrow.return_value.to_pylist.return_value = [{'id': 1, 'value': 'alpha'}] * 2
        with self.assertRaisesRegex(SmokeFailure, 'row values differ for snapshot 11'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.catalog.drop_namespace.assert_called_once()

    def test_wrong_parent_and_cleanup_failure_are_both_reported(self):
        self.second.current_snapshot.return_value.parent_snapshot_id = 25
        self.catalog.drop_table.side_effect = TimeoutError('sensitive response')
        with self.assertRaisesRegex(SmokeFailure, 'first snapshot / catalog cleanup failed \\(TimeoutError\\)') as failure:
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.assertNotIn('sensitive response', str(failure.exception))

    def test_refuses_to_clean_an_unowned_namespace(self):
        self.catalog.create_namespace.side_effect = ValueError('already exists')
        self.catalog.namespace_exists.return_value = True
        with self.assertRaisesRegex(SmokeFailure, 'ownership could not be verified'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.catalog.drop_namespace.assert_not_called()
        self.catalog.drop_table.assert_not_called()


if __name__ == '__main__':
    unittest.main()
