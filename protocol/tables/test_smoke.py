import unittest
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock, patch

from pyiceberg.exceptions import CommitFailedException
from pyiceberg.schema import Schema
from pyiceberg.table.locations import load_location_provider
from pyiceberg.types import LongType, NestedField, StringType

from protocol.tables.smoke import run, SmokeFailure, step


class TablesSmokeTest(unittest.TestCase):
    @staticmethod
    def scan(rows):
        scan = Mock()
        scan.to_arrow.return_value.to_pylist.return_value = rows
        return scan

    def table(self):
        table = Mock()
        table.metadata.table_uuid = 'f19ed575-52aa-4428-841a-1202b1371cc0'
        table.io.properties = {'s3.endpoint': self.endpoint}
        table.location.return_value = 's3://sdk-warehouse/example'
        table.metadata_location = 's3://sdk-warehouse/example/metadata/table.json'
        table.location_provider.return_value = load_location_provider(table.location(), {})
        return table

    def setUp(self):
        self.catalog = Mock()
        self.endpoint = 'http://localhost:9000'
        self.warehouse = 'sdk-warehouse'
        self.catalog.uri = self.endpoint + '/iceberg'
        self.catalog.properties = {'prefix': self.warehouse, 'warehouse': self.warehouse, 's3.endpoint': self.endpoint}
        self.arrow = Mock()
        self.arrow.Table.from_pylist.side_effect = lambda rows, schema: rows
        self.properties = {}
        self.catalog.create_namespace.side_effect = lambda namespace, properties: self.properties.update(properties)
        self.catalog.namespace_exists.return_value = False
        self.catalog.load_namespace_properties.return_value = self.properties
        self.catalog.table_exists.return_value = False
        self.catalog.create_table.return_value = self.table()
        self.first, self.second = self.table(), self.table()
        self.second.properties = {'commit.retry.num-retries': '0'}

        def conditional_commit(table, requirements, updates):
            self.assertEqual(requirements[0].ref, 'main')
            if requirements[0].snapshot_id == self.second.current_snapshot().snapshot_id:
                self.second.properties.update(updates[0].updates)
                return
            cause = RuntimeError()
            cause.response = SimpleNamespace(status_code=409)
            raise CommitFailedException('snapshot conflict') from cause
        self.catalog.commit_table.side_effect = conditional_commit
        self.first.current_snapshot.return_value = SimpleNamespace(snapshot_id=11)
        self.second.current_snapshot.return_value = SimpleNamespace(snapshot_id=12, parent_snapshot_id=11)
        self.first_rows = [{'id': 1, 'value': 'alpha'}, {'id': 2, 'value': 'beta'}]
        self.base_rows = self.first_rows + [{'id': 3, 'value': 'gamma'}]
        self.first.scan.return_value.to_arrow.return_value.to_pylist.return_value = self.first_rows
        self.current = Mock()
        self.historical = Mock()
        self.current.to_arrow.return_value.to_pylist.return_value = list(reversed(self.base_rows))
        self.historical.to_arrow.return_value.to_pylist.return_value = self.first_rows
        self.second.scan.side_effect = lambda snapshot_id: {None: self.current, 11: self.historical}[snapshot_id]
        self.peer = self.enterContext(patch('protocol.tables.smoke.make_catalog')).return_value
        self.prepare_race(winner=0)

    def prepare_race(self, winner):
        self.conflict_status = 409
        self.outcomes = ['conflict', 'conflict']
        self.outcomes[winner] = 'acknowledged'
        barrier = Barrier(2, timeout=5)

        def commit(i):
            barrier.wait()
            if self.outcomes[i] == 'conflict':
                cause = RuntimeError()
                cause.response = SimpleNamespace(status_code=self.conflict_status)
                raise CommitFailedException('snapshot conflict') from cause

        self.writers = [self.table(), self.table()]
        for i, writer in enumerate(self.writers):
            writer.current_snapshot.return_value = self.second.current_snapshot.return_value
            writer.properties = self.second.properties
            writer.transaction.return_value.commit_transaction.side_effect = lambda i=i: commit(i)

        self.writer_rows = [{'id': 4, 'value': 'writer-a'}, {'id': 5, 'value': 'writer-b'}]
        acknowledged = SimpleNamespace(snapshot_id=13, parent_snapshot_id=12)
        retried = SimpleNamespace(snapshot_id=14, parent_snapshot_id=13)
        self.intermediate = self.table()
        self.intermediate.current_snapshot.side_effect = [acknowledged, retried]
        winning_rows = self.base_rows + [self.writer_rows[winner]]
        self.intermediate.scan.return_value.to_arrow.return_value.to_pylist.return_value = winning_rows
        self.final_rows = {11: self.first_rows, 12: self.base_rows, 13: winning_rows,
                           None: list(reversed(self.base_rows + self.writer_rows))}
        self.final = self.table()
        self.final.current_snapshot.return_value = retried
        self.final.scan.side_effect = lambda snapshot_id: self.scan(self.final_rows[snapshot_id])
        evolution = self.prepare_schema_evolution()
        for i, catalog in enumerate((self.catalog, self.peer)):
            sequence = [self.first, self.second, self.second] if i == 0 else []
            sequence.append(self.writers[i])
            if i != winner:
                sequence.append(self.intermediate)
            catalog.load_table.side_effect = sequence + [self.final] + (evolution if i == 0 else [])

    def prepare_schema_evolution(self):
        original = Schema(NestedField(1, 'id', LongType(), required=False),
                          NestedField(2, 'value', StringType(), required=False), schema_id=0)
        self.final.schema.return_value = original
        self.added = self.table()
        self.renamed = self.table()
        self.evolved = self.table()
        schemas = {0: original}
        for index, (table, name) in enumerate(((self.added, 'source'), (self.renamed, 'origin')), 1):
            schemas[index] = Schema(*original.fields, NestedField(3, name, StringType(), required=False), schema_id=index)
            table.schema.return_value = schemas[index]
        self.added.current_snapshot.return_value = SimpleNamespace(snapshot_id=15, parent_snapshot_id=14, schema_id=1)
        self.evolved.current_snapshot.return_value = SimpleNamespace(snapshot_id=16, parent_snapshot_id=15, schema_id=2)
        self.evolved.snapshots.return_value = [
            SimpleNamespace(snapshot_id=i, parent_snapshot_id=i - 1 if i > 11 else None) for i in range(11, 17)]
        self.evolved.schemas.return_value = schemas
        self.evolved.refs.return_value = {'before_schema_change': SimpleNamespace(snapshot_id=14, snapshot_ref_type='tag')}
        original_rows = self.base_rows + self.writer_rows
        self.evolved_rows = {
            14: original_rows,
            15: [dict(row, source=None) for row in original_rows] + [{'id': 6, 'value': 'before-rename', 'source': 'import'}],
            None: [dict(row, origin=None) for row in original_rows] + [
                {'id': 6, 'value': 'before-rename', 'origin': 'import'}, {'id': 7, 'value': 'after-rename', 'origin': 'stream'},
            ],
        }
        self.evolved.scan.side_effect = lambda snapshot_id: self.scan(self.evolved_rows[snapshot_id])
        return [self.final, self.added, self.renamed, self.evolved, self.evolved]

    def test_two_commits_include_exact_current_and_historical_rows(self):
        result = run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.assertEqual(result['snapshot_ids'], [11, 12])
        self.assertEqual(result['current_rows'], 3)
        self.assertEqual(result['historical_rows'], 2)
        self.assertEqual(result['stale_commit_http_status'], 409)
        self.catalog.drop_table.assert_called_once_with((result['namespace'], 'events'))
        self.catalog.drop_namespace.assert_called_once_with(result['namespace'])
        self.peer.close.assert_called_once_with()
        self.assertEqual(self.catalog.create_table.call_args.kwargs['properties'], {'commit.retry.num-retries': '0'})
        self.final.manage_snapshots.return_value.create_tag.assert_called_once_with(14, 'before_schema_change')
        self.assertEqual(result['schema_evolution']['schema_ids'], [0, 1, 2])
        self.assertEqual(result['schema_evolution']['renamed_field_id'], 3)
        self.assertEqual(result['schema_evolution']['current_rows'], 7)

    def test_both_commit_orders_retry_only_the_conflicted_row_and_scan_all_snapshots(self):
        for winner in (0, 1):
            with self.subTest(winner=winner):
                self.prepare_race(winner)
                result = run(self.catalog, self.arrow, self.endpoint, self.warehouse)
                race = result['concurrent_appends']
                self.assertGreater(race['overlap_ns'], 0)
                self.assertEqual(race['commits'][winner]['outcome'], 'acknowledged')
                self.assertEqual(race['commits'][1 - winner]['http_status'], 409)
                for i, writer in enumerate(self.writers):
                    writer.transaction.return_value.append.assert_called_once_with([self.writer_rows[i]])
                self.intermediate.append.assert_called_once_with([self.writer_rows[1 - winner]])
                self.assertEqual(race['retried_row_id'], self.writer_rows[1 - winner]['id'])
                self.assertEqual(race['current_rows'], 5)
                self.assertEqual([race['base_snapshot_id'], race['acknowledged_snapshot_id'], race['retry_snapshot_id']],
                                 [12, 13, 14])
                self.assertEqual([call.kwargs['snapshot_id'] for call in self.final.scan.call_args_list],
                                 [11, 12, 13, None] * 2)

    def test_two_acknowledged_commits_from_the_same_base_fail(self):
        self.outcomes = ['acknowledged', 'acknowledged']
        with self.assertRaisesRegex(SmokeFailure, 'one acknowledged commit'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.intermediate.append.assert_not_called()
        self.catalog.drop_namespace.assert_called_once()

    def test_concurrent_conflict_requires_http_409(self):
        self.conflict_status = 503
        with self.assertRaisesRegex(SmokeFailure, 'concurrent commit conflict has no HTTP 409'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.intermediate.append.assert_not_called()

    def test_disjoint_commit_intervals_cannot_pass(self):
        with patch('protocol.tables.smoke.monotonic_ns', return_value=1):
            with self.assertRaisesRegex(SmokeFailure, 'did not overlap'):
                run(self.catalog, self.arrow, self.endpoint, self.warehouse)

    def test_leaked_conflicting_rows_fail_before_retry(self):
        self.intermediate.scan.return_value.to_arrow.return_value.to_pylist.return_value += [self.writer_rows[1]]
        with self.assertRaisesRegex(SmokeFailure, 'row values differ'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.intermediate.append.assert_not_called()

    def test_retry_must_preserve_concurrent_snapshot(self):
        self.final_rows[13] = self.base_rows + [self.writer_rows[1]]
        with self.assertRaisesRegex(SmokeFailure, 'row values differ for snapshot 13'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)

    def test_duplicate_after_retry_with_same_row_count_fails(self):
        self.final_rows[None] = self.base_rows + [self.writer_rows[0]] * 2
        with self.assertRaisesRegex(SmokeFailure, 'row values differ for snapshot current'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)

    def test_duplicate_id_masks_wrong_parent(self):
        self.evolved.snapshots.return_value.insert(0, SimpleNamespace(snapshot_id=12, parent_snapshot_id=42))
        with self.assertRaisesRegex(SmokeFailure, 'duplicate Iceberg'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)

    def test_unexpected_table_replacement(self):
        self.evolved.metadata.table_uuid = '6bd62748-f1af-4a6e-8861-08b79642ae87'
        with self.assertRaisesRegex(SmokeFailure, 'UUID changed'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)

    def test_renamed_column_must_retain_its_field_id(self):
        schema = self.renamed.schema.return_value
        self.renamed.schema.return_value = Schema(*schema.fields[:2], NestedField(4, 'origin', StringType(), required=False))
        with self.assertRaisesRegex(SmokeFailure, 'renaming the field changed field IDs'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.renamed.append.assert_not_called()

    def test_field_value_written_before_rename_survives_under_new_name(self):
        self.evolved_rows[None][-2]['origin'] = None
        with self.assertRaisesRegex(SmokeFailure, 'row values differ for snapshot current') as failure:
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.assertEqual(failure.exception.evidence['snapshot_ids'], [11, 12])
        self.assertEqual(failure.exception.evidence['concurrent_appends']['current_rows'], 5)
        self.assertNotIn('schema_evolution', failure.exception.evidence)
        self.catalog.drop_namespace.assert_called_once()

    def test_catalog_must_retain_the_original_schema_and_tag(self):
        del self.evolved.schemas.return_value[0]
        with self.assertRaisesRegex(SmokeFailure, 'all three schema versions'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)
        self.prepare_race(winner=1)
        self.evolved.refs.return_value['before_schema_change'].snapshot_id = 16
        with self.assertRaisesRegex(SmokeFailure, 'tag did not preserve'):
            run(self.catalog, self.arrow, self.endpoint, self.warehouse)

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
