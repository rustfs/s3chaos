import json
from contextlib import nullcontext
from tempfile import TemporaryDirectory
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError
from pyiceberg.io.pyarrow import PyArrowFileIO
from pyiceberg.partitioning import UNPARTITIONED_PARTITION_SPEC
from pyiceberg.schema import Schema
from pyiceberg.table import CommitTableRequest, Table
from pyiceberg.table.metadata import new_table_metadata
from pyiceberg.table.sorting import UNSORTED_SORT_ORDER
from pyiceberg.table.update import update_table_metadata
from pyiceberg.types import LongType, NestedField, StringType

from . import catalog, commits, engines, extensions, qualification
from .smoke import SmokeFailure, step


class TransactionTests(unittest.TestCase):
    """Use real PyIceberg metadata, Avro and Parquet on isolated local storage."""

    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        schema = Schema(NestedField(1, 'id', LongType()), NestedField(2, 'value', StringType()))
        metadata = new_table_metadata(schema, UNPARTITIONED_PARTITION_SPEC, UNSORTED_SORT_ORDER, directory)
        self.table = Table(('test', 'events'), metadata, directory + '/metadata/metadata.json', PyArrowFileIO(), None)
        self.state = {'history': [], 'table_uuid': str(metadata.table_uuid)}
        for i in (1, 2):
            txn = self.table.transaction()
            row = {'id': i, 'value': f'initial-{i}'}
            txn.append(catalog.row_table(self.table, [row]))
            self.table.metadata = txn.table_metadata
            rows = (self.state['history'][-1]['rows'] if self.state['history'] else []) + [row]
            catalog.remember(self.state, self.table.current_snapshot().snapshot_id, rows)

    def test_completed_and_failed_readbacks_release_only_their_own_filesystems(self):
        node = SimpleNamespace(uri='http://node/iceberg')
        other = PyArrowFileIO()
        other.fs_by_scheme('file')
        with patch.object(commits, 'load', return_value=self.table):
            commits.readback([node], self.state)
            self.assertEqual(self.table.io.fs_by_scheme.cache_info().currsize, 0)
            self.table.io.fs_by_scheme('file')
            self.assertGreater(self.table.io.fs_by_scheme.cache_info().currsize, 0)
            with patch.object(commits, 'check_history', side_effect=SmokeFailure('inventory changed')):
                with self.assertRaisesRegex(SmokeFailure, 'inventory changed'):
                    commits.readback([node], self.state)
            self.assertEqual(self.table.io.fs_by_scheme.cache_info().currsize, 0)
            self.assertEqual(other.fs_by_scheme.cache_info().currsize, 1)

    def test_initial_append_failure_releases_the_new_table_filesystem(self):
        self.table.io.fs_by_scheme('file')
        with patch.object(commits, 'create', return_value=self.table), \
             patch.object(commits, 'append', side_effect=SmokeFailure('initial append failed')):
            with self.assertRaisesRegex(SmokeFailure, 'initial append failed'):
                commits.start([Mock()], self.state, Mock())
        self.assertEqual(self.table.io.fs_by_scheme.cache_info().currsize, 0)

    def test_failed_write_preparation_releases_filesystem(self):
        catalogs = [SimpleNamespace(uri=f'http://node{i}/iceberg') for i in range(2)]
        self.state['namespace'] = 'test'
        self.table.io.fs_by_scheme('file')
        with patch.object(commits, 'load', return_value=self.table), \
             patch.object(commits, 'prepare', side_effect=SmokeFailure('write failed')):
            with self.assertRaisesRegex(SmokeFailure, 'write failed'):
                commits.race(catalogs, self.state, ['append', 'append'], 1)
        self.assertEqual(self.table.io.fs_by_scheme.cache_info().currsize, 0)

    def test_wire_model_and_historical_rows_after_every_operation(self):
        for i, operation in enumerate(['append', 'overwrite', 'delete', 'schema', 'append'], 3):
            with self.subTest(operation=operation, number=i):
                intent = commits.prepare(self.table, operation, i)
                request = CommitTableRequest.model_validate(json.loads(json.dumps(intent['payload'])))
                self.assertEqual({c.type for c in request.requirements},
                                 {'assert-ref-snapshot-id', 'assert-current-schema-id', 'assert-table-uuid'})
                for condition in request.requirements:
                    condition.validate(self.table.metadata)
                self.table.metadata = update_table_metadata(self.table.metadata, request.updates)
                commits.apply(self.state, intent)
                catalog.check_history(self.table, self.state)
        self.assertEqual(len(self.state['history']), 7)

    def committed_table(self, intent):
        request = CommitTableRequest.model_validate(intent['payload'])
        metadata = update_table_metadata(self.table.metadata, request.updates)
        return Table(self.table.name(), metadata, self.table.metadata_location, self.table.io, None)

    def test_two_acknowledged_branches_are_read_on_every_available_node(self):
        self.state.update(namespace='test', races=[])
        nodes = [SimpleNamespace(uri=f'http://n{i}/iceberg') for i in range(3)]
        intents = [commits.prepare(self.table, 'append', i) for i in [3, 4]]
        branches = [self.committed_table(intent) for intent in intents]
        heads = [table.current_snapshot().snapshot_id for table in branches]
        records = [{'status': 200, 'snapshot_id': head} for head in heads]
        sources = {node.uri: self.table for node in nodes}

        def publish(*args, **kwargs):
            sources.update({node.uri: branch for node, branch in zip(nodes[:2], branches, strict=True)})
            sources[nodes[2].uri] = None
            return records

        def load(node, state):
            if sources[node.uri] is None:
                raise OSError('private error')
            return sources[node.uri]

        with patch.object(commits, 'prepare', side_effect=intents), patch.object(commits, 'load', side_effect=load), \
             patch.object(commits, 'overlap', side_effect=publish):
            with self.assertRaisesRegex(SmokeFailure, 'exactly one accepted'):
                commits.race(nodes, self.state, ['append', 'append'], 3)
        self.assertEqual(self.state['races'][0]['attempts'], records)
        self.assertEqual(self.state['races'][0]['intents'], intents)
        result = self.state['reconciliation'][0]
        self.assertEqual(result['status'], 'failed')
        self.assertEqual([r['node'] for r in result['nodes']], [n.uri for n in nodes])
        self.assertIn('OSError', result['nodes'][2]['error'])
        self.assertNotIn('private error', json.dumps(result))
        for i, node in enumerate(result['nodes'][:2]):
            self.assertEqual(node['head'], heads[i])
            self.assertEqual(node['missing'], [heads[1 - i]])
            self.assertEqual(len(node['snapshots']), 3)
            for check in node['snapshots']:
                self.assertTrue(check['rows_match'] and check['ancestry_matches'] and check['files_match'])

    def test_wrong_acknowledged_snapshot_is_reported_even_if_staged_rows_match(self):
        intent = commits.prepare(self.table, 'append', 3)
        branch = self.committed_table(intent)
        nodes = [SimpleNamespace(uri=f'http://n{i}/iceberg') for i in range(3)]
        with patch.object(commits, 'load', return_value=branch):
            with self.assertRaisesRegex(SmokeFailure, 'wrong snapshot'):
                commits.confirm(nodes, self.state, [intent], [{'status': 200, 'snapshot_id': 1}])
        outcome = self.state['reconciliation'][0]
        self.assertEqual(outcome['status'], 'failed')
        self.assertEqual([n['missing'] for n in outcome['nodes']], [[1], [1], [1]])
        self.assertTrue(all(n['snapshots'][-1]['rows_match'] for n in outcome['nodes']))

    def test_stale_node_after_success_does_not_skip_other_snapshot_checks(self):
        intent = commits.prepare(self.table, 'append', 3)
        branch = self.committed_table(intent)
        head = branch.current_snapshot().snapshot_id
        nodes = [SimpleNamespace(uri=f'http://n{i}/iceberg') for i in range(3)]
        sources = [branch, self.table, branch]
        with patch.object(commits, 'load', side_effect=lambda node, state: sources[nodes.index(node)]):
            with self.assertRaisesRegex(SmokeFailure, 'inventory or ancestry'):
                commits.confirm(nodes, self.state, [intent], [{'status': 200, 'snapshot_id': head}])
        checks = self.state['reconciliation'][0]['nodes']
        self.assertEqual([n['missing'] for n in checks], [[], [head], []])
        self.assertEqual([len(n['snapshots']) for n in checks], [3, 2, 3])
        self.assertTrue(all(s['rows_match'] for node in checks for s in node['snapshots']))

    def test_nonoverlapping_calls_retain_both_receipts_and_verify_the_winner(self):
        intents = [commits.prepare(self.table, 'append', i) for i in [3, 4]]
        branch = self.committed_table(intents[0])
        head = branch.current_snapshot().snapshot_id
        nodes = [SimpleNamespace(uri=f'http://n{i}/iceberg') for i in range(2)]
        with patch.object(commits, 'monotonic_ns', return_value=1):
            receipts = commits.overlap([lambda: {'status': 200, 'snapshot_id': head}, lambda: {'status': 409}],
                                       collect_errors=True)
        with patch.object(commits, 'load', return_value=branch):
            with self.assertRaisesRegex(SmokeFailure, 'did not overlap'):
                commits.confirm(nodes, self.state, intents, receipts)
        self.assertEqual([r['status'] for r in receipts], [200, 409])
        self.assertEqual(self.state['reconciliation'], [{'status': 'verified', 'current': head}])
        self.assertEqual(self.state['readbacks'][0]['nodes'], [n.uri for n in nodes])

    def test_snapshot_inventory_and_file_mismatches_fail(self):
        catalog.check_history(self.table, self.state)
        snapshot = self.state['history'][0]
        path = next(iter(snapshot['files']))
        with patch.dict(snapshot, files={path: 2}):
            with self.assertRaisesRegex(SmokeFailure, 'file inventory'):
                catalog.check_history(self.table, self.state)
        with patch.dict(snapshot, parent=17):
            with self.assertRaisesRegex(SmokeFailure, 'ancestry'):
                catalog.check_history(self.table, self.state)
        with patch.dict(snapshot, rows=[{'id': 1, 'value': 'corrupt'}]):
            with self.assertRaisesRegex(SmokeFailure, 'row values'):
                catalog.check_history(self.table, self.state)
        self.state['history'].pop()
        with self.assertRaisesRegex(SmokeFailure, 'inventory'):
            catalog.check_history(self.table, self.state)

    def test_replay_checkpoint_binds_uuid_branch_receipt_and_data_location(self):
        replay = commits.prepare(self.table, 'append', 70)
        self.state.update(namespace='test', phase='sending', location=self.table.location(), replay=replay)
        commits.validate_replay(self.state)
        commits.apply(self.state, replay)
        self.state.update(phase='prepared')
        commits.validate_replay(self.state)
        with patch.dict(self.state, table_uuid='another-table'):
            with self.assertRaisesRegex(SmokeFailure, 'UUID'):
                commits.validate_replay(self.state)
        with patch.dict(self.state['history'][-1], id=2):
            with self.assertRaisesRegex(SmokeFailure, 'receipt'):
                commits.validate_replay(self.state)
        with patch.dict(replay['payload']['updates'][1], {'ref-name': 'another-branch'}):
            with self.assertRaisesRegex(SmokeFailure, 'reference'):
                commits.validate_replay(self.state)
        with patch.dict(self.state, location='s3://foreign'):
            with self.assertRaisesRegex(SmokeFailure, 'snapshot'):
                commits.validate_replay(self.state)

    def test_duplicate_commit_is_not_new_data(self):
        intent = commits.prepare(self.table, 'append', 3)
        commits.apply(self.state, intent)
        with self.assertRaisesRegex(SmokeFailure, 'duplicate'):
            commits.apply(self.state, intent)

    def test_relative_compaction_manifest_is_rejected_before_local_file_io(self):
        table = Mock()
        table.location.return_value = 's3://bucket/run'
        table.metadata_location = 's3://bucket/.rustfs-table/test/metadata/entry.json'
        table.snapshot_by_id.return_value.manifest_list = '.rustfs-table/test/metadata/result.avro'
        with self.assertRaisesRegex(SmokeFailure, 'manifest list'):
            catalog.inventory(table, 2)
        table.snapshot_by_id.return_value.manifests.assert_not_called()

    def test_mismatched_readers_and_complete_readbacks(self):
        nodes = [SimpleNamespace(uri=f'http://node{i}/iceberg') for i in range(3)]
        with patch.object(commits, 'load', return_value=self.table):
            commits.readback(nodes, self.state)
            self.assertEqual(self.state['readbacks'][0]['snapshot_count'], 2)
        with patch.object(commits, 'load', side_effect=[self.table, SmokeFailure('different table'), self.table]) as load:
            with self.assertRaisesRegex(SmokeFailure, 'different table'):
                commits.readback(nodes, self.state)
            self.assertEqual(load.call_count, 3)


class CatalogPublicationTests(unittest.TestCase):
    def setUp(self):
        owner = 'a' * 32
        namespace = 's3chaos_' + owner
        location = f's3://warehouse/test-{owner}/events'
        self.baseline = new_table_metadata(Schema(NestedField(1, 'id', LongType())), UNPARTITIONED_PARTITION_SPEC,
                                           UNSORTED_SORT_ORDER, location, {catalog.OWNER: owner})
        self.state = dict(run_id=owner, namespace=namespace, warehouse='warehouse', location=location,
                          table_uuid=str(self.baseline.table_uuid))
        prefix = f's3://warehouse/managed/{namespace}/tables/events/metadata/'
        self.a, self.b = prefix + 'a.metadata.json', prefix + 'b.metadata.json'

    def table(self, changed=False):
        metadata = self.baseline
        if changed:
            props = {**metadata.properties, 's3chaos-publication': self.state['run_id']}
            metadata = metadata.model_copy(update={'properties': props})
        table = Mock(metadata=metadata, properties=metadata.properties, metadata_location=self.b if changed else self.a)
        table.location.return_value = self.state['location']
        table.current_snapshot.return_value.snapshot_id = 1
        table.transaction.return_value = nullcontext(Mock())
        return table

    def test_import_rejects_foreign_metadata_before_drop(self):
        for location in (self.a.replace('warehouse', 'other'), self.a.replace(self.state['namespace'], 'foreign'),
                         self.a.replace('events', 'other'), self.a.replace('managed', '..'), self.a + '?version=old'):
            client, table = Mock(), self.table()
            table.metadata_location = location
            with self.subTest(location=location), patch.object(catalog, 'load', return_value=table), \
                    self.assertRaisesRegex(SmokeFailure, 'metadata source'):
                catalog.import_owned_table(client, self.state)
            client.drop_table.assert_not_called()

    def test_import_keeps_one_catalog_identity_across_repeated_requests(self):
        for defect in ('none', 'duplicate', 'receipt', 'inventory'):
            target = self.state['namespace'], 'events'
            client = Mock()
            client.table_exists.return_value = False
            client.list_tables.side_effect = [[], [target], [target, target] if defect == 'inventory' else [target]]
            response = {'metadata-location': self.a, 'metadata': self.baseline.model_dump(mode='json', by_alias=True)}
            info = dict(table_id='registered', table_uuid=self.state['table_uuid'], version_token='version', generation=1,
                        table_bucket='warehouse', namespace=target[0], table=target[1])
            second = {**response, 'metadata-location': self.b} if defect == 'receipt' else response
            again = dict(info, table_id='duplicate') if defect == 'duplicate' else info
            replies = [response, {'table': info}, second, {'table': again}]
            with self.subTest(defect=defect), patch.object(catalog, 'load', return_value=self.table()), \
                    patch.object(catalog, 'rest', side_effect=replies) as rest, patch.object(catalog, 'check_history') as history:
                if defect != 'none':
                    with self.assertRaises(SmokeFailure):
                        catalog.import_owned_table(client, self.state)
                    self.assertNotIn('status', self.state['table_import'])
                    continue
                catalog.import_owned_table(client, self.state)
                self.assertEqual(history.call_count, 3)
                self.assertEqual(rest.call_args_list[0], rest.call_args_list[2])
                self.assertEqual(rest.call_args_list[0].args[3]['metadata-location'], self.a)
                self.assertEqual(self.state['table_import']['status'], 'passed')

    def test_rollback_and_republication_require_distinct_tokens_exact_metadata_and_fresh_receipts(self):
        def pointer(generation, location):
            return {'generation': generation, 'metadata-location': location,
                    'warehouse-location': self.state['location'], 'version-token': f'token-{generation}'}

        for defect in ('none', 'token', 'generation', 'rollback', 'conflict', 'stale-write', 'receipt', 'published'):
            original, changed = self.table(), self.table(True)
            before, after, back, final = [pointer(i, p) for i, p in enumerate((self.a, self.b, self.a, self.b), 5)]
            rollback = {**back, 'metadata': original.metadata.model_dump(mode='json', by_alias=True), 'commit-id': 'ok'}
            rejection = {'error': {'type': 'CommitFailedException'}}
            replies = [before, after, rollback, back, rejection, back, final, final]
            reads = [original, changed, original, changed]
            if defect == 'token':
                back['version-token'] = rollback['version-token'] = before['version-token']
            elif defect == 'generation':
                final['generation'] += 1
            elif defect == 'rollback':
                rollback['metadata-location'] = self.b
            elif defect == 'conflict':
                rejection['error']['type'] = 'ConflictException'
            elif defect == 'stale-write':
                replies[5] = final
            elif defect == 'receipt':
                replies[6] = back
            elif defect == 'published':
                reads[-1] = self.table()
                reads[-1].metadata_location = self.b
            with self.subTest(defect=defect), patch.object(extensions, 'load', side_effect=reads), \
                    patch.object(extensions, 'rest', side_effect=replies) as rest, \
                    patch.object(extensions, 'check_history') as history:
                if defect != 'none':
                    with self.assertRaises(SmokeFailure):
                        extensions.pointer_roundtrip(Mock(), self.state)
                    self.assertNotIn('status', self.state['metadata_publication'])
                    continue
                extensions.pointer_roundtrip(Mock(), self.state)
                self.assertEqual(history.call_count, 4)
                calls = rest.call_args_list
                self.assertEqual(calls[2].args[3], {'metadata-location': self.a, 'version-token': 'token-6'})
                self.assertEqual(calls[4].args[3], {'metadata-location': self.b, 'version-token': 'token-5'})
                self.assertEqual(calls[6].args[3], {'metadata-location': self.b, 'version-token': 'token-7'})
                report = self.state['metadata_publication']
                self.assertEqual(report['status'], 'passed')
                self.assertNotIn('token-', json.dumps(report))


class QualificationTests(unittest.TestCase):
    def test_origins_and_default_ports_are_distinct(self):
        self.assertEqual(len(qualification.endpoints(['http://a', 'http://b', 'http://c:90'], True)), 3)
        for bad in [['http://a', 'http://A:80', 'http://c'], ['http://a', 'http://b'],
                    ['http://a/path', 'http://b', 'http://c']]:
            with self.assertRaises(SmokeFailure):
                qualification.endpoints(bad, True)

    def test_race_requires_a_single_acknowledgement(self):
        catalogs = [SimpleNamespace(uri=f'http://node{i}/iceberg') for i in range(3)]
        table = Mock()
        table.current_snapshot.return_value.snapshot_id = 1
        with patch.object(commits, 'load', return_value=table), patch.object(commits, 'prepare'), \
             patch.object(commits, 'overlap', return_value=[{'status': s} for s in (200, 409, 200)]):
            state = {'namespace': 'test', 'history': [{'id': 1}], 'races': []}
            with self.assertRaisesRegex(SmokeFailure, 'one accepted'):
                commits.race(catalogs, state, ['append'] * 3, 3)
            self.assertEqual(len(state['races'][0]['attempts']), 3)

    def test_reconciliation_reads_the_acknowledged_writer_despite_another_failure(self):
        nodes = [SimpleNamespace(uri=f'http://node{i}/iceberg') for i in range(2)]
        table = Mock()
        table.current_snapshot.return_value.snapshot_id = 1
        rows = [{'id': 1, 'value': 'original'}]
        state = {'namespace': 'test', 'history': [{'id': 1, 'rows': rows}], 'races': []}
        intent = {'kind': 'append', 'key': 'a', 'row': {'id': 2, 'value': 'writer'},
                  'payload': {'updates': [{'action': 'add-snapshot', 'snapshot': {'snapshot-id': 2}}]}}
        records = [{'status': 200, 'snapshot_id': 2}, {'status': None, 'error': 'timeout'}]
        with patch.object(commits, 'load', return_value=table), patch.object(commits, 'prepare', return_value=intent), \
             patch.object(commits, 'overlap', return_value=records), patch.object(commits, 'readback') as check:
            with self.assertRaisesRegex(SmokeFailure, 'timeout'):
                commits.race(nodes, state, ['append', 'append'], 2)
        check.assert_called_once_with(nodes, state)
        self.assertEqual(state['reconciliation'], [{'status': 'verified', 'current': 2}])
        self.assertEqual(state['history'][-1]['rows'], rows + [intent['row']])

    def test_overlapping_503_retains_both_receipts_without_response_body(self):
        barrier = Barrier(2, timeout=5)

        def send(status):
            from contextlib import nullcontext

            response = Mock(status_code=status, headers={'x-request-id': f'req-{status}'})
            response.json.return_value = ({'metadata': {'current-snapshot-id': 11}} if status == 200 else
                                          {'error': {'type': 'RESTException', 'message': 'private-details'}})
            node = SimpleNamespace(uri=f'http://node-{status}/iceberg', properties={'prefix': 'warehouse'}, _session=Mock())
            node._session.post.return_value = nullcontext(response)
            barrier.wait()
            return commits.submit(node, 'owned/tables/events', dict(payload={}, key=f'key-{status}', kind='append'))

        first, other = commits.overlap([lambda: send(200), lambda: send(503)], collect_errors=True)
        self.assertEqual((first['status'], first['snapshot_id'], first['request_id']), (200, 11, 'req-200'))
        self.assertEqual((other['status'], other['error_type'], other['request_id']), (503, 'RESTException', 'req-503'))
        self.assertEqual((other['node'], other['kind'], other['idempotency_key']),
                         ('http://node-503/iceberg', 'append', 'key-503'))
        self.assertIn('HTTP 503', other['error'])
        self.assertNotIn('private-details', json.dumps(other))

    def test_response_receipt_preserves_status_for_non_json_errors(self):
        reply = Mock(status_code=503, headers={'x-request-id': 'private header\n'})
        reply.json.side_effect = ValueError('unparseable response')
        self.assertEqual(catalog.response_receipt(reply), dict(status=503, request_id=None))

    def test_failed_conflict_retry_distinguishes_staging_from_uncertain_post(self):
        nodes = [SimpleNamespace(uri=f'http://node{i}/iceberg') for i in range(2)]
        intent = {'kind': 'append', 'row': {'id': 2, 'value': 'writer'},
                  'payload': {'updates': [{'action': 'add-snapshot', 'snapshot': {'snapshot-id': 2}}]}}
        table = Mock()
        table.current_snapshot.return_value.snapshot_id = 1
        for phase in ['preparation', 'POST']:
            failure = OSError('NETWORK_CONNECTION private-payload')
            staged = [intent, intent, failure if phase == 'preparation' else intent]
            state = {'namespace': 'test', 'history': [{'id': 1, 'rows': []}], 'races': []}
            fake = [{'status': 200, 'snapshot_id': 2}, {'status': 409}]
            with self.subTest(phase=phase), patch.object(commits, 'load', return_value=table), \
                 patch.object(commits, 'prepare', side_effect=staged), patch.object(commits, 'overlap', return_value=fake), \
                 patch.object(commits, 'readback'), patch.object(commits, 'submit', side_effect=failure) as submit, \
                 patch.object(commits, 'reconcile_failed_race') as reconcile:
                with self.assertRaisesRegex(SmokeFailure, f'node1/iceberg retry append at snapshot 2 {phase}.*NETWORK_CONNECTION'):
                    commits.race(nodes, state, ['append', 'append'], 2)
                self.assertEqual(submit.called, phase == 'POST')
                self.assertEqual(reconcile.called, phase == 'POST')
                self.assertNotIn('private-payload', json.dumps(state))

    def test_replay_checks_original_snapshot_and_reuse_code(self):
        state = {'namespace': 'test', 'phase': 'prepared', 'history': [{'id': 13, 'rows': []}],
                 'replay': {'key': 'key', 'payload': {'identifier': {'namespace': ['test'], 'name': 'events'}}}}
        nodes = [Mock() for _ in range(3)]
        with patch.object(commits, 'readback'), patch.object(commits, 'load') as load, \
             patch.object(commits, 'submit') as submit, patch.object(commits, 'rest') as rest, \
             patch.object(commits, 'append', return_value=14):
            submit.return_value = {'status': 200, 'snapshot_id': 14}
            with self.assertRaisesRegex(SmokeFailure, 'different snapshot'):
                commits.resume(nodes, state)
            submit.return_value = {'status': 200, 'snapshot_id': 13}
            rest.return_value = {'error': {'type': 'BadRequestException'}}
            with self.assertRaisesRegex(SmokeFailure, 'key reuse'):
                commits.resume(nodes, state)
            rest.return_value = {'error': {'type': 'UnprocessableEntityException'}}
            load.return_value.properties = {}
            commits.resume(nodes, state)
            self.assertEqual(rest.call_args.kwargs, {'key': 'key', 'status': 422})
            self.assertEqual(state['phase'], 'verified')

    def test_s3_io_diagnostics_exclude_private_error_details(self):
        with self.assertRaises(SmokeFailure) as failure:
            with step('snapshot 123 manifest inventory'):
                raise OSError('AWS Error ACCESS_DENIED during HeadObject operation: HTTP 403 secret-payload')
        message = str(failure.exception)
        for word in ('snapshot 123', 'HeadObject', 'ACCESS_DENIED', '403'):
            self.assertIn(word, message)
        self.assertNotIn('secret-payload', message)

    def test_sdk_transport_diagnostics_retain_only_numeric_code_and_timeout(self):
        with self.assertRaises(SmokeFailure) as failure:
            with step('snapshot 321 Parquet scan'):
                raise OSError('AWS Error NETWORK_CONNECTION during HeadObject operation: curlCode: 28, '
                              'private-response Connection timed out after 1002 milliseconds')
        self.assertEqual(str(failure.exception), 'snapshot 321 Parquet scan failed '
                         '(OSError, HeadObject, NETWORK_CONNECTION, curlCode=28, timeout_ms=1002)')

    def test_failed_delete_race_preserves_both_conflicts(self):
        state = {}
        conflict = {'status': 409, 'error_code': 'ConflictException'}
        with patch.object(commits, 'overlap', return_value=[conflict, conflict]):
            with self.assertRaisesRegex(SmokeFailure, 'DeleteTableBucket.*409.*409'):
                qualification.bucket_race(Mock(), state, False)
        self.assertEqual(state['delete_race'], [conflict, conflict])

    def test_failed_create_race_only_cleans_verified_ownership_on_both_paths(self):
        for dedicated in (True, False):
            for mode in ['two successes', 'timeout', 'wrong identity', 'cleanup failure']:
                with self.subTest(dedicated=dedicated, mode=mode):
                    args = SimpleNamespace(case='catalog', stage='run', endpoint=['http://n1'], region='us-east-1',
                                           warehouse='configured', fresh_bucket=dedicated, check_denied=False, state=None)
                    state = {'case': 'catalog'}
                    tables = Mock()
                    tables.meta.region_name = args.region
                    barrier = Barrier(2, timeout=5)

                    def create(name):
                        if barrier.wait() == 1 and mode == 'timeout':
                            raise TimeoutError()
                        arn = qualification.bucket_arn(tables, name if mode != 'wrong identity' else 'foreign')
                        return {'arn': arn, 'ResponseMetadata': {'HTTPStatusCode': 200}}

                    tables.create_table_bucket.side_effect = create
                    tables.delete_table_bucket.return_value = {'ResponseMetadata': {'HTTPStatusCode': 204}}
                    tables.exceptions.NotFoundException = ClientError
                    tables.get_table_bucket.side_effect = ClientError(
                        {'ResponseMetadata': {'HTTPStatusCode': 404}, 'Error': {'Code': 'NotFoundException'}},
                        'GetTableBucket')
                    if mode == 'cleanup failure':
                        tables.delete_table_bucket.side_effect = TimeoutError()
                    expected = {'wrong identity': 'wrong identity', 'timeout': 'TimeoutError'}.get(mode, 'expected.*200.*200')
                    with patch.object(qualification, 'client', return_value=tables), \
                         patch.object(qualification, 'bucket_smoke', return_value={}):
                        with self.assertRaisesRegex(SmokeFailure, expected):
                            qualification.run(args, state)
                    owned = state if dedicated else state['bucket_lifecycle']
                    self.assertEqual(len(owned['create_race']), 2)
                    self.assertEqual(tables.create_table_bucket.call_count, 2)
                    if mode == 'wrong identity':
                        tables.delete_table_bucket.assert_not_called()
                        self.assertEqual(state['cleanup'], 'not_run')
                    else:
                        tables.delete_table_bucket.assert_called_once_with(tableBucketARN=owned['arn'])
                        self.assertEqual(state['cleanup'], 'failed' if mode == 'cleanup failure' else 'passed')
                    if mode == 'cleanup failure':
                        self.assertIn('TimeoutError', owned['bucket_cleanup_failure'])
                        self.assertIn('CreateTableBucket', owned['primary_failure'])

    def test_verified_bucket_recreation_is_cleaned_after_the_delete_race(self):
        tables = Mock()
        tables.meta.region_name = 'us-east-1'
        tables.exceptions.NotFoundException = ClientError
        state = {'warehouse': 'table-test-generated'}
        expected = qualification.bucket_arn(tables, state['warehouse'])

        def reply(status, error=None):
            result = {'ResponseMetadata': {'HTTPStatusCode': status}}
            if error:
                raise ClientError(dict(result, Error={'Code': error}), 'TableBucket')
            return result

        def missing(**kwargs):
            return reply(404, 'NotFoundException')

        created, deleted = Barrier(2, timeout=5), Barrier(2, timeout=5)
        generations, removals = iter(range(3)), iter(range(3))

        def create(name):
            if next(generations) < 2 and created.wait() == 1:
                return reply(409, 'ConflictException')
            return dict(reply(200), arn=expected)

        def remove(tableBucketARN):
            if next(removals) < 2 and deleted.wait() == 1:
                return missing()
            return reply(204)

        tables.create_table_bucket.side_effect = create
        tables.delete_table_bucket.side_effect = remove
        tables.get_table_bucket = missing
        with patch.object(qualification, 'access_checks'), qualification.managed_bucket(tables, state, False):
            self.assertTrue(state['bucket_owned'])
        self.assertEqual(tables.create_table_bucket.call_count, 3)
        self.assertEqual(tables.delete_table_bucket.call_count, 3)
        self.assertFalse(state['bucket_owned'])
        self.assertEqual(state['cleanup'], 'passed')

    def test_operator_denials_require_generated_bucket_and_reject_signature_errors(self):
        with self.assertRaisesRegex(SmokeFailure, 'disposable'):
            extensions.restricted_routes({'warehouse': 'shared', 'run_id': 'fixture'})
        state = {'warehouse': 'table-test-fixture', 'run_id': 'fixture', 'namespace': 'fixture',
                 'region': 'us-east-1', 'endpoints': ['http://localhost:9000']}
        with patch.dict('os.environ', S3CHAOS_TABLE_DENIED_ACCESS_KEY_ID='fixture',
                        S3CHAOS_TABLE_DENIED_SECRET_ACCESS_KEY='fixture'), patch('requests.Session.request') as send:
            response = send.return_value.__enter__.return_value
            response.status_code = 403
            response.headers = {}
            response.json.return_value = {'error': {'type': 'ForbiddenException', 'code': 403, 'message': 'bad signature'}}
            with self.assertRaisesRegex(SmokeFailure, 'ForbiddenException'):
                extensions.restricted_routes(state)
            response.json.return_value['error']['message'] = 'AccessDenied'
            extensions.restricted_routes(state)
            self.assertEqual(len({r['route'] for r in state['operator_checks']}), 34)

    def test_unowned_namespace_stops_cleanup_before_mutations(self):
        c = Mock()
        c.load_namespace_properties.return_value = {}
        with self.assertRaisesRegex(SmokeFailure, 'ownership'):
            qualification.cleanup(c, {'namespace': 'test', 'run_id': 'one'})
        c.drop_namespace.assert_not_called()
        c.drop_table.assert_not_called()

    def test_rest_evidence_excludes_headers_and_credential_payload(self):
        c = Mock()
        events = []
        c._session.hooks = {'response': []}
        catalog.instrument(c, events)
        request = SimpleNamespace(url='http://example/iceberg/v1/warehouse?secret=hidden', method='POST', body=b'hidden')
        response = Mock(request=request, status_code=200, headers={'x-amz-request-id': 'receipt', 'secret': 'hidden'})
        response.elapsed.total_seconds.return_value = 0.1
        c._session.hooks['response'][0](response)
        self.assertEqual(events[0]['request_id'], 'receipt')
        self.assertNotIn('hidden', json.dumps(events))

    def test_missing_vended_credentials_fail_only_when_required(self):
        c, table = Mock(), Mock()
        state = {'namespace': 'test'}
        response = {'storage-credentials': [], 'config': {
            'rustfs.credential-vending': 'unsupported', 'rustfs.credential-mode': 'client-provided-s3-credentials-required',
            'rustfs.credential-vending-reason': 'credential-vending-disabled'}}
        with patch.object(catalog, 'rest', return_value=response):
            catalog.credentials(c, table, state, False)
            self.assertEqual(state['credentials'], 'disabled')
            with self.assertRaisesRegex(SmokeFailure, 'required table credentials'):
                catalog.credentials(c, table, state, True)

    def test_typed_sql_matrix_catches_unicode_time_precision_and_decimal_loss(self):
        expected = engines.sample(1, '雪')
        expected['origin'] = expected.pop('label')
        actual = [1, 0.125, '9007199254740.1234', '2024-02-29', '2024-02-29 12:34:56.123456', '雪', '東京', 17]
        engines.compare('duckdb', [actual], [expected])
        for idx, value in [(0, True), (7, 17.0), (2, '9007199254740.123'), (4, '2024-02-29 12:34:56.123'), (5, None), (6, 'wrong')]:
            with self.assertRaisesRegex(SmokeFailure, 'typed values'):
                engines.compare('duckdb', [actual[:idx] + [value] + actual[idx + 1:]], [expected])


class EngineCreationTests(unittest.TestCase):
    def test_trino_empty_append_is_one_empty_root(self):
        table = Mock()
        table.metadata.table_uuid = 'new'
        snap = SimpleNamespace(snapshot_id=51, parent_snapshot_id=None, summary=Mock())
        snap.summary.operation.value = 'append'
        table.snapshots.return_value = [snap]
        table.current_snapshot.return_value = snap
        table.scan.return_value.plan_files.return_value = []
        table.scan.return_value.to_arrow.return_value.to_pylist.return_value = []
        self.assertEqual(engines.verify_empty_create('trino', table, {'previous'}), [51])
        with self.assertRaises(SmokeFailure):
            engines.verify_empty_create('trino', table, {'new'})
        with self.assertRaises(SmokeFailure):
            engines.verify_empty_create('spark', table, set())
        table.snapshots.return_value = [snap, snap]
        with self.assertRaises(SmokeFailure):
            engines.verify_empty_create('trino', table, set())
        table.snapshots.return_value = [snap]
        table.scan.return_value.plan_files.return_value = ['data.parquet']
        with self.assertRaises(SmokeFailure):
            engines.verify_empty_create('trino', table, set())


if __name__ == '__main__':
    unittest.main()
