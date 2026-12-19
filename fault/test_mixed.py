"""Regression tests for workload verification and per-trial statistics."""

from contextlib import contextmanager
from io import BytesIO
import json
import threading
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock, call

from fault import mixed
from fault import mixed_metrics as metrics
from protocol.s3.fixture import checksum
from protocol.tables.smoke import SmokeFailure


class MixedTests(unittest.TestCase):
    def test_streamed_digest_matches_upload_including_partial_words(self):
        for index in (0, 1, 3):
            with self.subTest(index=index):
                data = mixed.body('18/2', index, 3)
                generator = Mock(wraps=mixed.random.Random(f'18/2/{index}'))
                with patch.object(mixed.random, 'Random', return_value=generator):
                    self.assertEqual(mixed.payload_checksum('18/2', index, 3), checksum(data))
                sizes = [item.args[0] for item in generator.randbytes.call_args_list]
                self.assertEqual(sum(sizes), len(data))
                self.assertLessEqual(max(sizes), 64 * 1024)

    def test_trial_frequency_uses_trials_not_workload_volume(self):
        report = metrics.aggregate([{'status': 'passed', 'operations': 10000}, {'status': 'failed', 'operations': 1}])
        self.assertEqual(report['failure_rate'], 0.5)
        low, high = report['wilson_95']
        self.assertAlmostEqual(low, 0.0945312, places=6)
        self.assertAlmostEqual(high, 0.9054688, places=6)
        with self.assertRaises(SmokeFailure):
            metrics.aggregate([])

    def test_latency_and_error_rate_include_timeouts(self):
        entries = [{'outcome': 'acknowledged', 'elapsed_ms': n} for n in range(1, 100)]
        entries.append({'outcome': 'unknown', 'error': 'ReadTimeoutError', 'elapsed_ms': 100})
        values = metrics.measure(entries, 10)
        self.assertEqual([values[k] for k in ('p50_ms', 'p95_ms', 'p99_ms', 'timeouts', 'error_rate')],
                         [50, 95, 99, 1, 0.01])
        self.assertEqual(values['successes_per_second'], 9.9)
        self.assertEqual(values['timeout_rate'], 0.01)
        with self.assertRaises(SmokeFailure):
            metrics.distribution([float('nan')])

    def test_no_private_labels_in_metrics(self):
        text = 'process_resident_memory_bytes{label="private"} 12\nwork_queue_length 3\nother 8'
        self.assertEqual(metrics.parse_metrics(text), {'process_resident_memory_bytes': 12, 'work_queue_length': 3})
        with self.assertRaises(SmokeFailure):
            metrics.parse_metrics('health 1')

    def test_acknowledged_upsert_survives_query_failure_before_temporary_delete(self):
        state = {'vector_bucket': 'test', 'index': 'example', 'last_vector': 0, 'temporary_delete': 'acknowledged'}
        persisted = []
        entries = []
        started = threading.Event()
        confirmed = threading.Event()

        @contextmanager
        def operation(name, **kwargs):
            entries.append(dict(operation=name, **kwargs))
            yield entries[-1]

        def put(**kwargs):
            self.assertTrue(started.wait(2))
            return {'ResponseMetadata': {'HTTPStatusCode': 200, 'RequestId': 'saved', 'RetryAttempts': 0}}

        def persist(receipt):
            persisted.append(receipt)
            confirmed.set()

        def query(**kwargs):
            started.set()
            self.assertTrue(confirmed.wait(2))
            raise TimeoutError()

        writer, reader = Mock(), Mock()
        writer.put_vectors.side_effect = put
        reader.query_vectors.side_effect = query
        with patch.object(mixed.cross, 'client', side_effect=[writer, reader]), self.assertRaisesRegex(SmokeFailure, 'TimeoutError'):
            mixed.cycle('vectors', 'writer', state, 1, operation, 'reader', persist)
        self.assertEqual(state['last_vector'], 1)
        self.assertEqual(state['temporary_delete'], 'not_attempted')
        self.assertEqual(entries[0]['concurrent_query']['error'], 'TimeoutError')
        self.assertEqual(entries[0]['write_outcome'], 'acknowledged')
        self.assertEqual(entries[0]['request_id'], persisted[0]['request_id'])
        self.assertEqual(persisted[0]['request_id'], 'saved')
        writer.delete_vectors.assert_not_called()
        with patch.object(mixed, 'check_contents', return_value={}) as inventory, \
                patch.object(mixed, 'check_absent') as absent, patch.object(mixed, 'probe', return_value={}):
            evidence = mixed.check_index(writer, state, 1)
            self.assertTrue(evidence['temporary_present'])
            self.assertEqual(inventory.call_args.args[2], {row['key']: row for row in mixed.vector_batch(1)})
            absent.assert_not_called()

    def test_confirmed_version_is_not_inferred_from_current_value(self):
        data = mixed.body(2, 0, 1)
        state = {'seed': 2, 'large_mib': 1, 'bucket': 'test', 'versions': [
            {'index': 0, 'sha256': checksum(data), 'id': 'v1', 'kind': 'Versions', 'etag': '"v1"'}]}
        version = {'Key': 'event', 'VersionId': 'v1', 'IsLatest': True}
        for entries, historical in [([version], data), ([], data), ([version, version], data), ([version], b'bad')]:
            client = Mock()
            client.list_object_versions.return_value = {'IsTruncated': False, 'Versions': entries}

            def get(**params):
                value = historical if 'VersionId' in params else data
                return {'ContentLength': len(value), 'Body': BytesIO(value), 'VersionId': 'v1', 'ETag': '"v1"'}

            client.get_object.side_effect = get
            if len(entries) == 1 and historical == data:
                self.assertEqual(mixed.check_s3(client, state), {'entries': 1})
            else:
                with self.assertRaises(SmokeFailure):
                    mixed.check_s3(client, state)

    def test_restore_is_requested_if_a_stop_operation_did_not_produce_an_outage(self):
        for failure in (None, 'awaiting-recovery', 'verification'):
            with self.subTest(failure=failure):
                self.check_restore(failure)

    def check_restore(self, failure):
        def publish(phase):
            if phase == failure:
                raise OSError(28, 'no space')

        args = SimpleNamespace(endpoint=[f'http://node{i}:9000' for i in range(4)], fault_node=4,
                               large_mib=1, metrics_url=[], transition_timeout=5)
        with TemporaryDirectory() as directory, patch.dict(os.environ, S3CHAOS_TABLE_WAREHOUSE='test',
                                                            S3CHAOS_VECTOR_BUCKET='test'), \
                patch.object(mixed.cross, 'create'), patch.object(mixed.recovery, 'transition') as change, \
                patch.object(mixed.recovery, 'wait_members', return_value={'deployment': 'd'}), \
                patch.object(mixed.recovery, 'wait_state', side_effect=[TimeoutError(), None]), \
                patch.object(mixed, 'workload') as worker, patch.object(mixed, 'verify', return_value={}) as verify, \
                patch.object(mixed.cross, 'cleanup_vectors'), patch.object(mixed.cross, 'cleanup_table'), \
                patch.object(mixed.cross, 'cleanup_bucket'):
            report = mixed.epoch(args, Path(directory) / 'case', 1, 1, [], [], publish)
            self.assertEqual(change.call_args_list, [call('stop', 4, 5), call('start', 4, 5)])
            worker.assert_not_called()
            self.assertEqual(verify.call_count, 12)
            errors = ['TimeoutError'] + (['recovery evidence: OSError'] if failure else [])
            self.assertEqual(report['failures'], errors)
            self.assertEqual(report['cleanup'], dict.fromkeys(mixed.SERVICES, 'passed'))
            self.assertEqual(report['workload_seconds'], 0)

    def test_interruption_during_recovery_still_checks_every_service(self):
        args = SimpleNamespace(endpoint=[f'http://node{i}:9000' for i in range(4)], fault_node=4,
                               large_mib=1, metrics_url=[], transition_timeout=5)
        for point in ('restart', 'read', 'cleanup'):
            with self.subTest(point=point), TemporaryDirectory() as directory, \
                    patch.dict(os.environ, S3CHAOS_TABLE_WAREHOUSE='test', S3CHAOS_VECTOR_BUCKET='test'), \
                    patch.object(mixed.cross, 'create'), patch.object(mixed.recovery, 'wait_members', return_value={}), \
                    patch.object(mixed.recovery, 'wait_state', side_effect=[TimeoutError(), None]), \
                    patch.object(mixed.recovery, 'transition', side_effect=[None, KeyboardInterrupt() if point == 'restart' else None]), \
                    patch.object(mixed, 'verify', side_effect=[KeyboardInterrupt() if point == 'read' else {}] + [{}]*11) as check, \
                    patch.object(mixed.cross, 'cleanup_vectors', side_effect=KeyboardInterrupt if point == 'cleanup' else None), \
                    patch.object(mixed.cross, 'cleanup_table') as tables, patch.object(mixed.cross, 'cleanup_bucket') as bucket:
                with self.assertRaises(KeyboardInterrupt):
                    mixed.epoch(args, Path(directory) / 'case', 1, 1, [], [], lambda p: None)
                self.assertEqual(check.call_count, 12)
                tables.assert_called_once()
                bucket.assert_called_once()

    def test_competing_appends_reject_multiple_winners_and_stale_planning(self):
        state = {'namespace': 'ns', 'snapshots': [123]}
        table = Mock()
        table.current_snapshot.return_value.snapshot_id = 123
        changed = Mock()
        changed.current_snapshot.return_value.snapshot_id = 124
        def prepare(table, kind, number):
            return {'row': {'id': number}, 'key': str(number),
                    'payload': {'updates': [{'action': 'add-snapshot',
                                             'snapshot': {'snapshot-id': number + 120, 'parent-snapshot-id': 123}}]}}

        good = [{'status': 200, 'snapshot_id': 124}, {'status': 409}, {'snapshot': 124, 'candidates': 2}]
        for attempts in [good, [good[0], good[0], good[2]], good[:2] + [{'snapshot': 100, 'candidates': 2}],
                         [{'status': 200, 'snapshot_id': 125}, *good[1:]],
                         [good[0], {'status': 503, 'error': 'HTTP 503'}, good[2]]]:
            with patch.object(mixed.cross, 'catalog_for'), \
                    patch.object(mixed.cross, 'table_for', side_effect=[table, changed]), \
                    patch('protocol.tables.commits.prepare', side_effect=prepare), \
                    patch('protocol.tables.commits.overlap', return_value=attempts):
                if attempts is good:
                    row, current = mixed.competing_append(Mock(uri='a'), table, 'peer', state, 2, {'id': 'operation'})
                    self.assertEqual((row['id'], current.snapshot_id), (4, 124))
                else:
                    with self.assertRaises(SmokeFailure):
                        mixed.competing_append(Mock(uri='a'), table, 'peer', state, 2, {'id': 'operation'})

    def test_failed_append_matches_only_submitted_snapshot_and_exact_rows(self):
        previous = {'id': 1, 'value': 'original'}
        row = {'id': 2, 'value': 'candidate'}
        writers = [{'snapshot_id': 124, 'row': row}, {'snapshot_id': 125, 'row': {'id': 3, 'value': 'other'}}]
        state = {'table_uuid': 'id', 'snapshots': [123], 'rows': [previous],
                 'pending_append': {'operation_id': 'op', 'writers': writers, 'base': 123}}
        for first, second, head, seen, valid in [
                (200, 503, 124, row, 'acknowledged'),
                (503, 409, 124, row, 'observed-without-acknowledgement'),
                (503, 503, 123, None, 'unchanged'),
                (200, 503, 123, None, None),
                (503, 409, 125, writers[1]['row'], None),
                (503, 503, 126, row, None),
                (503, 409, 124, {'id': 2, 'value': 'wrong'}, None),
                (200, 200, 124, row, None)]:
            state['pending_append']['attempts'] = [{'status': first, 'snapshot_id': 124}, {'status': second}]
            table = Mock()
            table.metadata.table_uuid = 'id'
            old = SimpleNamespace(snapshot_id=123, parent_snapshot_id=None)
            snapshots = [old] if head == 123 else [old, SimpleNamespace(snapshot_id=head, parent_snapshot_id=123)]
            table.current_snapshot.return_value = snapshots[-1]
            table.snapshots.return_value = snapshots

            def scan(snapshot_id=None):
                result = Mock()
                result.to_arrow.return_value.to_pylist.return_value = [previous] + (
                    [seen] if seen and snapshot_id != 123 else [])
                return result

            table.scan.side_effect = scan
            report = {}
            if valid:
                mixed.check_table(table, state, report)
                self.assertEqual(report['decision'], valid)
            else:
                with self.assertRaises(SmokeFailure):
                    mixed.check_table(table, state, report)
            self.assertEqual(report['observed_head'], head)
            self.assertEqual(state['snapshots'], [123])

    def test_failed_write_still_verifies_every_service_and_records_cleanup(self):
        args = SimpleNamespace(endpoint=['http://node1:9000', 'http://node2:9000'], fault_node=None, large_mib=1,
                               metrics_url=[])
        with TemporaryDirectory() as directory, patch.dict(os.environ, S3CHAOS_TABLE_WAREHOUSE='test',
                                                            S3CHAOS_VECTOR_BUCKET='test'), \
                patch.object(mixed.cross, 'create'), patch.object(mixed, 'workload', side_effect=TimeoutError()), \
                patch.object(mixed, 'verify', return_value={}) as verify, \
                patch.object(mixed.cross, 'cleanup_vectors', side_effect=RuntimeError()), \
                patch.object(mixed.cross, 'cleanup_table'), patch.object(mixed.cross, 'cleanup_bucket') as cleanup:
            report = mixed.epoch(args, Path(directory) / 'case', 1, 1, [], [], lambda p: None)
            self.assertEqual(verify.call_count, 6)
            cleanup.assert_called_once()
            self.assertEqual(report['failures'], ['TimeoutError', 'vectors cleanup: RuntimeError'])
            self.assertEqual(report['cleanup']['vectors'], 'failed')


class MixedEvidenceTests(unittest.TestCase):
    """Reopen saved trial evidence and check the effect of missing or altered fields."""

    def setUp(self):
        workspace = TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.folder = self.root / '17' / 'epoch-0'
        self.folder.mkdir(parents=True)
        endpoints = [f'http://node{i}:9000' for i in range(4)]
        active = endpoints[:3]
        run_id = 'a' * 32
        seed = '17/0'
        self.state = dict(mixed.cross.fixtures(run_id), run_id=run_id, schema_version=2, endpoints=endpoints,
                          seed=seed, large_mib=1, snapshots=[11, 12], rows=mixed.rows(seed, 1), table_uuid='table',
                          warehouse='warehouse', region='us-east-1', last_vector=1, versions=[], vector_bucket='v',
                          resources=dict.fromkeys(('s3', 'table', 'namespace', 'vectors'), 'deleting'))
        self.state['index_arn'] = 'arn:aws:s3vectors:us-east-1::bucket/v/index/' + self.state['index']
        self.events = []
        at = lambda s: f'2026-12-01T12:00:{s:02d}+00:00'

        def record(i, service, operation, **fields):
            endpoint = active[(i + mixed.SERVICES.index(service)) % 3]
            start = len(self.events) + 3
            intent = dict(id=f'{start:032x}', run_id=run_id, service=service, operation=operation, endpoint=endpoint,
                          started_at=at(start), outcome='unknown', index=i, seed=seed)
            if service != 'iceberg':
                fields.update(status=204 if (service, operation) == ('s3', 'delete') else 200,
                              request_id='request-' + str(start), retries=0)
            self.events.extend([intent, {**intent, 'outcome': 'acknowledged', 'elapsed_ms': 1000,
                                         'finished_at': at(start + 1), **fields}])

        inventory = dict(get_count=3, list_count=3, list_pages=1,
                         ranking=[dict(key='first', distance=0.0), dict(key='second', distance=1.0)])
        for i in range(2):
            payload = mixed.body(seed, i, 1)
            version = f'v-{i}'
            self.state['versions'].append(dict(id=version, kind='Versions', index=i, etag='tag', sha256=checksum(payload)))
            record(i, 's3', 'put', version=version, etag='tag', sha256=checksum(payload), size=len(payload))
            record(i, 's3', 'read', version=version, etag='tag')
            if i:
                self.state['versions'].append(dict(id='marker', kind='DeleteMarkers'))
                record(i, 's3', 'delete', version='marker')
            record(i, 'iceberg', 'append', parent=11 if i else None, row=self.state['rows'][i],
                   snapshot_id=11 + i, commits=[dict(method='POST', status=200)])
            record(i, 'iceberg', 'scan')
            record(i, 'vectors', 'upsert', keys=['first', 'second', 'latest', 'temporary'])
            record(i, 'vectors', 'delete', keys=['temporary'])
            record(i, 'vectors', 'query-and-readback', **inventory)
        expected = {'s3': {'entries': 3}, 'iceberg': {'snapshots': [11, 12], 'rows': 2},
                    'vectors': dict(inventory, status=200, request_id='response', retries=0)}
        readers = [dict(service=k, endpoint=node, status='passed', data=expected[k])
                   for node in endpoints for k in mixed.SERVICES]
        addresses = [node[7:] for node in endpoints]
        drives = {addr: [f'drive-{i}'] for i, addr in enumerate(addresses)}
        base = dict(deployment_id='deployment', members=dict.fromkeys(addresses, 'online'), drives=drives)
        degraded = dict(deployment_id='deployment', members={**base['members'], addresses[-1]: 'offline'},
                        drives={addr: drives[addr] for addr in addresses[:-1]})
        self.epoch = dict(run_id=run_id, verified=readers, seed=seed, cleanup=dict.fromkeys(mixed.SERVICES, 'passed'),
                          failures=[], workload_seconds=34, outage_samples=70, first_mismatch=None, baseline=base,
                          degraded=degraded, restored=base, observed_outage_seconds=36, data_verified=True,
                          membership_recovery_seconds=2, recovery_to_readback_seconds=5)
        self.detail = dict(epochs=[self.epoch], started_at=at(0), finished_at=at(45), elapsed_seconds=34,
                           phase='finished', samples=[dict(at_seconds=t, at=at(t), servers={},
                                                         client=dict(cpu_seconds=1, open_descriptors=3, peak_rss_bytes=4))
                                                      for t in (2, 18, 36)])
        completed = self.events[1::2]
        stats = {k: metrics.measure([r for r in completed if k == 'all' or r['service'] == k], 34)
                 for k in (*mixed.SERVICES, 'all')}
        trial = dict(seed=17, status='passed', statistics=stats)
        self.detail.update(trial)
        self.summary = dict(case='mixed', status='passed', seeds=[17], endpoints=endpoints, fault_node=4, duration=34,
                            large_mib=1, contend=False, server_metrics='not_run', trials=[trial], max_p99_ms=None,
                            reliability=metrics.aggregate([trial]))

    def valid(self):
        from protocol.qualification import mixed_readback
        for path, value in [('fixtures.json', self.state), ('readback.json', self.epoch), ('../summary.json', self.detail)]:
            (self.folder / path).write_text(json.dumps(value))
        (self.folder / 'operations.jsonl').write_text(''.join(json.dumps(row) + '\n' for row in self.events))
        return mixed_readback(self.root, self.summary)

    def test_rejects_matching_forged_digests_in_fixture_and_journal(self):
        self.assertTrue(self.valid())
        for index in (0, 1):
            forged = checksum(mixed.body('18/0', index, 1))
            intent, receipt = [row for row in self.events if row['operation'] == 'put' and row['index'] == index]
            with self.subTest(index=index), patch.dict(intent, sha256=forged), patch.dict(receipt, sha256=forged), \
                    patch.dict(self.state['versions'][index], sha256=forged):
                self.assertFalse(self.valid())
        self.assertTrue(self.valid())

    def test_rejects_invalid_sizes_before_regenerating_payloads(self):
        for size in (1.0, True, 0, 5120, 10**20):
            with self.subTest(size=size), patch.dict(self.summary, large_mib=size), \
                    patch.dict(self.state, large_mib=size), patch.object(mixed, 'payload_checksum') as regenerate:
                self.assertFalse(self.valid())
                regenerate.assert_not_called()

    def test_accepts_all_reader_pairs_and_rejects_missing_fault_steps(self):
        self.assertTrue(self.valid())
        for key in ('baseline', 'degraded', 'outage_samples', 'first_mismatch', 'observed_outage_seconds',
                    'restored', 'membership_recovery_seconds', 'recovery_to_readback_seconds', 'data_verified'):
            with self.subTest(key=key), patch.dict(self.epoch):
                self.epoch.pop(key)
                self.assertFalse(self.valid())
        with patch.dict(self.epoch['degraded']['members'], {'node3:9000': 'online'}):
            self.assertFalse(self.valid())
        with patch.dict(self.epoch, restored={**self.epoch['baseline'], 'deployment_id': 'another'}):
            self.assertFalse(self.valid())
        with patch.dict(self.epoch, first_mismatch={'observed': 'ready'}):
            self.assertFalse(self.valid())
        with patch.dict(self.epoch, observed_outage_seconds=33):
            self.assertFalse(self.valid())

    def test_each_operation_and_each_readback_must_match(self):
        self.assertTrue(self.valid())
        for field in ('id', 'started_at', 'operation', 'endpoint', 'finished_at', 'elapsed_ms', 'version', 'request_id'):
            with self.subTest(field=field), patch.dict(self.events[1]):
                self.events[1].pop(field)
                self.assertFalse(self.valid())
        for check in self.epoch['verified']:
            with self.subTest(reader=check['endpoint'], service=check['service']), patch.dict(check, data={}):
                self.assertFalse(self.valid())
        for item, changes in [(self.state['versions'][0], {'sha256': 'wrong'}), (self.state, {'last_vector': 0}),
                              (self.state, {'snapshots': [11, 13]}), (self.epoch['verified'][0]['data'], {'entries': 4}),
                              (self.epoch['verified'][1]['data'], {'rows': 1}),
                              (self.epoch['verified'][2]['data'], {'ranking': []}), (self.detail, {'samples': [{}]}),
                              (self.summary, {'contend': True}), (self.events[1], {'status': 503}),
                              (self.detail['statistics']['all'], {'p99_ms': 5})]:
            with self.subTest(changes=changes), patch.dict(item, changes):
                self.assertFalse(self.valid())
        self.events = [row for row in self.events if (row['service'], row['operation']) != ('s3', 'delete')]
        self.assertFalse(self.valid())
