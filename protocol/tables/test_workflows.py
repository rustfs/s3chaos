"""Negative tests for four-node catalog operations and saved reports."""

from copy import deepcopy
from hashlib import sha256
from io import BytesIO
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from . import backup_integrity, conflicts, directory, namespace_races, qualification, revisions, scheduler, scope
from .smoke import SmokeFailure
from .warehouse_trace import WarehouseTrace, require_http_overlap


def checksum(n):
    return sha256(str(n).encode()).hexdigest()


def span(**kwargs):
    return dict(start_ns=10, end_ns=20, **kwargs)


class WorkflowTests(TestCase):
    def test_each_direct_case_rejects_duplicate_nodes_and_missing_receipts(self):
        urls = ['http://a:9000', 'https://a:9000', 'http://c:9000', 'http://d:9000']
        for name, module in (qualification.TABLE_CASES | qualification.PAIRED_CASES).items():
            with self.subTest(name=name):
                self.assertFalse(module.complete({}, []))
                with self.assertRaisesRegex(SmokeFailure, 'distinct host'):
                    qualification.run(Mock(case=name, endpoint=urls), {})

    def test_http_trace_checks_target_error_body_and_distinct_nodes(self):
        state = dict(warehouse='example', namespace='test', endpoints=[f'http://n{i}:9000' for i in range(4)])
        item = dict(method='POST', node='n1:9000', path='/route', status=409, error_type='CommitFailedException',
                    request_sha256=scheduler.digest({'id': 1}))
        for change in (dict(method='GET'), dict(status=400), dict(path='/other'), dict(node='n2:9000'),
                       dict(error_type='AlreadyExistsException'), dict(request_sha256=checksum(1))):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                WarehouseTrace(state, [item | change]).call(1, 'POST', '/route', 409, body={'id': 1})
        with self.assertRaises(SmokeFailure):
            WarehouseTrace(state, [item, item]).group((1, 2))

    def test_concurrent_creations_must_have_one_winner(self):
        nodes = [Mock(uri='http://a/iceberg'), Mock(uri='http://b/iceberg')]
        state = dict(warehouse='example', contests={})
        with patch.object(conflicts.commits, 'overlap', return_value=[span(status=200), span(status=200)]):
            with self.assertRaisesRegex(SmokeFailure, 'concurrent'):
                conflicts.compete(nodes, 'namespaces', [{}, {}], state, 'namespace')

    def test_directory_requires_bounded_overlapping_scans_and_a_completed_phase(self):
        calls = [span(phase='building', scanned_objects=128, removed_candidates=0),
                 span(phase='ready', scanned_objects=5, removed_candidates=1)]
        directory.validate_progress(calls)
        for change in (dict(phase='building'), dict(start_ns=21, end_ns=25), dict(scanned_objects=129),
                       dict(removed_candidates=6), dict(phase='unknown')):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                directory.validate_progress([calls[0], calls[1] | change])

    def test_directory_activation_cleanup_fails_when_disable_is_unconfirmed(self):
        state = {}
        with patch.object(directory, 'rest', side_effect=[
                dict(phase='building', scanned_objects=0), dict(phase='building', scanned_objects=0, removed_candidates=0),
                dict(phase='ready')]), self.assertRaisesRegex(SmokeFailure, 'remained active'):
            with directory.active(range(4), state, 'first'):
                pass
        self.assertEqual(state['operator_cleanup'], {'first': 'failed'})

    def test_directory_progress_read_cannot_remove_candidates(self):
        with patch.object(directory, 'rest', return_value=dict(phase='ready', scanned_objects=0, removed_candidates=1)):
            with self.assertRaises(SmokeFailure):
                directory.status(None, 'ready')

    def test_pagination_cannot_drop_or_duplicate_a_table(self):
        one = {'namespace': ['ns'], 'name': 'a'}
        page = {'identifiers': [one], 'next-page-token': 't'}
        with patch.object(namespace_races, 'rest', side_effect=[page, {'identifiers': [one]}]), self.assertRaises(
                SmokeFailure):
            namespace_races.paginate(range(4), dict(namespace='ns', pages={}), 'tables', ['a', 'b'])

    def test_no_credential_is_persisted_and_wrong_prefix_fails_before_authorization(self):
        node = Mock()
        fixture = dict(location='s3://bucket/one', namespace='ns')
        probe = {'config': {}, 'storage-credentials': [{'prefix': 's3://bucket/other'}]}
        with patch.object(scope.catalog, 'load', return_value=Mock(metadata_location='s3://bucket/metadata')), \
                patch.object(scope, 'rest', return_value=probe), self.assertRaises(SmokeFailure):
            scope.issue(node, fixture)
        self.assertEqual(set(fixture), {'location', 'namespace', 'metadata_location'})

    def test_scoped_parquet_rejects_header_only_or_another_tables_bytes(self):
        uri = 's3://bucket/table/data/part.parquet'
        original = b'PAR1table-1PAR1'
        expected = dict(size_bytes=len(original), sha256=sha256(original).hexdigest(), request_id='owner')
        fixture = dict(warehouse='bucket', region='us-east-1', endpoints=['http://n0', 'http://n1'],
                       history=[dict(files={uri: 1})], metadata_location='s3://bucket/table/metadata.json',
                       expected_files={uri: expected})
        for body in (b'PAR1', b'PAR1table-2PAR1', b'PAR1table-1PAR1extraPAR1'):
            with self.subTest(body=body), patch('boto3.client') as client:
                client.return_value.get_object.return_value = dict(
                    Body=BytesIO(body), ContentLength=len(body), ResponseMetadata=dict(HTTPStatusCode=200, RequestId='scope'))
                with self.assertRaisesRegex(SmokeFailure, 'generated file'):
                    scope.files([fixture], 0, ('temporary', 'session', 'fixture'))
                with self.assertRaisesRegex(SmokeFailure, 'generated file'):
                    scope.verify_read(fixture, uri, fixture['access'][0])
        scope.verify_read(fixture, uri, dict(expected, status=200, request_id='scoped'))

    def test_scoped_rows_differ_across_warehouses_and_sibling_tables(self):
        records = [scope.catalog.seed_rows(dict(case='scope', warehouse=w, namespace=ns))
                   for w, ns in (('first', 'events'), ('first', 'sibling'), ('second', 'events'))]
        self.assertEqual(len({r['value'] for rows in records for r in rows}), 6)

    def test_http_races_need_a_common_request_interval(self):
        first = dict(finished_ns=10**9, latency_us=1000)
        require_http_overlap([first, dict(first, finished_ns=10**9 + 1)])
        for other in (dict(first, finished_ns=2 * 10**9), dict(first, finished_ns=10**9 + 10**6),
                      dict(first, latency_us=0), dict(first, latency_us=True), dict(finished_ns=10**9)):
            with self.subTest(other=other), self.assertRaises(SmokeFailure):
                require_http_overlap([first, other])
        with self.assertRaises(SmokeFailure):
            require_http_overlap([first, dict(first, finished_ns=10**9 + 900_000),
                                  dict(first, finished_ns=10**9 + 1_800_000)])

    def test_backup_repair_restricts_writes_to_generated_files(self):
        fixture = dict(warehouse='bucket', location='s3://bucket/test/events',
                       history=[{'files': {'s3://bucket/test/events/data/../other.parquet': 1}}])
        with patch.object(backup_integrity, 'client') as client, self.assertRaises(SmokeFailure):
            backup_integrity.repair([], fixture, {'object': 'test/events/data/../other.parquet'}, {}, b'', 'witness', Mock())
        client.assert_not_called()

    def test_backup_validation_rejects_missing_reads_corruption_and_wrong_receipts(self):
        def archive(n, objects, count, size, jobs):
            return dict(artifact_sha256=checksum(n), catalog_fingerprint=checksum(n+3), backup_id=checksum(n+6),
                        object_count=objects, verified_object_count=count, verified_bytes=size, maintenance_object_count=jobs)

        empty = archive(1, 1, 0, 0, 0)
        full = archive(3, 15, 11, 120, 2)
        original, changed = checksum(10), checksum(11)
        reads = [dict(operation=op, status=code, request_id=uuid4().hex, sha256=digest) for op, code, digest in (
            ('GetObject', 200, original), ('PutObject', 200, None), ('GetObject', 200, changed),
            ('GetObject', 200, changed), ('GetObject', 200, changed), ('DeleteObject', 204, None),
            ('HeadObject', 404, None), ('HeadObject', 404, None), ('GetObject', 200, original))]
        data = dict(warehouse='bucket', namespace='ns', history=[{'files': {'s3://bucket/part.parquet': 1}}],
                    view_uuid=str(uuid4()), view_reference=dict(object='path/ns/views/view_a/x', size_bytes=20, sha256=checksum(1)),
                    metadata_revisions={str(i): dict(size_bytes=10, sha256=checksum(i)) for i in range(4)},
                    archives=dict(empty=empty, table=archive(2, 10, 10, 100, 0), full=full),
                    empty_restore=dict(status='RESTORED', table_bucket='bucket', backup_id=empty['backup_id'],
                                       previous_snapshot_etag=empty['catalog_fingerprint'],
                                       restored_snapshot_etag=empty['catalog_fingerprint'],
                                       object_count=empty['object_count'], maintenance_object_count=0),
                    repair=dict(object='part.parquet', size=10, sha256=original, altered_sha256=changed, prepare_sha256=checksum(12)),
                    restore=dict(restored_snapshot_etag=full['catalog_fingerprint'], previous_snapshot_etag='old',
                                 backup_id=full['backup_id']), objects=reads, saved_job=dict(job='job', status='SUCCESSFUL',
                    deleted_metadata_file_count=0, deleted_object_count=0, completion_event='WORKER_SUCCEEDED',
                    started_at='2026-01-01T01:00:00Z', finished_at='2026-01-01T01:00:01Z'))
        backup_integrity.validate(data)
        for target, change in ((full, {'verified_object_count': 10}), (full, {'verified_bytes': 101}),
                               (data['empty_restore'], {'backup_id': full['backup_id']}),
                               (full, {'maintenance_object_count': 0}), (reads[-1], {'sha256': changed}),
                               (reads[3], {'sha256': original}), (reads[7], {'status': 403}),
                               (data['restore'], {'backup_id': checksum(0)}), (data, {'objects': reads[:-1]})):
            with self.subTest(change=change), patch.dict(target, change), self.assertRaises(SmokeFailure):
                backup_integrity.validate(data)

    @staticmethod
    def scheduler_result():
        queue = {'job_id': 'old', 'scheduler-id': 'scheduler-a', 'scheduled-at': '2026-01-01T00:00:00Z',
                 'worker_id': None, 'attempt': 0, 'started_at': None, 'finished_at': None, 'failure_reason': None,
                 'action': 'SCHEDULER_QUEUED', 'status': 'QUEUED', 'operation': 'DRY_RUN', 'deleted_metadata_file_count': 0,
                 'deleted_object_count': 0}
        replacement = queue | {'job_id': 'next', 'scheduler-id': 'scheduler-c', 'scheduled-at': '2026-01-01T00:00:04Z'}
        done = dict(replacement, status='SUCCESSFUL', attempt=1, worker_id='worker-a', action='WORKER_SUCCEEDED',
                    started_at='2026-01-01T00:00:05Z', finished_at='2026-01-01T00:00:06Z')
        expired = dict(queue, status='FAILED', action='SCHEDULER_LEASE_EXPIRED', finished_at='2026-01-01T00:00:04Z',
                       failure_reason='maintenance scheduler lease expired')
        result = dict(queue=queue, replacement=replacement, completed=done, expired=expired,
                      paused=dict(queue, job_id='pause', status='PAUSED', action='SCHEDULER_CONTROL',
                                  failure_reason='background maintenance worker is paused'),
                      scheduler_calls=[span(job='old'), span(job='old')], worker_calls=[span(status=200), span(status=409)])
        result['observations'] = [
            dict(job='pause', status='PAUSED', state='PAUSED', actions=['RESUME_MAINTENANCE_WORKER'], worker=None, attempt=0),
            dict(job='old', status='QUEUED', state='QUEUED', actions=['RUN_MAINTENANCE_WORKER'], worker=None, attempt=0),
            dict(job='next', status='READY', state='SUCCESSFUL', actions=['NO_ACTION_REQUIRED'], worker='worker-a', attempt=1)]
        return result

    def test_expired_lease_and_worker_competition(self):
        result = self.scheduler_result()
        done, expired = result['completed'], result['expired']
        scheduler.validate(result)
        for item, change in ((done, dict(attempt=2)), (done, dict(deleted_object_count=1)),
                             (expired, dict(finished_at='2026-01-01T00:00:02Z')),
                             (result['worker_calls'][1], dict(status=200)), (result['scheduler_calls'][1], dict(job='other')),
                             (result['observations'][0], dict(status='READY')),
                             (result['observations'][1], dict(actions=['NO_ACTION_REQUIRED'])),
                             (result['observations'][2], dict(job='old')),
                             (expired, dict(action='WORKER_LEASE_EXPIRED')), (done, dict(worker_id='worker-b'))):
            with self.subTest(change=change), patch.dict(item, change), self.assertRaises(SmokeFailure):
                scheduler.validate(result)

    def test_scheduler_rejects_serial_http_despite_overlapping_client_calls(self):
        from .test_operators import report

        data = report()
        create, cleanup = data['requests'][8:15], data['requests'][-11:]
        data.update(case='scheduler', requests=create, readbacks=data['readbacks'][:1],
                    scheduler=dict(self.scheduler_result(), base={}), operator_cleanup={'policy': 'passed'})
        calls = data['requests']
        path = calls[-1]['path'] + '/maintenance/'
        result = data['scheduler']
        prefix = f"managed/{data['namespace']}/tables/events/metadata/"
        retained = [prefix + name + '.metadata.json' for name in ('zero', 'one', 'two')]
        candidate = prefix + 'extra.metadata.json'
        original, detached = ['s3://warehouse/' + key for key in (retained[-1], candidate)]
        rollback = {'metadata-location': original, 'version-token': 'new'}
        publish = {'metadata-location': detached, 'version-token': 'old'}
        result.update(original=original, candidate=detached, republished=detached, plans=[],
                      rollback_sha256=scheduler.digest(rollback), publish_sha256=scheduler.digest(publish))

        def record(i, method, target, body=None, status=200):
            calls.append(dict(node=f'n{i}:9000', method=method, path=path+target, status=status, request_id=uuid4().hex,
                              error_type='CommitFailedException' if status == 409 else None, operation_id=uuid4().hex,
                              request_sha256=scheduler.digest(body), finished_ns=10**9, latency_us=1000))

        def config(active, paused, retention=None):
            record(0, 'PUT', 'config', scheduler.policy({}, active, paused, retention))
            record(1, 'GET', 'config')
            record(2, 'GET', 'scheduler')

        def schedule(i):
            record(i, 'POST', 'scheduler/run', {'scheduler-id': scheduler.SCHEDULERS[i]})

        record(0, 'GET', 'config')
        config(True, True)
        schedule(0)
        record(3, 'GET', 'scheduler')
        config(True, False)
        schedules = len(calls)
        schedule(0)
        schedule(1)
        record(3, 'GET', 'jobs/old')
        record(3, 'GET', 'scheduler')
        schedule(2)
        record(3, 'GET', 'jobs/old')
        record(1, 'POST', 'worker/run', scheduler.condition('stale-worker', 'old'), 409)
        record(0, 'GET', 'jobs/current')
        workers = len(calls)
        record(0, 'POST', 'worker/run', scheduler.condition('worker-a', 'next'))
        record(1, 'POST', 'worker/run', scheduler.condition('worker-b', 'next'), 409)
        record(3, 'GET', 'scheduler')
        record(2, 'POST', 'worker/run', scheduler.condition('worker-a', 'next'))
        record(3, 'GET', 'jobs/next')
        record(2, 'GET', 'jobs/current')
        record(1, 'GET', 'jobs/old')
        table = path.removesuffix('/maintenance/')
        path = table
        record(0, 'GET', '')
        record(0, 'POST', '', revisions.update(data, 'retention'))
        record(1, 'GET', '/metadata-location')
        record(2, 'GET', '')
        record(0, 'POST', '/catalog/rollback', rollback)
        path = table + '/maintenance/'
        for limit in (0, 16):
            identifier = 'job-' + str(limit)
            result['plans'].append(dict(job=dict(result['completed'], job_id=identifier), retain=limit,
                                        current=retained[-1], candidates=[] if limit else [candidate], objects=[],
                                        retained=retained + ([candidate] if limit else [])))
            config(True, False, limit)
            schedule(0)
            record(0, 'POST', 'worker/run', scheduler.condition('worker-a', identifier))
            record(1, 'GET', 'jobs/' + identifier)
        path = table
        record(0, 'PUT', '/metadata-location', publish)
        record(3, 'GET', '')
        path = table + '/maintenance/'
        config(False, True)
        calls.extend(cleanup)
        self.assertTrue(scheduler.complete(data, calls))
        first, second = result['plans']
        foreign = list(retained)
        foreign[0] = 'unrelated/other.metadata.json'
        with patch.dict(first, retained=foreign), patch.dict(second, retained=foreign + [candidate]):
            self.assertFalse(scheduler.complete(data, calls))
        for item, alteration in ((first['job'], dict(failure_reason='lease expired')),
                                 (first, dict(candidates=[])), (second, dict(retain=0)),
                                 (second['job'], dict(deleted_metadata_file_count=1)),
                                 (second, dict(retained=retained)), (result, dict(republished=original)),
                                 (result, dict(publish_sha256='f' * 64))):
            with self.subTest(alteration=alteration), patch.dict(item, alteration):
                self.assertFalse(scheduler.complete(data, calls))
        for start in (schedules, workers):
            with self.subTest(start=start), patch.dict(calls[start+1], finished_ns=2 * 10**9):
                self.assertFalse(scheduler.complete(data, calls))

    def test_publication_must_have_contiguous_generations_and_no_mixed_exports(self):
        sequence = ['base', 'one', 'two', 'one', 'base', 'one', 'local', 'one', 'two', 'base']
        stages = [dict(label=label, location='s3://bucket/ns/tables/events/metadata/' + label, generation=i + 1,
                       token_sha256=checksum(i)) for i, label in enumerate(sequence)]
        data = dict(warehouse='bucket', namespace='ns', revisions=stages, publication_race=[span(status=200), span(status=409)],
                    exports=[[span(location=stages[i]['location']), span(generation=i, token_sha256=checksum(i - 1))]
                             for i in (1, 2, 6)])
        revisions.validate(data)
        altered = deepcopy(data)
        altered['exports'][0][1]['generation'] = 2
        with self.assertRaisesRegex(SmokeFailure, 'mixed'):
            revisions.validate(altered)
        with patch.dict(stages[2], generation=8), self.assertRaisesRegex(SmokeFailure, 'generation'):
            revisions.validate(data)
