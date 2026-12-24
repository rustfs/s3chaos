"""Regression checks for the isolated catalog operator workload and its offline evidence."""

from contextlib import nullcontext
from hashlib import sha256
from io import BytesIO
import json
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from . import catalog, operators, qualification
from .buckets import defer_mutation_interrupt
from .evidence import operators_complete
from .smoke import SmokeFailure


class OperatorTests(TestCase):
    def test_distinct_schemes_cannot_identify_two_nodes_in_rest_receipts(self):
        data = report()
        data['endpoints'][1] = 'https://n0:9000'
        for req in data['requests']:
            if req['node'] == 'n1:9000':
                req['node'] = 'n0:9000'
        with self.assertRaisesRegex(SmokeFailure, 'distinct host and port'):
            qualification.run(SimpleNamespace(case='operators', endpoint=data['endpoints']), {})
        self.assertFalse(operators_complete(data, data['requests'], scheduled=True))

    def test_empty_warehouse_and_disabled_directory_are_required(self):
        node = Mock()
        node.list_namespaces.return_value = [('existing',)]
        with patch.object(operators, 'rest') as request:
            with self.assertRaisesRegex(SmokeFailure, 'empty'):
                operators.preflight([node])
            request.assert_not_called()
            node.list_namespaces.return_value = []
            request.return_value = {'phase': 'ready'}
            with self.assertRaisesRegex(SmokeFailure, 'already active'):
                operators.preflight([node])
            request.assert_called_once_with(node, 'directory', warehouse=True)

    def test_backup_import_uses_exact_export_bytes(self):
        node = Mock(uri='http://n1/iceberg', properties={'prefix': 'warehouse'})
        artifact = b'{"opaque": [1, 2]}'
        response = Mock(status_code=200, content=artifact)
        node._session.request.return_value = nullcontext(response)
        payload = catalog.rest(node, 'backup/export', 'POST', {'backup-id': 'backup'}, raw=True, warehouse=True)
        catalog.rest(node, 'backup/import', 'POST', payload, warehouse=True)
        call = node._session.request.call_args
        self.assertEqual(call.args, ('POST', 'http://n1/iceberg/v1/warehouse/catalog/backup/import'))
        self.assertEqual(call.kwargs['data'], artifact)
        self.assertNotIn('json', call.kwargs)
        self.assertFalse(call.kwargs['allow_redirects'])

    def test_backup_checks_archived_metadata_using_digests_captured_while_current(self):
        state, table = report(), Mock()
        table.properties = {operators.OWNER: state['run_id']}
        table.metadata.table_uuid = state['table_uuid']
        table.location.return_value = state['location']
        uris = list(state.pop('metadata_revisions'))
        s3 = Mock()
        bodies = {}
        kinds = {}
        with patch.object(operators, 'client', return_value=s3):
            for uri in uris:
                table.metadata_location = uri
                body = json.dumps({'table-uuid': state['table_uuid'], 'location': uri}).encode()
                s3.get_object.return_value = {'Body': BytesIO(body), 'ContentLength': len(body)}
                operators.capture_revision(table, state)
                s3.get_object.assert_called_with(Bucket='warehouse', Key=uri.removeprefix('s3://warehouse/'))
                bodies[uri], kinds[uri] = body, 'TABLE_METADATA'
        table.metadata.metadata_log = [SimpleNamespace(metadata_file=uri) for uri in uris[:-1]]
        snapshots = {}
        for item in state['history']:
            base = state['location'] + '/metadata/' + str(item['id'])
            snap = snapshots[item['id']] = Mock(manifest_list=base + '-list.avro')
            snap.manifests.return_value = [SimpleNamespace(manifest_path=base + '.avro')]
            kinds[snap.manifest_list], kinds[base + '.avro'] = 'MANIFEST_LIST', 'MANIFEST_FILE'
            kinds.update({path: 'DATA_FILE' for path in item['files']})
        table.snapshot_by_id.side_effect = snapshots.__getitem__
        bodies.update({uri: uri.encode() for uri in kinds if uri not in uris})

        def read_object(uri):
            self.assertNotIn(uri, uris)
            return SimpleNamespace(open=lambda: BytesIO(bodies[uri]))

        table.io.new_input.side_effect = read_object
        refs = [dict(bucket='warehouse', object=uri.removeprefix('s3://warehouse/'), kind=kinds[uri],
                     size_bytes=len(body), sha256=sha256(body).hexdigest()) for uri, body in bodies.items()]
        embedded = dict(refs[3], data=list(bodies[uris[-1]]))
        backup = dict(version=2, table_bucket='warehouse', backup_id='b' * 64, created_at='now',
                      source_catalog_etag='c' * 64, references=refs, objects=[embedded])
        created = dict(source_snapshot_version=2, table_bucket='warehouse', backup_id='b' * 64, created_at='now',
                       source_snapshot_etag='c' * 64, catalog_fingerprint='c' * 64, status='CREATED', object_count=1,
                       verified_object_count=len(refs), verified_bytes=sum(map(len, bodies.values())))
        self.assertEqual(set(operators.backup_inventory(backup, created, table, state)), set(kinds))
        self.assertEqual(table.io.new_input.call_count, len(refs) - len(uris))
        for ref in refs:
            with self.subTest(kind=ref['kind']), patch.dict(ref, sha256='0' * 64):
                with self.assertRaisesRegex(SmokeFailure, 'backup (metadata|reference) differs'):
                    operators.backup_inventory(backup, created, table, state)
        first = snapshots[state['history'][0]['id']]
        for path in ('s3://other/table/manifest.avro', state['location'] + '/../table/manifest.avro',
                     state['location'] + '/%2e%2e/table/manifest.avro'):
            with self.subTest(path=path), patch.object(first, 'manifest_list', path):
                first.manifests.reset_mock()
                with self.assertRaisesRegex(SmokeFailure, 'manifest list outside'):
                    operators.backup_inventory(backup, created, table, state)
                first.manifests.assert_not_called()

    def test_external_source_must_include_this_runs_property(self):
        state, original, candidate = report(), Mock(), Mock()
        original.transaction.return_value = nullcontext(Mock())
        candidate.metadata.properties = {'s3chaos-source': 'other-run'}
        with patch.object(operators, 'load', side_effect=[original, candidate]), \
                patch.object(operators, 'owned_metadata', return_value=state['bridge']['before']), \
                patch.object(operators, 'rest') as request:
            with self.assertRaisesRegex(SmokeFailure, 'missing the committed property'):
                operators.bridge([Mock() for _ in range(4)], state)
            request.assert_not_called()

    def test_completed_lease_is_checked_without_persisting_its_value(self):
        state = report()
        lease = str(uuid4())
        worker = 'check-' + state['run_id'] + '-worker'
        body = {'lease-id': lease, 'worker-id': worker}
        expected = sha256(json.dumps(body).encode()).hexdigest()

        def rest(node, path, method='GET', payload=None, **kwargs):
            if path.endswith('/config'):
                return {}
            if path.endswith('/heartbeat'):
                self.assertEqual(payload, body)
                state['requests'].append({'request_sha256': digest})
                return {'error': {'type': 'CommitFailedException'}}
            return {'job': {'status': 'SUCCESSFUL', 'lease_id': lease, 'worker_id': worker}}

        with patch.multiple(operators, rest=rest, seed=Mock(), load=Mock(), indexes=Mock(), backup=Mock(),
                            capture_revision=Mock(), bridge=Mock()), patch.object(operators.extensions, 'dry_run'), \
                patch.object(operators.commits, 'readback'):
            digest = sha256(b'').hexdigest()
            with self.assertRaisesRegex(SmokeFailure, 'did not use the completed lease'):
                operators.run([Mock() for _ in range(4)], state, True)
            digest = expected
            operators.run([Mock() for _ in range(4)], state, True)
        self.assertEqual(state['maintenance_job']['heartbeat_sha256'], expected)
        self.assertNotIn(lease, json.dumps(state))
        self.assertNotIn(worker, json.dumps(state))

    def test_failed_directory_scan_disables_the_generated_directory(self):
        nodes = [Mock() for _ in range(4)]
        building = {'phase': 'building', 'scanned_objects': 0}
        off = {'phase': None}
        outcomes = [None, None, building, building, off, off, building, building, SmokeFailure('scan failed'), off, off]
        with patch.object(operators, 'rest', side_effect=outcomes) as request, patch.object(operators, 'load'), \
                patch.object(operators, 'owned_metadata', return_value='source'):
            with self.assertRaisesRegex(SmokeFailure, 'scan failed'):
                operators.indexes(nodes, {'namespace': 'owned'}, True)
        self.assertEqual(request.call_args_list[-2].args, (nodes[3], 'directory', 'DELETE'))
        self.assertEqual(request.call_args_list[-1].args, (nodes[0], 'directory'))

    def test_preparation_cannot_delete_a_foreign_or_changed_file(self):
        table = Mock()
        location = 's3://warehouse/test-owned/events'
        state = {'location': location, 'warehouse': 'warehouse'}
        for uri in ('s3://warehouse/other.parquet', location + '/data/../other.parquet', location + '/data/a.parquet'):
            state['history'] = [{'files': {uri: 1}}]
            ref = {'object': uri.removeprefix('s3://warehouse/'), 'kind': 'DATA_FILE', 'sha256': '0' * 64}
            table.io.new_input.return_value.open.return_value = BytesIO(b'changed')
            with patch.object(operators, 'client') as client:
                with self.assertRaises(SmokeFailure):
                    operators.prepare([], table, state, {}, {uri: ref})
                client.assert_not_called()

    def test_probe_requires_confirmed_absence_before_deleting_any_file(self):
        from botocore.exceptions import ClientError

        state, table = report(), Mock()
        obj = dict(state['backup']['prepared'], kind='DATA_FILE')
        uri = 's3://warehouse/' + obj['object']
        missing = ClientError({'ResponseMetadata': {'HTTPStatusCode': 404}}, 'HeadObject')
        denied = ClientError({'ResponseMetadata': {'HTTPStatusCode': 403}}, 'HeadObject')
        for observations in ([{}], [denied], [missing, {}], [missing, denied]):
            s3 = Mock()
            s3.head_object.side_effect = observations
            table.io.new_input.return_value.open.return_value = BytesIO(b'parquet')
            with self.subTest(observations=observations), patch.object(operators, 'client', return_value=s3), \
                    patch.object(operators, 'rest', return_value={'error': {'type': 'BadRequestException'}}) as request:
                with self.assertRaises(SmokeFailure):
                    operators.prepare([Mock() for _ in range(4)], table, state, {}, {uri: obj})
                self.assertEqual(request.call_count, len(observations) - 1)
                s3.delete_object.assert_not_called()

    def test_preparation_compares_repaired_bytes_on_every_attempt(self):
        from botocore.exceptions import ClientError

        data = report()
        nodes = [Mock() for _ in range(4)]
        table = Mock()
        obj = data['backup']['prepared']
        uri = 's3://warehouse/' + obj['object']
        outcome = dict(obj, table_bucket='warehouse', backup_id='backup')
        for body in (b'parquet', b'changed'):
            table.io.new_input.return_value.open.side_effect = [BytesIO(b'parquet'), BytesIO(b'parquet'), BytesIO(body)]
            s3 = Mock()
            s3.head_object.side_effect = ClientError({'ResponseMetadata': {'HTTPStatusCode': 404}}, 'HeadObject')
            s3.delete_object.return_value = {'ResponseMetadata': {'HTTPStatusCode': 204}}
            results = [{'error': {'type': 'BadRequestException'}}, dict(outcome, status='PREPARED'),
                       dict(outcome, status='ALREADY_PRESENT')]
            with patch.object(operators, 'rest', side_effect=results) as request, \
                    patch.object(operators, 'client', return_value=s3):
                with self.assertRaisesRegex(SmokeFailure, 'repaired Parquet') if body == b'changed' else nullcontext():
                    actual = operators.prepare(nodes, table, data, {'backup-id': 'backup'}, {uri: dict(obj, kind='DATA_FILE')})
                    self.assertEqual(actual, obj)
                probe = f"{data['prefix']}events/data/unlisted-{data['run_id']}.parquet"
                self.assertEqual(request.call_args_list[0].args[3]['object'], probe)
                self.assertEqual([c.kwargs['Key'] for c in s3.head_object.call_args_list], [probe, probe, obj['object']])
                s3.delete_object.assert_called_once_with(Bucket='warehouse', Key=obj['object'])
                self.assertEqual(request.call_args_list[-1].args[3], request.call_args_list[-2].args[3])


class OperatorCleanupTests(TestCase):
    def setUp(self):
        self.node = Mock()
        self.state = {'case': 'operators'}
        self.namespaces = {}
        self.node.create_namespace.side_effect = self.namespaces.__setitem__
        self.node.load_namespace_properties.side_effect = self.namespaces.__getitem__
        self.node.namespace_exists.side_effect = self.namespaces.__contains__
        self.node.drop_namespace.side_effect = self.namespaces.pop

    def run_failure(self, operation, expected):
        args = SimpleNamespace(case='operators', endpoint=[f'http://node{i}' for i in range(4)],
                               directory=True, stage='run', state=None, warehouse='fixture', region='us-east-1')
        with patch.object(qualification, 'make_catalog', return_value=self.node), patch.object(catalog, 'instrument'), \
                patch.object(operators, 'preflight'), patch.object(operators, 'run', side_effect=operation), \
                patch.object(qualification, 'cleanup') as primary:
            with self.assertRaises(expected):
                qualification.run(args, self.state)
            primary.assert_called_once_with(self.node, self.state)

    def test_failed_directory_disable_survives_main_cleanup(self):
        active = {'phase': 'building', 'scanned_objects': 0}
        with patch.object(operators, 'load'), patch.object(operators, 'owned_metadata', return_value='source'), \
                patch.object(operators, 'rest', side_effect=[None, None, active, active, active]):
            self.run_failure(operators.indexes, SmokeFailure)
        self.assertEqual(self.state['operator_cleanup']['directory'], 'failed')
        self.assertEqual(self.state['cleanup'], 'failed')
        self.assertIn('remained active', self.state['operator_cleanup_failure'])

    def test_directory_timeout_can_publish_after_an_absence_check(self):
        off = {'phase': None}
        for error in (TimeoutError(), SmokeFailure('gateway timeout', {'status': 504})):
            with self.subTest(error=error), patch.object(operators, 'load'), \
                    patch.object(operators, 'owned_metadata', return_value='source'), \
                    patch.object(operators, 'rest', side_effect=[None, None, error, off, off]):
                self.run_failure(operators.indexes, type(error))
            self.assertEqual(self.state['operator_cleanup']['directory'], 'pending')
            self.assertEqual(self.state['cleanup'], 'pending')

    def test_directory_advancement_finishes_before_interrupt_cleanup(self):
        writes = []

        def request(node, path, method='GET', **kwargs):
            if path == 'warehouse-index/backfill':
                return None
            if method == 'POST':
                writes.append('start' if not writes or writes[-1] == 'disable' else 'advance')
                if writes[-1] == 'advance':
                    self.assertTrue(defer_mutation_interrupt())
            elif method == 'DELETE':
                writes.append('disable')
            return {'phase': None if writes[-1] == 'disable' else 'building', 'scanned_objects': 0}

        with patch.object(operators, 'load'), patch.object(operators, 'owned_metadata', return_value='source'), \
                patch.object(operators, 'rest', side_effect=request):
            self.run_failure(operators.indexes, KeyboardInterrupt)
        self.assertEqual(writes, ['start', 'disable', 'start', 'advance', 'disable'])
        self.assertEqual(self.state['operator_cleanup']['directory'], 'passed')
        self.assertEqual(self.state['cleanup'], 'passed')

    def test_witness_delete_failure_preserves_the_original_error(self):
        self.node.drop_namespace.side_effect = SmokeFailure('cannot delete witness')
        with patch.object(operators, 'rest', side_effect=SmokeFailure('backup failed')):
            self.run_failure(lambda nodes, state, _: operators.backup(nodes, state), SmokeFailure)
        self.assertEqual(self.state['primary_failure'], 'backup failed')
        self.assertEqual(self.state['operator_cleanup_failure'], 'cannot delete witness')
        self.assertEqual(self.state['operator_cleanup']['witness'], 'failed')
        self.assertEqual(self.state['cleanup'], 'failed')

    def test_witness_cleanup_timeout_is_pending_and_sanitized(self):
        self.node.drop_namespace.side_effect = TimeoutError('private SDK response')
        with patch.object(operators, 'rest', side_effect=SmokeFailure('backup failed')):
            self.run_failure(lambda nodes, state, _: operators.backup(nodes, state), SmokeFailure)
        self.assertEqual(self.state['operator_cleanup']['witness'], 'pending')
        self.assertEqual(self.state['cleanup'], 'pending')
        self.assertNotIn('private SDK response', json.dumps(self.state))

    def test_restore_finishes_before_cancellation_or_reports_unknown_outcome(self):
        created = dict(backup_id='id', object_count=1, verified_object_count=2, verified_bytes=3, catalog_fingerprint='fp')
        imported = dict(created, status='ALREADY_PRESENT')

        def prepare(*args):
            if phase == 'prepare':
                if timeout:
                    raise TimeoutError()
                self.assertTrue(defer_mutation_interrupt())
            return {}

        def request(node, route, *args, **kwargs):
            if route == 'restore':
                self.assertEqual(phase, 'restore')
                if timeout:
                    raise TimeoutError()
                self.assertTrue(defer_mutation_interrupt())
                self.namespaces[self.state['namespace'] + '_restore'] = {
                    operators.OWNER: self.state['run_id'], 'purpose': 'restore'}
                return {}
            if route == 'backup/import':
                return {'error': {'type': 'BadRequestException'}} if kwargs.get('status') == 400 else imported
            return created if route == 'backup' else b'{}'

        for phase, timeout in (('prepare', True), ('prepare', False), ('restore', True), ('restore', False)):
            self.namespaces.clear()
            self.state = {'case': 'operators'}
            with self.subTest(phase=phase, timeout=timeout), patch.object(operators, 'rest', side_effect=request), \
                    patch.object(operators.commits, 'loaded', return_value=nullcontext()), \
                    patch.object(operators, 'backup_inventory'), patch.object(operators, 'prepare', side_effect=prepare):
                self.run_failure(lambda nodes, state, _: operators.backup(nodes, state),
                                 TimeoutError if timeout else KeyboardInterrupt)
            self.assertNotIn(self.state['namespace'] + '_restore', self.namespaces)
            expected = 'pending' if timeout else 'passed'
            self.assertEqual(self.state['operator_cleanup']['witness'], expected)
            self.assertEqual(self.state['cleanup'], expected)


def report():
    """Wire sequence for two snapshots, one directory scan and one missing namespace."""
    run = uuid4().hex
    ns = 's3chaos_' + run
    endpoints = [f'http://n{i}:9000' for i in range(4)]
    location = f's3://warehouse/test-{run}/events'
    file_a, file_b = [location + f'/data/{name}.parquet' for name in ('a', 'b')]
    rows = [{'id': i, 'value': f'event_{i}'} for i in (1, 2)]
    history = [dict(id=10, parent=None, rows=rows[:1], files={file_a: 1}),
               dict(id=20, parent=10, rows=rows, files={file_a: 1, file_b: 1})]
    read = dict(nodes=[e + '/iceberg' for e in endpoints], snapshot_count=2, current=20)
    metadata = f's3://warehouse/managed/{ns}/tables/events/metadata/'
    table_uuid = str(uuid4())
    source = {'catalog': 'glue', 'external-namespace': ns, 'external-table': 'events',
              'external-table-uuid': table_uuid, 'metadata-location': metadata + 'b.json'}
    prepared = dict(object=file_a.removeprefix('s3://warehouse/'), size_bytes=7, sha256=sha256(b'parquet').hexdigest())
    identity = {'backup-id': 'a' * 64}
    restore = {**identity, 'restore-id': run, 'allow-replace': False}
    backup = dict(backup_id='a' * 64, catalog_fingerprint='b' * 64, restored_fingerprint='b' * 64, prepared=prepared,
                  object_count=9, verified_object_count=10, verified_bytes=400, artifact_sha256=sha256(b'raw').hexdigest())
    data = dict(case='operators', status='passed', phase='finished', cleanup='passed', run_id=run, endpoints=endpoints,
                namespace=ns, table_uuid=table_uuid, location=location, warehouse='warehouse', prefix=f'test-{run}/',
                control=f'test-{run}/control', history=history, readbacks=[read] * 5, directory_scans=[8], backup=backup,
                bridge=dict(before=metadata + 'a.json', after=metadata + 'b.json', generation=4, synced_generation=5),
                maintenance_job=dict(job='test', audit_events=3, status='SUCCESSFUL', late_heartbeat=409), requests=[],
                operator_cleanup=dict(directory='passed', witness='passed'),
                metadata_revisions={metadata + key + '.json': dict(size_bytes=8, sha256='f' * 64)
                                    for key in ('initial', 'first', 'second', 'a')})
    root = '/iceberg/v1/warehouse/'
    namespace = 'namespaces/' + ns
    table = namespace + '/tables/events'
    witness = namespace + '_restore'
    directory = 'catalog/directory'
    artifact = 'catalog/backup'
    external = table + '/catalog/external'
    pointer = table + '/metadata-location'
    maintenance = table + '/maintenance/'

    def record(node, method, path, status=200, body=None):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode() if body is not None else b''
        data['requests'].append(dict(method=method, path=root + path, status=status, node=f'n{node}:9000',
                                     operation_id=uuid4().hex, request_id=uuid4().hex, request_sha256=sha256(body).hexdigest(),
                                     error_type={400: 'BadRequestException', 409: 'CommitFailedException'}.get(status)))

    def scan():
        for node in (3, 0, 2, 1):
            record(node, 'GET', table)

    def drop(target):
        record(0, 'GET', target)
        record(0, 'DELETE', target, 204)
        record(0, 'HEAD', target, 404)

    for index in range(4):
        record(index, 'GET', 'namespaces')
        record(index, 'GET', directory)
    record(0, 'POST', 'namespaces')
    record(0, 'GET', namespace)
    record(0, 'POST', namespace + '/tables')
    for method in ('GET', 'POST', 'POST', 'GET', 'GET', 'POST', 'GET'):
        record(0, method, table)
    for index in (0, 1):
        record(index, 'POST', 'catalog/warehouse-index/backfill', 204)
        record(2, 'GET', table)
    for completed in (False, True):
        record(0, 'POST', directory)
        record(1, 'GET', directory)
        if completed:
            record(1, 'POST', directory)
            record(2, 'GET', directory)
            record(3, 'GET', namespace + '/tables')
            for index in range(4):
                record(index, 'HEAD', table, 204)
            scan()
        record(3, 'DELETE', directory)
        record(0, 'GET', directory)
    record(1, 'GET', namespace + '/tables')
    for index in range(4):
        record(index, 'HEAD', table, 204)
    scan()
    record(0, 'POST', 'namespaces')
    record(0, 'POST', artifact, body={})
    record(1, 'POST', artifact + '/export', body=identity)
    record(0, 'GET', table)
    drop(witness)
    record(2, 'POST', artifact + '/import', 400, b'invalid')
    for index in (2, 3):
        record(index, 'POST', artifact + '/import', body=b'raw')
        record(index, 'HEAD', witness, 404)
    record(0, 'POST', artifact + '/export', body=identity)
    record(1, 'POST', artifact + '/prepare', 400, b'invalid')
    for index in (2, 3):
        record(index, 'POST', artifact + '/prepare', body=b'parquet')
    record(3, 'HEAD', witness, 404)
    for index in (1, 2):
        record(index, 'POST', 'catalog/restore', body=restore)
    for index in range(4):
        record(index, 'GET', witness)
        record(index, 'GET', table + '/refs')
    scan()
    record(0, 'HEAD', witness, 204)
    drop(witness)
    for method in ('GET', 'POST', 'GET'):
        record(0, method, table)
    record(0, 'GET', pointer)
    record(0, 'POST', table + '/catalog/rollback')
    record(1, 'GET', pointer)
    for index in (0, 1):
        record(index, 'PUT', external, body=source)
        record(2, 'GET', external)
        record(3, 'GET', pointer)
    record(2, 'POST', external + '/sync', body=b'sync')
    record(3, 'GET', pointer)
    record(0, 'POST', external + '/sync', 409, b'sync')
    record(1, 'GET', pointer)
    record(3, 'GET', external)
    record(0, 'GET', table)
    scan()
    for method, path in (('GET', 'config'), ('PUT', 'config'), ('POST', 'scheduler/run'), ('POST', 'jobs/test/quarantine'),
                         ('GET', 'jobs/test'), ('POST', 'worker/run'), ('GET', 'jobs/test'), ('PUT', 'config')):
        record(0, method, maintenance + path)
    record(1, 'GET', maintenance + 'jobs/test')
    heartbeat = {'lease-id': str(uuid4()), 'worker-id': 'check-' + run + '-worker'}
    record(2, 'POST', maintenance + 'jobs/test/heartbeat', 409, heartbeat)
    data['maintenance_job']['heartbeat_sha256'] = sha256(json.dumps(heartbeat).encode()).hexdigest()
    record(3, 'GET', maintenance + 'jobs/test')
    scan()
    record(0, 'GET', namespace)
    record(0, 'GET', namespace + '/tables')
    drop(table)
    record(0, 'DELETE', namespace, 204)
    record(0, 'HEAD', namespace, 404)
    return data


class OperatorEvidenceTests(TestCase):
    def test_heartbeat_rejects_empty_or_mismatched_request_digests(self):
        data = report()
        request, = [r for r in data['requests'] if r['path'].endswith('/heartbeat')]
        for payload in (b'', b'{}', b'wrong lease'):
            digest = sha256(payload).hexdigest()
            with self.subTest(payload=payload), patch.dict(request, request_sha256=digest):
                self.assertFalse(operators_complete(data, data['requests'], scheduled=True))
                if payload != b'wrong lease':
                    with patch.dict(data['maintenance_job'], heartbeat_sha256=digest):
                        self.assertFalse(operators_complete(data, data['requests'], scheduled=True))

    def test_missing_changed_or_extra_requests_do_not_pass(self):
        data = report()
        requests = data['requests']
        self.assertTrue(operators_complete(data, requests, scheduled=True))
        for i, receipt in enumerate(requests):
            with self.subTest(i=i):
                self.assertFalse(operators_complete(data, requests[:i] + requests[i+1:], scheduled=True))
                with patch.dict(receipt, status=500):
                    self.assertFalse(operators_complete(data, requests, scheduled=True))
        for edit in (dict(node='other'), dict(request_id=None), dict(request_id=requests[1]['request_id']),
                     dict(operation_id=requests[1]['operation_id'])):
            with patch.dict(requests[0], edit):
                self.assertFalse(operators_complete(data, requests, scheduled=True))

    def test_missing_snapshot_cleanup_or_conflicting_evidence_fails(self):
        data = report()
        minimum = sum(item['size_bytes'] for item in data['metadata_revisions'].values()) + data['backup']['prepared']['size_bytes']
        for target, edit in [(data, dict(cleanup='pending')), (data, dict(directory_scans=[])),
                             (data['backup'], dict(verified_object_count=9)), (data['backup'], dict(verified_bytes=minimum)),
                             (data, dict(metadata_revisions={})),
                             (data, dict(operator_cleanup={})), (data['operator_cleanup'], dict(directory='failed')),
                             (data['operator_cleanup'], dict(witness='pending')),
                             (data, dict(readbacks=data['readbacks'][:-1])), (data['history'][0], dict(rows=[])),
                             (data['backup'], dict(artifact_sha256='0' * 64)), (data['bridge'], dict(synced_generation=7)),
                             (data['maintenance_job'], dict(late_heartbeat=200))]:
            with patch.dict(target, edit):
                self.assertFalse(operators_complete(data, data['requests'], scheduled=True))
