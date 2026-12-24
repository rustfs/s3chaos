"""Verify startup session instrumentation, warehouse binding and failure cleanup."""

import json
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from . import discovery
from .smoke import SmokeFailure


class DiscoveryTests(TestCase):
    def setUp(self):
        self.endpoint = 'http://node:9000'
        self.fixture = dict(warehouse='test-bucket', region='us-east-1')
        self.url = self.endpoint + '/iceberg/v1/config?warehouse=test-bucket'
        self.result = dict(defaults={'prefix': 'test-bucket', 'rustfs.catalog-endpoint-prefix': '/iceberg/v1'},
                           overrides={'namespace-separator': '%1F'}, endpoints=discovery.ADVERTISED)

    def test_real_catalog_constructor_records_the_bootstrap_session_without_client_prefix(self):
        from requests import Response
        from requests.adapters import HTTPAdapter

        def send(adapter, request, **kwargs):
            self.assertIn(request.url, [self.url, self.endpoint + '/iceberg/v1/test-bucket/namespaces'])
            response = Response()
            response.request, response.url, response.status_code = request, request.url, 200
            response.headers['x-amz-request-id'] = 'abc'
            value = self.result if request.url == self.url else {'namespaces': [['a']]}
            response._content = json.dumps(value).encode()
            return response

        data = {'uri': self.endpoint + '/iceberg', 'prefix': 'should-be-removed', 'warehouse': 'test-bucket',
                's3.endpoint': self.endpoint}
        receipts = []
        with patch.object(discovery, 'catalog_properties', return_value=data), patch.object(HTTPAdapter, 'send', send):
            catalog = discovery.connect(self.endpoint, self.fixture, receipts)
            self.addCleanup(catalog.close)
            self.assertEqual(catalog.list_namespaces(), [('a',)])
        self.assertEqual(catalog.properties['prefix'], 'test-bucket')
        self.assertEqual(len(receipts), 2)
        self.assertNotIn('config', receipts[1])
        self.assertEqual(receipts[0]['request_id'], 'abc')
        self.assertEqual(receipts[0]['config']['endpoints'], discovery.ADVERTISED)
        self.assertNotIn('should-be-removed', json.dumps(receipts))

    def test_discovery_rejects_an_extra_extension_missing_operation_or_other_warehouse(self):
        request = SimpleNamespace(method='GET', url=self.url)
        response = SimpleNamespace(status_code=200, request=request, json=lambda: self.result)
        routes = discovery.ADVERTISED
        for changes in (dict(endpoints=routes[:-1]), dict(endpoints=routes + [routes[0]]),
                        dict(endpoints=routes + ['POST /v1/{prefix}/catalog/backup']),
                        dict(overrides={'uri': 'http://peer:9000/iceberg'}),
                        dict(defaults={'prefix': 'other', 'rustfs.catalog-endpoint-prefix': '/iceberg/v1'})):
            with self.subTest(changes=changes), patch.dict(self.result, changes), self.assertRaises(SmokeFailure):
                discovery.config_summary(response, self.endpoint, 'test-bucket')
        request.url = self.url.replace('test-bucket', 'other')
        with self.assertRaises(SmokeFailure):
            discovery.config_summary(response, self.endpoint, 'test-bucket')

    def test_initialization_failure_releases_both_owned_namespaces(self):
        state = dict(case='discovery', region='us-east-1', warehouse='first', run_id='a'*32, namespace='abc',
                     prefix='test/', endpoints=['a', 'b', 'c', 'd'], requests=[])
        cleanup = Mock()
        catalogs = [Mock() for _ in range(5)]
        for node, name in ((catalogs[0], 'first'), (catalogs[4], 'second')):
            node.load_namespace_properties.return_value = {discovery.OWNER: state['run_id'], 'warehouse': name}
        with patch.object(discovery, 'connect', side_effect=[*catalogs, SmokeFailure('second node failed')]), \
                patch.object(discovery.catalog, 'seed'), self.assertRaisesRegex(SmokeFailure, 'second node failed'):
            discovery.run(state, 'second', cleanup)
        self.assertEqual([call.args[1]['warehouse'] for call in cleanup.call_args_list], ['second', 'first'])
        self.assertEqual(state['cleanup'], 'passed')
        for node in catalogs:
            node.close.assert_called_once()

    def test_peer_must_be_distinct(self):
        with self.assertRaisesRegex(SmokeFailure, 'distinct'):
            discovery.run(self.fixture, self.fixture['warehouse'], Mock())


class EvolutionTests(TestCase):
    def setUp(self):
        from contextlib import nullcontext
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from pyiceberg.table.metadata import TableMetadataUtil
        from .test_compaction import local_table

        directory = Path(self.enterContext(TemporaryDirectory()))
        table = local_table(directory)
        base = 's3://primary/.rustfs-table/warehouses/default/namespaces/ns/tables/events/metadata/'
        self.pointer = base + 'final.metadata.json'
        self.fixture = dict(history=[], table_uuid=str(table.metadata.table_uuid), location=table.location(),
                            namespace='ns', warehouse='primary', metadata_location=base + 'original.metadata.json')
        for count, row in enumerate(discovery.catalog.seed_rows(self.fixture), 1):
            sid = discovery.catalog.append(table, row)
            discovery.catalog.remember(self.fixture, sid, discovery.projected_rows(count))
        discovery.catalog.check_history(table, self.fixture)
        nodes = [Mock() for _ in range(4)]
        nodes[1].table_exists.return_value = False
        nodes[2].list_tables.return_value = []
        metadata = directory / 'table.metadata.json'

        def drop(target):
            self.assertEqual(target, ('ns', 'events'))
            metadata.write_text(table.metadata.model_dump_json(by_alias=True, exclude_none=True))
            table.metadata = None

        def register(target, pointer):
            self.assertEqual((target, pointer), (('ns', 'events'), self.pointer))
            self.assertIsNone(table.metadata)
            table.metadata = TableMetadataUtil.parse_raw(metadata.read_text())

        nodes[0].drop_table.side_effect = drop
        nodes[3].register_table.side_effect = register
        with patch.object(discovery.commits, 'loaded', side_effect=lambda *args: nullcontext(table)), \
                patch.object(discovery.catalog, 'owned_metadata', return_value=self.pointer):
            discovery.register_history(nodes, self.fixture)
        nodes[3].register_table.assert_called_once_with(('ns', 'events'), self.pointer)
        self.fixture = json.loads(json.dumps(self.fixture))

    def test_real_pyiceberg_snapshot_projections_and_restored_history(self):
        from copy import deepcopy

        added, renamed, dropped, initial, restored = self.fixture['evolution']['reads']
        self.assertEqual(added['rows'][2], dict(id=3, value='event_3', label='group-3'))
        self.assertEqual([r['category'] for r in renamed['rows']], [None, None, 'group-3', 'group-4'])
        self.assertTrue(all(set(r) == {'id', 'value'} for r in dropped['rows']))
        self.assertEqual(len(restored['snapshots']), 22)
        self.assertEqual(initial, restored)
        discovery.check_evolution(self.fixture)
        for change in ('uuid', 'metadata', 'historical-row', 'field-id', 'missing-read', 'missing-snapshot',
                       'snapshot-count', 'current', 'duplicate-file', 'parent'):
            fixture = deepcopy(self.fixture)
            result = fixture['evolution']
            registered = result['reads'][-1]
            history = registered['snapshots']
            if change == 'uuid':
                registered['table_uuid'] = 'other'
            elif change == 'metadata':
                result['registered_location'] = fixture['metadata_location']
            elif change == 'historical-row':
                history[2]['rows'][2]['label'] = None
            elif change == 'field-id':
                for read in result['reads'][1:]:
                    read['snapshots'][3]['fields'][2][0] = 4
            elif change == 'missing-read':
                result['reads'].pop(1)
            elif change == 'missing-snapshot':
                history.pop(11)
            elif change == 'snapshot-count':
                result['ids'].pop()
            elif change == 'current':
                registered['rows'].pop()
            elif change == 'duplicate-file':
                history[11]['files'][3] = history[11]['files'][2]
            else:
                history[9]['parent'] = None
            with self.subTest(change=change), self.assertRaises((SmokeFailure, ValueError)):
                discovery.check_evolution(fixture)

    def test_registration_requires_evolved_metadata_and_all_commits(self):
        from hashlib import sha256
        from pyiceberg.catalog.rest import RegisterTableRequest

        def receipt(pointer):
            request = RegisterTableRequest(name='events', metadata_location=pointer, overwrite=False)
            return dict(request_sha256=sha256(request.model_dump_json().encode()).hexdigest())

        register = receipt(self.pointer)

        def respond(_, method, path, *args):
            if path == 'ns/register':
                return register
            return dict(request_sha256=sha256(str(call.call_count).encode()).hexdigest())

        call = Mock(side_effect=respond)
        discovery.evolution_trace(self.fixture, call)
        trace = [r.args for r in call.call_args_list]
        self.assertEqual(len(trace), 33)
        self.assertEqual(trace.count((0, 'POST', 'ns/tables/events')), 23)
        self.assertEqual(trace[-5:], [(0, 'DELETE', 'ns/tables/events', 204), (1, 'HEAD', 'ns/tables/events', 404),
                                     (2, 'GET', 'ns/tables'), (3, 'POST', 'ns/register'), (1, 'GET', 'ns/tables/events')])
        register = receipt(self.fixture['metadata_location'])
        with self.assertRaisesRegex(SmokeFailure, 'metadata location'):
            discovery.evolution_trace(self.fixture, call)
        with self.assertRaisesRegex(SmokeFailure, 'repeated commit body'):
            discovery.evolution_trace(self.fixture, Mock(return_value=register))


class DiscoveryOwnershipTests(TestCase):
    def test_ambiguous_namespace_creation_reconciles_both_identity_fields(self):
        from pyiceberg.exceptions import NoSuchNamespaceError
        from .buckets import defer_mutation_interrupt

        for outcome in ('owned', 'absent', 'foreign-owner', 'foreign-warehouse', 'interrupt'):
            with self.subTest(outcome=outcome):
                owner = 'd' * 32
                state = dict(case='discovery', region='us-east-1', warehouse='primary', run_id=owner,
                             namespace='s3chaos_' + owner, prefix='test-' + owner + '/', endpoints=['n'], requests=[])
                node, remove = Mock(), Mock()
                node.create_namespace.side_effect = TimeoutError('response lost')
                node.load_namespace_properties.return_value = {
                    discovery.OWNER: 'other' if outcome == 'foreign-owner' else owner,
                    'warehouse': 'peer' if outcome == 'foreign-warehouse' else 'primary'}
                if outcome == 'absent':
                    node.load_namespace_properties.side_effect = NoSuchNamespaceError()
                if outcome == 'interrupt':
                    remove.side_effect = lambda *_: self.assertTrue(defer_mutation_interrupt())
                error = KeyboardInterrupt if outcome == 'interrupt' else SmokeFailure
                with patch.object(discovery, 'connect', return_value=node), self.assertRaises(error):
                    discovery.run(state, 'peer', remove)
                fixture, = state['warehouses']
                node.load_namespace_properties.assert_called_once_with(state['namespace'])
                if outcome in ('owned', 'interrupt'):
                    remove.assert_called_once_with(node, fixture)
                    self.assertEqual(fixture['cleanup'], 'passed')
                else:
                    remove.assert_not_called()
                    self.assertNotEqual(fixture['cleanup'], 'passed')

    def test_unowned_paths_never_reach_a_parquet_scan_or_the_saved_report(self):
        from pyiceberg.manifest import ManifestContent

        for change in ('list', 'manifest', 'delete-manifest', 'data', 'escape', 'delete', 'current', 'rows'):
            with self.subTest(change=change):
                root = 's3://warehouse/test-owned/events'
                fixture = dict(location=root, reads=[])
                table = Mock(metadata_location=root + '/metadata/head.metadata.json')
                snap = Mock(snapshot_id=10, parent_snapshot_id=None, schema_id=0,
                            manifest_list=root + '/metadata/snapshot.avro')
                table.snapshots.return_value = [snap]
                table.snapshot_by_id.return_value = table.current_snapshot.return_value = snap
                manifest = SimpleNamespace(content=ManifestContent.DATA, manifest_path=root + '/metadata/manifest.avro')
                snap.manifests.return_value = [manifest]
                task = SimpleNamespace(file=SimpleNamespace(file_path=root + '/data/one.parquet', record_count=1),
                                       delete_files=[])
                scan = Mock()
                columns = [SimpleNamespace(field_id=i, name=n, field_type=t, required=False)
                           for i, n, t in ((1, 'id', 'long'), (2, 'value', 'string'))]
                scan.projection.return_value = SimpleNamespace(fields=columns, schema_id=0)
                scan.plan_files.return_value = [task]
                scan.to_arrow.return_value.to_pylist.return_value = [dict(id=1, value='event_1')]
                table.scan.return_value = scan
                foreign = 's3://other/private'
                if change == 'list':
                    snap.manifest_list = foreign + '.avro'
                elif change == 'manifest':
                    manifest.manifest_path = foreign + '.avro'
                elif change == 'delete-manifest':
                    manifest.content = ManifestContent.DELETES
                elif change == 'data':
                    task.file.file_path = foreign + '.parquet'
                elif change == 'escape':
                    task.file.file_path = root + '/data/../../other.parquet'
                elif change == 'delete':
                    task.delete_files = [SimpleNamespace(file_path=foreign + '.parquet')]
                elif change == 'current':
                    current = Mock()
                    current.plan_files.return_value = [SimpleNamespace(file=SimpleNamespace(file_path=foreign),
                                                                       delete_files=[])]
                    table.scan.side_effect = [scan, current]
                else:
                    scan.to_arrow.return_value.to_pylist.return_value = [dict(id=1, value='private-content')]
                with patch.object(discovery.catalog, 'owned_metadata'), self.assertRaises(SmokeFailure) as caught:
                    fixture['reads'].append(discovery.read_evolution(table, [10], fixture))
                if change == 'list':
                    snap.manifests.assert_not_called()
                if change == 'current':
                    current.to_arrow.assert_not_called()
                elif change != 'rows':
                    scan.to_arrow.assert_not_called()
                self.assertEqual(fixture['reads'], [])
                self.assertNotIn('private', str(caught.exception))

    def test_seed_timeout_only_recovers_the_owned_empty_events_table(self):
        from uuid import uuid4
        from requests.exceptions import ReadTimeout

        for condition in ('owned', 'absent', 'namespace', 'owner', 'location', 'nonempty', 'known', 'direct'):
            with self.subTest(condition=condition):
                owner, uid = uuid4().hex, str(uuid4())
                state = dict(namespace='s3chaos_' + owner, run_id=owner, warehouse='primary',
                             location=f's3://primary/test-{owner}/events', history=[])
                node = Mock(uri='http://node:9000/iceberg')
                node.create_table.side_effect = ReadTimeout('reply lost')
                node.table_exists.return_value = condition != 'absent'
                node.load_namespace_properties.return_value = {
                    discovery.OWNER: 'other' if condition == 'namespace' else owner}
                table = node.load_table.return_value
                table.metadata.table_uuid = uid
                table.properties = {discovery.OWNER: 'other' if condition == 'owner' else owner}
                table.location.return_value = state['location'] + ('-other' if condition == 'location' else '')
                table.snapshots.return_value = [1] if condition == 'nonempty' else []
                if condition == 'known':
                    state['table_uuid'] = 'existing'
                error = ReadTimeout if condition in ('owned', 'absent', 'known', 'direct') else SmokeFailure
                with patch.object(discovery.catalog, 'check_table_target', return_value=table), self.assertRaises(error):
                    operation = discovery.catalog.create if condition == 'direct' else discovery.catalog.seed
                    operation(node, state)
                target = (state['namespace'], 'events')
                self.assertEqual(node.create_table.call_args.args[0], target)
                if condition == 'known':
                    node.table_exists.assert_not_called()
                    self.assertEqual(state['table_uuid'], 'existing')
                else:
                    node.table_exists.assert_called_once_with(target)
                    self.assertEqual(state.get('table_uuid'), uid if condition in ('owned', 'direct') else None)
                if condition == 'owned':
                    node.load_table.assert_called_once_with(target)
                node.drop_table.assert_not_called()
