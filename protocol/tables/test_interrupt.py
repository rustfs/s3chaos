"""Interrupt a real Tables CLI process while substituting only the remote operations."""

from contextlib import ExitStack
from io import BytesIO
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from . import qualification as worker
from .test_buckets import NotFoundException


FIXTURE_INTERRUPTS = ('smoke-create', 'recreate', 'namespace', 's3-control', 'drop-namespace', 'delete-control')


def exercise_fixture(mode, signum):
    tables, catalog, s3 = Mock(), Mock(), Mock()
    tables.meta.region_name = 'us-east-1'
    buckets, namespaces, objects = set(), set(), set()

    def interrupt(phase):
        if mode == phase:
            os.kill(os.getpid(), signum)

    def create(name):
        arn = worker.bucket_arn(tables, name)
        buckets.add(arn)
        interrupt('smoke-create' if name.startswith('sdk-tables-') else 'recreate')
        return {'arn': arn, 'ResponseMetadata': {'HTTPStatusCode': 200}}

    def delete(tableBucketARN):
        if namespaces or objects:
            raise worker.SmokeFailure('bucket still contains a fixture')
        buckets.remove(tableBucketARN)
        return {'ResponseMetadata': {'HTTPStatusCode': 204}}

    def race(client, state, creating):
        state['bucket_owned'] = creating
        (buckets.add if creating else buckets.remove)(state['arn'])

    def create_namespace(ns, properties):
        namespaces.add(ns)
        catalog.load_namespace_properties.return_value = properties
        interrupt('namespace')

    def drop_namespace(ns):
        interrupt('drop-namespace')
        namespaces.remove(ns)

    def put(**params):
        objects.add(params['Key'])
        interrupt('s3-control')

    def remove(**params):
        interrupt('delete-control')
        objects.remove(params['Key'])

    catalog.create_namespace.side_effect = create_namespace
    catalog.drop_namespace.side_effect = drop_namespace
    s3.put_object.side_effect = put
    s3.get_object.return_value = {'Body': BytesIO(b'preserved')}
    s3.delete_object.side_effect = remove
    tables.create_table_bucket.side_effect = create
    tables.delete_table_bucket.side_effect = delete
    tables.exceptions.NotFoundException = NotFoundException
    tables.get_table_bucket.side_effect = NotFoundException()
    args = ['tables', 'catalog', '--endpoint', 'http://localhost', '--warehouse', 'fixture']
    clients = Mock(side_effect=lambda service, *_: tables if service == 's3tables' else s3)
    with ExitStack() as stack:
        stack.enter_context(patch.object(sys, 'argv', args))
        stack.enter_context(patch.multiple(worker, client=clients, make_catalog=Mock(return_value=catalog),
                                          bucket_race=race, access_checks=Mock(), blocked_delete=Mock(),
                                          expect_error=Mock()))
        stack.enter_context(patch.object(worker.extensions, 'bucket_toggle'))
        stack.enter_context(patch.object(worker.catalog, 'instrument'))
        if mode != 'smoke-create':
            stack.enter_context(patch.object(worker, 'bucket_smoke', return_value={}))
        code = worker.main()
        tables.delete_table_bucket.assert_called_once()
        if buckets or namespaces or objects:
            raise AssertionError((buckets, namespaces, objects))
        return code


def exercise(mode, signum):
    if mode in FIXTURE_INTERRUPTS:
        return exercise_fixture(mode, signum)
    tables, catalog = Mock(), Mock()
    tables.meta.region_name = 'us-east-1'
    owner = {}
    fresh = mode in ('fresh', 'cleanup-failure')
    args = ['tables', 'catalog' if fresh or mode == 'smoke' else 'maintenance',
            '--endpoint', 'http://localhost', '--warehouse', 'fixture']
    if fresh:
        args.append('--fresh-bucket')

    def interrupt():
        os.kill(os.getpid(), signum)

    def create(ns, properties):
        owner.update(properties)
        if mode == 'create':
            interrupt()

    def operation(client, state, *_):
        state['history'].append({'id': 7})
        if mode != 'cleanup':
            interrupt()

    def drop(ns):
        # The launcher may forward a second signal after the first already reached this process.
        interrupt()
        if mode == 'cleanup-failure':
            raise TimeoutError('private SDK response')

    def bucket_race(client, state, creating):
        if not creating:
            raise AssertionError('unexpected bucket recreation after cancellation')
        state['bucket_owned'] = True

    catalog.create_namespace.side_effect = create
    catalog.load_namespace_properties.return_value = owner
    catalog.namespace_exists.side_effect = lambda ns: not catalog.drop_namespace.called
    catalog.drop_namespace.side_effect = drop
    catalog.list_tables.side_effect = lambda ns: [(ns, 'events')]
    catalog.table_exists.return_value = False
    tables.create_table_bucket.side_effect = lambda name: {
        'arn': worker.bucket_arn(tables, name), 'ResponseMetadata': {'HTTPStatusCode': 200}}
    tables.get_table_bucket.side_effect = lambda **kwargs: interrupt()
    tables.delete_table_bucket.side_effect = TimeoutError('private SDK response')
    with ExitStack() as stack:
        stack.enter_context(patch.object(sys, 'argv', args))
        stack.enter_context(patch.object(worker, 'client', return_value=tables))
        stack.enter_context(patch.object(worker, 'make_catalog', return_value=catalog))
        stack.enter_context(patch.object(worker, 'empty_prefix'))
        stack.enter_context(patch.multiple(worker.catalog, instrument=Mock(), load=Mock(),
                                          rest=Mock(return_value={'identifiers': []}), seed=operation,
                                          maintenance=Mock(), lifecycle=operation))
        if fresh:
            stack.enter_context(patch.multiple(worker, bucket_smoke=Mock(return_value={}),
                                              bucket_race=bucket_race, access_checks=Mock()))
            deletion = stack.enter_context(patch.object(worker, 'delete_bucket'))
            if mode == 'cleanup-failure':
                deletion.side_effect = TimeoutError('private SDK response')
        code = worker.main()
        if mode == 'smoke':
            tables.delete_table_bucket.assert_called_once()
        else:
            catalog.drop_table.assert_called_once()
            catalog.drop_namespace.assert_called_once()
            catalog.close.assert_called_once()
            if mode != 'cleanup-failure':
                catalog.namespace_exists.assert_called()
        if fresh:
            deletion.assert_called_once()
    return code


class TablesInterruptTests(unittest.TestCase):
    def interrupted(self, mode, signum):
        code = ('from protocol.tables.test_interrupt import exercise; '
                f'raise SystemExit(exercise({mode!r}, {int(signum)}))')
        child = subprocess.run([sys.executable, '-B', '-c', code], cwd=Path(__file__).resolve().parents[2],
                               text=True, capture_output=True, timeout=15)
        self.assertEqual(child.returncode, 130, child.stderr)
        self.assertNotIn('private SDK response', child.stdout + child.stderr)
        self.assertNotIn('Traceback', child.stderr)
        report = json.loads(child.stdout)
        self.assertEqual(report['status'], 'interrupted')
        self.assertEqual(report['signal'], signum.name)
        self.assertTrue(report['finished_at'])
        return report

    def test_interrupt_closes_tables_and_namespaces(self):
        for mode, signum in [('create', signal.SIGTERM), ('maintenance', signal.SIGINT),
                             ('cleanup', signal.SIGTERM), ('fresh', signal.SIGTERM)]:
            with self.subTest(mode=mode):
                report = self.interrupted(mode, signum)
                self.assertEqual(report['cleanup'], 'passed')
                if mode != 'create':
                    self.assertEqual(report['history'], [{'id': 7}])
                if mode == 'fresh':
                    self.assertFalse(report['bucket_owned'])

    def test_cleanup_errors_do_not_replace_the_interrupt(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=signum):
                report = self.interrupted('cleanup-failure', signum)
                self.assertEqual(report['primary_failure'], 'KeyboardInterrupt')
                self.assertEqual(report['cleanup'], 'failed')
                self.assertIn('TimeoutError', report['cleanup_failure'])
                self.assertIn('TimeoutError', report['bucket_cleanup_failure'])
                self.assertTrue(report['bucket_owned'])

    def test_interrupted_smoke_keeps_bucket_cleanup_failure(self):
        report = self.interrupted('smoke', signal.SIGTERM)
        self.assertEqual(report['cleanup'], 'failed')
        self.assertIn('TimeoutError', report['bucket_smoke']['cleanup_failure'])

    def test_fixture_mutations_finish_before_cancellation(self):
        for mode in FIXTURE_INTERRUPTS:
            with self.subTest(mode=mode):
                report = self.interrupted(mode, signal.SIGTERM)
                self.assertEqual(report['cleanup'], 'passed')
                fixture = report.get('bucket_lifecycle', report['bucket_smoke'])
                self.assertEqual(fixture['cleanup'], 'passed')

    def test_only_a_saved_replay_can_defer_cleanup_after_interrupt(self):
        with TemporaryDirectory() as folder:
            args = SimpleNamespace(case='race', endpoint=['http://a', 'http://b', 'http://c'],
                                   stage='prepare', state=Path(folder)/'race.json', region='us-east-1',
                                   warehouse='fixture', scenario='replay')
            for saved in (False, True):
                state = {'case': 'race'}
                catalog = Mock()
                catalog.load_namespace_properties.side_effect = lambda ns: {worker.OWNER: state['run_id']}

                def prepare(catalogs, result, checkpoint):
                    result['phase'] = 'sending'
                    if saved:
                        checkpoint()
                    raise KeyboardInterrupt

                with self.subTest(saved=saved), patch.object(worker, 'make_catalog', return_value=catalog), \
                     patch.object(worker.catalog, 'instrument'), patch.object(worker.commits, 'start', prepare), \
                     patch.object(worker, 'cleanup') as cleanup:
                    with self.assertRaises(KeyboardInterrupt):
                        worker.run(args, state)
                    self.assertEqual(state['cleanup'], 'deferred' if saved else 'passed')
                    self.assertEqual(cleanup.called, not saved)
                    if saved:
                        self.assertEqual(json.loads(args.state.read_text())['phase'], 'sending')
