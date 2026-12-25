"""Use local Parquet and Avro files to exercise the exact rewrite input fixtures."""

from copy import deepcopy
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from pyiceberg.io.pyarrow import PyArrowFileIO
from pyiceberg.partitioning import UNPARTITIONED_PARTITION_SPEC
from pyiceberg.schema import Schema
from pyiceberg.table import Table
from pyiceberg.table.metadata import new_table_metadata
from pyiceberg.table.sorting import UNSORTED_SORT_ORDER
from pyiceberg.table.update import update_table_metadata
from pyiceberg.types import LongType, NestedField, StringType

from . import catalog, compaction
from .smoke import SmokeFailure


def local_table(root):
    schema = Schema(NestedField(1, 'id', LongType()), NestedField(2, 'value', StringType()))
    metadata = new_table_metadata(schema, UNPARTITIONED_PARTITION_SPEC, UNSORTED_SORT_ORDER, root.as_uri())
    stub = Mock()
    stub.supports_server_side_planning.return_value = False
    def commit(table, requirements, updates):
        return SimpleNamespace(metadata=update_table_metadata(table.metadata, updates),
                               metadata_location=table.metadata_location)

    stub.commit_table.side_effect = commit
    return Table(('test', 'events'), metadata, root.as_uri() + '/metadata/base.json', PyArrowFileIO(), stub)


class CompactionTests(TestCase):
    def test_catalog_and_table_manifests_require_an_exact_metadata_directory(self):
        location = 's3://bucket/test-owned/events'
        managed = 's3://bucket/.rustfs-table/warehouses/default/namespaces/test/tables/events/metadata/'
        metadata = managed + 'compaction.metadata.json'
        identifier = ('test', 'events')
        for directory in (managed.replace('/test/', '/other/'), managed.replace('/events/', '/other/'),
                          's3://bucket/unrelated/', 's3://bucket/test-sibling/events/metadata/'):
            with self.subTest(directory=directory):
                self.assertFalse(catalog.manifest_file(directory + 'snap.avro', location, identifier, directory + 'other.json'))
        for directory in (managed, location + '/metadata/'):
            with self.subTest(directory=directory):
                self.assertTrue(catalog.manifest_file(directory + 'snap-12.avro', location, identifier, metadata))
                self.assertTrue(catalog.manifest_file(directory + 'manifest-1.avro', location, identifier, metadata))
            for uri in (directory.removeprefix('s3://bucket/'), directory.replace('bucket/', 'other/'),
                        directory.replace('events/', 'events2/'), directory.replace('metadata/', 'metadata-copy/'),
                        directory + '../metadata/', directory + '%2e%2e/', directory + 'nested/',
                        directory + 'id?', directory + 'id#', directory + '%2f', directory + 'id\\'):
                with self.subTest(uri=uri):
                    self.assertFalse(catalog.manifest_file(uri + 'snap-12.avro', location, identifier, metadata))

    def test_implicit_avro_codec_scan_checks_rows_and_preserves_native_failure(self):
        from pyiceberg.avro.file import AvroFileHeader, BinaryEncoder, META_SCHEMA, construct_reader, construct_writer, new_decoder
        from pyiceberg.io.pyarrow import _dataframe_to_data_files
        from pyiceberg.table import TableProperties

        for value in ('writer-2', 'changed'):
            with self.subTest(value=value), TemporaryDirectory() as root:
                table = local_table(Path(root))
                table.properties[TableProperties.WRITE_AVRO_COMPRESSION] = 'null'
                trial = dict(kind='deletes')
                compaction.prepare(table, trial)
                # Replace only the two unpartitioned inputs, retaining the other spec's position delete.
                table.metadata = table.metadata.model_copy(update={'default_spec_id': 0})
                rows = catalog.row_table(table, [dict(id=2, value=value), compaction.row(3)])
                file, = _dataframe_to_data_files(table.metadata, rows, table.io)
                with table.transaction() as txn, txn.update_snapshot().overwrite() as rewrite:
                    for task in table.scan().plan_files():
                        if task.file.spec_id == 0:
                            rewrite.delete_data_file(task.file)
                    rewrite.append_data_file(file)
                snap = table.current_snapshot()
                snapshot = dict(id=snap.snapshot_id, parent=snap.parent_snapshot_id)
                originals = {}
                for uri in (snap.manifest_list, snap.manifests(table.io)[0].manifest_path):
                    path = Path(urlsplit(uri).path)
                    body = path.read_bytes()
                    decoder = new_decoder(body)
                    header = construct_reader(META_SCHEMA, {-1: AvroFileHeader}).read(decoder)
                    # Retain the exact manifest_length recorded in the manifest list.
                    header.meta['test.codec'] = header.meta.pop('avro.codec')
                    output = BytesIO()
                    construct_writer(META_SCHEMA).write(BinaryEncoder(output), header)
                    originals[path] = output.getvalue() + body[decoder.tell():]
                    self.assertEqual(len(originals[path]), len(body))
                    path.write_bytes(originals[path])
                with self.assertRaisesRegex(ValueError, 'Unsupported codec') as failure:
                    compaction.inspect(table, snapshot, trial)
                diagnostic = compaction.avro_diagnostic(table, snap.manifest_list, failure.exception,
                                                        snapshot=snapshot, trial=trial)
                changed = value == 'changed'
                self.assertEqual(diagnostic['comparison'], dict(rows_match=not changed, row_count=3, file_count=2,
                                 missing_or_changed_ids=[2] if changed else [], unexpected_rows=int(changed),
                                 singleton_retained=True, singleton_delete_retained=True))
                self.assertEqual({p: p.read_bytes() for p in originals}, originals)
                with self.assertRaisesRegex(ValueError, 'Unsupported codec'):
                    compaction.inspect(table, snapshot, trial)
                with self.assertRaisesRegex(SmokeFailure, 'manifest list changed'):
                    compaction.compare_delete_rows(table, snapshot, trial, '0' * 64)

    def test_real_snapshot_inputs(self):
        for kind in compaction.CASES:
            with self.subTest(kind=kind), TemporaryDirectory() as root:
                table = local_table(Path(root))
                trial = dict(kind=kind)
                compaction.prepare(table, trial)
                trial['initial'] = [compaction.inspect(table, s, trial) for s in trial['before']]
                compaction.validate_initial(trial)

    def test_rewrite_checks_retained_history_and_both_deletes(self):
        with TemporaryDirectory() as root:
            table = local_table(Path(root))
            trial = dict(kind='deletes')
            compaction.prepare(table, trial)
            initial = trial['initial'] = [compaction.inspect(table, s, trial) for s in trial['before']]
            last = initial[-1]
            sid = last['id'] + 1
            rewritten = dict(id=sid, parent=last['id'], files={trial['singleton']: 2, 'replacement': 2},
                             rows=last['rows'], delete_files=[trial['singleton_delete']])
            result = dict(snapshots=[*initial, rewritten], current=sid, unreadable=[])
            trial.update(readbacks=[deepcopy(result), deepcopy(result)],
                         rewrite=dict(status=200, files=2, groups=1, base=last['id'], committed='revision'))
            compaction.verify(trial)
            for change in ('unreadable', 'diagnostic', 'revived', 'forgotten', 'history'):
                with self.subTest(change=change), self.assertRaises(SmokeFailure):
                    data = deepcopy(trial)
                    for report in data['readbacks']:
                        if change == 'unreadable':
                            report['unreadable'].append(dict(id=sid, scheme='relative'))
                        elif change == 'diagnostic':
                            report['avro'] = [dict(id=sid, codec='absent', comparison=dict(rows_match=True))]
                        elif change == 'revived':
                            report['snapshots'][-1]['rows'] = [compaction.row(1), *last['rows']]
                        elif change == 'forgotten':
                            report['snapshots'][-1]['delete_files'] = []
                        else:
                            report['snapshots'].pop(0)
                    compaction.verify(data)

    def test_failed_rewrite_does_not_suppress_siblings_or_remove_a_foreign_namespace(self):
        node = Mock()
        state = dict(warehouse='test', endpoints=['node'], region='us-east-1')
        namespace = {}
        def create(name, owner):
            if len(namespace) == 1:
                namespace[name] = {'owner': 'foreign'}
                raise SmokeFailure('already exists')
            namespace[name] = owner

        node.create_namespace.side_effect = create
        node.load_namespace_properties.side_effect = namespace.__getitem__
        with patch.object(compaction, 'exercise', side_effect=SmokeFailure('unreadable')), \
                patch('protocol.tables.qualification.cleanup') as cleanup, self.assertRaises(SmokeFailure):
            compaction.run([node], state)
        self.assertEqual([t['kind'] for t in state['trials']], list(compaction.CASES))
        self.assertEqual([c.args[1]['kind'] for c in cleanup.call_args_list], ['deletes', 'append'])
        self.assertEqual(state['operator_cleanup'], dict(deletes='passed', partitions='not_run', append='passed'))

    def test_unreadable_rewrite_still_checks_both_readers_after_failed_retry(self):
        with TemporaryDirectory() as root:
            table = local_table(Path(root))
            trial = dict(kind='append', namespace='test')
            from contextlib import nullcontext
            with patch.object(compaction.commits, 'loaded', side_effect=lambda *a, **kw: nullcontext(table)), \
                    patch.object(compaction.commits, 'overlap', return_value=[
                        dict(status=409, start_ns=1, end_ns=5), dict(status=200, start_ns=2, end_ns=4)]), \
                    patch.object(compaction, 'append_intent', side_effect=[{}, FileNotFoundError()]), \
                    patch.object(compaction, 'verify', side_effect=SmokeFailure('failed retry')), \
                    self.assertRaises(SmokeFailure):
                compaction.exercise([Mock() for _ in range(4)], trial)
            self.assertEqual(trial['writer_retry'], dict(status=None, error='FileNotFoundError'))
            self.assertEqual([r['snapshots'] for r in trial['readbacks']], [trial['initial']] * 2)

    def test_ambiguous_create_only_removes_confirmed_namespace(self):
        from pyiceberg.exceptions import NoSuchNamespaceError

        node = Mock()
        state = dict(warehouse='test', endpoints=['node'], region='us-east-1')
        created = {}

        def create(ns, owner):
            created[ns] = owner
            raise TimeoutError('lost response')

        def observe(ns):
            if len(created) == 1:
                return created[ns]
            if len(created) == 2:
                return {compaction.OWNER: 'another-run'}
            raise NoSuchNamespaceError(ns)

        node.create_namespace.side_effect = create
        node.load_namespace_properties.side_effect = observe
        with patch('protocol.tables.qualification.cleanup') as cleanup, self.assertRaises(SmokeFailure):
            compaction.run([node], state)
        self.assertEqual([c.args[0] for c in node.load_namespace_properties.call_args_list], list(created))
        cleanup.assert_called_once_with(node, state['trials'][0])
        self.assertEqual(state['operator_cleanup'], dict(deletes='passed', partitions='not_run', append='not_run'))
        self.assertTrue(all(t['status'] == 'failed' for t in state['trials']))

    def test_deferred_interrupt_cannot_hide_completed_cleanup(self):
        from .buckets import defer_mutation_interrupt

        state = dict(warehouse='test', endpoints=['node'], region='us-east-1')
        node = Mock()
        node.load_namespace_properties.side_effect = lambda ns: {compaction.OWNER: ns.removeprefix('s3chaos_')}

        def cleanup(*_):
            self.assertTrue(defer_mutation_interrupt())

        with patch.object(compaction, 'exercise'), patch('protocol.tables.qualification.cleanup', cleanup), \
                self.assertRaises(KeyboardInterrupt):
            compaction.run([node], state)
        self.assertEqual(state['operator_cleanup'], {'deletes': 'passed'})

    def test_reader_failure_preserves_phase_without_exception_message(self):
        from contextlib import ExitStack, nullcontext
        from pyiceberg.manifest import ManifestFile
        from pyiceberg.table import DataScan
        from pyiceberg.table.snapshots import Snapshot

        for cls, method, phase in ((Snapshot, 'manifests', 'manifest-list-decode'),
                                   (ManifestFile, 'fetch_manifest_entry', 'manifest-entries-decode'),
                                   (DataScan, 'plan_files', 'plan-files'), (DataScan, 'to_arrow', 'row-scan')):
            with self.subTest(phase=phase), TemporaryDirectory() as root, ExitStack() as stack:
                table = local_table(Path(root))
                trial = dict(kind='partitions', namespace='test')

                def fault(*_):
                    stack.enter_context(patch.object(cls, method, side_effect=ValueError('sensitive diagnostic')))
                    return dict(status=200, groups=1, files=2, committed='pointer')

                stack.enter_context(patch.object(compaction.commits, 'loaded', side_effect=lambda *a, **kw: nullcontext(table)))
                stack.enter_context(patch.object(compaction, 'compact', side_effect=fault))
                with self.assertRaisesRegex(SmokeFailure, 'unreadable'):
                    compaction.exercise([Mock() for _ in range(4)], trial)
                self.assertEqual(len(trial['readbacks']), 2)
                for report in trial['readbacks']:
                    self.assertEqual(report['unreadable'], [
                        dict(id=s['id'], stage=phase, scheme='file', error='ValueError') for s in trial['before']])
                self.assertNotIn('sensitive diagnostic', str(trial))

    def test_partition_rewrite_must_combine_files_within_the_new_spec(self):
        with TemporaryDirectory() as root:
            table = local_table(Path(root))
            trial = dict(kind='partitions')
            compaction.prepare(table, trial)
            initial = trial['initial'] = [compaction.inspect(table, s, trial) for s in trial['before']]
            last = initial[-1]
            self.assertEqual(compaction.partition_files(last), {('bucket-0',): 2, ('bucket-1',): 2})
            trial['rewrite'] = dict(status=200, files=2, groups=1, base=last['id'], committed='revision')

            def combine(spec, values):
                merged = deepcopy(last)
                merged.update(id=last['id'] + 1, parent=last['id'])
                pair = [p for p, info in last['partitions'].items() if info[:2] == [spec, values]]
                self.assertEqual(len(pair), 2)
                merged['files']['combined'] = sum(merged['files'].pop(p) for p in pair)
                for path in pair:
                    merged['partitions'].pop(path)
                merged['partitions']['combined'] = [spec, values, 0]
                result = dict(current=merged['id'], snapshots=[*initial, merged], unreadable=[])
                trial['readbacks'] = [result, deepcopy(result)]
                compaction.verify(trial)

            with self.assertRaisesRegex(SmokeFailure, 'no file reduction within a spec 1 partition'):
                combine(0, [])
            combine(1, ['bucket-0'])
            trial['rewrite'] = dict(status=400)
            with self.assertRaisesRegex(SmokeFailure, 'no committed file rewrite'):
                combine(1, ['bucket-1'])
