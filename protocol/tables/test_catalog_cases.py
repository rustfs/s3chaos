"""Check real Iceberg file fixtures and reject incomplete catalog recovery evidence."""

from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from pyiceberg.table import CommitTableRequest, TableProperties
from pyiceberg.table.update import update_table_metadata

from . import (backup_files, bucket_races, catalog, catalog_retirement, commits, compaction, disaster_recovery,
               fresh_bucket, index_recovery, missing_files, mixed_commits, unpublished, write_interruption)
from .publication import PublicationTrace
from .smoke import SmokeFailure
from .test_compaction import local_table
from .test_file_checks import publication


def fixture():
    run = uuid4().hex
    bucket = 'table-test-' + run
    prefix = 'test-' + run + '/'
    endpoint = 'http://127.0.0.1:9000'
    data = dict(run_id=run, warehouse=bucket, namespace='s3chaos_' + run, prefix=prefix, endpoints=[endpoint],
                location=f's3://{bucket}/{prefix}events', history=[], table_uuid=str(uuid4()))
    for i in (1, 2):
        catalog.remember(data, i, catalog.seed_rows(data)[:i])
        data['history'][-1]['files'] = {data['location'] + f'/data/{j}.parquet': 1 for j in range(i)}
    data['readbacks'] = [dict(nodes=[endpoint + '/iceberg'], current=2, snapshot_count=2)] * 2
    return data


def private_trace(codes):
    data = fixture()
    arn = 'arn:aws:s3tables:us-east-1:123456789012:bucket/' + data['warehouse']
    data.update(case='private', region='us-east-1', status='passed', phase='finished', cleanup='passed',
                binary_sha256='f'*64, private_disks_removed=True, processes=[], requests=[], bucket_requests=[])
    for i, code in enumerate(codes):
        data['processes'].append(dict(pid=i+1, request_start=i*2, returncode=code, start_ns=10*i+1,
                                      ready_ns=10*i+2, stopped_ns=10*i+9))
        data['bucket_requests'].append(dict(request_id=uuid4().hex, arn=arn, operation='get' if i else 'create', status=200))
        for n in (3, 4):
            data['requests'].append(dict(request_id=uuid4().hex, operation_id=uuid4().hex, status=200,
                                         monotonic_end_ns=i*10+n, request_sha256=sha256(b'').hexdigest()))
    return PublicationTrace(data, data['requests'], 'private', 'table-test-', len(codes)-1)


class CatalogCases(TestCase):
    def test_every_catalog_receipt_belongs_to_the_recorded_process(self):
        for codes in ((0,), (0, -9, 0), (-9, -9, -9, 0)):
            trace = private_trace(codes)
            trace.check_processes(codes)
            for i, process in enumerate(trace.data['processes']):
                for field, value in [('start_ns', process['stopped_ns']+1), ('start_ns', i*10-1), ('pid', 0),
                                     ('request_start', i*2+1), ('returncode', 1), ('stopped_ns', i*10+4)]:
                    with self.subTest(codes=codes, i=i, field=field), patch.dict(process, {field: value}), \
                            self.assertRaises(SmokeFailure):
                        trace.check_processes(codes)
                for time in (1, i*10+3, i*10+9):
                    with self.subTest(codes=codes, i=i, time=time), patch.dict(trace.history[i*2+1], monotonic_end_ns=time), \
                            self.assertRaises(SmokeFailure):
                        trace.check_processes(codes)

    def test_scoped_s3_reads_cannot_reuse_bucket_directory_or_catalog_request_ids(self):
        codes = (0, -9, 0)
        trace = private_trace(codes)
        reads = [dict(request_id='denied'), dict(request_id='authorized')]
        originals = [dict(request_id='source')]
        directory = [dict(request_id='advance')]
        trace.check_processes(codes, originals, reads, directory)
        for duplicate in ('denied', 'source', 'advance', trace.data['bucket_requests'][0]['request_id'],
                          trace.history[-1]['request_id'], ' ', None):
            with self.subTest(duplicate=duplicate), patch.dict(reads[-1], request_id=duplicate), \
                    self.assertRaises(SmokeFailure):
                trace.check_processes(codes, originals, reads, directory)

    def test_private_cases_reject_external_targets_and_incomplete_reports(self):
        for module in (backup_files, catalog_retirement, index_recovery, write_interruption):
            self.assertFalse(module.complete({}, []))
            for name in ('endpoint', 'warehouse'):
                with self.subTest(module=module.__name__, target=name), patch.object(module.private_server, 'private') as child:
                    args = SimpleNamespace(endpoint=None, warehouse=None)
                    setattr(args, name, 'external')
                    with self.assertRaises(SmokeFailure):
                        module.run(args, {})
                    child.assert_not_called()
        self.assertFalse(mixed_commits.complete({}, []))

    def test_backup_tracks_real_position_deletes_and_both_statistics_files(self):
        with TemporaryDirectory() as root:
            table = local_table(Path(root))
            table.append(catalog.row_table(table, [compaction.row(1), compaction.row(2)]))
            data = dict(location=table.location(), namespace='test', table_uuid=str(table.metadata.table_uuid),
                        files={}, metadata_revisions={table.metadata_location: {}}, before=table.current_snapshot().snapshot_id)
            source, = table.scan().plan_files()
            delete = compaction.position_delete(table, source.file)
            data['after'] = table.current_snapshot().snapshot_id
            for name, body in backup_files.statistics().items():
                uri = table.location() + '/metadata/' + ('table.puffin' if name == 'statistics' else 'partition.parquet')
                with table.io.new_output(uri).create() as stream:
                    stream.write(body)
                kind = 'TABLE_STATISTICS' if name == 'statistics' else 'PARTITION_STATISTICS'
                data['files'][uri] = backup_files.fingerprint(body, kind)
            body = CommitTableRequest.model_validate(backup_files.updates(data))
            table.metadata = update_table_metadata(table.metadata, body.updates)
            files, scans = backup_files.inspect(table, data)
            self.assertEqual(files[delete]['kind'], 'DELETE_FILE')
            self.assertEqual(scans, [dict(rows=[compaction.row(1), compaction.row(2)], deleted=[]),
                                     dict(rows=[compaction.row(2)], deleted=[delete])])
            for uri in data['files']:
                broken = deepcopy(data)
                broken['files'][uri]['sha256'] = '0' * 64
                with self.subTest(uri=uri), self.assertRaisesRegex(SmokeFailure, 'statistics'):
                    backup_files.inspect(table, broken)

    def test_missing_avro_codec_is_diagnosed_without_changing_the_source(self):
        from pyiceberg.avro.file import AvroFileHeader, BinaryEncoder, META_SCHEMA, construct_reader, construct_writer, new_decoder

        with TemporaryDirectory() as root:
            table = local_table(Path(root))
            table.properties[TableProperties.WRITE_AVRO_COMPRESSION] = 'null'
            catalog.append(table, compaction.row(1))
            with table.io.new_input(table.current_snapshot().manifest_list).open() as stream:
                body = stream.read()
            decoder = new_decoder(body)
            header = construct_reader(META_SCHEMA, {-1: AvroFileHeader}).read(decoder)
            self.assertEqual(header.meta.pop('avro.codec'), 'null')
            output = BytesIO()
            construct_writer(META_SCHEMA).write(BinaryEncoder(output), header)
            payload = output.getvalue() + body[decoder.tell():]
            uri = table.location() + '/metadata/plain.avro'
            with table.io.new_output(uri).create() as stream:
                stream.write(payload)
            report = compaction.avro_diagnostic(table, uri, ValueError('Unsupported codec: private detail'))
            self.assertEqual(report['codec'], 'absent')
            self.assertEqual(report['uncompressed_records'], 1)
            self.assertEqual(report['sha256'], sha256(payload).hexdigest())
            self.assertNotIn('private detail', str(report))
            with table.io.new_input(uri).open() as stream:
                self.assertEqual(stream.read(), payload)

    def test_only_the_new_snapshot_parquet_may_be_interrupted(self):
        with TemporaryDirectory() as root:
            table = local_table(Path(root))
            catalog.append(table, compaction.row(1))
            intent = commits.prepare(table, 'append', 2)
            uri = write_interruption.staged_parquet(table, intent)
            self.assertNotIn(uri, [task.file.file_path for task in table.scan().plan_files()])
            table.metadata = update_table_metadata(table.metadata, CommitTableRequest.model_validate(intent['payload']).updates)
            self.assertIn(uri, [task.file.file_path for task in table.scan().plan_files()])
            self.assertEqual(len(table.scan().to_arrow()), 2)

    def test_interrupted_restore_requires_one_unmodified_table_and_one_missing_table(self):
        data = dict(warehouse='isolated', tables=[dict(namespace=n) for n in ('first', 'second')])
        first, second = disaster_recovery.entry_paths(data)
        written = {first: ['a' * 64] * 4, second: ['b' * 64] * 4}
        pending = {first: written[first][:], second: [None] * 4}
        data['partial_restore'] = dict(marker=first, before=[None] * 4, after=[[1, 2]] * 4, pending=pending, completed=written)
        disaster_recovery.check_progress(data)
        for phase, table, value in [('pending', first, None), ('pending', second, 'b' * 64),
                                    ('completed', first, 'c' * 64), ('completed', second, 'bad')]:
            broken = deepcopy(data)
            broken['partial_restore'][phase][table][2] = value
            with self.subTest(phase=phase, table=table), self.assertRaises(SmokeFailure):
                disaster_recovery.check_progress(broken)

    def test_backfill_requires_new_archive_four_disk_publication_and_no_late_reactivation(self):
        data = fixture()
        entry = dict(namespace=data['namespace'], table_bucket=data['warehouse'], table='events', state='ACTIVE',
                     table_id=str(uuid4()), warehouse_object_prefix=data['prefix'] + 'events/')
        original = dict(index=entry, sha256=sha256(json.dumps(entry, separators=(',', ':')).encode()).hexdigest())
        path = index_recovery.index_path(data)
        stopped = dict(phase=None, scanned_objects=0, removed_candidates=0)
        request = bucket_races.command('POST', f"/iceberg/v1/{data['warehouse']}/catalog/directory")
        trial = bucket_races.descriptor(data['endpoints'][0], request)
        trial.update(marker=index_recovery.first_candidate(data), before=[None]*4, after=[[10, 20]]*4, signed=True,
                     operation_id=uuid4().hex, request_id='request', status=200, value=dict(phase='ready', scanned_objects=19),
                     sent_ns=5, observed_ns=6, received_ns=7)
        data.update(advance=trial, states=[stopped]*3, disabled=stopped, started=dict(stopped, phase='building'),
                    original=original, rebuilt=deepcopy(original), listed=[*index_recovery.NAMES, 'events'],
                    archives=dict(original=dict(backup_id='first'), rebuilt=dict(backup_id='second')),
                    move=dict(key=path, action='remove', drives=4, at_ns=2), marker=path + '/xl.meta',
                    before=[None]*4, after=[[1, 2]]*4, processes=[dict(stopped_ns=1, returncode=0),
                    dict(start_ns=3, ready_ns=4, stopped_ns=8, returncode=-9), dict(ready_ns=9, returncode=0)])
        index_recovery.verify(data)
        for change in ('stale', 'missing', 'foreign', 'late', 'recreated'):
            broken = deepcopy(data)
            if change == 'stale':
                broken['archives']['rebuilt']['backup_id'] = 'first'
            elif change == 'missing':
                broken['after'].pop()
            elif change == 'foreign':
                broken['rebuilt']['index']['table'] = 'other'
            elif change == 'late':
                broken['advance']['received_ns'] = trial['sent_ns']
            else:
                broken['states'][-1] = dict(stopped, phase='ready')
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                index_recovery.verify(broken)

    def test_fresh_catalog_collects_both_view_generations_and_completed_job(self):
        data = fixture()
        root = f"s3://{data['warehouse']}/.rustfs-table/warehouses/default/namespaces/{data['namespace']}/"
        paths = [root + 'tables/events/metadata/' + n + '.metadata.json' for n in ('01', '02')]
        job = dict(job_id='job', namespace=data['namespace'], table='events', table_bucket=data['warehouse'],
                   operation='DRY_RUN', status='SUCCESSFUL', deleted_metadata_file_count=0, deleted_object_count=0)
        data.update(table_import=dict(metadata_location=paths[0]), metadata_publication=dict(revisions=[dict(location=paths[1])]),
                    metadata_revisions={paths[1]: {}}, retirement=dict(metadata=paths, snapshots=[1, 2], job=job),
                    maintenance_job=dict(job='job'), view_metadata={n: [dict(version=i, request_id=str(i),
                    pointer=f'{root}views/{n}/metadata/{i}.metadata.json') for i in (1, 2)] for n in ('view_a', 'view_b')})
        fresh_bucket.verify_inventory(data)
        for change in ('missing', 'job', 'metadata'):
            broken = deepcopy(data)
            if change == 'missing':
                broken['view_metadata']['view_b'].pop()
            elif change == 'job':
                broken['retirement']['job']['status'] = 'RUNNING'
            else:
                broken['retirement']['metadata'][0] = 's3://foreign'
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                fresh_bucket.verify_inventory(broken)

    def test_missing_new_parquet_requires_the_same_rejected_payload_and_repaired_readback(self):
        state = publication()
        records = state['requests']
        left = state['fixtures'][0]
        left['history'] = [dict(id=2, files={'file': 1})]
        path = left['location'] + '/data/new.parquet'
        state.update(new_parquet=path, appended=dict(id=5, parent=2, files={'file': 1, path: 1},
                     rows=catalog.seed_rows(left) + [dict(id=3, value='writer-3')]))
        controls = [deepcopy(records[i]) for i in (27, 25, 26, 27)]
        for i, record in enumerate(controls):
            record['request_id'] = 'control-' + str(i)
        records[28:28] = controls
        state['checks']['new_parquet'] = dict(state['checks']['manifest'], offset=29, request_id='control-1')
        state['checks']['parquet']['offset'] = 40
        for i, record in enumerate(records):
            record['monotonic_end_ns'] = i*10 + 5
        limits = [0, 25, 28, 29, 32, 40, 43, 46]
        state['processes'] = [dict(request_start=a, ready_ns=a*10, stopped_ns=b*10, pid=a+1)
                              for a, b in zip(limits, limits[1:])]
        missing_files.verify_publications(state, records)
        for change in ('body', 'status', 'rows', 'timing'):
            broken = deepcopy(state)
            if change == 'body':
                broken['requests'][29]['request_sha256'] = 'a' * 64
            elif change == 'status':
                broken['checks']['new_parquet']['status'] = 200
            elif change == 'rows':
                broken['appended']['rows'].pop()
            else:
                broken['processes'][3]['request_start'] = 28
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                missing_files.verify_publications(broken, broken['requests'])

    def test_protected_conflict_cannot_count_as_successful_final_cleanup(self):
        removed = dict(operation='DeleteTableBucket', status=204, request_id='delete', error_code=None)
        absent = dict(operation='GetTableBucket', status=404, request_id='get', error_code='NotFoundException')
        fresh_bucket.verify_cleanup([removed, absent])
        for calls in ([removed], [absent, removed], [dict(removed, status=409), absent], [dict(removed, request_id=None), absent]):
            with self.subTest(calls=calls), self.assertRaises(SmokeFailure):
                fresh_bucket.verify_cleanup(calls)

    def test_catalog_cleanup_precedes_final_native_removal(self):
        calls = [dict(method=method, path=path, status=200, request_id=method)
                 for method, path in [('GET', '/iceberg/v1/owned/namespaces'),
                                      ('DELETE', '/iceberg/v1/buckets/owned'),
                                      ('PUT', '/iceberg/v1/buckets/owned')]]
        calls[1].update(cleanup_requested=True, enabled=False)
        calls[2].update(enabled=True)
        data = dict(warehouse='owned', retirement=dict(catalog_cleanup=calls))
        fresh_bucket.verify_retirement(data)
        for records in (calls[::-1], calls[:-1], [calls[0], dict(calls[1], status=400), calls[2]],
                        [calls[0], dict(calls[1], cleanup_requested=False), calls[2]],
                        [calls[0], dict(calls[1], enabled=True), calls[2]],
                        [calls[0], calls[1], dict(calls[2], enabled=None)]):
            with self.assertRaises(SmokeFailure):
                fresh_bucket.verify_retirement(dict(data, retirement=dict(catalog_cleanup=records)))

    def test_bucket_cleanup_records_known_guards_and_checks_the_bucket_identity(self):
        for guard in ('empty table bucket cleanup requires publication fences on every cluster node',
                      'empty table cleanup requires the default tables/<table-id> warehouse location',
                      'empty table cleanup requires metadata field snapshots to be empty', 'unknown'):
            reply = SimpleNamespace(json=lambda: {'error': {'message': guard + ' private details'}})
            self.assertEqual(fresh_bucket.cleanup_reason(reply), 'unclassified' if guard == 'unknown' else guard)
        for enabled in (True, False, 'false'):
            value = {'warehouse': 'owned', 'table-bucket': 'owned', 'enabled': enabled}
            reply = SimpleNamespace(json=lambda: value)
            self.assertIs(fresh_bucket.bucket_state(reply, 'owned'), enabled if type(enabled) is bool else None)
            value['warehouse'] = 'another'
            self.assertIsNone(fresh_bucket.bucket_state(reply, 'owned'))

    def test_populated_table_history_needs_all_snapshots_and_owned_keys(self):
        data = fixture()
        bucket = 'retire-' + data['run_id']
        root = f".rustfs-table/warehouses/default/namespaces/{data['namespace']}/tables/events/metadata/"
        metadata = [root + str(i) + '.metadata.json' for i in range(10)]
        prefix = 'tables/' + str(uuid4())
        files = [prefix + f'/data/{i}.parquet' for i in range(9)] + [prefix + f'/metadata/{i}.avro' for i in range(10)]
        initial = [dict(id=i, value=str(i)) for i in range(1, 9)]
        versions = [initial[:i] for i in range(1, 9)] + [initial[1:], [dict(id=1, value='changed'), *initial[1:]]]
        data.update(deleted_bucket=bucket, snapshots=[dict(id=i+1, parent=i or None, rows=row) for i, row in enumerate(versions)],
                    metadata=metadata, objects=sorted(files),
                    tables=[dict(pointer=f's3://{bucket}/{metadata[0]}', location=f's3://{bucket}/{prefix}')])
        catalog_retirement.validate_history(data)
        for change in ('rows', 'ancestry', 'foreign', 'revision'):
            broken = deepcopy(data)
            if change == 'rows':
                broken['snapshots'][-1]['rows'][0]['value'] = '1'
            elif change == 'ancestry':
                broken['snapshots'][2]['parent'] = 1
            elif change == 'foreign':
                broken['objects'][0] = 'foreign/data/row.parquet'
            else:
                broken['metadata'][1] = metadata[0]
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                catalog_retirement.validate_history(broken)

    def test_replacement_files_survive_worker_on_every_drive(self):
        data = fixture()
        location = data['location'] + '-unpublished'
        root = unpublished.marker_root(data, 'tables/candidate')
        data['trials'] = [dict(marker=root + '0.metadata.json/xl.meta')]
        data['generations'] = []
        for i in (1, 2):
            uris = [location[5:].split('/', 1)[1] + '/' + f for f in
                    (f'data/{i}.parquet', f'metadata/{i}.avro', f'metadata/snap-{i}.avro')]
            data['generations'].append(dict(uuid=str(uuid4()), snapshot=i, rows=[dict(id=i, value=f'generation-{i}')],
                initial=f's3://{root}{i}a.metadata.json', pointer=f's3://{root}{i}b.metadata.json',
                location=location, files=dict.fromkeys(uris, 'a'*43 + '=')))
        data['created'] = data['generations'][0]['uuid']
        fresh = data['reloaded'] = dict(data['generations'][1])
        fresh.pop('initial')
        metadata, objects = unpublished.retired_files(data)
        data['physical'] = {key: [False]*4 for key in metadata + objects}
        for key in [*fresh['files'], fresh['pointer'][5:].split('/', 1)[1]]:
            data['physical'][key] = [True]*4
        recent = dict(metadata=metadata, candidates=objects, objects=[], deletable=[], at=1, safety=900)
        data['plans'] = dict(recent=recent, aged=dict(recent, objects=objects, deletable=metadata, at=903*10**9),
                             cleaned=dict(recent, metadata=[], candidates=[], at=904*10**9))
        data['config'] = {'delete-enabled': True, 'background-enabled': True, 'worker-paused': False,
                          'retain-recent-metadata-files': 0}
        data['job'] = dict(job_id=str(uuid4()), operation='DELETE', worker_id='retired-worker', status='SUCCESSFUL',
                           deleted_metadata_file_count=3, deleted_object_count=3)
        unpublished.verify_cleanup(data)
        for change in ('aged', 'removed', 'stale', 'count', 'dry-run'):
            broken = deepcopy(data)
            if change == 'aged':
                broken['plans']['aged']['at'] = 10
            elif change == 'removed':
                broken['physical'][next(iter(fresh['files']))][0] = False
            elif change == 'stale':
                broken['physical'][metadata[0]][1] = True
            elif change == 'count':
                broken['job']['deleted_object_count'] = 2
            else:
                broken['config']['delete-enabled'] = False
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                unpublished.verify_cleanup(broken)

    def test_rewrite_must_be_concurrent_and_preserve_the_current_rows(self):
        attempts = [dict(status=409, error_type='CommitFailedException', start_ns=i+1, end_ns=10) for i in range(5)]
        attempts[4] = dict(status=200, start_ns=5, end_ns=8)
        self.assertEqual(mixed_commits.overlap(attempts), [])
        for change in ('nonoverlap', 'double', 'unrelated', 'missing'):
            broken = deepcopy(attempts)
            if change == 'nonoverlap':
                broken[-1]['start_ns'] = 20
            elif change == 'double':
                broken[0]['status'] = broken[1]['status'] = 200
            elif change == 'unrelated':
                broken[1]['error_type'] = 'Other'
            else:
                broken.pop()
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                mixed_commits.overlap(broken)
        data = fixture()
        rewrite = dict(status=200, committed='metadata.json', groups=1, files=2, base=2)
        mixed_commits.rewrite(data, rewrite, 3)
        self.assertEqual(data['history'][-1], dict(id=3, parent=2, rows=catalog.seed_rows(data)))
        for update in (dict(base=1), dict(groups=0), dict(status=400), dict(files=1)):
            with self.subTest(update=update), self.assertRaises(SmokeFailure):
                mixed_commits.rewrite(fixture(), dict(rewrite, **update), 3)

    def test_schema_refresh_rewrites_only_old_columns_and_retains_all_ten_snapshots(self):
        with TemporaryDirectory() as root:
            table = local_table(Path(root))
            data = dict(table_uuid=str(table.metadata.table_uuid), namespace='test', history=[])

            def apply(intent):
                request = CommitTableRequest.model_validate(intent['payload'])
                table.metadata = update_table_metadata(table.metadata, request.updates)

            for i in range(1, 5):
                catalog.remember(data, catalog.append(table, compaction.row(i)), [compaction.row(n) for n in range(1, i+1)])
            for kind, number in [('schema', 33), ('delete', 32), ('overwrite', 31), ('append', 30)]:
                intent = commits.prepare(table, kind, number)
                commits.apply(data, intent)
                apply(intent)
            catalog.check_history(table, data)
            inputs = mixed_commits.parquet_rows(table, data['history'][-1])
            rows = mixed_commits.refresh_rows(inputs)
            self.assertEqual(rows, [compaction.row(3), compaction.row(4)])
            intent = mixed_commits.stage_refresh(table, rows)
            apply(intent)
            receipt = dict(status=200, kind='refresh', idempotency_key=intent['key'],
                           snapshot_id=table.current_snapshot().snapshot_id)
            entry = dict(before=inputs, intent=intent, receipt=receipt)
            for invalid in (dict(receipt, idempotency_key=str(uuid4())), dict(receipt, snapshot_id=1)):
                with self.assertRaises(SmokeFailure):
                    mixed_commits.apply_refresh(deepcopy(data), dict(entry, receipt=invalid))
            mixed_commits.apply_refresh(data, entry)
            catalog.check_history(table, data)
            self.assertEqual(len(data['history']), 10)
            self.assertEqual(data['history'][-3]['rows'], data['history'][-1]['rows'])
            outputs = mixed_commits.parquet_rows(table, data['history'][-1])
            preserved = {k: v for k, v in inputs.items() if v['columns'] == ['value', 'id']}
            intermediate = data['history'][-2]['files']
            self.assertTrue(mixed_commits.known_files(outputs, preserved, intermediate))
            self.assertFalse(mixed_commits.known_files(inputs, preserved, intermediate))
            self.assertFalse(mixed_commits.known_files(outputs, preserved, {}))
            self.assertEqual(len(outputs), 3)

    def test_unfinished_upload_requires_disconnect_and_matching_replayed_bytes(self):
        from base64 import b64encode

        key = 'test/events/data/row.parquet'
        digest = sha256(b'12345678').digest()
        data = dict(warehouse='bucket', endpoints=['http://127.0.0.1:9000'],
                    requests=[dict(monotonic_end_ns=2), dict(monotonic_end_ns=16)],
                    processes=[dict(ready_ns=1, stopped_ns=9, returncode=-9),
                               dict(start_ns=11, ready_ns=12, request_start=1, stopped_ns=20)])
        request = dict(operation='put_object', operation_id=uuid4().hex, endpoint=data['endpoints'][0], method='PUT',
                       path='/bucket/' + key, signed=True, content_length=8, sent_bytes=4, body_sha256=b64encode(digest).decode(),
                       partial_sha256=b64encode(sha256(b'1234').digest()).decode(), query_sha256=b64encode(sha256().digest()).decode())
        probe = dict(request, disconnect='RemoteDisconnected', sent_ns=6, accepted_ns=7, dispatched_ns=8,
                     closed_ns=10, interim_status=100)
        calls = [('get_object', 200), ('delete_object', 204), ('get_object', 404),
                 ('get_object', 404), ('put_object', 200), ('get_object', 200)]
        proof = [dict(key=key, request_id=str(i), retries=0, method=method, status=status, endpoint=data['endpoints'][0],
                      at_ns=(3, 4, 5, 13, 17, 18)[i],
                      code='NoSuchKey' if status == 404 else None, sha256=digest.hex() if status == 200 else None)
                 for i, (method, status) in enumerate(calls)]
        trial = dict(key=key, parquet='s3://bucket/' + key, events=[dict(request, event='intent')], probes=[probe],
                     observations=proof)
        write_interruption.verify_partial(data, trial, 0)
        for change in ('digest', 'continued', 'complete', 'lost', 'premature'):
            invalid = deepcopy(trial)
            if change == 'digest':
                invalid['observations'][-1]['sha256'] = '0'*64
            elif change == 'continued':
                invalid['probes'][0]['closed_ns'] = 9
            elif change == 'complete':
                invalid['probes'][0]['sent_bytes'] = 8
            elif change == 'premature':
                invalid['observations'][0]['at_ns'] = data['requests'][0]['monotonic_end_ns']
            else:
                invalid['observations'][3]['status'] = 200
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                write_interruption.verify_partial(data, invalid, 0)
