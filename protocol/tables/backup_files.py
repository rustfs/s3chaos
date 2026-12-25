"""Compare backup references and bytes with a table containing a real position delete and statistics."""

from collections import Counter
from contextlib import closing
from hashlib import sha256
import re
from uuid import uuid4

from protocol.cross_node import OWNER, require
from protocol.s3 import restart as private_server
from . import backup_integrity as backup, catalog, commits, compaction, discovery, operators, restart
from .publication import PublicationTrace
from .smoke import SmokeFailure


def puffin():
    footer = b'{"blobs":[],"properties":{"created-by":"s3chaos","live-rows":"1"}}'
    return b'PFA1PFA1' + footer + len(footer).to_bytes(4, 'little') + bytes(4) + b'PFA1'


def statistics():
    import pyarrow as pa
    import pyarrow.parquet as pq

    buffer = pa.BufferOutputStream()
    rows = pa.table({'spec_id': pa.array([0], pa.int32()), 'record_count': [2],
                     'file_count': pa.array([1], pa.int32()), 'position_delete_record_count': [1],
                     'position_delete_file_count': pa.array([1], pa.int32())})
    pq.write_table(rows, buffer)
    return {'statistics': puffin(), 'partition-statistics': buffer.getvalue().to_pybytes()}


def updates(data):
    entries = []
    for name, suffix in (('statistics', 'table.puffin'), ('partition-statistics', 'partition.parquet')):
        uri = data['location'] + '/metadata/' + suffix
        n = data['files'][uri]['size_bytes']
        item = {'snapshot-id': data['after'], 'statistics-path': uri, 'file-size-in-bytes': n}
        if name == 'statistics':
            item.update({'file-footer-size-in-bytes': n - 4, 'blob-metadata': []})
        entries.append({'action': 'set-' + name, name: item})
    return {'identifier': {'namespace': [data['namespace']], 'name': 'events'},
            'requirements': [{'type': 'assert-table-uuid', 'uuid': data['table_uuid']},
                             {'type': 'assert-ref-snapshot-id', 'ref': 'main', 'snapshot-id': data['after']}],
            'updates': entries}


def fingerprint(body, kind):
    return dict(kind=kind, size_bytes=len(body), sha256=sha256(body).hexdigest())


def inspect(table, data):
    before, after = data['before'], data['after']
    require([(s.snapshot_id, s.parent_snapshot_id) for s in table.snapshots()] == [(before, None), (after, before)]
            and table.current_snapshot().snapshot_id == after, 'wrong snapshot ancestry')
    graph = {path: dict(value, kind='TABLE_METADATA') for path, value in data['metadata_revisions'].items()}
    require(set(graph) == {table.metadata_location, *(r.metadata_file for r in table.metadata.metadata_log)},
            'lost metadata history')
    pending = {}

    def track(uri, kind):
        require(uri.startswith(data['location'] + '/') and '..' not in uri and pending.setdefault(uri, kind) == kind,
                'wrong file scope or conflicting kind')

    for name, kind in (('statistics', 'TABLE_STATISTICS'), ('partition-statistics', 'PARTITION_STATISTICS')):
        entry, = getattr(table.metadata, name.replace('-', '_'))
        require(entry.snapshot_id == after, 'statistics refer to wrong snapshot')
        track(entry.statistics_path, kind)
    readings = []
    for snapshot in table.snapshots():
        track(snapshot.manifest_list, 'MANIFEST_LIST')
        for manifest in snapshot.manifests(table.io):
            track(manifest.manifest_path, 'MANIFEST_FILE')
        scan = table.scan(snapshot_id=snapshot.snapshot_id)
        task, = scan.plan_files()
        track(task.file.file_path, 'DATA_FILE')
        for delete in task.delete_files:
            track(delete.file_path, 'DELETE_FILE')
        readings.append(dict(rows=scan.to_arrow().to_pylist(), deleted=sorted(f.file_path for f in task.delete_files)))
    for uri, kind in pending.items():
        with table.io.new_input(uri).open() as stream:
            graph[uri] = fingerprint(stream.read(), kind)
    require(all(graph[uri] == record for uri, record in data['files'].items()), 'statistics file changed')
    return graph, readings


def capture(node, data):
    ns = data['namespace']
    node.create_namespace(ns, {OWNER: data['run_id']})
    with commits.loaded(node, data, new=True) as table:
        operators.capture_revision(table, data)
        table.append(catalog.row_table(table, [compaction.row(1), compaction.row(2)]))
        data['before'] = table.current_snapshot().snapshot_id
        operators.capture_revision(table, data)
        single, = table.scan().plan_files()
        data['delete'] = compaction.position_delete(table, single.file)
        data['after'] = table.current_snapshot().snapshot_id
        operators.capture_revision(table, data)
        data['files'] = {}
        for name, payload in statistics().items():
            table_stats = name == 'statistics'
            uri = data['location'] + '/metadata/' + ('table.puffin' if table_stats else 'partition.parquet')
            with table.io.new_output(uri).create(overwrite=True) as stream:
                stream.write(payload)
            data['files'][uri] = fingerprint(payload, 'TABLE_STATISTICS' if table_stats else 'PARTITION_STATISTICS')
    catalog.rest(node, ns + '/tables/events', 'POST', updates(data))
    with commits.loaded(node, data) as table:
        operators.capture_revision(table, data)
        data['files'], data['readback'] = inspect(table, data)
    created, artifact, saved = backup.capture([node, node], data, 'files')
    data['references'] = [{k: r[k] for k in ('bucket', 'object', 'kind', 'size_bytes', 'sha256')}
                          for r in artifact['references']]
    require(backup.export(node, created) == saved, 'backup export changed')
    with commits.loaded(node, data) as table:
        require(inspect(table, data) == (data['files'], data['readback']), 'source changed during backup')
        data['verified'] = restart.checksum([data['files'], data['readback']])
    verify(data)


def verify(data):
    counts = dict(TABLE_METADATA=4, MANIFEST_FILE=2, MANIFEST_LIST=2, DATA_FILE=1, DELETE_FILE=1,
                  TABLE_STATISTICS=1, PARTITION_STATISTICS=1)
    files = data['files']
    refs = data['references']
    created = data['archives']['files']
    require(data['before'] != data['after'] and min(data['before'], data['after']) > 0
            and data['readback'] == [dict(rows=[compaction.row(1), compaction.row(2)], deleted=[]),
                                     dict(rows=[compaction.row(2)], deleted=[data['delete']])]
            and data['verified'] == restart.checksum([files, data['readback']])
            and files[data['delete']]['kind'] == 'DELETE_FILE'
            and Counter(f['kind'] for f in files.values()) == counts
            and len(files) == len(refs) == created['verified_object_count']
            and created['verified_bytes'] == sum(f['size_bytes'] for f in files.values())
            and all(re.fullmatch('[0-9a-f]{64}', created[k]) for k in ('artifact_sha256', 'catalog_fingerprint', 'backup_id')),
            'incomplete backup inventory or row evidence')
    actual = {}
    for ref in refs:
        uri = f"s3://{ref['bucket']}/{ref['object']}"
        require(ref['bucket'] == data['warehouse'] and uri not in actual and ref['size_bytes'] > 0
                and re.fullmatch('[0-9a-f]{64}', ref['sha256']) and '..' not in uri, 'wrong backup file')
        actual[uri] = {k: ref[k] for k in ('kind', 'sha256', 'size_bytes')}
        if ref['kind'] == 'TABLE_METADATA':
            require('/' + data['namespace'] + '/tables/events/metadata/' in uri
                    and actual[uri] == dict(data['metadata_revisions'][uri], kind='TABLE_METADATA'), 'wrong table revision')
        else:
            require(uri.startswith(data['location'] + '/'), 'foreign reference')
    require(files == actual and files[data['location'] + '/metadata/table.puffin']
            == fingerprint(puffin(), 'TABLE_STATISTICS')
            and files[data['location'] + '/metadata/partition.parquet']['kind'] == 'PARTITION_STATISTICS',
            'captured references differ from original bytes')


def run(args, data):
    require(not args.endpoint and not args.warehouse, 'backup files requires a private process')
    run = uuid4().hex
    bucket = 'files-' + run
    host = dict(requests=0)
    data.update(run_id=run, warehouse=bucket, namespace='s3chaos_' + run, prefix=f'test-{run}/',
                location=f's3://{bucket}/test-{run}/events', requests=restart.Exchanges(),
                status='running', phase='inventory', cleanup='pending')
    try:
        with private_server.private(args, host, {'RUSTFS_TABLE_CATALOG_PUBLICATION_FENCE_FLEET_CONFIRMED': 'true'}):
            data.update(endpoints=host['endpoints'], region=host['region'])
            restart.bucket(data, True)
            with closing(discovery.connect(data['endpoints'][0], data, data['requests'])) as node:
                capture(node, data)
    finally:
        data.update({k: v for k, v in host.items() if k != 'requests'})
        data['cleanup'] = 'passed' if host.get('private_disks_removed') else 'failed'
    data.update(status='passed', phase='finished')


def complete(data, history):
    try:
        trace = PublicationTrace(data, history, 'backup-files', 'files-', 0)
        trace.check_processes((0,))
        verify(data)
        trace.discover()
        call = trace.call
        call('POST', trace.namespaces)
        call('POST', trace.tables)
        for method in ('GET', 'POST', 'POST'):
            call(method, trace.table)
        call('POST', trace.table, body=updates(data))
        call('GET', trace.table)
        call('POST', trace.root + '/catalog/backup', body={})
        for _ in range(2):
            call('POST', trace.root + '/catalog/backup/export', body=backup.identity(data['archives']['files']))
        call('GET', trace.table)
        return trace.at == len(history)
    except (ValueError, IndexError, KeyError, TypeError, AttributeError, SmokeFailure):
        return False
