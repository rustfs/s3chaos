"""Commit real file rewrites and read each retained Iceberg snapshot from independent members."""

from collections import Counter
from hashlib import sha256
import json
import re
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, require
from . import catalog, commits
from .buckets import finish_mutation
from .evidence import http_receipts
from .heartbeat import digest
from .smoke import SmokeFailure, step
from .warehouse_trace import WarehouseTrace

CASES = ('deletes', 'partitions', 'append')


def position_delete(table, source):
    """Write one v2 position delete. PyIceberg Table.delete normally rewrites the source file."""
    import pyarrow as pa
    import pyarrow.parquet as pq
    from pyiceberg.manifest import DataFile, DataFileContent, FileFormat, ManifestContent, ManifestWriterV2
    from pyiceberg.table.snapshots import Operation
    from pyiceberg.table.update.snapshot import _FastAppendFiles

    class DeleteWriter(ManifestWriterV2):
        def content(self):
            return ManifestContent.DELETES

        @property
        def _meta(self):
            return dict(super()._meta, content='deletes')

    class AddDeletes(_FastAppendFiles):
        def new_manifest_writer(self, spec):
            return DeleteWriter(spec, self.schema(), self.new_manifest_output(), self._snapshot_id, self._compression)

    require(table.metadata.format_version == 2 and source.record_count == 2, 'wrong position delete source')
    fields = [pa.field('file_path', pa.string(), False, metadata={'PARQUET:field_id': '2147483546'}),
              pa.field('pos', pa.int64(), False, metadata={'PARQUET:field_id': '2147483545'})]
    rows = pa.Table.from_pylist([dict(file_path=source.file_path, pos=0)], schema=pa.schema(fields))
    path = table.location().rstrip('/') + '/data/00000-0-' + str(uuid4()) + '.parquet'
    buffer = pa.BufferOutputStream()
    pq.write_table(rows, buffer)
    body = buffer.getvalue().to_pybytes()
    with step('upload generated position deletes'), table.io.new_output(path).create(overwrite=True) as stream:
        stream.write(body)
    file = DataFile.from_args(content=DataFileContent.POSITION_DELETES, file_path=path, file_format=FileFormat.PARQUET,
                              partition=source.partition, record_count=1, file_size_in_bytes=len(body),
                              lower_bounds={2147483546: source.file_path.encode()},
                              upper_bounds={2147483546: source.file_path.encode()})
    file.spec_id = source.spec_id
    with table.transaction() as tx:
        with AddDeletes(operation=Operation.DELETE, transaction=tx, io=table.io) as producer:
            producer.append_data_file(file)
    return path


def row(i):
    return dict(id=i, value='writer-' + str(i))


def prepare(table, trial):
    kind = trial['kind']
    snapshots = trial['before'] = []

    def note(ids):
        snap = table.current_snapshot()
        snapshots.append(dict(id=snap.snapshot_id, parent=snap.parent_snapshot_id, ids=ids))

    if kind == 'deletes':
        table.append(catalog.row_table(table, [row(1), row(2)]))
        note([1, 2])
        source, = table.scan().plan_files()
        catalog.append(table, row(3))
        note([1, 2, 3])
        trial['delete_file'] = position_delete(table, source.file)
        note([2, 3])
        # A singleton in a different spec cannot be a two-file rewrite group.
        table.update_spec().add_identity('value').commit()
        table.append(catalog.row_table(table, [dict(id=i, value='singleton') for i in (4, 5)]))
        note([2, 3, 4, 5])
        other, = [task.file for task in table.scan().plan_files() if task.file.spec_id == 1]
        trial['singleton'] = other.file_path
        trial['singleton_delete'] = position_delete(table, other)
        note([2, 3, 5])
    else:
        for i in (1, 2):
            catalog.append(table, row(i))
            note(list(range(1, i+1)))
        if kind == 'partitions':
            table.update_spec().add_identity('value').commit()
            for i, ids in ((3, [3, 4]), (5, [5, 6])):
                table.append(catalog.row_table(table, [dict(id=n, value='bucket-' + str(n % 2)) for n in ids]))
                note(list(range(1, i+2)))


def compare_delete_rows(table, snapshot, trial, checksum):
    """Read the same files with Avro's implicit null codec, scoped to this diagnostic scan."""
    from io import BytesIO
    from pyiceberg.avro.codecs import AVRO_CODEC_KEY
    from pyiceberg.avro.file import AvroFileHeader, BinaryEncoder, META_SCHEMA, construct_reader, construct_writer, new_decoder
    from pyiceberg.table import Table

    class AvroInput:
        def __init__(self, source):
            self.source = source

        def __len__(self):
            return len(self.source)

        def open(self):
            with self.source.open() as stream:
                body = stream.read()
            if self.source.location == manifest_list:
                require(sha256(body).hexdigest() == checksum, 'manifest list changed during diagnosis')
            decoder = new_decoder(body)
            header = construct_reader(META_SCHEMA, {-1: AvroFileHeader}).read(decoder)
            if AVRO_CODEC_KEY in header.meta:
                return BytesIO(body)
            # Only the in-memory header changes. File sizes and payload blocks come from storage.
            header.meta[AVRO_CODEC_KEY] = 'null'
            output = BytesIO()
            construct_writer(META_SCHEMA).write(BinaryEncoder(output), header)
            return BytesIO(output.getvalue() + body[decoder.tell():])

    class Reader:
        properties = table.io.properties

        def new_input(self, location):
            source = table.io.new_input(location)
            return AvroInput(source) if location.endswith('.avro') else source

    manifest_list = table.snapshot_by_id(snapshot['id']).manifest_list
    reader = Table(table.name(), table.metadata, table.metadata_location, Reader(), table.catalog, table.config)
    result = inspect(reader, snapshot, trial)
    wanted = expected('deletes', trial['before'][-1]['ids'])
    rows = result['rows']
    missing = [row['id'] for row in wanted if row not in rows]
    return dict(rows_match=rows == wanted, row_count=len(rows), missing_or_changed_ids=missing,
                unexpected_rows=len(rows) - len(wanted) + len(missing), file_count=len(result['files']),
                singleton_retained=result['files'].get(trial['singleton']) == 2,
                singleton_delete_retained=trial['singleton_delete'] in result['delete_files'])


def avro_diagnostic(table, uri, exc, *, snapshot=None, trial=None):
    """Keep only safe schema facts from the failed read, never arbitrary exception text."""
    signatures = ('Cannot convert field, missing field-id', 'Cannot convert array-type, missing element-id',
                  'Unsupported codec', 'No schema found in Avro file headers', 'Expected sync bytes',
                  'Field is required, and there is no write default', 'Expected record type')
    report = dict(reason=next((s for s in signatures if str(exc).startswith(s)), 'unclassified'))
    try:
        from pyiceberg.avro.codecs import AVRO_CODEC_KEY, KNOWN_CODECS
        from pyiceberg.avro.file import AvroFile, AvroFileHeader, META_SCHEMA, construct_reader, new_decoder
        from pyiceberg.table import TableProperties

        with table.io.new_input(uri).open() as stream:
            body = stream.read()
        report.update(size_bytes=len(body), sha256=sha256(body).hexdigest())
        header = construct_reader(META_SCHEMA, {-1: AvroFileHeader}).read(new_decoder(body))
        declared = header.meta.get(AVRO_CODEC_KEY)
        fallback = TableProperties.WRITE_AVRO_COMPRESSION_DEFAULT
        report.update(codec=declared if declared in KNOWN_CODECS else 'absent' if declared is None else 'unknown',
                      reader_default=fallback, default_supported=fallback in KNOWN_CODECS)
        fields = json.loads(header.meta['avro.schema'])['fields']
        arrays = [kind for field in fields for kind in
                  (field['type'] if isinstance(field['type'], list) else [field['type']])
                  if isinstance(kind, dict) and kind.get('type') == 'array']
        report.update(fields=len(fields), field_ids=[f.get('field-id') for f in fields
                                                    if type(f.get('field-id')) is int],
                      arrays=len(arrays), element_ids=[a['element-id'] for a in arrays
                                                       if type(a.get('element-id')) is int])
        if declared is None and report['reason'] == 'Unsupported codec':
            # Keep the native PyIceberg failure even if the independent read succeeds.
            with AvroFile(table.io.new_input(uri)) as reader:
                require(reader.header.meta == header.meta, 'Avro header changed during diagnosis')
                reader.header.meta[AVRO_CODEC_KEY] = 'null'
                report['uncompressed_records'] = sum(1 for _ in reader)
            if trial and trial['kind'] == 'deletes' and snapshot['parent'] == trial['before'][-1]['id']:
                report['comparison'] = compare_delete_rows(table, snapshot, trial, report['sha256'])
    except Exception as diagnostic:
        # The primary decode failure must survive a second I/O or parsing failure.
        report['diagnostic_error'] = type(diagnostic).__name__
    return report


def inspect(table, snapshot, trial, progress=None):
    progress = {} if progress is None else progress
    progress['stage'] = 'snapshot'
    sid = snapshot['id']
    snap = table.snapshot_by_id(sid)
    require(snap and snap.parent_snapshot_id == snapshot['parent'], 'snapshot parent changed')
    progress['stage'] = 'manifest-list-location'
    prefix = table.location().rstrip('/') + '/'
    require(catalog.manifest_file(snap.manifest_list, prefix, table.name(), table.metadata_location),
            'missing or misplaced manifest list')
    progress['stage'] = 'manifest-list-read'
    require(len(table.io.new_input(snap.manifest_list)) > 0, 'empty manifest list')
    progress['stage'] = 'manifest-list-decode'
    manifests = snap.manifests(table.io)
    require(manifests, 'no manifests')
    for manifest in manifests:
        progress['stage'] = 'manifest-location'
        require(catalog.manifest_file(manifest.manifest_path, prefix, table.name(), table.metadata_location), 'misplaced manifest')
        progress['stage'] = 'manifest-read'
        require(len(table.io.new_input(manifest.manifest_path)) == manifest.manifest_length, 'truncated manifest')
        progress['stage'] = 'manifest-entries-decode'
        manifest.fetch_manifest_entry(table.io)
    progress['stage'] = 'plan-files'
    scan = table.scan(snapshot_id=sid)
    tasks = list(scan.plan_files())
    files, partitions = {}, {}
    deletes = set()
    for task in tasks:
        progress['stage'] = 'data-file-location'
        data = task.file
        path = data.file_path
        require(path.startswith(prefix) and path not in files
                and all(f.file_path.startswith(prefix) for f in task.delete_files), 'misplaced or duplicate file')
        progress['stage'] = 'data-file-size'
        require(len(table.io.new_input(path)) == data.file_size_in_bytes, 'incorrect data file length')
        files[path] = data.record_count
        progress['stage'] = 'partition-check'
        values = list(data.partition)
        partitions[data.file_path] = [data.spec_id, values, data.sort_order_id]
        deletes.update(f.file_path for f in task.delete_files)
        require(data.sort_order_id in (0, None), 'unexpected sort order')
        if trial['kind'] == 'partitions':
            import pyarrow.parquet as pq
            with table.io.new_input(data.file_path).open() as stream:
                raw = pq.ParquetFile(stream).read().to_pylist()
            for r in raw:
                expected = (0, []) if r['id'] <= 2 else (1, [r['value']])
                require((data.spec_id, values) == expected, 'record assigned to another partition')
    progress['stage'] = 'row-scan'
    rows = sorted(scan.to_arrow().to_pylist(), key=lambda r: r['id'])
    return dict(id=sid, parent=snap.parent_snapshot_id, files=files, rows=rows,
                partitions=partitions, delete_files=sorted(deletes), manifest=snap.manifest_list)


def compact(node, path):
    url = f'{node.uri.rstrip("/")}/v1/{node.properties["prefix"]}/namespaces/{path}/maintenance/metadata'
    with node._session.post(url, json=catalog.COMPACTION_REQUEST, allow_redirects=False, timeout=(5, 90)) as response:
        receipt = catalog.response_receipt(response)
        if response.status_code == 200:
            report = response.json()['compaction']
            receipt.update(base=report.get('current_snapshot_id'), groups=report.get('rewrite_group_count'),
                           files=report.get('candidate_file_count'), committed=report.get('committed-metadata-location'))
        elif response.status_code == 400:
            message = response.json().get('error', {}).get('message', '')
            terms = (r'(?i)\b(?:partition(?:ed|ing|s)?|spec|deletes?|manifest|unsupported|not|supported|'
                     r'compaction|rewrite|mixed|different|sort|order|schema|specs|identity|transform)\b')
            receipt['diagnostic'] = re.findall(terms, message)[:24]
            for reason in ('compaction input parquet schemas must match',
                           'compaction manifest partition schemas must match', 'compaction has no safe rewrite candidates',
                           'compaction currently does not support deleted manifest entries'):
                if reason in message:
                    receipt['reason'] = reason
        return receipt


def append_intent(table, trial):
    intent = commits.prepare(table, 'append', 7)
    update, = [u['snapshot'] for u in intent['payload']['updates'] if u['action'] == 'add-snapshot']
    trial.setdefault('intents', []).append(dict(id=update['snapshot-id'], base=update['parent-snapshot-id'],
                                                checksum=digest(intent['payload'])))
    return intent


def exercise(nodes, trial):
    path = trial['namespace'] + '/tables/events'
    with commits.loaded(nodes[0], trial, new=True) as table:
        prepare(table, trial)
    with commits.loaded(nodes[2], trial) as table:
        trial['initial'] = [inspect(table, s, trial) for s in trial['before']]
        validate_initial(trial)
        if trial['kind'] == 'append':
            intent = append_intent(table, trial)
    if trial['kind'] == 'append':
        trial['race'] = commits.overlap([lambda: commits.submit(nodes[0], path, intent),
                                         lambda: compact(nodes[1], path)], collect_errors=True)
        writer, rewrite = trial['race']
        if writer['status'] == 409 and rewrite['status'] == 200:
            try:
                with commits.loaded(nodes[0], trial) as table:
                    # Staging an append also opens the new base snapshot's Avro files.
                    catalog.inventory(table, table.current_snapshot().snapshot_id)
                    retry = append_intent(table, trial)
                trial['writer_retry'] = commits.submit(nodes[0], path, retry)
            except Exception as exc:
                trial['writer_retry'] = dict(status=None, error=type(exc).__name__)
        elif rewrite['status'] == 409 and writer['status'] == 200:
            trial['rewrite_retry'] = compact(nodes[1], path)
    else:
        trial['rewrite'] = compact(nodes[1], path)
    reads = trial['readbacks'] = []
    for node in nodes[2:]:
        with commits.loaded(node, trial) as table:
            known = {s['id'] for s in trial['before']}
            chain = [*trial['before']]
            for snap in sorted(table.snapshots(), key=lambda item: item.sequence_number):
                if snap.snapshot_id not in known:
                    chain.append(dict(id=snap.snapshot_id, parent=snap.parent_snapshot_id))
            read = dict(current=table.current_snapshot().snapshot_id, snapshots=[], unreadable=[])
            reads.append(read)
            for s in chain:
                progress = {}
                try:
                    read['snapshots'].append(inspect(table, s, trial, progress))
                except Exception as exc:
                    snap = table.snapshot_by_id(s['id'])
                    manifest = snap.manifest_list if snap else None
                    failure = dict(id=s['id'], error=type(exc).__name__, stage=progress['stage'],
                                   scheme=(urlsplit(manifest).scheme or 'relative') if manifest else 'missing')
                    if manifest and re.fullmatch(r'\.rustfs-table/warehouses/[\w.-]+/namespaces/' +
                                                 trial['namespace'] + r'/tables/events/metadata/[\w.-]+\.avro', manifest):
                        failure['manifest'] = manifest
                    if progress['stage'] == 'manifest-list-decode':
                        diagnostic = avro_diagnostic(table, manifest, exc, snapshot=s, trial=trial)
                        read.setdefault('avro', []).append(dict(id=s['id'], **diagnostic))
                    read['unreadable'].append(failure)
    verify(trial)


def expected(kind, ids):
    if kind == 'deletes':
        return [row(i) if i < 4 else dict(id=i, value='singleton') for i in ids]
    return [dict(id=i, value='bucket-' + str(i % 2)) if kind == 'partitions' and i > 2 else row(i) for i in ids]


def validate_initial(trial):
    kind = trial['kind']
    ids = {'deletes': [[1, 2], [1, 2, 3], [2, 3], [2, 3, 4, 5], [2, 3, 5]], 'append': [[1], [1, 2]],
           'partitions': [[1], [1, 2], [1, 2, 3, 4], [1, 2, 3, 4, 5, 6]]}[kind]
    parent = None
    for before, observed, wanted in zip(trial['before'], trial['initial'], ids, strict=True):
        require(before['id'] == observed['id'] and before['parent'] == observed['parent'] == parent
                and observed['rows'] == expected(kind, wanted) and before['ids'] == wanted, 'wrong base history')
        parent = before['id']
    if kind == 'deletes':
        require(trial['initial'][2]['delete_files'] == [trial['delete_file']]
                and trial['initial'][-1]['delete_files'] == sorted([trial['delete_file'], trial['singleton_delete']])
                and trial['initial'][-1]['files'] == trial['initial'][-2]['files'], 'position delete not applied')


def partition_files(snapshot):
    return Counter(tuple(values) for spec, values, _ in snapshot['partitions'].values() if spec == 1)


def verify(trial):
    validate_initial(trial)
    kind = trial['kind']
    base = trial['before'][-1]
    writer_id = None
    if kind == 'append':
        writer, rewrite = trial['race']
        require(not writer.get('error') and not rewrite.get('error')
                and min(writer['end_ns'], rewrite['end_ns']) > max(writer['start_ns'], rewrite['start_ns']),
                'commit and rewrite did not overlap')
        writer = trial.get('writer_retry', writer)
        rewrite = trial.get('rewrite_retry', rewrite)
        writer_id = trial['intents'][-1]['id']
        require(writer['status'] == 200 and writer['snapshot_id'] == writer_id
                and trial['intents'][0]['base'] == base['id'], 'append not acknowledged')
    else:
        rewrite = trial['rewrite']
    require(rewrite['status'] == 200 and rewrite['groups'] > 0 and rewrite['files'] >= 2 and rewrite['committed'],
            'no committed file rewrite')
    first, second = trial['readbacks']
    require(first == second and not first['unreadable'] and not first.get('avro'),
            'unreadable or inconsistent snapshots after rewrite')
    history = first['snapshots']
    n = len(trial['initial'])
    require(history[:n] == trial['initial'] and len(history) == n + 1 + (kind == 'append')
            and first['current'] == history[-1]['id'] and len({s['id'] for s in history}) == len(history),
            'retained history changed')
    if kind == 'deletes':
        require(history[-1]['files'].get(trial['singleton']) == 2
                and trial['singleton_delete'] in history[-1]['delete_files'], 'lost singleton delete')
    ids = base['ids'][:]
    for previous, current in zip(history[n-1:], history[n:]):
        require(current['parent'] == previous['id'], 'broken snapshot chain')
        if current['id'] == writer_id:
            require(trial['intents'][-1]['base'] == previous['id'], 'append used an outdated parent')
            ids.append(7)
        else:
            require(rewrite['base'] == previous['id'] and len(current['files']) < len(previous['files']),
                    'rewrite did not combine files from the expected snapshot')
            if kind == 'partitions':
                before, after = partition_files(previous), partition_files(current)
                require(before.keys() == after.keys() and any(after[k] < before[k] for k in before),
                        'no file reduction within a spec 1 partition')
        require(current['rows'] == expected(kind, ids), 'rows lost, duplicated or resurrected')
    require((7 in ids) == (kind == 'append'), 'missing committed writer')


def run(nodes, state):
    from .qualification import cleanup

    state['trials'] = []
    state['operator_cleanup'] = {}
    for kind in CASES:
        owner = uuid4().hex
        trial = dict(kind=kind, case='compaction', region=state['region'], namespace='s3chaos_' + owner, run_id=owner,
                     warehouse=state['warehouse'], endpoints=state['endpoints'], prefix='test-' + owner + '/',
                     location=f"s3://{state['warehouse']}/test-{owner}/events", status='running')
        state['trials'].append(trial)
        state['operator_cleanup'][kind] = 'not_run'
        attempted = confirmed = False
        try:
            with finish_mutation():
                attempted = True
                nodes[0].create_namespace(trial['namespace'], {OWNER: owner})
                require(nodes[0].load_namespace_properties(trial['namespace']) == {OWNER: owner}, 'foreign namespace')
                confirmed = True
            exercise(nodes, trial)
            trial['status'] = 'passed'
        except Exception as exc:
            trial.update(status='failed', failure=str(exc) if isinstance(exc, SmokeFailure) else type(exc).__name__)
        finally:
            if attempted:
                with finish_mutation():
                    state['operator_cleanup'][kind] = 'failed'
                    if not confirmed:
                        # A timeout may follow publication. Never infer ownership from the generated name alone.
                        from pyiceberg.exceptions import NoSuchNamespaceError
                        try:
                            props = nodes[0].load_namespace_properties(trial['namespace'])
                        except NoSuchNamespaceError:
                            props = {}
                        confirmed = props.get(OWNER) == owner
                    if confirmed:
                        cleanup(nodes[0], trial)
                        state['operator_cleanup'][kind] = 'passed'
                    else:
                        state['operator_cleanup'][kind] = 'not_run'
    require(all(t['status'] == 'passed' for t in state['trials']), 'one or more compaction scenarios failed')


def check_inputs(trial):
    owner, bucket = trial['run_id'], trial['warehouse']
    require(UUID(hex=owner).hex == owner and trial['namespace'] == 's3chaos_' + owner
            and trial['prefix'] == 'test-' + owner + '/'
            and trial['location'] == f's3://{bucket}/test-{owner}/events', 'incorrect fixture scope')


def check_inventory(trial, snapshot):
    prefix = trial['location'] + '/'
    files, parts = snapshot['files'], snapshot['partitions']

    def owned(path):
        return (path.startswith(prefix + 'data/') and path.endswith('.parquet')
                and not set(path[len(prefix):].split('/')).intersection(('', '.', '..')))

    require(catalog.manifest_file(snapshot['manifest'], prefix, (trial['namespace'], 'events'))
            and type(snapshot['id']) is int and snapshot['id'] > 0
            and files and set(files) == set(parts)
            and all(owned(f) and type(size) is int and size > 0 for f, size in files.items())
            and all(owned(k) for k in snapshot['delete_files']), 'invalid file inventory')
    if trial['kind'] != 'deletes':
        require(not snapshot['delete_files'] and sum(files.values()) == len(snapshot['rows']),
                'missing or unexpected records')
    for spec, values, sort in parts.values():
        require(sort in (None, 0) and ((spec == 0 and not values) or (spec == 1 and len(values) == 1)),
                'wrong file spec or order')
    if trial['kind'] == 'partitions':
        counts = {}
        for path, (spec, values, _) in parts.items():
            key = (spec, *values)
            counts[key] = counts.get(key, 0) + files[path]
        expected_counts = {}
        for r in snapshot['rows']:
            key = (0,) if r['id'] <= 2 else (1, r['value'])
            expected_counts[key] = expected_counts.get(key, 0) + 1
        require(counts == expected_counts, 'partition counts changed')


def trace_trial(trace, trial):
    verify(trial)
    for snapshot in trial['readbacks'][0]['snapshots']:
        check_inventory(trial, snapshot)
    trace.select(trial)
    call, table = trace.call, trace.table
    call(0, 'POST', trace.root)
    call(0, 'GET', trace.ns)
    call(0, 'POST', trace.tables)
    call(0, 'GET', table)
    for _ in range({'deletes': 6, 'partitions': 5, 'append': 2}[trial['kind']]):
        call(0, 'POST', table)
    call(2, 'GET', table)

    def operation(i, receipt, index=0):
        require(receipt['status'] in (200, 409) and receipt['request_id']
                and trace.requests[trace.at]['request_id'] == receipt['request_id'], 'incorrect request ID')
        if i == 0:
            call(0, 'POST', table, receipt['status'], checksum=trial['intents'][index]['checksum'])
        else:
            call(1, 'POST', table + '/maintenance/metadata', receipt['status'], body=catalog.COMPACTION_REQUEST)

    if trial['kind'] == 'append':
        writer, rewrite = trial['race']
        for i in trace.group([0, 1]):
            operation(i, trial['race'][i])
        require(('writer_retry' in trial) == (writer['status'] == 409)
                and ('rewrite_retry' in trial) == (rewrite['status'] == 409)
                and len(trial['intents']) == 1 + (writer['status'] == 409), 'wrong retry history')
        if writer['status'] == 409:
            call(0, 'GET', table)
            operation(0, trial['writer_retry'], 1)
        if rewrite['status'] == 409:
            operation(1, trial['rewrite_retry'])
    else:
        operation(1, trial['rewrite'])
    call(2, 'GET', table)
    call(3, 'GET', table)
    trace.cleanup()


def complete(data, history):
    try:
        if (data['case'] != 'compaction' or data['status'] != 'passed' or data['cleanup'] != 'passed'
                or data['phase'] != 'finished' or data.get('failure') or data.get('primary_failure')
                or history != data['requests'] or not http_receipts(history)
                or not all(r['request_id'] for r in history)
                or len({r['request_id'] for r in history}) != len(history)
                or data['operator_cleanup'] != dict.fromkeys(CASES, 'passed')):
            return False
        check_inputs(data)
        trace = WarehouseTrace(data, history)
        trace.call(0, 'POST', trace.root)
        trace.call(0, 'GET', trace.ns)
        owners, tables = {data['run_id']}, set()
        for kind, trial in zip(CASES, data['trials'], strict=True):
            check_inputs(trial)
            require(trial['kind'] == kind and trial['status'] == 'passed' and not trial.get('failure')
                    and trial['warehouse'] == data['warehouse'] and trial['endpoints'] == data['endpoints']
                    and trial['run_id'] not in owners and trial['table_uuid'] not in tables
                    and str(UUID(trial['table_uuid'])) == trial['table_uuid'], 'reused fixture or failed rewrite')
            owners.add(trial['run_id'])
            tables.add(trial['table_uuid'])
            trace_trial(trace, trial)
        trace.select(data)
        trace.call(0, 'GET', trace.ns)
        trace.call(0, 'GET', trace.tables)
        trace.call(0, 'DELETE', trace.ns, 204)
        trace.call(0, 'HEAD', trace.ns, 404)
        return trace.at == len(history)
    except (KeyError, IndexError, AttributeError, TypeError, ValueError, SmokeFailure):
        return False
