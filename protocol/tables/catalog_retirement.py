"""Retire a populated default warehouse without removing protected catalog objects through S3."""

from contextlib import closing
from hashlib import sha256
import re
from types import SimpleNamespace
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, client, require
from protocol.s3 import restart as private_server
from . import bucket_races, catalog, commits, discovery, file_cleanup, restart, scheduler, unpublished
from .bucket_races import command
from .evidence import two_snapshot_history
from .publication import PublicationTrace
from .smoke import SmokeFailure, check_table_target, step


COUNT = 32
APPENDS = 8


def definition(data, name):
    return {'name': name, 'properties': {OWNER: data['run_id']}, 'schema': {'type': 'struct', 'schema-id': 0,
            'fields': [{'id': 1, 'name': 'id', 'required': False, 'type': 'long'},
                       {'id': 2, 'name': 'value', 'required': False, 'type': 'string'}]}}


def populate(node, data, table):
    from pyiceberg.expressions import EqualTo

    rows = []
    history = data['snapshots'] = []
    locations = data['metadata'] = [urlsplit(table.metadata_location).path[1:]]
    for i in range(1, APPENDS + 1):
        rows.append(dict(id=i, value=str(i)))
        catalog.append(table, rows[-1])
        locations.append(urlsplit(table.metadata_location).path[1:])
    table.overwrite(catalog.row_table(table, [dict(id=1, value='changed')]), overwrite_filter=EqualTo('id', 1))
    locations.append(urlsplit(table.metadata_location).path[1:])
    saved = node.load_table((data['namespace'], 'events'))
    require(saved.metadata == table.metadata and saved.metadata_location == table.metadata_location, 'lost update')
    keys = set()
    for snap in saved.snapshots():
        rows = sorted(saved.scan(snapshot_id=snap.snapshot_id).to_arrow().to_pylist(), key=lambda r: r['id'])
        paths = [snap.manifest_list, *(m.manifest_path for m in snap.manifests(saved.io)),
                 *catalog.inventory(saved, snap.snapshot_id)]
        require(all(p.startswith(saved.location() + '/') for p in paths), 'unexpected retirement scope')
        keys.update(urlsplit(p).path[1:] for p in paths)
        history.append(dict(id=snap.snapshot_id, parent=snap.parent_snapshot_id, rows=rows))
    data['objects'] = sorted(keys)
    validate_history(data)


def validate_history(data):
    created = data['tables'][0]
    snapshots = data['snapshots']
    rows = [dict(id=i, value=str(i)) for i in range(1, APPENDS+1)]
    versions = [rows[:i] for i in range(1, APPENDS+1)] + [rows[1:], [dict(id=1, value='changed'), *rows[1:]]]
    previous = None
    for snapshot, expected in zip(snapshots, versions, strict=True):
        require(snapshot['id'] > 0 and snapshot['rows'] == expected and snapshot['parent'] == previous,
                'wrong rows or lineage before table drop')
        previous = snapshot['id']
    prefix = urlsplit(created['location']).path[1:]
    metadata = data['metadata']
    keys = data['objects']
    require(len({s['id'] for s in snapshots}) == len(versions) == len(set(metadata)) == len(metadata)
            and created['pointer'] == 's3://' + data['deleted_bucket'] + '/' + metadata[0]
            and all(re.fullmatch(r'\.rustfs-table/warehouses/default/namespaces/' + data['namespace'] +
                                 r'/tables/events/metadata/[0-9a-f-]+\.metadata\.json', p) for p in metadata)
            and keys == sorted(set(keys)) and sum(k.endswith('.parquet') for k in keys) == APPENDS + 1
            and sum(k.endswith('.avro') for k in keys) >= len(versions)
            and all(re.fullmatch(re.escape(prefix) + r'/(data/[\w.-]+\.parquet|metadata/[\w.-]+\.avro)', k)
                    for k in keys), 'invalid table file inventory')


def calls(data, host):
    context = dict(data, requests=data['control_calls'])
    ops = bucket_races.Operations(context, SimpleNamespace(previous=0), host)
    return bucket_races.Bucket(ops, data['deleted_bucket'])


def extra_names():
    return [f'archive_{i:03}' for i in range(COUNT)]


def exercise(node, data, bucket, s3):
    ns = data['namespace']
    target = ns, 'events'
    node.create_namespace(ns, {OWNER: data['run_id']})

    def create(name):
        reply = catalog.rest(node, ns + '/tables', 'POST', definition(data, name))
        value = bucket_races.selected(reply)
        require(value['owner'] == data['run_id'] and value['snapshots'] == 0
                and re.fullmatch('s3://' + bucket.name + '/tables/[a-f0-9-]+', value['location']), 'foreign table')
        data['tables'].append(dict(name=name, **value))
        return value

    first = create('events')
    table = check_table_target(node.load_table(target), data['endpoints'][0], bucket.name)
    require(table.location() == first['location'] and str(table.metadata.table_uuid) == first['uuid'], 'wrong default table')
    populate(node, data, table)
    for name in extra_names():
        create(name)
    names = sorted(name for _, name in node.list_tables(ns))
    require(names == [*extra_names(), 'events'], 'missing archived tables')
    data['listing'] = names
    bucket.ops.one(bucket.delete, 409)
    bucket.ops.one(bucket.disable, 409)
    require(node.load_table(target).metadata == table.metadata, 'blocked deletion changed metadata')
    receipts = dict(fixtures=[dict(warehouse=bucket.name)], observations=data['observations'])
    for key in data['objects']:
        file_cleanup.object_call(receipts, s3, 'get_object', key)
    node.drop_table(target)
    replacement = create('events')
    require(replacement['location'] != first['location'], 'replacement reused the previous table root')
    with step('age and reclaim only the retired metadata'):
        unpublished.run_cleanup(node, ns + '/tables/events/maintenance/', data, sorted(data['metadata']), [])
    require(bucket_races.selected(catalog.rest(node, ns + '/tables/events')) == replacement,
            'cleanup changed the new empty table')
    for name in names:
        node.drop_table((ns, name))
    require(not node.list_tables(ns), 'a dropped table remains visible')
    node.drop_namespace(ns)
    require(not node.list_namespaces(), 'a dropped namespace remains visible')
    bucket.ops.one(bucket.delete, 409)
    # These immutable files belong exclusively to our now-unregistered table.
    for key, saved in zip(data['objects'], data['observations'][:], strict=True):
        body = file_cleanup.object_call(receipts, s3, 'get_object', key)
        require(sha256(body).hexdigest() == saved['sha256'], 'retired object changed before authorized removal')
        file_cleanup.object_call(receipts, s3, 'delete_object', key, 204)
        file_cleanup.object_call(receipts, s3, 'get_object', key, 404)
    bucket.ops.one(bucket.delete, 409)
    bucket.switch(bucket.disable, False)
    bucket.switch(bucket.enable, True)
    bucket.ops.one(bucket.delete, 204)
    bucket.ops.one(command('GET', bucket.path), 404)
    bucket.register()
    require(not node.list_namespaces(), 'new warehouse inherited namespaces')
    node.create_namespace(ns, {OWNER: data['run_id']})
    current = create('events')
    path = ns + '/tables/events'
    require(bucket_races.selected(catalog.rest(node, path)) == current, 'recreated table changed')
    rejected = catalog.rest(node, path + '/maintenance/jobs/' + data['job']['job_id'], status=400)
    require(rejected['error']['type'] == 'BadRequestException', 'previous job accessible from new table')
    require(bucket_races.selected(catalog.rest(node, path)) == current, 'old job changed replacement table')
    node.drop_table(target)
    node.drop_namespace(ns)
    bucket.switch(bucket.disable, False)
    bucket.switch(bucket.enable, True)
    bucket.ops.one(bucket.delete, 204)
    bucket.ops.one(command('GET', bucket.path), 404)


def run(args, data):
    require(not args.endpoint and not args.warehouse, 'retirement requires a private process')
    run = uuid4().hex
    control = 'control-' + run
    host = dict(requests=0)
    data.update(run_id=run, warehouse=control, namespace='s3chaos_' + run, prefix=f'test-{run}/',
                location=f's3://{control}/test-{run}/events', history=[], requests=restart.Exchanges(),
                deleted_bucket='retire-' + run, tables=[], control_calls=[], observations=[],
                status='running', phase='retire', cleanup='pending')
    try:
        with private_server.private(args, host, {'RUSTFS_TABLE_CATALOG_PUBLICATION_FENCE_FLEET_CONFIRMED': 'true'}) as server:
            data.update(endpoints=host['endpoints'], region=host['region'])
            endpoint, = data['endpoints']
            restart.bucket(data, True)
            with closing(discovery.connect(endpoint, data, data['requests'])) as retained:
                retained.create_namespace(data['namespace'], {OWNER: run})
                catalog.seed(retained, data)
                commits.readback([retained], data)
                bucket = calls(data, server)
                bucket.register()
                with closing(discovery.connect(endpoint, dict(data, warehouse=bucket.name), data['requests'])) as node, \
                        closing(client('s3', endpoint, data)) as s3:
                    exercise(node, data, bucket, s3)
                commits.readback([retained], data)
    finally:
        data.update({k: v for k, v in host.items() if k != 'requests'})
        data['cleanup'] = 'passed' if host.get('private_disks_removed') else 'failed'
    verify(data)
    data.update(status='passed', phase='finished')


def verify(data):
    validate_history(data)
    unpublished.verify_job(data)
    require(data['deleted_bucket'] == 'retire-' + data['run_id'] and two_snapshot_history(data, data['endpoints'], 2)
            and data['listing'] == [*extra_names(), 'events'], 'incorrect warehouse or protected history')
    tables = data['tables']
    require([t['name'] for t in tables] == ['events', *extra_names(), 'events', 'events']
            and all(len({t[k] for t in tables}) == len(tables) for k in ('location', 'uuid', 'pointer'))
            and all(t['owner'] == data['run_id'] and str(UUID(t['uuid'])) == t['uuid'] and t['snapshots'] == 0
                    and re.fullmatch('s3://' + data['deleted_bucket'] + '/tables/[a-f0-9-]+', t['location'])
                    and t['pointer'].startswith('s3://' + data['deleted_bucket'] + '/.rustfs-table/warehouses/default/namespaces/'
                                                 + data['namespace'] + '/tables/' + t['name'] + '/metadata/') for t in tables),
            'incomplete inventory or reused table identity')
    recent, aged, final = (data['plans'][key] for key in ('recent', 'aged', 'cleaned'))
    job = data['job']
    require(1 <= recent['safety'] == aged['safety'] == final['safety'] <= 1200
            and recent['at'] + recent['safety'] * 10**9 < aged['at'] < final['at']
            and sorted(recent['metadata']) == sorted(aged['metadata']) == sorted(aged['deletable']) == sorted(data['metadata'])
            and not recent['deletable'] and not final['metadata'] and not final['deletable']
            and all(not r['candidates'] and not r['objects'] for r in (recent, aged, final))
            and job['status'] == 'SUCCESSFUL' and job['worker_id'] == 'retired-worker' and job['operation'] == 'DELETE'
            and job['deleted_metadata_file_count'] == len(data['metadata']) and job['deleted_object_count'] == 0,
            'incorrect cleanup timing, scope or worker result')
    keys = data['objects']
    observations = data['observations']
    require(len(observations) == len(keys)*4 == len({r['request_id'] for r in observations})
            and all(r['request_id'] and r['retries'] == 0 and r['endpoint'] == data['endpoints'][0]
                    for r in observations) and all(a['at_ns'] < b['at_ns'] for a, b in zip(observations, observations[1:])),
            'invalid object call count, endpoint or timing')
    for i, key in enumerate(keys):
        saved = observations[i]
        start = len(keys) + i*3
        read, remove, missed = observations[start:start+3]
        require([r['key'] for r in (saved, read, remove, missed)] == [key]*4
                and all(r['method'] == 'get_object' and r['status'] == 200 and not r['code'] for r in (saved, read))
                and re.fullmatch('[a-f0-9]{64}', saved['sha256']) and saved['sha256'] == read['sha256']
                and remove['method'] == 'delete_object' and remove['status'] == 204 and not remove['code']
                and missed['method'] == 'get_object' and missed['status'] == 404 and missed['code'] == 'NoSuchKey',
                'incorrect file removal')


def complete(data, history):
    try:
        trace = PublicationTrace(data, history, 'catalog-retirement', 'control-', 0)
        verify(data)
        controls = data['control_calls']
        objects = data['observations']
        # Bucket operations allow a missing request ID only on native 404 and 409 responses.
        trace.check_processes((0,), objects, (r for r in controls if r['request_id'] is not None))
        bucket = calls(data, None)
        bucket.register()
        bucket.ops.one(bucket.delete, 409)
        bucket.ops.one(bucket.disable, 409)
        for _ in range(2):
            bucket.ops.one(bucket.delete, 409)
        for i in range(2):
            if i:
                bucket.register()
            bucket.switch(bucket.disable, False)
            bucket.switch(bucket.enable, True)
            bucket.ops.one(bucket.delete, 204)
            bucket.ops.one(command('GET', bucket.path), 404)
        require(bucket.ops.index == len(controls), 'unexpected bucket requests')

        def between(*times):
            lower = history[trace.at-1]['monotonic_end_ns']
            upper = history[trace.at]['monotonic_end_ns']
            sequence = (lower, *times, upper)
            require(all(a < b for a, b in zip(sequence, sequence[1:])), 'wrong bucket mutation or cleanup order')

        trace.discover()
        call = trace.call
        call('POST', trace.namespaces)
        call('POST', trace.tables)
        for op in ('GET', 'POST', 'POST', 'GET', 'GET'):
            call(op, trace.table)
        between(controls[0]['sent_ns'], controls[0]['finished_ns'])
        require(call('GET', '/iceberg/v1/config')['config']['warehouse'] == bucket.name, 'wrong catalog')
        call('POST', bucket.root)

        def create(name):
            call('POST', bucket.collection, body=definition(data, name))

        create('events')
        call('GET', bucket.table)
        for _ in range(APPENDS + 1):
            call('POST', bucket.table)
        call('GET', bucket.table)
        for name in extra_names():
            create(name)
        call('GET', bucket.collection)
        between(controls[1]['sent_ns'], controls[2]['finished_ns'])
        call('GET', bucket.table)
        between(objects[0]['at_ns'], objects[len(data['objects'])-1]['at_ns'])
        call('DELETE', bucket.table, 204)
        create('events')
        path = bucket.table + '/maintenance/'
        plan = {'retain-recent-metadata-files': 0}

        def dry_run(label):
            event = call('POST', path + 'metadata', body=plan)
            require(event['monotonic_end_ns'] <= data['plans'][label]['at'] < history[trace.at]['monotonic_end_ns'],
                    'plan timing mismatch')

        dry_run('recent')
        dry_run('aged')
        call('GET', path + 'config')
        call('PUT', path + 'config', body=data['config'])
        call('POST', path + 'scheduler/run', body={'scheduler-id': 'retired-table'})
        identifier = data['job']['job_id']
        call('POST', path + 'worker/run', body=scheduler.condition('retired-worker', identifier))
        call('GET', path + 'jobs/' + identifier)
        dry_run('cleaned')
        call('GET', bucket.table)
        for name in data['listing']:
            call('DELETE', bucket.collection + '/' + name, 204)
        call('GET', bucket.collection)
        call('DELETE', bucket.namespace, 204)
        call('GET', bucket.root)
        between(controls[3]['sent_ns'], controls[3]['finished_ns'], objects[len(data['objects'])]['at_ns'],
                objects[-1]['at_ns'], controls[4]['sent_ns'], controls[9]['finished_ns'])
        call('GET', bucket.root)
        call('POST', bucket.root)
        create('events')
        call('GET', bucket.table)
        require(call('GET', path + 'jobs/' + identifier, 400)['error_type'] == 'BadRequestException', 'old job visible')
        call('GET', bucket.table)
        call('DELETE', bucket.table, 204)
        call('DELETE', bucket.namespace, 204)
        between(controls[10]['sent_ns'], controls[-1]['finished_ns'])
        call('GET', trace.table)
        return trace.at == len(history)
    except (ValueError, IndexError, KeyError, TypeError, AttributeError, SmokeFailure):
        return False
