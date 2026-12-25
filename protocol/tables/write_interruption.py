"""Interrupt real Parquet, Avro and server-generated metadata writes before table publication."""

from base64 import b64decode
from contextlib import ExitStack, closing
from http.client import RemoteDisconnected
import re
from select import select
from time import monotonic_ns
from types import SimpleNamespace
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, client, require
from protocol.s3 import restart as private_server, write_crash
from protocol.s3.cycles import Flow
from . import catalog, commits, discovery, file_cleanup, restart, worker_recovery
from .buckets import finish_mutation
from .catalog import rest
from .publication import PublicationTrace
from .smoke import SmokeFailure, step


PHASES = ('parquet', 'manifest-list', 'metadata')


def staged_snapshot(intent):
    item, = [u['snapshot'] for u in intent['payload']['updates'] if u['action'] == 'add-snapshot']
    return item


def staged_parquet(table, intent):
    from pyiceberg.manifest import read_manifest_list

    snapshot = staged_snapshot(intent)
    lists = read_manifest_list(table.io.new_input(snapshot['manifest-list']))
    manifest, = [m for m in lists if m.added_snapshot_id == snapshot['snapshot-id']]
    entry, = manifest.fetch_manifest_entry(table.io)
    uri = entry.data_file.file_path
    require(re.fullmatch(re.escape(table.location()) + r'/data/[\w.-]+\.parquet', uri)
            and entry.data_file.record_count == 1, 'unexpected staged parquet')
    return uri


def metadata_marker(data, intent):
    return (data['warehouse'] + '/.rustfs-table/warehouses/default/namespaces/' + data['namespace']
            + '/tables/events/metadata/00006-' + intent['key'] + '.metadata.json/xl.meta')


def interrupt_upload(process, data, trial, payload):
    events = trial['events'] = []
    flow = Flow(data['endpoints'], data['warehouse'], trial, nodes=[SimpleNamespace(log=events.append)])
    flow.host, flow.region = process, data['region']
    process.result['requests'] = len(data['requests'])
    path = '/' + data['warehouse'] + '/' + trial['key']
    with ExitStack() as stack, finish_mutation():
        conn, probe = write_crash.pending(flow, stack, 'put_object', 'PUT', path, body=payload)
        require(not select([conn.sock], [], [], 0)[0], 'partial upload already completed')
        process.stop(abrupt=True)
        try:
            try:
                conn.getresponse().close()
            except (RemoteDisconnected, ConnectionResetError) as exc:
                probe.update(closed_ns=monotonic_ns(), disconnect=type(exc).__name__)
            else:
                raise SmokeFailure('partial body received an HTTP response')
        finally:
            process.start()


def execute(process, data, s3, i):
    endpoint, = data['endpoints']
    path = data['namespace'] + '/tables/events'
    phase = PHASES[i]
    trial = dict(phase=phase, observations=[])
    data['trials'].append(trial)
    objects = dict(fixtures=[data], observations=trial['observations'])
    with closing(discovery.connect(endpoint, data, data['requests'])) as node:
        trial['base'] = rest(node, path + '/metadata-location')
        with commits.loaded(node, data) as table:
            intent = trial['intent'] = commits.prepare(table, 'append', i+3)
            trial['payload'] = intent['payload']
            trial['parquet'] = staged_parquet(table, intent)
    if phase == 'metadata':
        route = f"/iceberg/v1/{data['warehouse']}/namespaces/{path}"
        marker = worker_recovery.publication_marker(process, trial, metadata_marker(data, intent), new=True)
        worker_recovery.publish(process, data, route, trial['payload'], marker, headers={'Idempotency-Key': intent['key']})
        trial['interrupted'] = data.pop('interrupted')
    else:
        uri = trial['parquet'] if i == 0 else staged_snapshot(intent)['manifest-list']
        require(re.fullmatch(re.escape(data['location']) + r'/(data/[\w.-]+\.parquet|metadata/[\w.-]+\.avro)', uri),
                'unexpected staged object')
        key = trial['key'] = urlsplit(uri).path[1:]
        # Use the exact bytes produced by PyIceberg. Only this uncommitted upload is interrupted.
        body = file_cleanup.object_call(objects, s3, 'get_object', key)
        file_cleanup.object_call(objects, s3, 'delete_object', key, 204)
        file_cleanup.object_call(objects, s3, 'get_object', key, 404)
        interrupt_upload(process, data, trial, body)
        file_cleanup.object_call(objects, s3, 'get_object', key, 404)
    restart.bucket(data, False)
    with closing(discovery.connect(endpoint, data, data['requests'])) as node:
        trial['prior'] = rest(node, path + '/metadata-location')
        require(trial['prior'] == trial['base'], 'unfinished write advanced the pointer')
        commits.readback([node], data)
        if phase != 'metadata':
            file_cleanup.object_call(objects, s3, 'put_object', key, body=body)
            require(file_cleanup.object_call(objects, s3, 'get_object', key) == body, 'retry changed uploaded bytes')
        commits.apply(data, intent)
        for _ in range(2):
            restart.submit(node, data, intent)
        trial['final'] = rest(node, path + '/metadata-location')
        result = rest(node, path + '/catalog/diagnostics')
        logs = result['commit_recovery']['commits']
        trial['healthy'] = result['recovery_status'] == 'HEALTHY' and result['current_metadata_status'] == 'VALID'
        trial['published'] = [r['commit_id'] for r in logs if r['new_version_token'] == trial['final']['version-token']]
        require(len(logs) == i+3 and all(r['recovery_state'] == 'COMMITTED' for r in logs), 'unexpected commit history')
        commits.readback([node], data)


def run(args, data):
    require(not args.endpoint and not args.warehouse, 'interruption requires a private process')
    run = uuid4().hex
    bucket = 'interrupted-' + run
    host = dict(requests=0)
    data.update(run_id=run, warehouse=bucket, namespace='s3chaos_' + run, prefix=f'test-{run}/',
                location=f's3://{bucket}/test-{run}/events', history=[], trials=[], requests=restart.Exchanges(),
                status='running', phase='boot', cleanup='pending')
    try:
        settings = {'RUSTFS_TABLE_CATALOG_PUBLICATION_FENCE_FLEET_CONFIRMED': 'true'}
        with private_server.private(args, host, settings) as process:
            data.update(endpoints=host['endpoints'], region=host['region'])
            endpoint, = data['endpoints']
            restart.bucket(data, True)
            with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                node.create_namespace(data['namespace'], {OWNER: run})
                catalog.seed(node, data)
            with closing(client('s3', endpoint, data)) as s3:
                for i, phase in enumerate(PHASES):
                    data['phase'] = phase
                    with step('interrupt and replay ' + phase):
                        execute(process, data, s3, i)
    finally:
        data.update({k: v for k, v in host.items() if k != 'requests'})
        data['cleanup'] = 'passed' if host.get('private_disks_removed') else 'failed'
    verify(data)
    data.update(status='passed', phase='finished')


def verify_partial(data, trial, i):
    start, end = data['processes'][i:i+2]
    probe, = trial['probes']
    intent, = trial['events']
    uri = trial['parquet'] if i == 0 else staged_snapshot(trial['intent'])['manifest-list']
    key = urlsplit(uri).path[1:]
    fields = ('endpoint', 'operation', 'method', 'path', 'query_sha256', 'content_length', 'sent_bytes',
              'body_sha256', 'partial_sha256', 'operation_id', 'signed')
    require(trial['key'] == key and probe['path'] == '/' + data['warehouse'] + '/' + key
            and probe['operation_id'] and probe['operation'] == 'put_object' and probe['method'] == 'PUT'
            and probe['signed'] is True and probe['interim_status'] == 100
            and probe['endpoint'] == data['endpoints'][0] and probe['disconnect'] in ('RemoteDisconnected', 'ConnectionResetError')
            and 0 < probe['sent_bytes'] == min(write_crash.PARTIAL, probe['content_length']//2) < probe['content_length']
            and len(b64decode(probe['partial_sha256'], validate=True)) == 32
            and probe['query_sha256'] == write_crash.checksum(b'') and probe['partial_sha256'] != probe['body_sha256']
            and intent == dict(event='intent', **{key: probe[key] for key in fields})
            and start['returncode'] == -9 and start['ready_ns'] < data['requests'][end['request_start']-1]['monotonic_end_ns']
            < probe['sent_ns'] < probe['accepted_ns'] < probe['dispatched_ns'] < start['stopped_ns']
            < probe['closed_ns'] < end['start_ns'] < end['ready_ns'] < data['requests'][end['request_start']]['monotonic_end_ns'],
            'no interrupted data transfer')
    digest = b64decode(probe['body_sha256'], validate=True).hex()
    observations = trial['observations']
    require(len(digest) == 64 and len({r['request_id'] for r in observations}) == 6
            and all(a['at_ns'] < b['at_ns'] for a, b in zip(observations, observations[1:]))
            and data['requests'][end['request_start']-1]['monotonic_end_ns'] < observations[0]['at_ns']
            < observations[2]['at_ns'] < probe['sent_ns']
            and end['ready_ns'] < observations[3]['at_ns'] < data['requests'][end['request_start']]['monotonic_end_ns']
            and observations[-1]['at_ns'] < end['stopped_ns'], 'missing or mistimed object receipt')
    expected = [('get_object', 200), ('delete_object', 204), ('get_object', 404), ('get_object', 404),
                ('put_object', 200), ('get_object', 200)]
    for record, (method, status) in zip(observations, expected, strict=True):
        require(record['method'] == method and record['request_id'] and not record['retries'] and record['key'] == key
                and record['endpoint'] == probe['endpoint']
                and record['status'] == status and record['code'] == ('NoSuchKey' if status == 404 else None)
                and record.get('sha256') == (digest if status == 200 else None), 'wrong retry or missing data protection')


def verify(data):
    history = data['history']
    rows = catalog.seed_rows(data) + [dict(id=i, value=f'writer-{i}') for i in (3, 4, 5)]
    files, parent = {}, None
    require(len(history) == len({s['id'] for s in history}) == 5 and len(data['commits']) == 6,
            'wrong snapshot or replay count')
    for n, item in enumerate(history, 1):
        require(item['rows'] == rows[:n] and item['id'] > 0 and item['parent'] == parent and len(item['files']) == n
                and files.items() <= item['files'].items() and all(size == 1 and re.fullmatch(
                    re.escape(data['location']) + r'/data/[\w.-]+\.parquet', uri) for uri, size in item['files'].items()),
                'unexpected rows, ancestry or files')
        files, parent = item['files'], item['id']
    endpoint = data['endpoints'][0] + '/iceberg'
    require(data['readbacks'] == [dict(nodes=[endpoint], current=history[n-1]['id'], snapshot_count=n)
                                 for n in (2, 3, 3, 4, 4, 5)], 'missing pre/post retry scan')
    root = ('s3://' + data['warehouse'] + '/.rustfs-table/warehouses/default/namespaces/' + data['namespace']
            + '/tables/events/metadata/')
    for i, (trial, phase) in enumerate(zip(data['trials'], PHASES, strict=True)):
        intent = trial['intent']
        body = intent['payload']
        snap = staged_snapshot(intent)
        sid = history[i+2]['id']
        before, after = trial['base'], trial['final']
        require(trial['phase'] == phase and trial['prior'] == before and before['generation'] == i+3
                and (not i or before == data['trials'][i-1]['final']) and after['generation'] == i+4
                and after['version-token'] != before['version-token'] and trial['healthy'] is True
                and before['warehouse-location'] == after['warehouse-location'] == data['location']
                and before['metadata-location'].startswith(root)
                and after['metadata-location'] == root + f"{i+4:05}-{intent['key']}.metadata.json"
                and trial['published'] == [intent['key']] and str(UUID(intent['key'])) == intent['key']
                and {trial['parquet']} == set(history[i+2]['files']) - set(history[i+1]['files'])
                and intent['kind'] == 'append' and intent['row'] == rows[i+2] and intent['payload'] == trial['payload']
                and body['identifier'] == {'namespace': [data['namespace']], 'name': 'events'}
                and {'type': 'assert-table-uuid', 'uuid': data['table_uuid']} in body['requirements']
                and {'type': 'assert-ref-snapshot-id', 'ref': 'main', 'snapshot-id': history[i+1]['id']} in body['requirements']
                and [u['action'] for u in body['updates']] == ['add-snapshot', 'set-snapshot-ref']
                and body['updates'][1]['snapshot-id'] == snap['snapshot-id'] == sid
                and snap['parent-snapshot-id'] == history[i+1]['id']
                and re.fullmatch(re.escape(data['location']) + rf'/metadata/snap-{sid}-[\w.-]+\.avro', snap['manifest-list'])
                and all(r['status'] == 200 and r['kind'] == 'append' and r['node'] == endpoint and r['idempotency_key'] == intent['key']
                        and r['snapshot_id'] == sid for r in data['commits'][i*2:i*2+2]), 'inconsistent append replay')
        if i < 2:
            verify_partial(data, trial, i)


def complete(data, history):
    try:
        trace = PublicationTrace(data, history, 'write-interruption', 'interrupted-', 3)
        trace.check_processes((-9, -9, -9, 0), *(trial['observations'] for trial in data['trials']))
        verify(data)
        call, table = trace.call, trace.table
        pointer = table + '/metadata-location'
        trace.discover()
        call('POST', trace.namespaces)
        call('POST', trace.tables)
        for method in ('GET', 'POST', 'POST', 'GET'):
            call(method, table)
        for i, trial in enumerate(data['trials']):
            trace.discover()
            call('GET', pointer)
            call('GET', table)
            require(trace.at == data['processes'][i+1]['request_start'], 'restart outside expected upload')
            if i == 2:
                trace.interruption(trial, i, table, metadata_marker(data, trial['intent']), True)
            else:
                trace.discover()
            call('GET', pointer)
            read = call('GET', table)
            if i < 2:
                require(read['monotonic_end_ns'] < trial['observations'][4]['at_ns']
                        < trial['observations'][5]['at_ns'] < history[trace.at]['monotonic_end_ns'],
                        'retried upload outside the recovery and commit window')
            else:
                require(not trial['observations'], 'unexpected metadata upload')
            for receipt in data['commits'][i*2:i*2+2]:
                require(call('POST', table, body=trial['payload'])['request_id'] == receipt['request_id'],
                        'wrong commit receipt')
            call('GET', pointer)
            call('GET', table + '/catalog/diagnostics')
            call('GET', table)
        return trace.at == len(history)
    except (ValueError, IndexError, KeyError, TypeError, AttributeError, SmokeFailure):
        return False
