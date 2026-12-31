"""Rebuild a missing warehouse index and retire an in-flight directory scan on private drives."""

from contextlib import ExitStack, closing
from hashlib import sha256
import json
import re
import secrets
from select import select
from time import monotonic_ns
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, require
from protocol.s3 import accounts, restart as private_server
from protocol.s3.cycles import Flow
from . import (backup_integrity as backup, bucket_races, catalog, commits, discovery, permissions, records, restart,
               scope, worker_recovery)
from .buckets import finish_mutation
from .catalog import rest
from .evidence import two_snapshot_history
from .publication import PublicationTrace
from .smoke import SmokeFailure, step


NAMES = [f'archive_{i:02}' for i in range(16)]


def index_path(data):
    return worker_recovery.root(data['warehouse']) + 'warehouse-index/' + records.fingerprint(data['prefix'] + 'events/') + '.json'


def first_candidate(data):
    return (worker_recovery.root(data['warehouse']) + 'table-entry-directory/v1/' + data['namespace']
            + '/tables/' + NAMES[0] + '/table-entry.json/xl.meta')


def inspect(node, data, label):
    _, artifact, _ = backup.capture([node, node], data, label)
    item, = [r for r in artifact['objects'] if r['bucket'] + '/' + r['object'] == index_path(data)]
    entry = json.loads(bytes(item['data']))
    data[label] = dict(index=entry, sha256=item['sha256'])
    require(entry['namespace'] == data['namespace'] and entry['table_bucket'] == data['warehouse']
            and entry['table'] == 'events' and entry['warehouse_object_prefix'] == data['prefix'] + 'events/',
            'warehouse index identified another table')


def access(data, server=None):
    from protocol.oidc.access import signed

    bucket = data['warehouse']
    live = server is not None
    flow = Flow(data['endpoints'], bucket, data, nodes=[server] if live else None, calls=None if live else [])
    flow.host, flow.region = server, data['region']
    user = 'reader' + data['run_id'][:16]
    secret = secrets.token_hex(24) if live else None
    actor = dict(aws_access_key_id=user, aws_secret_access_key=secret, aws_session_token=None)
    restricted = permissions.policy(bucket, False)
    restricted['Statement'] = restricted['Statement'][1:]
    reads = iter(data['reads'])
    with ExitStack() as stack:
        accounts.admin(flow, 'add-canned-policy', user, policy=restricted)
        stack.callback(accounts.admin, flow, 'remove-canned-policy', user)
        accounts.admin(flow, 'add-user', user, secret=secret)
        stack.callback(accounts.admin, flow, 'remove-user', user)
        accounts.admin(flow, 'idp/builtin/policy/attach', user)
        stack.callback(accounts.admin, flow, 'detach', user)
        for allowed in (False, True):
            if allowed:
                accounts.admin(flow, 'update-policy', user, policy=permissions.policy(bucket, False))
            for uri in sorted(data['history'][1]['files']):
                path = '/' + bucket + urlsplit(uri).path
                if live:
                    record = dict(uri=uri, user=records.fingerprint(user), sent_ns=monotonic_ns())
                    data['reads'].append(record)
                    with signed(data['endpoints'][0], flow.region, 'GET', path, actor=actor) as response:
                        record.update(catalog.response_receipt(response), finished_ns=monotonic_ns(),
                                      signed=('Credential=' + user + '/') in response.request.headers['Authorization'])
                        if record['status'] == 200:
                            record.update(sha256=sha256(response.content).hexdigest(), size_bytes=len(response.content))
                        else:
                            record['denied'] = b'<Code>AccessDenied</Code>' in response.content
                else:
                    record = next(reads)
                require(record['uri'] == uri and record['request_id'] and record['user'] == records.fingerprint(user)
                        and record['signed'] is True and flow.previous < record['sent_ns'] < record['finished_ns'],
                        'incorrect scoped read')
                flow.previous = record['finished_ns']
                if allowed:
                    scope.verify_read(data, uri, record)
                else:
                    require(record['status'] == 403 and record['denied'] is True and 'sha256' not in record,
                            's3:GetObject bypassed the table permission')
    if not live:
        require(next(reads, None) is None and next(flow.probes, None) is None, 'unexpected access requests')


def definition(data, name):
    return {'name': name, 'properties': {OWNER: data['run_id']}, 'schema': {'type': 'struct', 'schema-id': 0,
            'fields': [{'id': 1, 'name': 'id', 'type': 'long', 'required': True}]}}


def observe(node, data):
    state = rest(node, 'directory', warehouse=True)
    data['states'].append(state)
    require(state == dict(phase=None, scanned_objects=0, removed_candidates=0), 'a disabled directory was republished')


def cancel(server, node, data):
    ns = data['namespace']
    for name in NAMES:
        rest(node, ns + '/tables', 'POST', definition(data, name))
    start = data['started'] = rest(node, 'directory', 'POST', warehouse=True)
    require(start['phase'] == 'building' and start['scanned_objects'] == 0, 'directory was not building')
    trial = data['advance'] = {}
    changed = worker_recovery.publication_marker(server, trial, first_candidate(data), new=True)
    path = f"/iceberg/v1/{data['warehouse']}/catalog/directory"
    with ExitStack() as stack, finish_mutation():
        build, receipt = bucket_races.prepare(stack, server, bucket_races.command('POST', path))
        trial.update(receipt, sent_ns=monotonic_ns())
        build.endheaders()
        while not changed():
            require(not select([build.sock], [], [], 0)[0] and monotonic_ns() - trial['sent_ns'] < 10**10,
                    'old directory page did not publish its first candidate')
        trial['observed_ns'] = monotonic_ns()
        require(not select([build.sock], [], [], 0)[0], 'directory page already returned')
        disabled = data['disabled'] = rest(node, 'directory', 'DELETE', warehouse=True)
        require(disabled['phase'] is None, 'directory cancellation failed')
        observe(node, data)
        # Hold the old response until another request has already observed the disabled state.
        with build.getresponse() as response:
            trial.update(status=response.status, request_id=response.getheader('x-amz-request-id') or
                         response.getheader('x-request-id'), value=json.loads(response.read()), received_ns=monotonic_ns())
    observe(node, data)
    commits.readback([node], data)


def run(args, data):
    require(not args.endpoint and not args.warehouse, 'index tests require a private process')
    run = uuid4().hex
    bucket = 'index-' + run
    host = dict(requests=0)
    data.update(run_id=run, warehouse=bucket, namespace='s3chaos_' + run, prefix=f'test-{run}/',
                location=f's3://{bucket}/test-{run}/events', history=[], requests=restart.Exchanges(), reads=[], states=[],
                status='running', phase='index', cleanup='pending')
    settings = dict(restart.SETTINGS, RUSTFS_TABLE_CATALOG_PUBLICATION_FENCE_FLEET_CONFIRMED='true')
    try:
        with private_server.private(args, host, settings, management=True) as server:
            data.update(endpoints=host['endpoints'], region=host['region'])
            endpoint, = data['endpoints']
            restart.bucket(data, True)
            with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                node.create_namespace(data['namespace'], {OWNER: run})
                catalog.seed(node, data)
                with commits.loaded(node, data) as table:
                    scope.capture(table, data)
                inspect(node, data, 'original')
            with finish_mutation():
                host['requests'] = len(data['requests'])
                server.stop()
                try:
                    data['move'] = records.move(server, index_path(data), 'left')
                finally:
                    server.start()
            restart.bucket(data, False)
            with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                with step('restore the exact missing index on all four drives'):
                    marker = worker_recovery.publication_marker(server, data, index_path(data) + '/xl.meta', new=True)
                    rest(node, 'warehouse-index/backfill', 'POST', warehouse=True, status=204)
                    require(marker(), 'backfill did not replace the missing record')
                    rest(node, 'warehouse-index/backfill', 'POST', warehouse=True, status=204)
                    # A content-addressed backup of the unchanged catalog could reuse the original archive.
                    node.create_namespace(data['namespace'] + '_witness', {OWNER: run})
                    inspect(node, data, 'rebuilt')
                    require(data['original'] == data['rebuilt'], 'backfill changed the index')
                    access(data, server)
                with step('disable while an older directory page is writing candidates'):
                    cancel(server, node, data)
            host['requests'] = len(data['requests'])
            server.restart()
            restart.bucket(data, False)
            with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                observe(node, data)
                expected = [(data['namespace'], name) for name in [*NAMES, 'events']]
                require(sorted(node.list_tables(data['namespace'])) == expected, 'lost tables after cancellation')
                data['listed'] = [name for _, name in expected]
                commits.readback([node], data)
    finally:
        data.update({k: v for k, v in host.items() if k != 'requests'})
        data['cleanup'] = 'passed' if host.get('private_disks_removed') is True else 'failed'
    verify(data)
    data.update(status='passed', phase='finished')


def verify(data):
    trial = data['advance']
    for row, path in ((trial, first_candidate(data)), (data, index_path(data) + '/xl.meta')):
        require(row['marker'] == path and row['before'] == [None]*4 and len(row['after']) == 4
                and all(len(pair) == 2 and min(pair) > 0 for pair in row['after']), 'missing four-drive publication')
    entry = data['rebuilt']['index']
    require(data['archives']['original']['backup_id'] != data['archives']['rebuilt']['backup_id']
            and data['original'] == data['rebuilt']
            and sha256(json.dumps(entry, separators=(',', ':')).encode()).hexdigest() == data['rebuilt']['sha256']
            and entry['namespace'] == data['namespace'] and entry['table_bucket'] == data['warehouse']
            and entry['table'] == 'events' and entry['warehouse_object_prefix'] == data['prefix'] + 'events/'
            and str(UUID(entry['table_id'])) == entry['table_id'] and entry['state'] == 'ACTIVE',
            'warehouse index identity changed')
    first, rebuilt, final = data['processes']
    move = data['move']
    require(move['key'] == index_path(data) and move['drives'] == 4 and move['action'] == 'remove'
            and first['stopped_ns'] < move['at_ns'] < rebuilt['start_ns']
            and [p['returncode'] for p in data['processes']] == [0, -9, 0]
            and two_snapshot_history(data, data['endpoints'], 2), 'missing stopped-drive fault or readback')
    path = f"/iceberg/v1/{data['warehouse']}/catalog/directory"
    request = bucket_races.descriptor(data['endpoints'][0], bucket_races.command('POST', path))
    disabled = dict(phase=None, scanned_objects=0, removed_candidates=0)
    require(data['started'] == dict(disabled, phase='building') and data['disabled'] == disabled
            and data['states'] == [disabled]*3 and data['listed'] == [*NAMES, 'events']
            and all(trial[k] == v for k, v in request.items()) and trial['signed'] is True
            and re.fullmatch('[a-f0-9]{32}', trial['operation_id']) and trial['request_id']
            and trial['status'] == 200 and trial['value']['phase'] == 'ready'
            and len(NAMES) + 1 <= trial['value']['scanned_objects'] <= 128
            and rebuilt['ready_ns'] < trial['sent_ns'] < trial['observed_ns'] < trial['received_ns']
            < rebuilt['stopped_ns'] < final['ready_ns'], 'invalid late directory completion')


def complete(data, history):
    try:
        trace = PublicationTrace(data, history, 'index-recovery', 'index-', 2)
        trace.check_processes((0, -9, 0), data['expected_files'].values(), data['reads'], [data['advance']])
        verify(data)
        access(data)
        call = trace.call
        processes = data['processes']
        admin = trace.root + '/catalog/'
        trace.discover()
        call('POST', trace.namespaces)
        call('POST', trace.tables)
        for method in ('GET', 'POST', 'POST', 'GET', 'GET'):
            call(method, trace.table)
        for i, label in enumerate(('original', 'rebuilt')):
            if i:
                require(trace.at == processes[1]['request_start'], 'incorrect recovery boundary')
                trace.discover()
                for _ in range(2):
                    call('POST', admin + 'warehouse-index/backfill', 204)
                call('POST', trace.namespaces, body={'namespace': [data['namespace'] + '_witness'],
                                                      'properties': {OWNER: data['run_id']}})
            call('POST', admin + 'backup', body={})
            call('POST', admin + 'backup/export', body=backup.identity(data['archives'][label]))
        require(history[trace.at-1]['monotonic_end_ns'] < data['probes'][0]['sent_ns']
                and data['probes'][-1]['finished_ns'] < history[trace.at]['monotonic_end_ns'], 'incorrect IAM window')
        for name in NAMES:
            call('POST', trace.tables, body=definition(data, name))
        directory = admin + 'directory'
        start = call('POST', directory)
        cancel_call = call('DELETE', directory)
        first = call('GET', directory)
        second = call('GET', directory)
        trial = data['advance']
        require(start['monotonic_end_ns'] < trial['sent_ns'] < trial['observed_ns'] < cancel_call['monotonic_end_ns']
                < first['monotonic_end_ns'] < trial['received_ns'] < second['monotonic_end_ns'], 'no delayed build response')
        call('GET', trace.table)
        require(trace.at == processes[2]['request_start'], 'incorrect restart boundary')
        trace.discover()
        call('GET', directory)
        call('GET', trace.tables)
        call('GET', trace.table)
        return trace.at == len(history)
    except (ValueError, IndexError, KeyError, TypeError, AttributeError, StopIteration, SmokeFailure):
        return False
