"""Withhold a staged manifest or referenced Parquet object on four disposable drives."""

from contextlib import closing, contextmanager
import re
from urllib.parse import urlsplit

from protocol.cross_node import require
from protocol.s3 import restart as private_server
from . import catalog, commits, discovery, heartbeat, permissions, records, restart
from .buckets import finish_mutation
from .evidence import http_receipts, two_snapshot_history
from .smoke import SmokeFailure
from .write_interruption import staged_parquet, staged_snapshot


@contextmanager
def missing(host, state, fixture, uri, kind):
    path = urlsplit(uri)
    prefix = fixture['prefix'] + 'events/'
    pattern = r'metadata/[\w.-]+\.avro' if kind == 'manifest' else r'data/[\w.-]+\.parquet'
    require(path.scheme == 's3' and path.netloc == fixture['warehouse'] and not path.query and not path.fragment
            and re.fullmatch('/' + re.escape(prefix) + pattern, path.path), 'Unowned file target')
    key = path.netloc + path.path

    def change(restore):
        host.result['requests'] = len(state['requests'])
        with finish_mutation():
            host.stop()
            try:
                state['moves'].append(records.move(host, key, 'parquet', restore=restore))
            finally:
                host.start()

    change(False)
    try:
        yield
    finally:
        change(True)


def check(node, state, f, label, method, body, before):
    base = f['namespace'] + '/tables/events'
    suffix = base if method == 'POST' else base + '/metadata-location'
    url = f'{node.uri.rstrip("/")}/v1/{f["warehouse"]}/namespaces/{suffix}'
    with node._session.request(method, url, json=body, allow_redirects=False, timeout=(5, 60)) as reply:
        outcome = state['checks'][label] = dict(offset=len(state['requests'])-1, **catalog.response_receipt(reply))
    after = catalog.rest(node, base + '/metadata-location')
    outcome.update(before=before, after=after)
    require(outcome['request_id'] and outcome['status'] in (200, 400, 404, 409, 422), 'Unclassified publication error')
    if after == before and label in ('manifest', 'new_parquet'):
        catalog.check_history(catalog.load(node, f), f)
    if label == 'parquet':
        table = catalog.load(node, f)
        outcome['snapshot_id'] = table.current_snapshot().snapshot_id
        previous, current = f['history']
        target, = set(current['files']) - set(previous['files'])
        planned = list(table.scan().plan_files())
        require(outcome['snapshot_id'] == current['id'] and table.metadata_location == after['metadata-location']
                and len(planned) == len(current['files'])
                and {t.file.file_path: t.file.record_count for t in planned} == current['files'],
                'Unexpected snapshot, pointer or file references')
        require(not table.io.new_input(target).exists(), 'The referenced Parquet file is still present')
        outcome['missing_file'] = target
        try:
            table.scan().to_arrow()
        except OSError as exc:
            outcome['scan'] = type(exc).__name__
        else:
            outcome['scan'] = 'readable'
        require(outcome['scan'] in ('FileNotFoundError', 'OSError'), 'Scan succeeded without a data file')
    if outcome['status'] == 200 or before != after:
        state['violations'].append(label)


def staged(node, host, state, f):
    table = catalog.load(node, f)
    route = f['namespace'] + '/tables/events'
    before = catalog.rest(node, route + '/metadata-location')
    intent = commits.prepare(table, 'append', 3)
    snapshot = staged_snapshot(intent)
    state['new_parquet'] = staged_parquet(table, intent)
    state['commit_digest'] = heartbeat.digest(intent['payload'])
    state['staged'] = snapshot['manifest-list']
    state['staged_id'] = snapshot['snapshot-id']
    with missing(host, state, f, state['staged'], 'manifest'):
        check(node, state, f, 'manifest', 'POST', intent['payload'], before)
    if 'manifest' not in state['violations']:
        # Hold the submitted change fixed. Only the missing dependency differs between attempts.
        catalog.check_history(catalog.load(node, f), f)
        with missing(host, state, f, state['new_parquet'], 'parquet'):
            check(node, state, f, 'new_parquet', 'POST', intent['payload'], before)
    if not state['violations']:
        result = commits.submit(node, route, intent)
        require(result['status'] == 200 and result['snapshot_id'] == snapshot['snapshot-id'], 'Valid retry failed')
        state['retry'] = result
    restored = catalog.load(node, f)
    model = dict(f, history=list(f['history']))
    commits.apply(model, intent)
    catalog.check_history(restored, model)
    state['appended'] = model['history'][-1]
    require(set(state['appended']['files']) - set(f['history'][-1]['files']) == {state['new_parquet']},
            'Unexpected Parquet after repair')


def republish(node, host, state, f):
    table = catalog.load(node, f)
    base = f['namespace'] + '/tables/events/'
    # Only a metadata-only change can be rolled back online.
    metadata = catalog.owned_metadata(table, f)
    snapshots = table.snapshots()
    with table.transaction() as tx:
        tx.set_properties({'s3chaos-revision': f['run_id']})
    require(table.snapshots() == snapshots, 'Property update changed an existing snapshot')
    original = catalog.rest(node, base + 'metadata-location')
    f['revision'] = original['metadata-location']
    catalog.rest(node, base + 'catalog/rollback', 'POST',
                 {'version-token': original['version-token'], 'metadata-location': metadata})
    before = catalog.rest(node, base + 'metadata-location')
    require(before['metadata-location'] == metadata and before['version-token'] != original['version-token'],
            'Rollback did not restore an earlier generation')
    item, = set(f['history'][1]['files']) - set(f['history'][0]['files'])
    payload = {'version-token': before['version-token'], 'metadata-location': original['metadata-location']}
    with missing(host, state, f, item, 'parquet'):
        check(node, state, f, 'parquet', 'PUT', payload, before)
    if 'parquet' not in state['violations']:
        catalog.rest(node, base + 'metadata-location', 'PUT', payload)
    state['published'] = catalog.rest(node, base + 'metadata-location')
    require(state['published']['metadata-location'] == original['metadata-location']
            and state['published']['generation'] == before['generation'] + 1, 'Unexpected metadata publication')
    catalog.check_history(catalog.load(node, f), f)


def run(args, state):
    require(not args.endpoint and not args.warehouse, 'Use a private binary')
    local = dict(requests=0)
    state.update(status='running', phase='publication', fixtures=[], requests=restart.Exchanges(), cleanup='pending',
                 checks={}, moves=[], violations=[])
    try:
        with private_server.private(args, local) as host:
            state.update(endpoints=local['endpoints'], region=local['region'])
            endpoint, = state['endpoints']
            for _ in range(2):
                permissions.prepare(state, endpoint, state['region'])
            for fixture, exercise in zip(state['fixtures'], (staged, republish), strict=True):
                with closing(discovery.connect(endpoint, fixture, state['requests'])) as node:
                    exercise(node, host, state, fixture)
            require(not state['violations'], 'Published with absent files: ' + ', '.join(state['violations']))
    finally:
        state.update({k: v for k, v in local.items() if k != 'requests'})
        state['cleanup'] = 'passed' if local.get('private_disks_removed') else 'failed'
    verify_publications(state, state['requests'])
    state.update(status='passed', phase='finished')


def verify_publications(data, history):
    left, right = data['fixtures']
    uri = left['location'] + '/metadata/snap-' + str(data['staged_id']) + '-'
    require(re.fullmatch(re.escape(uri) + r'[0-9]+-[a-f0-9-]+\.avro', data['staged'])
            and re.fullmatch(r'[a-f0-9]{64}', data['commit_digest'])
            and right['revision'] != right['metadata_location']
            and right['revision'].rsplit('/', 1)[0] == right['metadata_location'].rsplit('/', 1)[0],
            'Invalid candidate metadata')
    endpoint, = data['endpoints']
    host = urlsplit(endpoint).netloc
    processes = data['processes']
    control = 'new_parquet' in data
    starts = [0, 25, 28, 29, 32, 40, 43] if control else [0, 25, 28, 36, 39]
    require(len(processes) == len({r['pid'] for r in processes}) == len(starts)
            and [p['request_start'] for p in processes] == starts
            and len(history) == starts[-1] + 3 and len({r['request_id'] for r in history}) == len(history)
            and all(a['monotonic_end_ns'] < b['monotonic_end_ns']
                                          for a, b in zip(history, history[1:])), 'Incomplete request sequence')
    for i, p in enumerate(processes):
        end = processes[i+1]['request_start'] if i+1 < len(processes) else len(history)
        require(all(p['ready_ns'] < row['monotonic_end_ns'] < p['stopped_ns']
                    for row in history[p['request_start']:end]), 'Request outside process lifetime')
    cursor = 0

    def call(method, path, status=200, digest=None):
        nonlocal cursor
        row = history[cursor]
        cursor += 1
        require((row['node'], row['method'], row['path'], row['status']) == (host, method, path, status)
                and row['request_id'] and (digest is None or row['request_sha256'] == digest),
                'Unexpected missing-file request')
        return row['request_id']

    routes = []
    for fixture in (left, right):
        root = '/iceberg/v1/' + fixture['warehouse'] + '/namespaces'
        ns = root + '/' + fixture['namespace']
        table, view = ns + '/tables/events', ns + '/views/view_a'
        routes.append(table)
        call('GET', '/iceberg/v1/config')
        for op, path in [('POST', root), ('POST', ns + '/tables'), ('GET', table), ('POST', ns + '/views'),
                         ('GET', view), ('POST', table), ('POST', table), ('GET', view), ('GET', table), ('GET', table)]:
            call(op, path)

    for fixture, label, table in zip((left, right), ('manifest', 'parquet'), routes, strict=True):
        original = fixture['metadata_location']
        location = table + '/metadata-location'
        call('GET', '/iceberg/v1/config')
        call('GET', table)
        if label == 'parquet':
            call('POST', table)
            call('GET', location)
            call('POST', table + '/catalog/rollback')
        call('GET', location)
        check = data['checks'][label]
        require(check['before']['metadata-location'] == original and check['before'] == check['after']
                and check['offset'] == cursor and check['request_id'] == history[cursor]['request_id']
                and (check['status'], check['error_type']) in ((400, 'BadRequestException'), (404, 'NoSuchResourceException'),
                    (409, 'CommitFailedException'), (422, 'UnprocessableEntityException'))
                and history[cursor]['error_type'] == check['error_type'], 'Invalid publication rejection')
        if label == 'manifest':
            verb, path, digest = 'POST', table, data['commit_digest']
        else:
            verb, path = 'PUT', location
            digest = heartbeat.digest({'version-token': check['before']['version-token'], 'metadata-location': right['revision']})
            final = data['published']
            require(check['scan'] in ('FileNotFoundError', 'OSError') and final['metadata-location'] == right['revision']
                    and final['generation'] == check['before']['generation'] + 1
                    and final['version-token'] != check['before']['version-token'], 'Wrong restored publication')
        call(verb, path, check['status'], digest)
        call('GET', location)
        call('GET', table)
        if control and label == 'manifest':
            call('GET', table)
            control_check = data['checks']['new_parquet']
            parent = left['history'][-1]
            require(control_check['before'] == check['before'] == control_check['after']
                    and control_check['offset'] == cursor
                    and (control_check['status'], control_check['error_type']) in (
                        (400, 'BadRequestException'), (404, 'NoSuchResourceException'),
                        (409, 'CommitFailedException'), (422, 'UnprocessableEntityException'))
                    and history[cursor]['error_type'] == control_check['error_type']
                    and re.fullmatch(re.escape(left['location']) + r'/data/[\w.-]+\.parquet', data['new_parquet'])
                    and data['new_parquet'] not in parent['files']
                    and data['appended'] == dict(id=data['staged_id'], parent=parent['id'],
                        files={**parent['files'], data['new_parquet']: 1},
                        rows=catalog.seed_rows(left) + [dict(id=3, value='writer-3')]),
                    'Invalid missing Parquet control or readback')
            require(call(verb, path, control_check['status'], digest) == control_check['request_id'],
                    'Wrong staged Parquet rejection receipt')
            call('GET', location)
            call('GET', table)
        retry = call(verb, path, digest=digest)
        if label == 'manifest':
            require(data['retry']['status'] == 200 and data['retry']['request_id'] == retry
                    and data['retry']['snapshot_id'] == data['staged_id'], 'Wrong snapshot retry')
        else:
            call('GET', location)
        call('GET', table)
    require(cursor == len(history), 'Unmatched request')


def complete(data, history):
    try:
        processes = data['processes']
        a, b = data['fixtures']
        if (data['case'] != 'missing-files' or data['status'] != data['cleanup'] or data['cleanup'] != 'passed'
                or data['phase'] != 'finished' or not data['private_disks_removed'] or data['violations']
                or data.get('failure') or data['requests'] != history or not http_receipts(history)
                or not all(two_snapshot_history(f, data['endpoints'], 1) for f in (a, b))
                or not all(p['returncode'] == 0 for p in processes)):
            return False
        require(data['new_parquet'] and data['checks']['parquet']['snapshot_id'] == b['history'][-1]['id'],
                'Missing unchanged snapshot evidence')
        verify_publications(data, history)
        item, = set(b['history'][1]['files']) - set(b['history'][0]['files'])
        require(data['checks']['parquet']['missing_file'] == item, 'Wrong missing file on the retained snapshot')
        targets = (data['staged'],)*2 + (data['new_parquet'],)*2 + (item,)*2
        for i, (move, uri) in enumerate(zip(data['moves'], targets, strict=True)):
            if (move['action'] != ('restore' if i % 2 else 'remove') or move['key'] != uri[5:] or move['drives'] != 4
                    or not processes[i]['stopped_ns'] < move['at_ns'] < processes[i+1]['start_ns']):
                return False
        return True
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, SmokeFailure):
        return False
