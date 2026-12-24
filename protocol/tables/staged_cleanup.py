"""Reclaim a rejected append after the server safety window and verify live Iceberg references."""

from contextlib import closing
from hashlib import sha256
import re
import sys
import time
from urllib.parse import urlsplit

from protocol.cross_node import client, require
from protocol.s3 import restart as private_server
from . import catalog, commits, discovery, file_cleanup, heartbeat, permissions, restart, scheduler
from .evidence import http_receipts, two_snapshot_history
from .smoke import SmokeFailure


def retained(table, fixture, extra=False):
    sid = fixture['history'][0]['id']
    refs = table.refs()
    expected = {'main': fixture['history'][1]['id'], 'protected': sid, 'review': sid}
    if extra:
        expected['retire'] = sid
    require({name: ref.snapshot_id for name, ref in refs.items()} == expected
            and refs['protected'].snapshot_ref_type == 'tag' and refs['review'].snapshot_ref_type == 'branch',
            'Reference changed during cleanup')
    catalog.check_history(table, fixture)
    return expected


def exercise(node, state, fixture, s3):
    import pyarrow as arrow
    import pyarrow.parquet as parquet

    table = catalog.load(node, fixture)
    route = fixture['namespace'] + '/tables/events'
    path = route + '/maintenance/'
    sid = fixture['history'][0]['id']
    table.manage_snapshots().create_tag(sid, 'protected').create_branch(sid, 'review').create_tag(sid, 'retire').commit()
    table = catalog.load(node, fixture)
    state['original'] = retained(table, fixture, extra=True)
    intent = commits.prepare(table, 'append', 3)
    conditions = [r for r in intent['payload']['requirements'] if r['type'] == 'assert-ref-snapshot-id']
    require(conditions and all(r['ref'] == 'main' for r in conditions), 'Missing writer requirement')
    for condition in conditions:
        condition['snapshot-id'] = sid
    state['digest'] = heartbeat.digest(intent['payload'])
    state['conflict'] = commits.submit(node, route, intent)
    require(state['conflict']['status'] == 409, 'A stale append was not rejected')
    table = catalog.load(node, fixture)
    retained(table, fixture, extra=True)
    table.manage_snapshots().remove_tag('retire').commit()
    state['before'] = retained(catalog.load(node, fixture), fixture)
    first = file_cleanup.plan(node, path, state, 'recent')
    require(any(name.endswith('.parquet') for name in first['candidates']) and not first['objects'],
            'Expected a protected staged data file')
    key, = [name for name in first['candidates'] if name.endswith('.parquet')]
    require(key.startswith(fixture['prefix'] + 'events/data/'), 'Candidate outside staged data')
    data = file_cleanup.object_call(state, s3, 'get_object', key)
    content = parquet.ParquetFile(arrow.BufferReader(data)).read().to_pylist()
    require(content == [intent['row']], 'Unexpected staged row')
    state['rejected'] = dict(row=intent['row'], sha256=sha256(data).hexdigest())
    print('Waiting for rejected files to age:', first['safety'], 'seconds', file=sys.stderr, flush=True)
    time.sleep(first['safety'] + 3)
    aged = file_cleanup.plan(node, path, state, 'aged')
    require(aged['objects'] == first['candidates'] and not aged['deletable'], 'Unexpected cleanup scope')
    config = catalog.rest(node, path + 'config')
    config.update({'retain-recent-metadata-files': 0, 'background-enabled': True,
                   'delete-enabled': True, 'worker-paused': False})
    catalog.rest(node, path + 'config', 'PUT', config)
    scheduled = catalog.rest(node, path + 'scheduler/run', 'POST', {'scheduler-id': 'rejected-append'})
    task = scheduled['report']['job']
    require(task['status'] == 'QUEUED' and task['operation'] == 'DELETE', 'Unexpected cleanup task')
    result = catalog.rest(node, path + 'worker/run', 'POST', scheduler.condition('staged-worker', task['job_id']))
    require(result == catalog.rest(node, path + 'jobs/' + task['job_id']), 'Inconsistent task result')
    state['job'] = {k: result['job'][k] for k in ('job_id', 'operation', 'worker_id', 'status', 'deleted_object_count',
                                                 'deleted_metadata_file_count')}
    file_cleanup.plan(node, path, state, 'cleaned')
    file_cleanup.object_call(state, s3, 'get_object', key, 404)
    state['after'] = retained(catalog.load(node, fixture), fixture)
    verify(state)


def run(args, state):
    require(not args.endpoint and not args.warehouse, 'Use a private binary')
    local = dict(requests=0)
    state.update(status='running', phase='cleanup', requests=restart.Exchanges(), fixtures=[], plans={}, observations=[], cleanup='pending')
    try:
        with private_server.private(args, local):
            state.update(region=local['region'], endpoints=local['endpoints'])
            endpoint, = state['endpoints']
            permissions.prepare(state, endpoint, state['region'])
            fixture, = state['fixtures']
            with closing(discovery.connect(endpoint, fixture, state['requests'])) as node, closing(
                    client('s3', endpoint, fixture)) as s3:
                exercise(node, state, fixture, s3)
    finally:
        state.update({k: v for k, v in local.items() if k != 'requests'})
        state['cleanup'] = 'passed' if local.get('private_disks_removed') else 'failed'
    state.update(status='passed', phase='finished')


def verify(state):
    fixture, = state['fixtures']
    first, current = fixture['history']
    expected = {'main': current['id'], 'protected': first['id'], 'review': first['id']}
    require(state['before'] == state['after'] == expected and state['original'] == dict(expected, retire=first['id']),
            'Shared references were not verified')
    recent, aged, final = (state['plans'][k] for k in ('recent', 'aged', 'cleaned'))
    names = recent['candidates']
    root = '/iceberg/v1/' + fixture['warehouse'] + '/namespaces/' + fixture['namespace'] + '/tables/events'
    require(1 <= recent['safety'] == aged['safety'] == final['safety'] <= 1200
            and recent['at'] + recent['safety'] * 10**9 < aged['at'] < final['at']
            and not recent['objects'] and not final['candidates'] and not final['objects']
            and names == aged['candidates'] == aged['objects'] and len(set(names)) == len(names)
            and sum(k.endswith('.parquet') for k in names) == 1 and not aged['deletable']
            and all('/' + k not in {u.split(fixture['warehouse'], 1)[1] for u in current['files']}
                    for k in names), 'Wrong file eligibility or safety interval')
    key, = [name for name in names if name.endswith('.parquet')]
    before, after = state['observations']
    require(key.startswith(fixture['prefix'] + 'events/data/') and before['request_id'] != after['request_id']
            and all(r['method'] == 'get_object' and r['key'] == key and r['request_id'] and r['retries'] == 0
                    for r in (before, after)) and before['status'] == 200 and after['status'] == 404
            and after['code'] == 'NoSuchKey' and state['rejected']['row'] == dict(id=3, value='writer-3')
            and before['sha256'] == state['rejected']['sha256'] and re.fullmatch('[a-f0-9]{64}', before['sha256']),
            'Missing evidence of staged Parquet removal')
    job = state['job']
    require(job['job_id'] and job['status'] == 'SUCCESSFUL' and job['operation'] == 'DELETE'
            and job['worker_id'] == 'staged-worker' and job['deleted_metadata_file_count'] == 0
            and job['deleted_object_count'] == len(names), 'Invalid cleanup totals')
    denied, = [r for r in state['requests'] if r['status'] != 200]
    require(denied['method'] == 'POST' and denied['path'] == root and denied['status'] == state['conflict']['status'] == 409
            and denied['request_id'] == state['conflict']['request_id'] and denied['error_type'] == 'CommitFailedException'
            and denied['request_sha256'] == state['digest'] and denied['monotonic_end_ns'] < recent['at'],
            'Missing rejected commit')
    trace = state['requests']
    endpoint, = state['endpoints']
    ns = root.removesuffix('/tables/events')
    setup = [('GET', '/iceberg/v1/config'), ('POST', ns.rsplit('/', 1)[0]),
             ('POST', ns + '/tables'), ('GET', root), ('POST', ns + '/views'), ('GET', ns + '/views/view_a'),
             ('POST', root), ('POST', root), ('GET', ns + '/views/view_a'), ('GET', root), ('GET', root),
             ('GET', '/iceberg/v1/config'), ('GET', root), ('POST', root), ('GET', root)]
    require(all(r['node'] == urlsplit(endpoint).netloc for r in trace)
            and [(r['method'], r['path']) for r in trace[:trace.index(denied)]] == setup,
            'Unexpected endpoint or missing table, snapshot or reference preparation')
    plan = ('POST', '/maintenance/metadata', {'retain-recent-metadata-files': 0})
    expected_requests = [
        ('GET', '', None), ('POST', '', None), ('GET', '', None), plan, plan,
        ('GET', '/maintenance/config', None), ('PUT', '/maintenance/config', None),
        ('POST', '/maintenance/scheduler/run', {'scheduler-id': 'rejected-append'}),
        ('POST', '/maintenance/worker/run', scheduler.condition(job['worker_id'], job['job_id'])),
        ('GET', '/maintenance/jobs/' + job['job_id'], None), plan, ('GET', '', None)]
    tail = trace[trace.index(denied) + 1:]
    require(len(tail) == len(expected_requests)
            and all(a['monotonic_end_ns'] < b['monotonic_end_ns'] for a, b in zip(trace, trace[1:])),
            'Missing or reordered cleanup evidence')
    for record, (method, suffix, payload) in zip(tail, expected_requests, strict=True):
        require(record['path'] == root + suffix and record['method'] == method
                and (payload is None or record['request_sha256'] == heartbeat.digest(payload)),
                'Unexpected cleanup request or job identity')
    for index, summary in ((3, recent), (4, aged), (10, final)):
        require(tail[index]['monotonic_end_ns'] <= summary['at'] < tail[index + 1]['monotonic_end_ns'],
                'Maintenance plan outside its observation window')
    require(recent['at'] + recent['safety'] * 10**9 < tail[4]['monotonic_end_ns'],
            'Second maintenance plan preceded the safety window')


def complete(data, history):
    try:
        verify(data)
        proc, = data['processes']
        fixture, = data['fixtures']
        return (data['case'] == 'staged-cleanup' and data['status'] == data['cleanup'] == 'passed'
                and data['phase'] == 'finished' and data['private_disks_removed'] and not data.get('failure')
                and history == data['requests'] and http_receipts(history) and proc['returncode'] == 0
                and re.fullmatch('[a-f0-9]{64}', data['binary_sha256']) is not None
                and len({r['request_id'] for r in history}) == len(history)
                and all(r['request_id'] and proc['ready_ns'] < r['monotonic_end_ns'] < proc['stopped_ns'] for r in history)
                and two_snapshot_history(fixture, data['endpoints'], 1))
    except (AttributeError, KeyError, ValueError, TypeError, SmokeFailure, IndexError):
        return False
