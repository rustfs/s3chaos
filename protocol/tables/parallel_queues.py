"""Observe independent maintenance queues and changing delete permission on a private server."""

from contextlib import ExitStack

from protocol.cross_node import require
from protocol.s3 import restart as private_server
from . import catalog, commits, discovery, permissions, restart, revisions, scheduler
from .evidence import http_receipts, two_snapshot_history
from .smoke import SmokeFailure
from .warehouse_trace import require_http_overlap


def manage(node, fixture, active):
    root = fixture['namespace'] + '/tables/events/'
    path = root + 'maintenance/config'
    config = catalog.rest(node, path)
    config.update({'background-enabled': True, 'delete-enabled': active,
                   'worker-paused': False, 'worker-lease-timeout-seconds': 120})
    catalog.rest(node, path, 'PUT', config)
    require(catalog.rest(node, path) == config, 'Effective cleanup policy differs')
    return config


def exercise(state, nodes):
    fixtures = state['fixtures']
    jobs = state['jobs'] = []
    rest = catalog.rest
    for i, (node, fixture) in enumerate(zip(nodes, fixtures, strict=True)):
        root = fixture['namespace'] + '/tables/events/'
        source = revisions.source(fixture, str(i), fixture['metadata_location'])
        result = rest(node, root + 'catalog/external', 'PUT', source)
        require(result['bridge']['external-table'] == source['external-table']
                and result['bridge']['external-table-uuid'] == fixture['table_uuid'], 'Wrong external identity')
        manage(node, fixture, True)
        jobs.append(dict(source=source, root=root, bridge=result['bridge']))

    def submit(i):
        reply = rest(nodes[i], jobs[i]['root'] + 'maintenance/scheduler/run', 'POST', {'scheduler-id': 'queue-' + str(i)})
        job = reply['report']['job']
        require(job['operation'] == 'DELETE' and job['status'] == 'QUEUED'
                and job['table_bucket'] == fixtures[i]['warehouse'] and job['namespace'] == fixtures[i]['namespace'],
                'Unexpected scheduled job')
        return dict(id=job['job_id'], digest=restart.checksum(reply['report']))

    state['schedule'] = len(state['requests'])
    calls = commits.overlap([lambda: submit(0), lambda: submit(1)])
    require_http_overlap(state['requests'][-2:])
    require(calls[0]['id'] != calls[1]['id'], 'Jobs share an identifier')
    for i, (node, job, fixture) in enumerate(zip(nodes, jobs, fixtures, strict=True)):
        job['queued'] = calls[i]
        path = job['root'] + 'maintenance/jobs/'
        before = rest(node, path + 'current')
        diagnostics = rest(node, job['root'] + 'catalog/diagnostics')
        job['health'] = diagnostics['recovery_status']
        after = rest(node, path + job['queued']['id'])
        require(job['health'] == 'HEALTHY' and restart.checksum(before) == calls[i]['digest'] and before == after,
                'Diagnostics changed an active job')
        require(rest(node, job['root'] + 'catalog/external')['bridge'] == job['bridge'], 'Bridge overwritten by peer')
        require(submit(i)['id'] == calls[i]['id'], 'Second scheduler created another job')

    manage(nodes[0], fixtures[0], False)
    for i, (node, job, fixture) in enumerate(zip(nodes, jobs, fixtures, strict=True)):
        path = job['root'] + 'maintenance/'
        identity = job['queued']['id']
        policy = scheduler.condition('worker-' + str(i), identity)
        if not i:
            error = rest(node, path + 'worker/run', 'POST', policy, status=409)
            require(error['error']['type'] == 'CommitFailedException', 'Unexpected policy conflict')
        else:
            terminal = rest(node, path + 'worker/run', 'POST', policy)
            require(terminal['job']['status'] == 'SUCCESSFUL' and terminal['job']['worker_id'] == 'worker-1',
                    'Unaffected worker did not succeed')
        result = rest(node, path + 'jobs/' + identity)['job']
        job['final'] = {k: result[k] for k in ('job_id', 'status', 'operation', 'deleted_object_count',
                                              'deleted_metadata_file_count', 'worker_id', 'table_bucket', 'namespace')}
        catalog.check_history(catalog.load(node, fixture), fixture)
    verify(state)


def run(args, state):
    require(not args.endpoint and not args.warehouse, 'Use an isolated server')
    local = dict(requests=0)
    state.update(status='running', phase='scheduling', fixtures=[], requests=restart.Exchanges(), cleanup='pending')
    try:
        with private_server.private(args, local), ExitStack() as stack:
            state.update(endpoints=local['endpoints'], region=local['region'])
            endpoint, = state['endpoints']
            for _ in range(2):
                permissions.prepare(state, endpoint, state['region'])
            nodes = [stack.enter_context(discovery.connect(endpoint, f, state['requests'])) for f in state['fixtures']]
            exercise(state, nodes)
    finally:
        state.update({k: v for k, v in local.items() if k != 'requests'})
        state['cleanup'] = 'passed' if local.get('private_disks_removed') else 'failed'
    state.update(status='passed', phase='finished')


def verify(data):
    jobs = data['jobs']
    requests = data['requests']
    offset = data['schedule']
    queued = requests[offset:offset+2]
    require_http_overlap(queued)
    require(len(jobs) == 2 and jobs[0]['queued']['id'] != jobs[1]['queued']['id']
            and jobs[0]['bridge'] != jobs[1]['bridge'], 'Missing independent schedules')
    for i, (fixture, job) in enumerate(zip(data['fixtures'], jobs, strict=True)):
        root = fixture['namespace'] + '/tables/events/'
        location = '/iceberg/v1/' + fixture['warehouse'] + '/namespaces/' + root
        final = job['final']
        require(job['root'] == root and job['health'] == 'HEALTHY'
                and job['source'] == revisions.source(fixture, str(i), fixture['metadata_location'])
                and job['bridge']['external-table-uuid'] == fixture['table_uuid']
                and job['bridge']['external-table'] == 'events_' + str(i)
                and job['bridge']['metadata-location'] == fixture['metadata_location'].split('/', 3)[-1]
                and final['table_bucket'] == fixture['warehouse'] and final['namespace'] == fixture['namespace']
                and final['job_id'] == job['queued']['id'] and final['operation'] == 'DELETE'
                and final['deleted_object_count'] == final['deleted_metadata_file_count'] == 0
                and (final['status'] in ('QUEUED', 'FAILED') if not i
                     else final['status'] == 'SUCCESSFUL' and final['worker_id'] == 'worker-1'),
                'Unexpected queue or deletion state')
        require(sum(r['path'] == location + 'maintenance/scheduler/run' and r['status'] == 200 for r in queued) == 1,
                'Missing schedule')
        for route, method, codes in [('catalog/external', 'GET', [200]), ('catalog/diagnostics', 'GET', [200]),
                                     ('maintenance/config', 'PUT', [200] if i else [200, 200]),
                                     ('maintenance/worker/run', 'POST', [200 if i else 409])]:
            require([r['status'] for r in requests if r['path'] == location + route and r['method'] == method] == codes,
                    'Missing scoped maintenance receipt')


def complete(data, history):
    try:
        verify(data)
        process, = data['processes']
        return (data['case'] == 'parallel-queues' and data['status'] == data['cleanup'] == 'passed'
                and data['phase'] == 'finished' and data['private_disks_removed'] and not data.get('failure')
                and data['requests'] == history and http_receipts(history) and process['returncode'] == 0
                and all(process['ready_ns'] < r['monotonic_end_ns'] < process['stopped_ns'] for r in history)
                and all(two_snapshot_history(f, data['endpoints'], 1) for f in data['fixtures']))
    except (KeyError, TypeError, ValueError, AttributeError, IndexError, SmokeFailure):
        return False
