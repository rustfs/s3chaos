"""Exercise a paused scheduler, queue lease expiry and competing conditional workers."""

from datetime import timedelta
import re
from time import sleep
from urllib.parse import urlsplit

from protocol.cross_node import require
from . import catalog, commits, revisions
from .catalog import rest
from .evidence import seeded_table_complete
from .heartbeat import digest, timestamp
from .operators import managed_resource
from .smoke import SmokeFailure, step
from .warehouse_trace import require_http_overlap


TIMEOUT = 3
SCHEDULERS = ('scheduler-a', 'scheduler-b', 'scheduler-c')
WORKERS = ('worker-a', 'worker-b')
RETENTION = (0, 16)


def policy(base, active, paused, retention=None):
    config = dict(base, **{'worker-lease-timeout-seconds': TIMEOUT, 'background-enabled': active,
                           'worker-paused': paused, 'delete-enabled': False})
    if retention is not None:
        config['retain-recent-metadata-files'] = retention
    return config


def condition(worker, identifier):
    return {'worker-id': worker, 'expected-job-id': identifier, 'expected-attempt': 0}


def summary(report, state):
    job = report['job']
    require(job['table_bucket'] == state['warehouse'] and job['namespace'] == state['namespace']
            and job['table'] == 'events' and job['config_source'] == 'TABLE_OVERRIDE'
            and job['operation'] == 'DRY_RUN' and job['deleted_metadata_file_count'] == job['deleted_object_count'] == 0
            and re.fullmatch('[A-Za-z0-9_-]+', job['job_id']), 'scheduler changed table identity or deleted files')
    return {k: job[k] for k in ('job_id', 'scheduler-id', 'scheduled-at', 'status', 'attempt', 'worker_id',
                                 'started_at', 'finished_at', 'failure_reason')} | {
        'action': report['audit-events'][-1]['action'], 'operation': job['operation'],
        'deleted_metadata_file_count': job['deleted_metadata_file_count'], 'deleted_object_count': job['deleted_object_count']}


def validate(result):
    paused, queue, expired, retry, done = (result[k] for k in ('paused', 'queue', 'expired', 'replacement', 'completed'))
    for job in (paused, queue, expired, retry, done):
        require(re.fullmatch('[A-Za-z0-9_-]+', job['job_id']) and job['operation'] == 'DRY_RUN'
                and job['deleted_metadata_file_count'] == job['deleted_object_count'] == 0,
                'invalid scheduler job evidence')
    require(len({paused['job_id'], queue['job_id'], retry['job_id']}) == 3 and paused['scheduler-id'] == SCHEDULERS[0]
            and paused['status'] == 'PAUSED' and paused['action'] == 'SCHEDULER_CONTROL'
            and paused['failure_reason'] == 'background maintenance worker is paused'
            and not paused['attempt'] and not paused['worker_id'], 'paused scheduler claimed work')
    for job, names in ((queue, SCHEDULERS[:2]), (retry, SCHEDULERS[2:])):
        require(job['status'] == 'QUEUED' and job['scheduler-id'] in names and job['attempt'] == 0
                and job['action'] == 'SCHEDULER_QUEUED' and not any(job[k] for k in (
                    'worker_id', 'started_at', 'finished_at', 'failure_reason')), 'scheduler failed to queue fresh work')
    start, nano = timestamp(queue['scheduled-at'])
    require(expired == dict(queue, status='FAILED', failure_reason='maintenance scheduler lease expired',
                            action='SCHEDULER_LEASE_EXPIRED', finished_at=expired['finished_at'])
            and (start + timedelta(seconds=TIMEOUT), nano) <= timestamp(expired['finished_at'])
            <= timestamp(retry['scheduled-at']), 'stale scheduler job missing its expiry audit')
    winner = done['worker_id']
    require(winner in WORKERS and done == dict(retry, status='SUCCESSFUL', attempt=1, worker_id=winner,
            started_at=done['started_at'], finished_at=done['finished_at'], action='WORKER_SUCCEEDED')
            and timestamp(retry['scheduled-at']) <= timestamp(done['started_at']) <= timestamp(done['finished_at']),
            'worker did not complete exactly the replacement job')
    for key in ('scheduler_calls', 'worker_calls'):
        calls = result[key]
        require(len(calls) == 2 and min(c['end_ns'] for c in calls) > max(c['start_ns'] for c in calls),
                'scheduler or worker calls never overlapped')
    require([c['status'] for c in result['worker_calls']] == [200 if w == winner else 409 for w in WORKERS]
            and all(c['job'] == queue['job_id'] for c in result['scheduler_calls']),
            'scheduler duplicated work or both workers claimed the same job')
    for actual, job, status, action in zip(result['observations'], (paused, queue, done),
            ('PAUSED', 'QUEUED', 'READY'),
            ('RESUME_MAINTENANCE_WORKER', 'RUN_MAINTENANCE_WORKER', 'NO_ACTION_REQUIRED'), strict=True):
        require(actual == dict(status=status, actions=[action], job=job['job_id'], state=job['status'],
                               worker=job['worker_id'], attempt=job['attempt']),
                'scheduler observation disagrees with the active job')


def validate_plans(result, state):
    original, candidate = result['original'], result['candidate']
    for location in (original, candidate):
        address = urlsplit(location)
        require(address.scheme == 's3' and address.netloc == state['warehouse']
                and address.path.endswith('.metadata.json') and not address.query and not address.fragment
                and address.path.split('/')[-5:-1] == [state['namespace'], 'tables', 'events', 'metadata'],
                'maintenance metadata outside owned table')
    detached = urlsplit(candidate).path[1:]
    current = urlsplit(original).path[1:]
    directory = current.rsplit('/', 1)[0] + '/'
    require(current != detached and result['republished'] == candidate, 'missing metadata readback')
    previous = None
    for limit, plan in zip(RETENTION, result['plans'], strict=True):
        job = plan['job']
        retained = plan['retained']
        candidates = [] if limit else [detached]
        require(job['job_id'] and job['job_id'] != previous and job['status'] == 'SUCCESSFUL' and not job['failure_reason']
                and all(re.fullmatch(re.escape(directory) + r'[\w-]+\.metadata\.json', name) for name in retained)
                and job['worker_id'] == WORKERS[0] and job['attempt'] == 1 and job['operation'] == 'DRY_RUN'
                and job['action'] == 'WORKER_SUCCEEDED' and job['deleted_metadata_file_count'] == job['deleted_object_count'] == 0
                and plan['retain'] == limit and plan['candidates'] == candidates and plan['current'] == current
                and not plan['objects'] and current in retained and (detached in retained) == bool(limit)
                and len(set(retained)) == len(retained) and len(retained) >= 3,
                'maintenance policy changed the wrong candidates or deleted files')
        previous = job['job_id']
    first, second = result['plans']
    require(sorted(first['retained'] + [detached]) == sorted(second['retained']),
            'dry run changed the table metadata inventory')


def run(nodes, state):
    path = state['namespace'] + '/tables/events/maintenance/'
    config = path + 'config'
    jobs = path + 'jobs/'
    worker = path + 'worker/run'
    with step('seed the scheduled table'):
        catalog.seed(nodes[0], state)
        base = rest(nodes[0], config)
        result = state['scheduler'] = {'base': base, 'observations': [], 'plans': []}

    def configure(active, paused, retention=None):
        desired = policy(base, active, paused, retention)
        rest(nodes[0], config, 'PUT', desired)
        require(rest(nodes[1], config) == desired, 'another node saw a different maintenance policy')
        scheduler = rest(nodes[2], path + 'scheduler')
        require(scheduler['config_source'] == 'TABLE_OVERRIDE' and scheduler['worker_paused'] is paused
                and scheduler['background_enabled'] is active and not scheduler['delete_enabled']
                and scheduler['table_bucket'] == state['warehouse'] and scheduler['namespace'] == state['namespace']
                and scheduler['table'] == 'events', 'scheduler did not follow the table policy')

    def observe():
        scheduler = rest(nodes[3], path + 'scheduler')
        job = scheduler['current_job']
        result['observations'].append(dict(status=scheduler['status'], actions=scheduler['recommended_actions'],
                                           job=job['job_id'], state=job['status'], worker=job['worker_id'],
                                           attempt=job['attempt']))

    def schedule(i, status='QUEUED'):
        response = rest(nodes[i], path + 'scheduler/run', 'POST', {'scheduler-id': SCHEDULERS[i]})
        report = response['report']
        require(report['job']['status'] == response['scheduler']['status'] == status,
                'scheduler status differs from job state')
        summary(report, state)
        return {'job': report['job']['job_id'], 'report': report}

    def claim(i):
        try:
            return {'report': rest(nodes[i], worker, 'POST', condition(WORKERS[i], replacement)), 'status': 200}
        except SmokeFailure as exc:
            if exc.evidence.get('status') != 409 or exc.evidence.get('error_type') != 'CommitFailedException':
                raise
            return {'status': 409}

    with step('exercise scheduler leases and conditional claims'), managed_resource(
            state, 'policy', lambda: configure(False, True)) as mutate:
        mutate(configure, True, True)
        result['paused'] = summary(mutate(schedule, 0, 'PAUSED')['report'], state)
        observe()
        mutate(configure, True, False)
        calls = mutate(commits.overlap, [lambda: schedule(0), lambda: schedule(1)])
        require_http_overlap(state['requests'][-2:])
        first, other = [c.pop('report') for c in calls]
        result['scheduler_calls'] = calls
        result['queue'] = summary(first, state)
        stale = first['job']['job_id']
        require(first == other == rest(nodes[3], jobs + stale), 'scheduler published duplicate jobs')
        observe()
        sleep(TIMEOUT + 0.25)
        next_job = mutate(schedule, 2)['report']
        result['replacement'] = summary(next_job, state)
        replacement = next_job['job']['job_id']
        expired = rest(nodes[3], jobs + stale)
        result['expired'] = summary(expired, state)
        denial = mutate(rest, nodes[1], worker, 'POST', condition('stale-worker', stale), status=409)
        require(denial['error']['type'] == 'CommitFailedException' and rest(nodes[0], jobs + 'current') == next_job,
                'expired claim changed the active job')
        calls = mutate(commits.overlap, [lambda: claim(0), lambda: claim(1)])
        require_http_overlap(state['requests'][-2:])
        require(sorted(c['status'] for c in calls) == [200, 409], 'conditional worker claim had no unique owner')
        terminal = next(c.pop('report') for c in calls if c['status'] == 200)
        result['worker_calls'] = calls
        result['completed'] = summary(terminal, state)
        observe()
        validate(result)
        replay = mutate(rest, nodes[2], worker, 'POST', condition(result['completed']['worker_id'], replacement))
        require(replay == terminal == rest(nodes[3], jobs + replacement) == rest(nodes[2], jobs + 'current')
                and rest(nodes[1], jobs + stale) == expired, 'replay changed a terminal job or repeated its attempt')

        # Roll back a property-only commit so a real, unreferenced metadata file can enter the cleanup plan.
        table = state['namespace'] + '/tables/events'
        pointer = table + '/metadata-location'
        result['original'] = catalog.owned_metadata(catalog.load(nodes[0], state), state)
        change = mutate(rest, nodes[0], table, 'POST', revisions.update(state, 'retention'))
        head = rest(nodes[1], pointer)
        result['candidate'] = catalog.owned_metadata(catalog.load(nodes[2], state), state)
        require(change['metadata-location'] == head['metadata-location'] == result['candidate'],
                'property update published unexpected metadata')
        rollback = {'metadata-location': result['original'], 'version-token': head['version-token']}
        restored = mutate(rest, nodes[0], table + '/catalog/rollback', 'POST', rollback)
        result['rollback_sha256'] = digest(rollback)
        require(restored['metadata-location'] == result['original'], 'rollback did not restore the original table')
        for limit in RETENTION:
            mutate(configure, True, False, limit)
            queued = mutate(schedule, 0)
            report = mutate(rest, nodes[0], worker, 'POST', condition(WORKERS[0], queued['job']))
            require(report == rest(nodes[1], jobs + queued['job']) and report['job']['job_id'] == queued['job'],
                    'different maintenance job was executed')
            result['plans'].append(dict(job=summary(report, state), retain=report['job']['retain_recent_metadata_files'],
                                        current=urlsplit(report['current_metadata_location']).path.lstrip('/'),
                                        candidates=report['cleanup_candidate_locations'],
                                        retained=report['retained_metadata_locations'],
                                        objects=report['cleanup-object-candidate-locations']))
        publish = {'metadata-location': result['candidate'], 'version-token': restored['version-token']}
        mutate(rest, nodes[0], pointer, 'PUT', publish)
        result['publish_sha256'] = digest(publish)
        table = catalog.load(nodes[3], state)
        require(table.properties.get('s3chaos-source') == 'retention', 'dry run changed the candidate metadata')
        result['republished'] = catalog.owned_metadata(table, state)
        validate_plans(result, state)
    commits.readback(nodes, state)


def complete(data, requests):
    try:
        if (not seeded_table_complete(data, requests, 'scheduler', 1) or requests != data['requests']
                or data['operator_cleanup'] != {'policy': 'passed'}):
            return False
        result = data['scheduler']
        validate(result)
        validate_plans(result, data)
        hosts = [urlsplit(e).netloc for e in data['endpoints']]
        root = f"/iceberg/v1/{data['warehouse']}/namespaces"
        ns = root + '/' + data['namespace']
        tables = ns + '/tables'
        table = tables + '/events'
        path = table + '/maintenance/'
        jobs = path + 'jobs/'
        worker = path + 'worker/run'
        cursor = 0

        def call(i, method, route, status=200, body=None):
            nonlocal cursor
            item = requests[cursor]
            cursor += 1
            require((item['node'], item['method'], item['path'], item['status']) == (hosts[i], method, route, status)
                    and (body is None or item['request_sha256'] == digest(body))
                    and (status != 409 or item['error_type'] == 'CommitFailedException'), 'missing scheduler request')

        def configure(active, paused, retention=None):
            call(0, 'PUT', path + 'config', body=policy(result['base'], active, paused, retention))
            call(1, 'GET', path + 'config')
            call(2, 'GET', path + 'scheduler')

        def order(count):
            if count == 2:
                require_http_overlap(requests[cursor:cursor + count])
            group = [hosts.index(item['node']) for item in requests[cursor:cursor + count]]
            require(sorted(group) == list(range(count)), 'missing concurrent maintenance request')
            return group

        call(0, 'POST', root)
        call(0, 'GET', ns)
        call(0, 'POST', tables)
        for method in ('GET', 'POST', 'POST', 'GET'):
            call(0, method, table)
        call(0, 'GET', path + 'config')
        configure(True, True)
        call(0, 'POST', path + 'scheduler/run', body={'scheduler-id': SCHEDULERS[0]})
        call(3, 'GET', path + 'scheduler')
        configure(True, False)
        for i in order(2):
            call(i, 'POST', path + 'scheduler/run', body={'scheduler-id': SCHEDULERS[i]})
        stale, replacement = result['queue']['job_id'], result['replacement']['job_id']
        call(3, 'GET', jobs + stale)
        call(3, 'GET', path + 'scheduler')
        call(2, 'POST', path + 'scheduler/run', body={'scheduler-id': SCHEDULERS[2]})
        call(3, 'GET', jobs + stale)
        call(1, 'POST', worker, 409, condition('stale-worker', stale))
        call(0, 'GET', jobs + 'current')
        for i in order(2):
            call(i, 'POST', worker, result['worker_calls'][i]['status'], condition(WORKERS[i], replacement))
        call(3, 'GET', path + 'scheduler')
        call(2, 'POST', worker, body=condition(result['completed']['worker_id'], replacement))
        call(3, 'GET', jobs + replacement)
        call(2, 'GET', jobs + 'current')
        call(1, 'GET', jobs + stale)
        call(0, 'GET', table)
        call(0, 'POST', table, body=revisions.update(data, 'retention'))
        call(1, 'GET', table + '/metadata-location')
        call(2, 'GET', table)
        call(0, 'POST', table + '/catalog/rollback')
        require(requests[cursor-1]['request_sha256'] == result['rollback_sha256'], 'wrong rollback request')
        for limit, plan in zip(RETENTION, result['plans'], strict=True):
            configure(True, False, limit)
            identifier = plan['job']['job_id']
            call(0, 'POST', path + 'scheduler/run', body={'scheduler-id': SCHEDULERS[0]})
            call(0, 'POST', worker, body=condition(WORKERS[0], identifier))
            call(1, 'GET', jobs + identifier)
        call(0, 'PUT', table + '/metadata-location')
        require(requests[cursor-1]['request_sha256'] == result['publish_sha256'] != result['rollback_sha256'],
                'wrong metadata publication')
        call(3, 'GET', table)
        configure(False, True)
        for i in order(4):
            call(i, 'GET', table)
        for route in (ns, tables, table):
            call(0, 'GET', route)
        for route in (table, ns):
            call(0, 'DELETE', route, 204)
            call(0, 'HEAD', route, 404)
        return cursor == len(requests)
    except (IndexError, KeyError, TypeError, ValueError, AttributeError, OverflowError, SmokeFailure):
        return False
