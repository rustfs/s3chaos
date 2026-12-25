"""Exhaust a scheduled DELETE's attempt budget without editing its maintenance records."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import timedelta
import re
import sys
from time import sleep
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import OWNER, client, require
from protocol.s3 import restart as private_server
from . import catalog, commits, discovery, heartbeat, quarantine, records, restart, scheduler, worker_takeover
from .buckets import finish_mutation
from .catalog import rest
from .evidence import checksum, http_receipts, two_snapshot_history
from .smoke import SmokeFailure, step

POLICY = {'quarantine-enabled': True, 'quarantine-retention-seconds': 3600,
          'max-retry-attempts': 2, 'retry-initial-backoff-seconds': 2, 'retry-max-backoff-seconds': 2,
          'delete-enabled': True, 'retain-recent-metadata-files': 0, 'background-enabled': True, 'worker-paused': False}
QUEUE = {'scheduler-id': 'exhaust'}
RETRY = quarantine.command('RETRY')
RESCHEDULE = 'operator-retry'


def claim(identifier, number):
    return scheduler.condition('attempt-' + str(number), identifier) | {'expected-attempt': number - 1}


def summary(data, report):
    job = report['job']
    require(job['table_bucket'] == data['warehouse'] and job['namespace'] == data['namespace']
            and job['table'] == 'events' and job['job_id'] == data['job_id'] and job['operation'] == 'DELETE'
            and job['quarantine-enabled'] and job['max-retry-attempts'] == POLICY['max-retry-attempts']
            and job['deleted_metadata_file_count'] == 0 and report['deletable-object-locations'] == [data['key']]
            and not report['deletable_metadata_locations'], 'maintenance policy, identity or file scope changed')
    events = report['audit-events']
    row = {k: job[k] for k in ('job_id', 'worker_id', 'attempt', 'status', 'started_at', 'finished_at',
            'failure_reason', 'quarantined_object_count', 'next-retry-after', 'deleted_object_count')} | {
        'actions': [e['action'] for e in events], 'event': events[-1]}
    if events[-1]['action'] == 'WORKER_FAILED':
        row['started_event'] = events[-2]
    return row


def prepare(node, data, path):
    from .file_cleanup import object_call, plan

    node.create_namespace(data['namespace'], {OWNER: data['run_id']})
    catalog.seed(node, data)
    data['pointer'] = rest(node, data['namespace'] + '/tables/events/metadata-location')
    with commits.loaded(node, data) as table:
        require(catalog.owned_metadata(table, data) == data['pointer']['metadata-location'], 'wrong metadata owner')
    source, = data['history'][0]['files']
    key = data['key'] = data['prefix'] + 'events/data/' + str(uuid4()) + '.parquet'
    with closing(client('s3', data['endpoints'][0], data)) as s3:
        payload = object_call(data, s3, 'get_object', urlsplit(source).path[1:])
        object_call(data, s3, 'put_object', key, body=payload)
    young = plan(node, path, data, 'young')
    require(young['candidates'] == [key] and not young['objects'], 'missing detached Parquet candidate')
    print('Waiting for the reported file safety window:', young['safety'], 'seconds', file=sys.stderr, flush=True)
    sleep(young['safety'] + 3)
    data['policy'] = rest(node, path + 'config') | POLICY
    rest(node, path + 'config', 'PUT', data['policy'])
    require(rest(node, path + 'config') == data['policy'], 'retry policy changed')
    queued = rest(node, path + 'scheduler/run', 'POST', QUEUE)
    report = queued['report']
    identifier = data['job_id'] = report['job']['job_id']
    require(re.fullmatch('[A-Za-z0-9_-]+', identifier) and report['job']['status'] == queued['scheduler']['status'] == 'QUEUED'
            and report['job']['attempt'] == 0 and rest(node, path + 'jobs/' + identifier) == report,
            'missing scheduled DELETE')
    data['queued'] = summary(data, report)
    return report, payload


def fault(process, data, restore):
    key = quarantine.retry_target(data)
    process.result['requests'] = len(data['requests'])
    with finish_mutation():
        process.stop(abrupt=True)
        try:
            data['moves'].append(records.move(process, key, 'metadata', restore=restore))
        finally:
            process.start()


def fail_attempt(node, observer, data, path, previous, number):
    identifier = data['job_id']
    named = path + 'jobs/' + identifier
    request = claim(identifier, number)
    attempt = dict(polls=[])
    data['attempts'].append(attempt)
    observed = previous
    with ThreadPoolExecutor(max_workers=1) as pool:
        call = pool.submit(rest, node, path + 'worker/run', 'POST', request, status=404)
        # Reserve one GET for a poll that read the old report just as the worker finished.
        for _ in range(heartbeat.MAX_POLLS - 1):
            observed = rest(observer, named)
            if observed != previous:
                break
            attempt['polls'].append('PREVIOUS')
            if call.done():
                break
        require(call.result()['error']['type'] == 'NoSuchResourceException', 'expected a missing metadata error')
    if observed == previous:
        observed = rest(observer, named)
        require(observed['job']['status'] == 'FAILED', 'observer missed the terminal report after worker failure')
    job = observed['job']
    attempt['polls'].append(job['status'])
    failed = rest(node, named)
    attempt['failed'] = row = summary(data, failed)
    if job['status'] == 'RUNNING':
        attempt['running'] = summary(data, observed)
        require(job['attempt'] == number and job['worker_id'] == request['worker-id']
                and observed['audit-events'] == failed['audit-events'][:-1], 'foreign active attempt')
    else:
        # A conditional worker can hold the table lock through failure, blocking the observer's GET.
        require(job['status'] == 'FAILED' and observed == failed, 'observer missed the current failed attempt')
        attempt['failed_poll_sha256'] = checksum(summary(data, observed))
    require(row['attempt'] == number and row['worker_id'] == request['worker-id'] and row['status'] == 'FAILED'
            and isinstance(job['lease_id'], str) and job['lease_id'].strip()
            and job['lease_id'] == failed['job']['lease_id'] != previous['job']['lease_id']
            and row['failure_reason'] == reason(data) and failed['audit-events'][:-2] == previous['audit-events']
            and row['actions'][-2:] == ['WORKER_STARTED', 'WORKER_FAILED']
            and rest(node, path + 'worker/run', 'POST', request) == failed
            and rest(observer, path + 'jobs/current') == failed and rest(observer, path + 'jobs/latest') == failed,
            'worker failed for the wrong reason or replay changed the attempt')
    return failed


def reason(data):
    return 'table catalog entry not found: current metadata object ' + quarantine.retry_target(data).split('/', 1)[1]


def exhaust(node, peer, data, path, queued):
    identifier = data['job_id']
    named = path + 'jobs/' + identifier
    require(rest(node, named) == queued, 'restart changed the queued job')
    failed = fail_attempt(node, peer, data, path, queued, 1)
    ready = rest(peer, path + 'scheduler')
    data['backoff'] = ready['status']
    require(ready['status'] == 'RETRY_DEFERRED' and ready['current_job']['job_id'] == identifier,
            'failed worker omitted its retry delay')
    early = rest(node, path + 'worker/run', 'POST', claim(identifier, 2), status=409)
    require(early['error']['type'] == 'CommitFailedException' and rest(peer, named) == failed,
            'premature retry changed the failed job')
    sleep(POLICY['retry-initial-backoff-seconds'] + 0.25)
    last = fail_attempt(node, peer, data, path, failed, 2)
    inspection = rest(peer, named + '/quarantine', 'POST', quarantine.INSPECT)
    current = rest(node, path + 'scheduler')
    require(current == inspection['scheduler'] and inspection['report'] == last
            and current['current_job']['job_id'] == identifier, 'inspection observed a different job')
    data['isolation'] = dict(status=current['status'], **current['quarantine'])
    return last


def check_replacement(data):
    fresh = data[RESCHEDULE]
    require(re.fullmatch('[a-zA-Z0-9_-]+', fresh['job_id']) and fresh['job_id'] != data['job_id']
            and fresh['scheduler-id'] == RESCHEDULE and fresh['status'] == 'QUEUED' and fresh['attempt'] == 0
            and all(fresh[k] is None for k in ('worker_id', 'started_at', 'finished_at', 'failure_reason'))
            and fresh['actions'] == ['PLANNED', 'SCHEDULER_QUEUED'] and fresh['deleted'] == []
            and fresh['deleted_object_count'] == 0 and fresh['objects'] == [data['key']],
            'replacement DELETE changed job identity, initial state or file scope')


def retry_released(node, data, path, released):
    identifier = data['job_id']
    named = path + 'jobs/' + identifier
    # RETRY clears quarantine, but it does not replenish the original job's attempt budget.
    stale = rest(node, path + 'worker/run', 'POST', claim(identifier, 3), status=409)
    require(stale['error']['type'] == 'CommitFailedException' and rest(node, named) == released,
            'exhausted attempt was accepted after release')
    successor = worker_takeover.queue(node, data, path, RESCHEDULE)
    check_replacement(data)
    request = scheduler.condition(RESCHEDULE, successor)
    completed = rest(node, path + 'worker/run', 'POST', request)
    data['completed'] = worker_takeover.capture(completed, data)
    job = completed['job']
    data['completed'].update(quarantined_object_count=job['quarantined_object_count'],
                             event=completed['audit-events'][-1])
    require(rest(node, path + 'worker/run', 'POST', request) == completed
            and all(rest(node, path + 'jobs/' + k) == completed for k in (successor, 'current', 'latest'))
            and rest(node, named) == released, 'operator retry changed the old report or was executed twice')


def retry(node, data, path, last, payload):
    from .file_cleanup import object_call

    identifier = data['job_id']
    named = path + 'jobs/' + identifier
    require(rest(node, named) == last and rest(node, data['namespace'] + '/tables/events/metadata-location') == data['pointer'],
            'repair lost the original job or metadata pointer')
    commits.readback([node], data)
    with closing(client('s3', data['endpoints'][0], data)) as s3:
        require(object_call(data, s3, 'get_object', data['key']) == payload, 'failed worker changed its candidate')
        blocked = rest(node, path + 'worker/run', 'POST', claim(identifier, 3), status=409)
        require(blocked['error']['type'] == 'CommitFailedException' and rest(node, named) == last,
                'worker retried before the operator decision')
        data['before_decision'] = 409
        if not data['isolation']['active']:
            refusal = rest(node, named + '/quarantine', 'POST', RETRY, status=409)['error']
            data['retry_rejection'] = dict(status=409, reason=refusal.get('message') == quarantine.NO_QUARANTINE)
            require(refusal['type'] == 'CommitFailedException' and data['retry_rejection']['reason']
                    and rest(node, named) == last, 'unexpected retry rejection')
            raise SmokeFailure('DELETE failed twice with one eligible object but the scheduler did not quarantine it')
        action = rest(node, named + '/quarantine', 'POST', RETRY)
        released = action['report']
        data['released'] = summary(data, released)
        require(action['action'] == 'RETRY' and action['scheduler']['status'] == 'READY'
                and not action['scheduler']['quarantine']['active']
                and released['audit-events'][:-1] == last['audit-events'] and rest(node, named) == released,
                'operator retry lost job history')
        retry_released(node, data, path, released)
        object_call(data, s3, 'get_object', data['key'], 404)
    commits.readback([node], data)
    verify(data)


def run(args, data):
    require(not args.endpoint and not args.warehouse, 'automatic quarantine requires a private process')
    host = {'requests': 0}
    run_id = uuid4().hex
    bucket = 'quarantine-' + run_id
    data.update(run_id=run_id, warehouse=bucket, namespace='s3chaos_' + run_id, prefix=f'test-{run_id}/',
                location=f's3://{bucket}/test-{run_id}/events', history=[], requests=restart.Exchanges(),
                fixtures=[dict(warehouse=bucket)], attempts=[], moves=[], observations=[], plans={},
                status='running', phase='boot', cleanup='pending')
    path = data['namespace'] + '/tables/events/maintenance/'
    try:
        with private_server.private(args, host) as process:
            endpoint, = host['endpoints']
            data.update(endpoints=[endpoint], region=host['region'])

            def connect():
                return closing(discovery.connect(endpoint, data, data['requests']))

            with step('queue a real delete with one eligible file'):
                restart.bucket(data, True)
                with connect() as node:
                    queued, payload = prepare(node, data, path)
            data['phase'] = 'exhaust'
            with step('exhaust one conditional worker through repeatable storage failures'):
                fault(process, data, False)
                try:
                    restart.bucket(data, False)
                    with connect() as node, connect() as peer:
                        last = exhaust(node, peer, data, path, queued)
                finally:
                    fault(process, data, True)
            data['phase'] = 'retry'
            with step('inspect automatic isolation, release and retry after repair'):
                restart.bucket(data, False)
                with connect() as node:
                    retry(node, data, path, last, payload)
    finally:
        data.update({k: host[k] for k in ('processes', 'private_disks_removed', 'binary_sha256') if k in host})
        data['cleanup'] = 'passed' if host.get('private_disks_removed') else 'failed'
    data.update(status='passed', phase='finished')


def verify(data):
    identifier, key = data['job_id'], data['key']
    queued, released, completed = (data[k] for k in ('queued', 'released', 'completed'))
    actions = ['PLANNED', 'SCHEDULER_QUEUED']
    require(re.fullmatch('[a-zA-Z0-9_-]+', identifier) and all(data['policy'][k] == v for k, v in POLICY.items())
            and queued['job_id'] == identifier and queued['status'] == 'QUEUED' and queued['actions'] == actions
            and queued['event']['actor'] == 'SCHEDULER' and queued['event']['action'] == 'SCHEDULER_QUEUED'
            and queued['attempt'] == queued['quarantined_object_count'] == queued['deleted_object_count'] == 0
            and data['backoff'] == 'RETRY_DEFERRED' and data['before_decision'] == 409
            and not data.get('retry_rejection'), 'incomplete queue, retry delay or pre-release rejection')
    attempts = data['attempts']
    require(len(attempts) == 2, 'expected two failed worker attempts')
    for i, attempt in enumerate(attempts, 1):
        row = attempt['failed']
        started, finished = row['started_event'], row['event']
        polls = attempt['polls']
        require(1 <= len(polls) <= heartbeat.MAX_POLLS and polls[:-1] == ['PREVIOUS'] * (len(polls) - 1)
                and polls[-1] in ('RUNNING', 'FAILED') and (polls[-1] == 'RUNNING') == ('running' in attempt)
                and (polls[-1] == 'FAILED') == ('failed_poll_sha256' in attempt),
                'invalid job polling history')
        if 'running' in attempt:
            running = attempt['running']
            require(running['status'] == 'RUNNING' and running['actions'] == actions + ['WORKER_STARTED']
                    and type(running['attempt']) is int
                    and all(running[k] == row[k] for k in ('job_id', 'worker_id', 'attempt', 'started_at'))
                    and checksum(running['event']) == checksum(started)
                    and not running['finished_at'] and not running['failure_reason'],
                    'not the same active worker')
        else:
            require(attempt['failed_poll_sha256'] == checksum(row), 'failed poll differs from the persisted attempt')
        actions += ['WORKER_STARTED', 'WORKER_FAILED']
        require(type(row['deleted_object_count']) is int and type(row['quarantined_object_count']) is int
                and all(type(event[key]) is int for event in (started, finished)
                        for key in ('before-quarantined-object-count', 'after-quarantined-object-count')),
                'worker object counts must be integers')
        require(started['actor'] == 'WORKER' and started['action'] == 'WORKER_STARTED'
                and started['timestamp'] == row['started_at'] and started['reason'] is None
                and started['before-status'] == ('QUEUED' if i == 1 else 'FAILED') and started['after-status'] == 'RUNNING'
                and started['before-quarantined-object-count'] == started['after-quarantined-object-count'] == 0,
                'missing start audit for the failed attempt')
        require(row['status'] == 'FAILED' and type(row['attempt']) is int and row['attempt'] == i
                and row['worker_id'] == claim(identifier, i)['worker-id']
                and row['job_id'] == identifier and row['actions'] == actions and row['failure_reason'] == reason(data)
                and row['deleted_object_count'] == 0 and row['quarantined_object_count'] == i - 1
                and finished['actor'] == 'WORKER' and finished['action'] == 'WORKER_FAILED'
                and finished['timestamp'] == row['finished_at'] and finished['reason'] == row['failure_reason']
                and finished['before-status'] == 'RUNNING' and finished['after-status'] == 'FAILED'
                and finished['before-quarantined-object-count'] == 0 and finished['after-quarantined-object-count'] == i - 1
                and heartbeat.timestamp(row['started_at']) <= heartbeat.timestamp(row['finished_at']),
                'wrong failure or missing quarantine audit')
    first, last = (a['failed'] for a in attempts)
    finished, nano = heartbeat.timestamp(first['finished_at'])
    require(heartbeat.timestamp(queued['event']['timestamp']) <= heartbeat.timestamp(first['started_at'])
            and (finished + timedelta(seconds=2), nano) == heartbeat.timestamp(first['next-retry-after'])
            <= heartbeat.timestamp(last['started_at']) and not last['next-retry-after']
            and data['isolation'] == dict(active=True, status='QUARANTINED', enabled=True, source_job_id=identifier,
                                          retention_seconds=3600, quarantined_object_count=1), 'missing automatic quarantine')
    actions.append('QUARANTINE_RETRY')
    require(released['job_id'] == identifier and released['actions'] == actions and released['event']['actor'] == 'OPERATOR'
            and all(released[k] == last[k] for k in ('worker_id', 'started_at', 'finished_at'))
            and released['event']['action'] == 'QUARANTINE_RETRY'
            and released['failure_reason'] == 'maintenance quarantine released for retry by operator: ' + RETRY['reason']
            and released['event']['reason'] == RETRY['reason'] and released['event']['before-quarantined-object-count'] == 1
            and released['event']['after-quarantined-object-count'] == released['quarantined_object_count'] == 0
            and released['attempt'] == 2 and released['status'] == 'FAILED'
            and released['next-retry-after'] is None and released['deleted_object_count'] == 0
            and heartbeat.timestamp(last['finished_at']) <= heartbeat.timestamp(released['event']['timestamp']),
            'operator retry changed the exhausted job')
    check_replacement(data)
    fresh = data[RESCHEDULE]
    require(all(fresh[k] == completed[k] for k in ('job_id', 'scheduler-id', 'scheduled-at', 'objects'))
            and completed['event']['actor'] == 'WORKER' and completed['event']['action'] == 'WORKER_SUCCEEDED'
            and completed['event']['timestamp'] == completed['finished_at']
            and completed['actions'] == fresh['actions'] + ['WORKER_STARTED', 'WORKER_SUCCEEDED']
            and completed['status'] == 'SUCCESSFUL' and completed['worker_id'] == RESCHEDULE
            and completed['attempt'] == 1 and completed['deleted'] == [key] and completed['deleted_object_count'] == 1
            and completed['quarantined_object_count'] == completed['event']['after-quarantined-object-count'] == 0
            and not completed['failure_reason']
            and heartbeat.timestamp(released['event']['timestamp']) <= heartbeat.timestamp(fresh['scheduled-at'])
            <= heartbeat.timestamp(completed['started_at']) <= heartbeat.timestamp(completed['finished_at']),
            'operator retry did not schedule and complete exactly one replacement DELETE')
    young = data['plans']['young']
    require(young['candidates'] == [key] and not young['objects'] and 1 <= young['safety'] <= 1200
            and young['at'] + young['safety'] * 10**9 < data['moves'][0]['at_ns']
            and re.fullmatch(re.escape(data['prefix']) + r'events/data/[0-9a-f-]{36}\.parquet', key),
            'missing eligible orphan')
    source, = data['history'][0]['files']
    requests = data['observations']
    expected = [('get_object', urlsplit(source).path[1:], 200), ('put_object', key, 200),
                ('get_object', key, 200), ('get_object', key, 404)]
    require(re.fullmatch('[0-9a-f]{64}', requests[0]['sha256']), 'missing source object digest')
    previous = 0
    for row, expected_call in zip(requests, expected, strict=True):
        require((row['method'], row['key'], row['status']) == expected_call and row['request_id']
                and row['endpoint'] == data['endpoints'][0] and not row['retries']
                and type(row['at_ns']) is int and previous < row['at_ns']
                and (row['code'] == 'NoSuchKey' and 'sha256' not in row if row['status'] == 404 else
                     row['code'] is None and row['sha256'] == requests[0]['sha256']),
                'incorrect object content or order before or after recovery')
        previous = row['at_ns']


def complete(data, history):
    try:
        endpoint, = data['endpoints']
        bucket, ns = data['warehouse'], data['namespace']
        ids = [r['request_id'] for r in [*history, *data['bucket_requests'], *data['observations']]]
        arn = 'arn:aws:s3tables:us-east-1:123456789012:bucket/' + bucket
        if (data['case'] != 'auto-quarantine' or data['status'] != data['cleanup'] or data['cleanup'] != 'passed'
                or data['phase'] != 'finished' or data['requests'] != history or data['private_disks_removed'] is not True
                or not http_receipts(history) or not all(ids) or len(set(ids)) != len(ids)
                or any(data.get(k) for k in ('failure', 'cleanup_failure', 'failed_readbacks', 'error', 'fixture', 'archives'))
                or data['region'] != 'us-east-1' or not re.fullmatch('http://127[.]0[.]0[.]1:[1-9][0-9]{0,4}', endpoint)
                or not re.fullmatch('[a-f0-9]{64}', data['binary_sha256']) or not two_snapshot_history(data, [endpoint], 2)
                or [(r['operation'], r['arn'], r['status']) for r in data['bucket_requests']] !=
                [('create', arn, 200), ('get', arn, 200), ('get', arn, 200)]):
            return False
        verify(data)
        identifier = data['job_id']
        root = '/iceberg/v1/' + bucket + '/namespaces'
        tables = root + '/' + ns + '/tables'
        table = tables + '/events'
        path = table + '/maintenance/'
        jobs, worker = path + 'jobs/', path + 'worker/run'
        named = jobs + identifier
        ticket = named + '/quarantine'
        process, missing, restored = data['processes']
        require(len({p['pid'] for p in data['processes']}) == 3 and process['request_start'] == 0
                and len(data['moves']) == 2 and restored['returncode'] == 0, 'incorrect restart history')
        cursor = 0

        def call(method, route, body=None, status=200):
            nonlocal cursor
            row = history[cursor]
            cursor += 1
            require((row['node'], row['method'], row['path'], row['status']) ==
                    (urlsplit(endpoint).netloc, method, route, status) and row.get('error_type') == records.ERRORS.get(status)
                    and (body is None or row['request_sha256'] == heartbeat.digest(body))
                    and 0 < process['start_ns'] < process['ready_ns'] < row['monotonic_end_ns'] < process['stopped_ns'],
                    'missing or misplaced worker exchange')
            return row

        def discover():
            require(call('GET', '/iceberg/v1/config')['config'] == dict(warehouse=bucket, prefix=bucket,
                    base=discovery.ROOT, endpoints=discovery.ADVERTISED), 'unexpected discovery')

        def change(index, next_process):
            nonlocal process
            move = data['moves'][index]
            require(process['returncode'] == -9 and next_process['request_start'] == cursor
                    and process['stopped_ns'] < move['at_ns'] < next_process['start_ns']
                    and move == dict(key=quarantine.retry_target(data), drives=4, at_ns=move['at_ns'],
                                     action='restore' if index else 'remove'), 'incorrect storage fault')
            process = next_process
            discover()

        discover()
        call('POST', root)
        call('POST', tables)
        for method in ('GET', 'POST', 'POST', 'GET'):
            call(method, table)
        call('GET', table + '/metadata-location')
        loaded = call('GET', table)
        plan = call('POST', path + 'metadata', {'retain-recent-metadata-files': 0})
        config = call('GET', path + 'config')
        source, copy, retained, deleted = (r['at_ns'] for r in data['observations'])
        young = data['plans']['young']
        require(loaded['monotonic_end_ns'] < source < copy < plan['monotonic_end_ns'] < young['at']
                and young['at'] + young['safety'] * 10**9 < config['monotonic_end_ns'],
                'candidate creation or safety window outside the initial process')
        call('PUT', path + 'config', data['policy'])
        call('GET', path + 'config')
        call('POST', path + 'scheduler/run', QUEUE)
        call('GET', named)
        change(0, missing)
        discover()
        call('GET', named)
        for i, trial in enumerate(data['attempts'], 1):
            posted = False
            request = claim(identifier, i)
            for _ in range(1 + len(trial['polls'])):
                if history[cursor]['method'] == 'POST' and not posted:
                    call('POST', worker, request, 404)
                    posted = True
                else:
                    call('GET', named)
            require(posted, 'worker did not encounter the missing object')
            call('GET', named)
            call('POST', worker, request)
            call('GET', jobs + 'current')
            call('GET', jobs + 'latest')
            if i == 1:
                call('GET', path + 'scheduler')
                call('POST', worker, claim(identifier, 2), 409)
                call('GET', named)
        call('POST', ticket, quarantine.INSPECT)
        call('GET', path + 'scheduler')
        change(1, restored)
        call('GET', named)
        call('GET', table + '/metadata-location')
        loaded = call('GET', table)
        blocked = call('POST', worker, claim(identifier, 3), 409)
        require(loaded['monotonic_end_ns'] < retained < blocked['monotonic_end_ns'],
                'candidate was not read after repair and before the blocked claim')
        call('GET', named)
        call('POST', ticket, RETRY)
        call('GET', named)
        call('POST', worker, claim(identifier, 3), 409)
        call('GET', named)
        successor = data[RESCHEDULE]['job_id']
        call('POST', path + 'scheduler/run', {'scheduler-id': RESCHEDULE})
        call('GET', jobs + successor)
        for _ in range(2):
            call('POST', worker, scheduler.condition(RESCHEDULE, successor))
        for value in (successor, 'current', 'latest', identifier):
            call('GET', jobs + value)
        readback = call('GET', table)
        retry_times = [r['monotonic_end_ns'] for r in history[restored['request_start']:cursor]]
        require(all(a < b for a, b in zip(retry_times, retry_times[1:]))
                and retry_times[-2] < deleted < readback['monotonic_end_ns'],
                'missing deletion after operator retry, replay and persisted job checks')
        return cursor == len(history)
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, SmokeFailure):
        return False
