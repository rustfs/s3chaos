"""Interrupt a real conditional worker at publication on a private four-drive RustFS child."""

from contextlib import closing
from datetime import timedelta
from hashlib import sha256
from http.client import HTTPConnection, RemoteDisconnected
import json
import os
import re
from select import select
import signal
from time import monotonic_ns, sleep
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import OWNER, require
from protocol.s3 import restart as private_server
from . import catalog, commits, discovery, heartbeat, restart, scheduler
from .buckets import finish_mutation
from .catalog import rest
from .evidence import http_receipts, two_snapshot_history
from .smoke import SmokeFailure, step


TIMEOUT = 5
ORIGINAL = 'interrupted'
SUCCESSOR = 'replacement'


def root(bucket):
    return '.rustfs.sys/s3tables/catalog/table-buckets/' + sha256(bucket.encode()).hexdigest() + '/'


def publish(process, data, path, payload, marker, *, headers=None):
    """Observe one signed request and stop the child before a response is readable."""
    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    endpoint, = data['endpoints']
    address = urlsplit(endpoint)
    require(address.hostname == '127.0.0.1' and process.address == address.netloc, 'private endpoint changed')
    body = json.dumps(payload).encode()
    checksum = sha256(body).hexdigest()
    request = AWSRequest(method='POST', url=endpoint + path, data=body,
                         headers={'Content-Type': 'application/json', **(headers or {})})
    credentials = Credentials(os.environ['AWS_ACCESS_KEY_ID'], os.environ['AWS_SECRET_ACCESS_KEY'])
    S3SigV4Auth(credentials, 's3', data['region']).add_auth(request)
    prepared = request.prepare()
    process.result['requests'] = len(data['requests'])
    interrupted = data['interrupted'] = dict(method='POST', path=path, node=address.netloc,
                                             request_sha256=checksum, pid=process.child.pid)
    with closing(HTTPConnection(address.hostname, address.port, timeout=10)) as connection, finish_mutation():
        interrupted['start_ns'] = monotonic_ns()
        connection.request('POST', path, body=prepared.body, headers=dict(prepared.headers))
        interrupted['sent_ns'] = monotonic_ns()
        deadline = monotonic_ns() + 10**10
        while not marker():
            if select([connection.sock], [], [], 0)[0]:
                raise SmokeFailure(f'operation returned HTTP {connection.getresponse().status} before publication')
            require(monotonic_ns() < deadline, 'publication deadline expired')
        interrupted['observed_ns'] = monotonic_ns()
        process.child.send_signal(signal.SIGSTOP)
        try:
            pid, status = os.waitpid(process.child.pid, os.WUNTRACED)
            require(pid == process.child.pid and os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGSTOP,
                    'private process did not pause')
            interrupted['paused_ns'] = monotonic_ns()
            require(not select([connection.sock], [], [], 0)[0], 'operation already returned a response')
        finally:
            process.stop(abrupt=True)
            process.start()
        try:
            connection.getresponse()
        except (RemoteDisconnected, ConnectionResetError) as exc:
            interrupted.update(disconnected_ns=monotonic_ns(), disconnect=type(exc).__name__)
        else:
            raise SmokeFailure('interrupted request returned an HTTP response')


def publication_marker(process, state, pattern, *, new=False):
    result = []
    for disk in process.disks:
        if new:
            key = disk / pattern
        else:
            key, = disk.glob(pattern)
        require(key.resolve() == disk.resolve(strict=True) / key.relative_to(disk), 'foreign publication record')
        result.append(key)
    locations = {p.relative_to(d).as_posix() for d, p in zip(process.disks, result, strict=True)}
    state['marker'], = locations

    def stamp(path):
        try:
            info = path.stat()
        except FileNotFoundError:
            return None
        return info.st_ino, info.st_mtime_ns

    before = state['before'] = [stamp(p) for p in result]
    require(len(before) == 4 and all((item is None) == new for item in before), 'unexpected initial publication state')

    def changed():
        after = [stamp(p) for p in result]
        if all(new and new != old for new, old in zip(after, before, strict=True)):
            state['after'] = after
            return True
        return False

    return changed


def aliases(node, path, report):
    for key in (report['job']['job_id'], 'latest', 'current'):
        require(rest(node, path + 'jobs/' + key) == report, 'named maintenance report differs from its aliases')


def schedule(node, path, state, label):
    result = rest(node, path + 'scheduler/run', 'POST', {'scheduler-id': label})
    entry = scheduler.summary(result['report'], state)
    require(result['scheduler']['status'] == entry['status'] == 'QUEUED' and entry['scheduler-id'] == label
            and entry['attempt'] == 0 and entry['action'] == 'SCHEDULER_QUEUED', 'wrong queue state')
    aliases(node, path, result['report'])
    state[label] = entry
    return entry['job_id']


def setup(node, state, path):
    node.create_namespace(state['namespace'], {OWNER: state['run_id']})
    catalog.seed(node, state)
    original = rest(node, path + 'config')
    config = scheduler.policy(original, True, False)
    config['worker-lease-timeout-seconds'] = TIMEOUT
    rest(node, path + 'config', 'PUT', config)
    require(rest(node, path + 'config') == config, 'maintenance policy changed')
    state['policy'] = config
    commits.readback([node], state)
    return schedule(node, path, state, 'original')


def challenger(identifier):
    return scheduler.condition('challenger', identifier) | {'expected-attempt': 1}


def protect_renewal(node, state, path, named, running, body):
    """Claim only after the original lease deadline and before the renewed deadline."""
    job = running['job']
    receipt = state['renewed'] = dict(before=job['heartbeat_at'], observed_ns=monotonic_ns())
    sleep(TIMEOUT / 2)
    receipt['sent_ns'] = monotonic_ns()
    renewed = rest(node, named + '/heartbeat', 'POST', body)
    updated = renewed['job']
    receipt.update(http_status=200, status=updated['status'], heartbeat_at=updated['heartbeat_at'],
                   event=heartbeat.event_summary(renewed['audit-events'][-1]))
    heartbeat.validate_renewal(receipt)
    require(updated == dict(job, heartbeat_at=updated['heartbeat_at'])
            and renewed['audit-events'][:-1] == running['audit-events'] and rest(node, named) == renewed,
            'renewal did not preserve the original job')
    sleep(TIMEOUT / 2 + 0.2)
    receipt['claim_ns'] = monotonic_ns()
    blocked = rest(node, path + 'scheduler/run', 'POST', {'scheduler-id': 'challenger'})
    require(blocked['scheduler']['status'] == 'BACKPRESSURED' and blocked['report'] == renewed,
            'scheduler took over a renewed lease')
    error = rest(node, path + 'worker/run', 'POST', challenger(job['job_id']), status=409)['error']
    require(error['type'] == 'CommitFailedException' and rest(node, named) == renewed
            and rest(node, path + 'jobs/current') == renewed, 'competing worker changed a renewed lease')
    receipt.update(scheduler='BACKPRESSURED', worker_status=409, checked_ns=monotonic_ns())
    return renewed


def verify_renewal(receipt, started, finished):
    heartbeat.validate_renewal(receipt)
    began, nano = heartbeat.timestamp(started)
    renewed, renewed_nano = heartbeat.timestamp(receipt['heartbeat_at'])
    duration = timedelta(seconds=TIMEOUT)
    require(receipt['before'] == started and (renewed, renewed_nano) < (began + duration, nano)
            and (renewed + duration, renewed_nano) <= heartbeat.timestamp(finished)
            and receipt['scheduler'] == 'BACKPRESSURED' and receipt['worker_status'] == 409
            and 0 < receipt['observed_ns'] < receipt['sent_ns'] < receipt['claim_ns'] < receipt['checked_ns']
            and receipt['observed_ns'] + TIMEOUT * 10**9 < receipt['claim_ns']
            and receipt['checked_ns'] < receipt['sent_ns'] + TIMEOUT * 10**9,
            'takeover attempt outside the renewed lease extension')


def recover(node, state, path, identifier):
    jobs = path + 'jobs/'
    named = jobs + identifier
    interrupted = rest(node, named)
    aliases(node, path, interrupted)
    job = interrupted['job']
    summary = state['running'] = scheduler.summary(interrupted, state)
    require(job['job_id'] == identifier and job['worker_id'] == ORIGINAL and job['status'] == 'RUNNING'
            and job['attempt'] == 1 and job['lease_id'] and job['started_at'] == job['heartbeat_at']
            and summary['action'] == 'WORKER_STARTED', 'worker did not stop in the running state')
    renewal = {'lease-id': job['lease_id'], 'worker-id': ORIGINAL}
    state['renewal_sha256'] = heartbeat.digest(renewal)
    busy = rest(node, path + 'scheduler')
    require(busy['status'] == 'BACKPRESSURED' and busy['current_job']['job_id'] == identifier
            and busy == rest(node, path + 'scheduler'), 'active lease did not block the scheduler')
    blocked = rest(node, path + 'scheduler/run', 'POST', {'scheduler-id': 'blocked'})
    require(blocked['report'] == interrupted and blocked['scheduler'] == busy, 'active lease was taken over')
    state['active'] = busy['status']
    if state['case'] == 'worker-recovery':
        with step('reject competing claims during the lease extension'):
            interrupted = protect_renewal(node, state, path, named, interrupted, renewal)
    state['wait_start'] = monotonic_ns()
    sleep(TIMEOUT + 0.2)
    state['wait_end'] = monotonic_ns()
    available = rest(node, path + 'scheduler')
    require(available['status'] == 'READY' and available['current_job']['job_id'] == identifier
            and rest(node, named) == interrupted, 'expired lease did not become available for recovery')
    state['expired_status'] = available['status']
    if state['case'] == 'expired-heartbeat':
        with step('reject an expired heartbeat before replacement'):
            try:
                result = rest(node, named + '/heartbeat', 'POST', renewal)
            except SmokeFailure as exc:
                require(exc.evidence.get('status') == 409 and exc.evidence.get('error_type') == 'CommitFailedException',
                        'unexpected expired heartbeat rejection')
                state['pre_claim'] = dict(status=409)
                require(rest(node, named) == interrupted, 'expired heartbeat changed the job')
            else:
                state['pre_claim'] = dict(status=200, previous=job['heartbeat_at'], updated=result['job']['heartbeat_at'],
                                          event=result['audit-events'][-1]['action'],
                                          scheduler=rest(node, path + 'scheduler')['status'])
                require(result['job'] == dict(job, heartbeat_at=result['job']['heartbeat_at'])
                        and result['audit-events'][:-1] == interrupted['audit-events'] and rest(node, named) == result,
                        'expired heartbeat changed unrelated job fields')
                interrupted = result
                # Preserve the failure and also collect the independent post-takeover checks.
                sleep(TIMEOUT + 0.2)
                require(rest(node, path + 'scheduler')['status'] == 'READY', 'renewed expired lease did not expire')
    replacement = schedule(node, path, state, 'successor')
    require(replacement != identifier, 'scheduler reused an expired job')
    expired = rest(node, named)
    entry = state['expired'] = scheduler.summary(expired, state)
    require(entry['status'] == 'FAILED' and entry['failure_reason'] == 'maintenance worker lease expired'
            and entry['action'] == 'WORKER_LEASE_EXPIRED' and expired['audit-events'][:-1] == interrupted['audit-events']
            and expired['job']['lease_id'] == job['lease_id'], 'expired worker audit or lease changed')
    for route, request in ((named + '/heartbeat', renewal),
                           (path + 'worker/run', scheduler.condition(ORIGINAL, identifier))):
        error = rest(node, route, 'POST', request, status=409)['error']
        require(error['type'] == 'CommitFailedException' and rest(node, named) == expired, 'stale worker reclaimed the job')
    claim = scheduler.condition(SUCCESSOR, replacement)
    done = rest(node, path + 'worker/run', 'POST', claim)
    require(rest(node, path + 'worker/run', 'POST', claim) == done, 'replacement replay executed work twice')
    aliases(node, path, done)
    state['completed'] = scheduler.summary(done, state)
    require(rest(node, named) == expired and rest(node, path + 'scheduler')['status'] == 'READY',
            'completion changed the expired job or left the scheduler busy')
    commits.readback([node], state)
    verify(state)
    require(state.get('pre_claim', {}).get('status') != 200,
            'RustFS accepted a heartbeat after its worker lease expired')


def run(args, data):
    require(not args.endpoint and not args.warehouse, 'worker interruption requires a private process')
    host = {'requests': 0}
    run_id = uuid4().hex
    bucket = 'worker-' + run_id
    data.update(run_id=run_id, warehouse=bucket, namespace='s3chaos_' + run_id, prefix=f'test-{run_id}/',
                location=f's3://{bucket}/test-{run_id}/events', history=[], requests=restart.Exchanges(),
                status='running', phase='boot', cleanup='pending')
    path = data['namespace'] + '/tables/events/maintenance/'
    try:
        with private_server.private(args, host) as process:
            data.update(endpoints=host['endpoints'], region=host['region'])
            endpoint = data['endpoints'][0]
            with step('schedule a conditional maintenance worker'):
                restart.bucket(data, True)
                with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                    identifier = setup(node, data, path)
            with step('interrupt the worker during publication of RUNNING'):
                route = f'/iceberg/v1/{bucket}/namespaces/' + path + 'worker/run'
                marker = publication_marker(process, data, root(bucket) + '**/maintenance/*/current.json/xl.meta')
                publish(process, data, route, scheduler.condition(ORIGINAL, identifier), marker)
            with step('verify lease expiry, takeover and rejection of stale workers'):
                restart.bucket(data, False)
                with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                    recover(node, data, path, identifier)
    finally:
        data.update({k: host[k] for k in ('processes', 'private_disks_removed', 'binary_sha256') if k in host})
        data['cleanup'] = 'passed' if host.get('private_disks_removed') else 'failed'
    data.update(status='passed', phase='finished')


def verify(state):
    first, running, failed, next_job, done = (state[k] for k in ('original', 'running', 'expired', 'successor', 'completed'))
    require(first['job_id'] != next_job['job_id'] and first['scheduler-id'] == 'original'
            and next_job['scheduler-id'] == 'successor' and first['operation'] == next_job['operation'] == 'DRY_RUN'
            and all(r['attempt'] == r['deleted_object_count'] == r['deleted_metadata_file_count'] == 0
                    and r['status'] == 'QUEUED' and r['action'] == 'SCHEDULER_QUEUED' and not any(
                    r[k] for k in ('worker_id', 'started_at', 'finished_at', 'failure_reason')) for r in (first, next_job)),
            'missing queued worker evidence')
    require(running == dict(first, status='RUNNING', worker_id=ORIGINAL, attempt=1, started_at=running['started_at'],
                            action='WORKER_STARTED')
            and failed == dict(running, status='FAILED', finished_at=failed['finished_at'],
                               failure_reason='maintenance worker lease expired', action='WORKER_LEASE_EXPIRED')
            and done == dict(next_job, status='SUCCESSFUL', worker_id=SUCCESSOR, attempt=1, started_at=done['started_at'],
                             finished_at=done['finished_at'], action='WORKER_SUCCEEDED'),
            'wrong lease or replacement job outcome')
    if state.get('case') == 'worker-recovery':
        verify_renewal(state['renewed'], running['started_at'], failed['finished_at'])
    began, nano = heartbeat.timestamp(running['started_at'])
    require(state['active'] == 'BACKPRESSURED' and state['expired_status'] == 'READY'
            and state['wait_end'] - state['wait_start'] >= TIMEOUT * 10**9
            and heartbeat.timestamp(first['scheduled-at']) <= (began, nano)
            and (began + timedelta(seconds=TIMEOUT), nano) <= heartbeat.timestamp(failed['finished_at'])
            <= heartbeat.timestamp(next_job['scheduled-at']) <= heartbeat.timestamp(done['started_at'])
            <= heartbeat.timestamp(done['finished_at']), 'worker expired or finished outside its lease window')


def verify_interruption(data, history, route, payload, *, index=0):
    start, end = data['processes'][index:index + 2]
    r = data['interrupted']
    boundary = end['request_start']
    finish = data['processes'][index+2]['request_start'] if index+2 < len(data['processes']) else len(history)
    require(start['returncode'] == -9 and (start['request_start'] == 0 or index > 0)
            and end['returncode'] == (0 if index+2 == len(data['processes']) else -9)
            and r['pid'] == start['pid'] != end['pid'] and min(start['pid'], end['pid']) > 0
            and r['method'] == 'POST' and r['node'] == urlsplit(data['endpoints'][0]).netloc and r['path'] == route
            and r['request_sha256'] == heartbeat.digest(payload) and r['disconnect'] in ('ConnectionResetError', 'RemoteDisconnected')
            and 0 <= start['request_start'] < boundary < finish <= len(history) and 0 < start['start_ns'] < start['ready_ns']
            < history[boundary - 1]['monotonic_end_ns'] < r['start_ns'] < r['sent_ns'] < r['observed_ns']
            < r['paused_ns'] < start['stopped_ns'] < end['start_ns'] < end['ready_ns'] < r['disconnected_ns']
            < history[boundary]['monotonic_end_ns'] < end['stopped_ns']
            and all(start['ready_ns'] < event['monotonic_end_ns'] < start['stopped_ns'] for event in history[start['request_start']:boundary])
            and all(end['ready_ns'] < event['monotonic_end_ns'] < end['stopped_ns'] for event in history[boundary:finish]),
            'incomplete interruption or process boundary')


def complete(data, history):
    try:
        endpoint, = data['endpoints']
        bucket, ns = data['warehouse'], data['namespace']
        ids = [r['request_id'] for r in [*history, *data['bucket_requests']]]
        arn = 'arn:aws:s3tables:us-east-1:123456789012:bucket/' + bucket
        if (data['case'] not in ('worker-recovery', 'expired-heartbeat') or data['status'] != 'passed'
                or data['cleanup'] != 'passed' or data['phase'] != 'finished' or history != data['requests']
                or any(data.get(k) for k in ('error', 'failure', 'failed_readbacks', 'cleanup_failure'))
                or data['private_disks_removed'] is not True or not re.fullmatch('[a-f0-9]{64}', data['binary_sha256'])
                or bucket != 'worker-' + data['run_id'] or data['region'] != 'us-east-1' or not all(ids)
                or len(set(ids)) != len(ids) or not http_receipts(history) or not two_snapshot_history(data, [endpoint], 2)
                or not re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', endpoint)
                or [(r['arn'], r['operation'], r['status']) for r in data['bucket_requests']] !=
                [(arn, 'create', 200), (arn, 'get', 200)]):
            return False
        verify(data)
        config = data['policy']
        token = data['renewal_sha256']
        require(config['worker-lease-timeout-seconds'] == TIMEOUT and config['delete-enabled'] is False
                and config['background-enabled'] is True and config['worker-paused'] is False
                and re.fullmatch('[a-f0-9]{64}', token)
                and token not in (heartbeat.digest({}), sha256(b'').hexdigest()), 'missing lease evidence')
        marker = root(bucket) + 'namespaces/' + ns + '/tables/events/maintenance/'
        require(re.fullmatch(re.escape(marker) + '[a-f0-9]{64}/current[.]json/xl[.]meta', data['marker'])
                and len(data['before']) == len(data['after']) == 4 and all(a != b and len(a) == len(b) == 2
                and min(*a, *b) > 0 for a, b in zip(data['before'], data['after'], strict=True)),
                'missing publication on the private drives')
        host = urlsplit(endpoint).netloc
        prefix = f'/iceberg/v1/{bucket}/namespaces'
        tables = prefix + '/' + ns + '/tables'
        table = tables + '/events'
        path = table + '/maintenance/'
        jobs = path + 'jobs/'
        worker = path + 'worker/run'
        original = data['original']['job_id']
        replacement = data['successor']['job_id']
        named = jobs + original
        verify_interruption(data, history, worker, scheduler.condition(ORIGINAL, original))
        cursor = 0

        def call(method, target, body=None, status=200, checksum=None):
            nonlocal cursor
            row = history[cursor]
            cursor += 1
            require((row['node'], row['method'], row['path'], row['status']) == (host, method, target, status)
                    and (body is None or row['request_sha256'] == heartbeat.digest(body))
                    and (checksum is None or row['request_sha256'] == checksum)
                    and row.get('error_type') == ('CommitFailedException' if status == 409 else None),
                    'wrong worker request')
            return row

        def discover():
            require(call('GET', '/iceberg/v1/config')['config'] == dict(warehouse=bucket, prefix=bucket,
                    base=discovery.ROOT, endpoints=discovery.ADVERTISED), 'incorrect discovery')

        def names(job):
            for value in (job, 'latest', 'current'):
                call('GET', jobs + value)

        discover()
        call('POST', prefix)
        call('POST', tables)
        for method in ('GET', 'POST', 'POST', 'GET'):
            call(method, table)
        call('GET', path + 'config')
        call('PUT', path + 'config', config)
        call('GET', path + 'config')
        call('GET', table)
        call('POST', path + 'scheduler/run', {'scheduler-id': 'original'})
        names(original)
        require(cursor == data['processes'][1]['request_start'], 'interrupted the wrong job')
        discover()
        call('GET', named)
        names(original)
        for _ in range(2):
            call('GET', path + 'scheduler')
        before = call('POST', path + 'scheduler/run', {'scheduler-id': 'blocked'})
        if data['case'] == 'worker-recovery':
            renewed = data['renewed']
            response = call('POST', named + '/heartbeat', checksum=token)
            persisted = call('GET', named)
            blocked = call('POST', path + 'scheduler/run', {'scheduler-id': 'challenger'})
            denial = call('POST', worker, challenger(original), 409)
            unchanged = call('GET', named)
            current = call('GET', jobs + 'current')
            require(before['monotonic_end_ns'] < renewed['observed_ns'] < renewed['sent_ns']
                    < response['monotonic_end_ns'] < persisted['monotonic_end_ns'] < renewed['claim_ns']
                    < blocked['monotonic_end_ns'] < denial['monotonic_end_ns'] < unchanged['monotonic_end_ns']
                    < current['monotonic_end_ns'] < renewed['checked_ns'] < data['wait_start'],
                    'missing running lease challenge evidence')
        after = call('GET', path + 'scheduler')
        require(before['monotonic_end_ns'] < data['wait_start'] < data['wait_end'] < after['monotonic_end_ns'],
                'wait does not span the active and expired scheduler observations')
        call('GET', named)
        if data['case'] == 'expired-heartbeat':
            require(data['pre_claim'] == {'status': 409}, 'expired heartbeat succeeded before replacement')
            call('POST', named + '/heartbeat', status=409, checksum=token)
            call('GET', named)
        else:
            require('pre_claim' not in data, 'unexpected expired heartbeat probe')
        call('POST', path + 'scheduler/run', {'scheduler-id': 'successor'})
        names(replacement)
        call('GET', named)
        call('POST', named + '/heartbeat', status=409, checksum=token)
        call('GET', named)
        call('POST', worker, scheduler.condition(ORIGINAL, original), status=409)
        call('GET', named)
        for _ in range(2):
            call('POST', worker, scheduler.condition(SUCCESSOR, replacement))
        names(replacement)
        call('GET', named)
        call('GET', path + 'scheduler')
        call('GET', table)
        return cursor == len(history)
    except (KeyError, AttributeError, IndexError, TypeError, ValueError, SmokeFailure):
        return False
