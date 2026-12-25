"""Interrupt a DELETE on one dedicated host and recover its remaining objects on another."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import timedelta
from hashlib import sha256
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from threading import Event
from time import monotonic_ns, sleep
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import client, require
from . import catalog, commits, heartbeat, scheduler
from .buckets import finish_mutation
from .catalog import rest
from .evidence import seeded_table_complete
from .smoke import SmokeFailure, step
from .warehouse_trace import WarehouseTrace

COUNT = 96
LIMIT = 30
INTERRUPT_SECONDS = 3.5
POLICY = {'retain-recent-metadata-files': 0, 'delete-enabled': True, 'background-enabled': True,
          'worker-paused': False, 'worker-lease-timeout-seconds': LIMIT, 'max-retry-attempts': 0}


def hosts(endpoints):
    addresses = {ip_address(urlsplit(e).hostname) for e in catalog.operator_endpoints(endpoints)}
    require(len(addresses) == 4 and all(a.is_private and not a.is_loopback and not a.is_unspecified for a in addresses),
            'takeover needs four distinct direct private addresses')


def control(script, action, endpoint, pid=None):
    # Only the deployment owner controls its disposable service. Never signal an external PID here.
    args = [script, action] if pid is None else [script, action, str(pid)]
    # Leave room for recovery, even if interruption and disconnect both time out
    # while the qualification runner is waiting for cancellation.
    timeout = 90 if action == 'recover' else 15
    command = subprocess.run(args, capture_output=True, check=True, timeout=timeout)
    result = json.loads(command.stdout)
    if action == 'interrupt':
        require(result['stopped_pid'] == pid, 'controller did not confirm the assigned process stopped')
        return pid
    require(result['endpoint'] == endpoint and type(result['pid']) is int and result['pid'] > 1
            and result['pid'] != pid, 'controller returned an unexpected service or process')
    return result['pid']


def capture(report, data):
    job = report['job']
    require(job['table_bucket'] == data['warehouse'] and job['namespace'] == data['namespace']
            and job['table'] == 'events' and job['config_source'] == 'TABLE_OVERRIDE'
            and job['operation'] == 'DELETE' and job['deleted_metadata_file_count'] == 0
            and re.fullmatch('[a-zA-Z0-9_-]+', job['job_id']) and not report['deletable_metadata_locations'],
            'unexpected DELETE scope')
    deleted = []
    for item in report['object-cleanup-reports']:
        if item['state'] == 'DELETED':
            require('DELETED_BY_MAINTENANCE' in item['reasons'], 'unattributed file deletion')
            deleted.append(item['object_location'])
    require(len(deleted) == job['deleted_object_count'], 'inconsistent file deletion count')
    return {k: job[k] for k in ('job_id', 'scheduler-id', 'scheduled-at', 'worker_id', 'attempt', 'status',
            'started_at', 'finished_at', 'failure_reason', 'deleted_object_count')} | {
        'actions': [e['action'] for e in report['audit-events']], 'deleted': sorted(deleted),
        'objects': sorted(report['deletable-object-locations'])}


def queue(node, data, path, phase):
    result = rest(node, path + 'scheduler/run', 'POST', {'scheduler-id': phase})
    report = result['report']
    data[phase] = entry = capture(report, data)
    require(result['scheduler']['status'] == entry['status'] == 'QUEUED' and entry['attempt'] == 0
            and entry['scheduler-id'] == phase and rest(node, path + 'jobs/' + entry['job_id']) == report,
            'scheduler did not publish the queued job')
    return entry['job_id']


def interruption(node, data, path, script, s3, payload):
    from requests.exceptions import ConnectionError
    from .file_cleanup import object_call

    result = data['interrupted']
    endpoint = data['endpoints'][0]
    request = scheduler.condition('original', data['first']['job_id'])
    for key in data['keys']:
        require(object_call(data, s3, 'get_object', key) == payload, 'missing DELETE candidate before interruption')
    result['pid'] = control(script, 'status', endpoint)
    started = Event()

    def execute():
        result['start_ns'] = monotonic_ns()
        started.set()
        try:
            rest(node, path + 'worker/run', 'POST', request)
        except ConnectionError as exc:
            prepared = exc.request
            result.update(disconnected_ns=monotonic_ns(), method=prepared.method, url=prepared.url,
                          request_sha256=sha256(prepared.body).hexdigest(), disconnect=type(exc).__name__)
            return
        raise SmokeFailure('worker already returned a successful result')

    with ThreadPoolExecutor(max_workers=1) as pool, finish_mutation():
        task = pool.submit(execute)
        # S3 reads can block behind maintenance. Verify partial deletion after restart,
        # independently of the delay used to interrupt the outstanding request.
        require(started.wait(5), 'worker request did not start')
        sleep(INTERRUPT_SECONDS)
        if task.done():
            task.result()
            raise SmokeFailure('worker disconnected before interruption')
        result['interrupt_ns'] = monotonic_ns()
        try:
            result['stopped_pid'] = control(script, 'interrupt', endpoint, result['pid'])
            result['stopped_ns'] = monotonic_ns()
            task.result(timeout=20)
        finally:
            result['replacement_pid'] = control(script, 'recover', endpoint, result['pid'])
            result['ready_ns'] = monotonic_ns()


def recover(nodes, data, path, s3, payload):
    from .file_cleanup import object_call

    original = data['first']['job_id']
    named = path + 'jobs/' + original
    running = rest(nodes[1], named)
    data['running'] = capture(running, data)
    job = running['job']
    require(job['status'] == 'RUNNING' and job['worker_id'] == 'original' and job['lease_id']
            and job['attempt'] == 1 and rest(nodes[2], path + 'jobs/current') == running,
            'lost the interrupted running report')
    renewal = {'lease-id': job['lease_id'], 'worker-id': job['worker_id']}
    data['renewal_sha256'] = heartbeat.digest(renewal)
    remaining = data['remaining'] = []
    for key in data['keys']:
        body = object_call(data, s3, 'get_object', key, (200, 404))
        if body is not None:
            require(body == payload, 'partially deleted Parquet file changed')
            remaining.append(key)
    require(0 < len(remaining) < COUNT, 'did not interrupt a partially applied DELETE')
    sleep(LIMIT + 0.25)
    ready = rest(nodes[1], path + 'scheduler')
    require(ready['status'] == 'READY' and ready['current_job']['job_id'] == original,
            'interrupted job did not become eligible for recovery')
    successor = queue(nodes[1], data, path, 'second')
    require(data['second']['objects'] == remaining and successor != original, 'takeover planned the wrong objects')
    expired = rest(nodes[2], named)
    data['expired'] = capture(expired, data)
    require(expired['audit-events'][:-1] == running['audit-events'] and expired['job']['lease_id'] == job['lease_id'],
            'expiry changed the original lease history')
    for route, request in ((named + '/heartbeat', renewal), (path + 'worker/run', scheduler.condition('original', original))):
        rejected = rest(nodes[0], route, 'POST', request, status=409)
        require(rejected['error']['type'] == 'CommitFailedException' and rest(nodes[2], named) == expired,
                'stale worker changed the expired job')
    claim = scheduler.condition('successor', successor)
    done = rest(nodes[1], path + 'worker/run', 'POST', claim)
    data['completed'] = capture(done, data)
    require(rest(nodes[0], path + 'worker/run', 'POST', claim) == done
            and rest(nodes[2], path + 'jobs/' + successor) == done and rest(nodes[3], path + 'jobs/latest') == done
            and rest(nodes[0], path + 'jobs/current') == done and rest(nodes[1], named) == expired,
            'replay or recovery changed the final job history')


def run(nodes, state):
    from .file_cleanup import object_call, plan

    hosts(state['endpoints'])
    script = Path(os.environ.get('S3CHAOS_TABLE_WORKER_CONTROL', ''))
    require(script.is_absolute() and script.is_file() and os.access(script, os.X_OK),
            'set S3CHAOS_TABLE_WORKER_CONTROL to the dedicated service controller')
    control(script, 'status', state['endpoints'][0])
    path = state['namespace'] + '/tables/events/maintenance/'
    state.update(interrupted={}, observations=[], plans={}, fixtures=[{'warehouse': state['warehouse']}])
    with step('prepare an owned table and detached data files'), closing(
            client('s3', state['endpoints'][1], state)) as s3:
        catalog.seed(nodes[0], state)
        source, = state['history'][0]['files']
        payload = object_call(state, s3, 'get_object', urlsplit(source).path[1:])
        require(payload[:4] == payload[-4:] == b'PAR1', 'source is not Parquet')
        keys = state['keys'] = sorted(state['prefix'] + 'events/data/' + str(uuid4()) + '.parquet' for _ in range(COUNT))
        for key in keys:
            object_call(state, s3, 'put_object', key, body=payload)
        recent = plan(nodes[0], path, state, 'recent')
        require(recent['candidates'] == keys and not recent['objects'], 'unexpected new file inventory')
        print('Waiting for the reported file safety window:', recent['safety'], 'seconds', file=sys.stderr, flush=True)
        sleep(recent['safety'] + 3)
        state['config'] = rest(nodes[0], path + 'config') | POLICY
        rest(nodes[0], path + 'config', 'PUT', state['config'])
        require(rest(nodes[1], path + 'config') == state['config'], 'policy not visible on the second host')
        queue(nodes[0], state, path, 'first')
        require(state['first']['objects'] == keys, 'wrong initial DELETE candidates')
        with step('interrupt the first host after observing a real deletion'):
            interruption(nodes[0], state, path, script, s3, payload)
        with step('recover the remaining DELETE on the second host'):
            recover(nodes, state, path, s3, payload)
    with step('verify reclaimed and retained files after replay'), closing(
            client('s3', state['endpoints'][3], state)) as reader:
        for key in keys:
            object_call(state, reader, 'get_object', key, 404)
        require(object_call(state, reader, 'get_object', urlsplit(source).path[1:]) == payload,
                'maintenance changed the retained file')
        plan(nodes[3], path, state, 'cleaned')
        commits.readback(nodes, state)
        verify(state)


def verify(data):
    hosts(data['endpoints'])
    first, running, failed, second, completed = (data[k] for k in ('first', 'running', 'expired', 'second', 'completed'))
    event, keys, remaining = data['interrupted'], data['keys'], data['remaining']
    prefix = data['prefix'] + 'events/data/'
    require(len(set(keys)) == len(keys) == COUNT and keys == sorted(keys)
            and all(re.fullmatch(re.escape(prefix) + r'[a-f0-9-]{36}\.parquet', key) for key in keys)
            and remaining == sorted(set(remaining)) and set(remaining) < set(keys)
            and remaining and first['job_id'] != second['job_id']
            and all(data['config'][k] == v for k, v in POLICY.items()), 'wrong takeover fixture')
    queued = ['PLANNED', 'SCHEDULER_QUEUED']
    for phase, item, candidates in (('first', first, keys), ('second', second, remaining)):
        require(item['scheduler-id'] == phase and item['status'] == 'QUEUED' and item['attempt'] == 0
                and re.fullmatch('[a-zA-Z0-9_-]+', item['job_id']) and item['actions'] == queued
                and not any(item[k] for k in ('started_at', 'worker_id', 'finished_at', 'failure_reason'))
                and not item['deleted'] and item['deleted_object_count'] == 0 and item['objects'] == candidates,
                'queue did not select exactly the remaining candidates')
    active = queued + ['WORKER_STARTED']
    require(running == dict(first, status='RUNNING', worker_id='original', attempt=1, actions=active,
                            started_at=running['started_at'])
            and failed == dict(running, status='FAILED', actions=active + ['WORKER_LEASE_EXPIRED'],
                               finished_at=failed['finished_at'], failure_reason='maintenance worker lease expired')
            and completed == dict(second, worker_id='successor', attempt=1, status='SUCCESSFUL',
                                  actions=active + ['WORKER_SUCCEEDED'], started_at=completed['started_at'],
                                  finished_at=completed['finished_at'], deleted_object_count=len(remaining), deleted=remaining),
            'interrupted job or replacement history changed')
    start, nano = heartbeat.timestamp(running['started_at'])
    require(heartbeat.timestamp(first['scheduled-at']) <= (start, nano)
            and (start + timedelta(seconds=LIMIT), nano) <= heartbeat.timestamp(failed['finished_at'])
            <= heartbeat.timestamp(second['scheduled-at']) <= heartbeat.timestamp(completed['started_at'])
            <= heartbeat.timestamp(completed['finished_at']), 'wrong takeover time')
    recent, cleaned = data['plans']['recent'], data['plans']['cleaned']
    url = data['endpoints'][0] + f"/iceberg/v1/{data['warehouse']}/namespaces/{data['namespace']}/tables/events/maintenance/worker/run"
    require(recent['candidates'] == keys and not recent['objects'] and cleaned['candidates'] == cleaned['objects'] == []
            and not cleaned['deletable'] and 1 <= recent['safety'] == cleaned['safety'] <= 1200
            and recent['at'] + recent['safety'] * 10**9 < event['start_ns'] < event['interrupt_ns']
            < min(event['stopped_ns'], event['disconnected_ns']) and max(event['stopped_ns'], event['disconnected_ns'])
            < event['ready_ns'] < cleaned['at'] and 1 < event['pid'] == event['stopped_pid'] != event['replacement_pid']
            and event['replacement_pid'] > 1 and event['method'] == 'POST' and event['url'] == url
            and event['request_sha256'] == heartbeat.digest(scheduler.condition('original', first['job_id']))
            and event['disconnect'] == 'ConnectionError'
            and re.fullmatch('[a-f0-9]{64}', data['renewal_sha256'])
            and data['renewal_sha256'] not in (heartbeat.digest({}), sha256(b'').hexdigest()), 'missing interruption')
    observations = data['observations']
    require(observations[2 * COUNT]['at_ns'] < event['start_ns'] < event['interrupt_ns']
            < event['ready_ns'] < observations[2 * COUNT + 1]['at_ns']
            and observations[-1]['at_ns'] < cleaned['at'], 'missing checks before or after interruption')
    source, = data['history'][0]['files']
    original = urlsplit(source).path[1:]
    expected = [(1, 'get_object', original, 200)] + [(1, 'put_object', k, 200) for k in keys]
    expected += [(1, 'get_object', k, 200) for k in keys]
    expected += [(1, 'get_object', k, 200 if k in remaining else 404) for k in keys]
    expected += [(3, 'get_object', k, 404) for k in keys] + [(3, 'get_object', original, 200)]
    checksum = observations[0]['sha256']
    ids = [r['request_id'] for r in [*data['requests'], *observations]]
    require(re.fullmatch('[a-f0-9]{64}', checksum) and all(isinstance(rid, str) and rid for rid in ids)
            and len(set(ids)) == len(ids), 'missing or reused Iceberg or S3 request evidence')
    previous = 0
    for r, (i, method, key, status) in zip(observations, expected, strict=True):
        require((r['endpoint'], r['method'], r['key'], r['status']) == (data['endpoints'][i], method, key, status)
                and r['retries'] == 0 and previous < r['at_ns']
                and (r['code'] == 'NoSuchKey' and 'sha256' not in r if status == 404 else
                     r['code'] is None and r['sha256'] == checksum), 'object content or deletion history differs')
        previous = r['at_ns']


def complete(data, history):
    try:
        if data['requests'] != history or not seeded_table_complete(data, history, 'worker-takeover', 1):
            return False
        verify(data)
        trace = WarehouseTrace(data, history)
        trace.seed()
        path = trace.table + '/maintenance/'
        first, second = (data[k]['job_id'] for k in ('first', 'second'))
        named = path + 'jobs/' + first
        for i, method in ((0, 'POST'), (0, 'GET'), (0, 'PUT'), (1, 'GET')):
            target = 'metadata' if method == 'POST' else 'config'
            body = {'retain-recent-metadata-files': 0} if method == 'POST' else (data['config'] if method == 'PUT' else None)
            trace.call(i, method, path + target, body=body)
        trace.call(0, 'POST', path + 'scheduler/run', body={'scheduler-id': 'first'})
        trace.call(0, 'GET', named)
        trace.call(1, 'GET', named)
        trace.call(2, 'GET', path + 'jobs/current')
        trace.call(1, 'GET', path + 'scheduler')
        trace.call(1, 'POST', path + 'scheduler/run', body={'scheduler-id': 'second'})
        trace.call(1, 'GET', path + 'jobs/' + second)
        trace.call(2, 'GET', named)
        trace.call(0, 'POST', named + '/heartbeat', 409, checksum=data['renewal_sha256'])
        trace.call(2, 'GET', named)
        trace.call(0, 'POST', path + 'worker/run', 409, body=scheduler.condition('original', first))
        trace.call(2, 'GET', named)
        for i in (1, 0):
            trace.call(i, 'POST', path + 'worker/run', body=scheduler.condition('successor', second))
        for i, identifier in ((2, second), (3, 'latest'), (0, 'current'), (1, first)):
            trace.call(i, 'GET', path + 'jobs/' + identifier)
        trace.call(3, 'POST', path + 'metadata', body={'retain-recent-metadata-files': 0})
        read_start = trace.at
        trace.readback()
        read_end = trace.at
        trace.cleanup()
        # Only the four snapshot reads can finish in any order. Cleanup must follow all four.
        previous = 0
        for index, row in enumerate(history):
            lower = history[read_start - 1]['finished_ns'] if read_start <= index < read_end else previous
            finished = row['finished_ns']
            require(type(finished) is int and finished > lower, 'out-of-order takeover receipt')
            previous = max(previous, finished)
        return trace.at == len(history)
    except (AttributeError, KeyError, IndexError, TypeError, ValueError, SmokeFailure):
        return False
