"""Renew a running RustFS maintenance lease through the public Iceberg REST API."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from hashlib import sha256
import json
import re
from urllib.parse import urlsplit

from protocol.cross_node import require
from protocol.evidence import positive_int
from . import commits
from .buckets import finish_mutation
from .catalog import operator_endpoints, rest, seed
from .evidence import seeded_table_complete
from .smoke import SmokeFailure, step


MAX_JOBS = 32
MAX_POLLS = 96
OWNERSHIP = ('worker', 'lease')
MISSED = ('maintenance job is not running', 'maintenance job is not current')
PLAN = {'delete': False, 'retain-recent-metadata-files': 1,
        'snapshot-expiration': {'min-snapshots-to-keep': 2, 'max-snapshot-age-ms': 86_400_000}}


def digest(payload):
    return sha256(json.dumps(payload).encode()).hexdigest()


def timestamp(value):
    # RustFS emits up to nine fractional digits. datetime alone truncates to microseconds.
    parts = re.fullmatch(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z', value)
    require(parts, 'missing UTC maintenance timestamp')
    return datetime.fromisoformat(parts[1]), int((parts[2] or '').ljust(9, '0'))


def validate_renewal(receipt):
    started, updated = receipt['before'], receipt['heartbeat_at']
    require(receipt['http_status'] == 200 and receipt['status'] == 'RUNNING'
            and timestamp(updated) > timestamp(started), 'heartbeat did not advance a running lease')
    require(receipt['event'] == {'action': 'WORKER_HEARTBEAT', 'actor': 'WORKER', 'timestamp': updated,
                                 'before-status': 'RUNNING', 'after-status': 'RUNNING'},
            'missing WorkerHeartbeat audit event for the new heartbeat time')


def event_summary(event):
    return {key: event[key] for key in ('action', 'actor', 'timestamp', 'before-status', 'after-status')}


def requests_overlap(trial, exchanges):
    """Corroborate the server timestamps with the client's actual overlapping HTTP requests."""
    worker, = [r for r in exchanges if r['path'].endswith('/metadata')]
    heartbeat, = [r for r in exchanges if r['path'].endswith('/heartbeat')]
    observation = next(r for r in reversed(exchanges) if r['node'] == heartbeat['node']
                       and r['path'].endswith('/jobs/latest'))
    receipt = trial['renewal']
    require(type(receipt['worker_pending']) is bool and positive_int(observation['finished_ns'])
            and all(positive_int(r['finished_ns']) and positive_int(r['latency_us']) for r in (worker, heartbeat)),
            'missing maintenance request timing')
    worker_start = worker['finished_ns'] - 1000 * worker['latency_us']
    heartbeat_start = heartbeat['finished_ns'] - 1000 * heartbeat['latency_us']
    return (receipt['worker_pending'] and 0 < worker_start < observation['finished_ns']
            <= heartbeat_start < worker['finished_ns'])


def in_window(trial, exchanges):
    return requests_overlap(trial, exchanges) and timestamp(
        trial['renewal']['heartbeat_at']) < timestamp(trial['finished_at'])


def reject_foreign(node, path, running, receipt, body, worker_call, mismatch):
    # Alter only one field, leaving the other bound to the observed active lease.
    job = running['job']
    invalid = dict(body)
    invalid[mismatch + '-id'] = 's3chaos-foreign' if mismatch == 'worker' else job['job_id']
    require(invalid != body, 'foreign selector unexpectedly matches the current lease')
    receipt.update(before=job['heartbeat_at'], request_sha256=digest(invalid))
    with finish_mutation():
        receipt['worker_pending'] = not worker_call.done()
        error = rest(node, path + '/heartbeat', 'POST', invalid, status=409)['error']
    reason = f'maintenance {mismatch} does not match'
    require(error['type'] == 'CommitFailedException' and error['message'] in (*MISSED, reason),
            'unexpected error for a foreign maintenance heartbeat')
    receipt.update(http_status=409, reason=error['message'])


def ownership_rejected(trial, exchanges):
    mismatch, receipt = trial['mismatch'], trial['renewal']
    expected = f'maintenance {mismatch} does not match'
    require(receipt['http_status'] == 409 and receipt['reason'] in (*MISSED, expected)
            and trial['terminal_heartbeats'] == [] and trial['completed_heartbeat_at'] == trial['started_at']
            and receipt['before'] == trial['started_at'] and receipt['request_sha256'] != trial['request_sha256']
            and receipt['request_sha256'] not in (digest({}), sha256(b'').hexdigest()),
            'foreign request changed the job or reused its current lease')
    lease_probe = digest({'lease-id': trial['job'], 'worker-id': 'rustfs-admin'})
    require(mismatch in OWNERSHIP and re.fullmatch('[a-f0-9]{64}', receipt['request_sha256'])
            and (receipt['request_sha256'] == lease_probe) == (mismatch == 'lease')
            and receipt['request_sha256'] != digest({'lease-id': trial['job'], 'worker-id': 's3chaos-foreign'}),
            'ownership probe changed the wrong field')
    return receipt['reason'] == expected and requests_overlap(trial, exchanges)


def renew(node, path, running, receipt, body, worker_call):
    before = running['job']
    receipt.update(before=before['heartbeat_at'], request_sha256=digest(body))
    with finish_mutation():
        receipt['worker_pending'] = not worker_call.done()
        try:
            updated = rest(node, path + '/heartbeat', 'POST', body)
        except SmokeFailure as exc:
            # A synchronous worker may have finished between the GET and POST.
            # A later job must still yield a successful renewal.
            if exc.evidence.get('status') != 409 or exc.evidence.get('error_type') != 'CommitFailedException':
                raise
            receipt['http_status'] = 409
            return
    job, events = updated['job'], updated['audit-events']
    require(job == dict(before, heartbeat_at=job['heartbeat_at'])
            and events[:-1] == running['audit-events'] and events, 'heartbeat changed the job or prior audit events')
    event = event_summary(events[-1])
    receipt.update(http_status=200, status=job['status'], heartbeat_at=job['heartbeat_at'], event=event)
    validate_renewal(receipt)


def validate_job(job, state):
    require(re.fullmatch('[A-Za-z0-9_-]+', job['job_id']) and job['operation'] == 'DRY_RUN'
            and job['worker_id'] == 'rustfs-admin' and isinstance(job['lease_id'], str) and job['lease_id'].strip()
            and job['attempt'] == 1 and job['table_bucket'] == state['warehouse']
            and job['namespace'] == state['namespace'] and job['table'] == 'events',
            'maintenance job or lease does not belong to the generated table')
    return {'lease-id': job['lease_id'], 'worker-id': job['worker_id']}


def validate_completion(record):
    require(re.fullmatch('[A-Za-z0-9_-]+', record['job']) and record['status'] == 'SUCCESSFUL'
            and record['deleted_metadata_file_count'] == record['deleted_object_count'] == 0
            and record['completion_event'] == 'WORKER_SUCCEEDED'
            and timestamp(record['finished_at']) >= timestamp(record['started_at']),
            'maintenance dry run failed or deleted data')


def completion(report):
    job = report['job']
    result = dict(job=job['job_id'], status=job['status'], started_at=job['started_at'], finished_at=job['finished_at'],
                  deleted_metadata_file_count=job['deleted_metadata_file_count'],
                  deleted_object_count=job['deleted_object_count'], completion_event=report['audit-events'][-1]['action'])
    validate_completion(result)
    return result


def run_job(nodes, path, state, trial, previous, mismatch=None):
    start = len(state['requests'])
    polls = trial['polls'] = []

    def observe():
        for _ in range(MAX_POLLS):
            with finish_mutation():
                report = rest(nodes[0], path + 'jobs/latest')
            job = report['job']
            if job['job_id'] == previous:
                require(job['status'] == 'SUCCESSFUL', 'previous maintenance job changed')
                polls.append('PREVIOUS')
                if worker_call.done():
                    break
                continue
            polls.append(job['status'])
            body = validate_job(job, state)
            require(job['status'] in ('RUNNING', 'SUCCESSFUL'), 'unexpected maintenance job state')
            if job['status'] == 'RUNNING':
                trial['renewal'] = receipt = {'node': 0}
                args = nodes[0], path + 'jobs/' + job['job_id'], report, receipt, body, worker_call
                if mismatch:
                    reject_foreign(*args, mismatch)
                else:
                    renew(*args)
            return job['job_id'], body

    # Run the synchronous maintenance request in the background. The main
    # thread polls on its own session and stops issuing calls on cancellation.
    with ThreadPoolExecutor(max_workers=1) as pool:
        with finish_mutation():
            worker_call = pool.submit(rest, nodes[1], path + 'metadata', 'POST', PLAN)
        observed = observe()
        completed = worker_call.result()
    job = completed['job']
    body = validate_job(job, state)
    identifier = job['job_id']
    job_path = path + 'jobs/' + identifier
    plan = completed['snapshot-expiration']
    require(identifier != previous and (observed is None or observed == (identifier, body)),
            'observed job or lease differs from completed lease')
    require(plan['expired_snapshot_ids'] == [] and not plan.get('committed_metadata_location'),
            'snapshot expiration unexpectedly modified the generated table')
    trial.update(completion(completed), expired_snapshot_ids=plan['expired_snapshot_ids'], request_sha256=digest(body))
    exchanges = state['requests'][start:]
    require(rest(nodes[3], job_path) == completed and rest(nodes[1], path + 'jobs/current') == completed,
            'named or current job differs from the worker result')
    trial['current_status'] = job['status']
    renewed = trial.get('renewal', {}).get('http_status') == 200
    if renewed:
        events = [event_summary(e) for e in completed['audit-events'] if e['action'] == 'WORKER_HEARTBEAT']
        trial.update(terminal_heartbeats=events, heartbeat_retained=trial['renewal']['event'] in events)
        rejected = rest(nodes[2], job_path + '/heartbeat', 'POST', body, status=409)
        require(rejected['error']['type'] == 'CommitFailedException' and rest(nodes[3], job_path) == completed,
                'late heartbeat changed a completed job')
        trial.update(late_heartbeat=409, unchanged=True)
    heartbeats = [r for r in state['requests'][start:] if r['path'].endswith('/heartbeat')]
    if mismatch:
        trial['mismatch'] = mismatch
        trial['terminal_heartbeats'] = [event_summary(e) for e in completed['audit-events']
                                        if e['action'] == 'WORKER_HEARTBEAT']
        trial['completed_heartbeat_at'] = job['heartbeat_at']
        require([r['request_sha256'] for r in heartbeats] ==
                ([trial['renewal']['request_sha256']] if 'renewal' in trial else []),
                'wrong foreign request digest')
        trial['in_window'] = 'renewal' in trial and ownership_rejected(trial, exchanges)
        return trial['in_window']
    require(len(heartbeats) == int('renewal' in trial) + int(renewed)
            and all(r['request_sha256'] == digest(body) for r in heartbeats), 'heartbeat request differs from active lease')
    # The published RUNNING alias can briefly outlive the actual work.
    # A 200 in that interval must not count as an in-flight heartbeat.
    if renewed:
        receipt = trial['renewal']
        require(receipt['before'] == job['started_at'], 'unexpected initial heartbeat time')
        trial['in_window'] = in_window(trial, exchanges)
        return trial['in_window']
    return False


def run(nodes, state):
    path = state['namespace'] + '/tables/events/maintenance/'
    trials = state['heartbeat_jobs'] = []
    with step('prepare heartbeat snapshots'):
        seed(nodes[0], state)
        # Give the latest alias a known predecessor before polling it.
        with finish_mutation():
            initial = rest(nodes[0], path + 'metadata', 'POST', {})
        validate_job(initial['job'], state)
        state['initial_job'] = completion(initial)
        previous = state['initial_job']['job']
    modes = OWNERSHIP if state['case'] == 'heartbeat-ownership' else (None,)
    for mismatch in modes:
        with step('reject foreign ' + mismatch if mismatch else 'renew running maintenance lease'):
            for _ in range(MAX_JOBS):
                trials.append({})
                success = run_job(nodes, path, state, trials[-1], previous, mismatch)
                previous = trials[-1]['job']
                if success:
                    break
            else:
                if mismatch:
                    raise SmokeFailure('no active job rejected the foreign ' + mismatch)
                raise SmokeFailure('no running maintenance lease was successfully renewed')
    with step('read heartbeat snapshots on all four nodes'):
        commits.readback(nodes, state)


def complete(data, requests):
    """Match each maintenance dry run, its concurrent polls and the completed-lease rejection."""
    try:
        ownership = data['case'] == 'heartbeat-ownership'
        case = 'heartbeat-ownership' if ownership else 'heartbeat'
        if not seeded_table_complete(data, requests, case, 1) or requests != data['requests']:
            return False
        jobs = data['heartbeat_jobs']
        stage, attempts = 0, 0
        if not 1 <= len(jobs) <= MAX_JOBS * (2 if ownership else 1) or len({job['job'] for job in jobs}) != len(jobs):
            return False
        hosts = [urlsplit(node).netloc for node in operator_endpoints(data['endpoints'])]
        root = f"/iceberg/v1/{data['warehouse']}/namespaces"
        ns = root + '/' + data['namespace']
        tables = ns + '/tables'
        table = tables + '/events'
        path = table + '/maintenance/'
        cursor = 0

        def call(node, method, route, status=200, body=None):
            nonlocal cursor
            r = requests[cursor]
            cursor += 1
            require((r['node'], r['method'], r['path'], r['status']) == (hosts[node], method, route, status)
                    and (not body or r['request_sha256'] == body)
                    and (status != 409 or r['error_type'] == 'CommitFailedException'), 'wrong heartbeat receipt')

        call(0, 'POST', root)
        call(0, 'GET', ns)
        call(0, 'POST', tables)
        for method in ('GET', 'POST', 'POST', 'GET'):
            call(0, method, table)
        validate_completion(data['initial_job'])
        if any(j['job'] == data['initial_job']['job'] for j in jobs):
            return False
        call(0, 'POST', path + 'metadata', body=digest({}))
        for index, trial in enumerate(jobs):
            validate_completion(trial)
            if trial['current_status'] != 'SUCCESSFUL' or trial['expired_snapshot_ids'] != []:
                return False
            job_path = path + 'jobs/' + trial['job']
            body, renewal, polls = trial['request_sha256'], trial.get('renewal'), trial['polls']
            if (not re.fullmatch('[a-f0-9]{64}', body) or body in (digest({}), sha256(b'').hexdigest())
                    or not 1 <= len(polls) <= MAX_POLLS or polls[:-1] != ['PREVIOUS'] * (len(polls) - 1)
                    or polls[-1] not in ('PREVIOUS', 'RUNNING', 'SUCCESSFUL')):
                return False
            if bool(renewal) != (polls[-1] == 'RUNNING'):
                return False
            if renewal and (type(renewal['worker_pending']) is not bool or renewal['node'] != 0):
                return False
            final = index == len(jobs) - 1
            renewed = renewal and renewal['http_status'] == 200
            if ownership:
                attempts += 1
                if (attempts > MAX_JOBS or trial['mismatch'] != OWNERSHIP[stage] or renewed
                        or trial['terminal_heartbeats'] or trial['completed_heartbeat_at'] != trial['started_at']):
                    return False
                if renewal:
                    body = renewal['request_sha256']
            elif renewal and renewal['request_sha256'] != body:
                return False
            elif renewed:
                validate_renewal(renewal)
                events = trial['terminal_heartbeats']
                if (renewal['before'] != trial['started_at'] or not isinstance(events, list)
                        or any(e['action'] != 'WORKER_HEARTBEAT' or e != event_summary(e) for e in events)
                        or trial['heartbeat_retained'] is not (renewal['event'] in events)
                        or trial['late_heartbeat'] != 409 or trial['unchanged'] is not True):
                    return False
            elif final or renewal and renewal['http_status'] != 409:
                return False

            # Node 2 may finish before or after the last response from node 1.
            start = cursor
            pending = len(polls)
            worker_pending, heartbeat_pending = True, bool(renewal)
            for _ in range(1 + pending + int(heartbeat_pending)):
                if requests[cursor]['node'] == hosts[1] and worker_pending:
                    call(1, 'POST', path + 'metadata', body=digest(PLAN))
                    worker_pending = False
                elif pending:
                    call(0, 'GET', path + 'jobs/latest')
                    pending -= 1
                elif heartbeat_pending:
                    call(0, 'POST', job_path + '/heartbeat', renewal['http_status'], body)
                    heartbeat_pending = False
                else:
                    return False
            if ownership:
                rejected = bool(renewal) and ownership_rejected(trial, requests[start:cursor])
                if trial['in_window'] is not rejected:
                    return False
                if rejected:
                    stage += 1
                    attempts = 0
            elif renewed and (trial['in_window'] is not final or in_window(trial, requests[start:cursor]) != final):
                return False
            call(3, 'GET', job_path)
            call(1, 'GET', path + 'jobs/current')
            if renewed:
                call(2, 'POST', job_path + '/heartbeat', 409, body)
                call(3, 'GET', job_path)
        if ownership and stage != len(OWNERSHIP):
            return False
        if Counter(r['node'] for r in requests[cursor:cursor + 4]) != Counter(hosts):
            return False
        for _ in hosts:
            call(hosts.index(requests[cursor]['node']), 'GET', table)
        for target in (ns, tables, table):
            call(0, 'GET', target)
        for target in (table, ns):
            call(0, 'DELETE', target, 204)
            call(0, 'HEAD', target, 404)
        return cursor == len(requests)
    except (AttributeError, IndexError, KeyError, StopIteration, TypeError, ValueError, SmokeFailure):
        return False
