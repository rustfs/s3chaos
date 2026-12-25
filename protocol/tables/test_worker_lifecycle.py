"""Offline controls for maintenance lease boundaries, deletion recovery and quarantine."""

from hashlib import sha256
import json
from pathlib import Path
from time import monotonic_ns
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from . import auto_quarantine as automatic, discovery, heartbeat, quarantine, scheduler
from . import worker_recovery as worker, worker_takeover as takeover
from .smoke import SmokeFailure


def stamp(second):
    return f'2026-01-01T00:00:{second:02}Z'


def fixture(case, endpoints):
    run = uuid4().hex
    bucket = 'quarantine-' + run
    root = f's3://{bucket}/test-{run}/events'
    rows = [dict(id=i, value=f'event_{i}') for i in (1, 2)]
    files = {root + '/data/a.parquet': 1}
    first = dict(id=1, parent=None, rows=rows[:1], files=files)
    second = dict(id=2, parent=1, rows=rows, files={**files, root + '/data/b.parquet': 1})
    return dict(run_id=run, case=case, status='passed', phase='finished', cleanup='passed', prefix=f'test-{run}/',
                region='us-east-1', warehouse=bucket, namespace='s3chaos_' + run, endpoints=endpoints,
                table_uuid=str(uuid4()), location=root, requests=[], history=[first, second], observations=[],
                readbacks=[dict(nodes=[e + '/iceberg' for e in endpoints], current=2, snapshot_count=2)])


def objects(data, calls):
    for i, (node, method, key, status, at) in enumerate(calls):
        item = dict(method=method, key=key, status=status, endpoint=data['endpoints'][node],
                    retries=0, at_ns=at, request_id=f's3-{i}', code='NoSuchKey' if status == 404 else None)
        if status == 200:
            item['sha256'] = sha256(b'content').hexdigest()
        data['observations'].append(item)


def receipts(data):
    history = data['requests']

    def call(i, method, path, body=None, status=200, at=None):
        request = dict(node=urlsplit(data['endpoints'][i]).netloc, request_id='http-' + str(len(history)),
                       operation_id=uuid4().hex, method=method, path=path, status=status,
                       request_sha256=heartbeat.digest(body), monotonic_end_ns=at or len(history) + 1)
        if status in (404, 409):
            request['error_type'] = 'NoSuchResourceException' if status == 404 else 'CommitFailedException'
        if path == '/iceberg/v1/config':
            request['config'] = dict(warehouse=data['warehouse'], prefix=data['warehouse'],
                                     base=discovery.ROOT, endpoints=discovery.ADVERTISED)
        history.append(request)

    root = f"/iceberg/v1/{data['warehouse']}/namespaces"
    ns = root + '/' + data['namespace']
    tables = ns + '/tables'
    table = tables + '/events'
    if data['case'] == 'auto-quarantine':
        call(0, 'GET', '/iceberg/v1/config')
    call(0, 'POST', root)
    if data['case'] == 'worker-takeover':
        call(0, 'GET', ns)
    call(0, 'POST', tables)
    for method in ('GET', 'POST', 'POST', 'GET'):
        call(0, method, table)
    return call, ns, tables, table


def takeover_fixture():
    data = fixture('worker-takeover', [f'http://10.12.34.{i}:9000' for i in range(1, 5)])
    call, ns, tables, table = receipts(data)
    base = data['prefix'] + 'events/data/'
    keys = sorted(base + str(uuid4()) + '.parquet' for _ in range(takeover.COUNT))
    remaining = keys[5:]
    plan = dict(candidates=keys, objects=[], deletable=[], safety=900, at=200)
    later = 901 * 10**9
    data.update(config=takeover.POLICY.copy(), keys=keys, remaining=remaining, renewal_sha256=heartbeat.digest('lease'),
                plans=dict(recent=plan, cleaned=dict(plan, candidates=[], at=later + 9999)))
    source = base + 'a.parquet'
    calls = [(1, 'get_object', source, 200, 1)]
    calls += [(1, 'put_object', k, 200, i + 2) for i, k in enumerate(keys)]
    calls += [(1, 'get_object', key, 200, later - takeover.COUNT + i) for i, key in enumerate(keys)]
    calls += [(1, 'get_object', k, 200 if k in remaining else 404, later + 10 + i) for i, k in enumerate(keys)]
    calls += [(3, 'get_object', k, 404, later + 200 + i) for i, k in enumerate(keys)]
    objects(data, calls + [(3, 'get_object', source, 200, later + 301)])
    path = table + '/maintenance/'
    named, next_job = path + 'jobs/first', path + 'jobs/second'
    claim = scheduler.condition('original', 'first')
    data['interrupted'] = dict(method='POST', url=data['endpoints'][0] + path + 'worker/run',
                               request_sha256=heartbeat.digest(claim), pid=19, stopped_pid=19, replacement_pid=20,
                               start_ns=later, interrupt_ns=later + 3, disconnected_ns=later + 4, stopped_ns=later + 5,
                               ready_ns=later + 6, disconnect='ConnectionError')
    queued = ['PLANNED', 'SCHEDULER_QUEUED']
    original = data['first'] = dict(job_id='first', status='QUEUED', attempt=0, actions=queued, started_at=None,
             finished_at=None, worker_id=None, failure_reason=None, deleted=[], deleted_object_count=0, objects=keys,
             **{'scheduler-id': 'first', 'scheduled-at': stamp(0)})
    active = data['running'] = dict(original, status='RUNNING', worker_id='original', attempt=1,
                                   started_at=stamp(1), actions=queued + ['WORKER_STARTED'])
    data['expired'] = dict(active, status='FAILED', finished_at=stamp(32), failure_reason='maintenance worker lease expired',
                           actions=active['actions'] + ['WORKER_LEASE_EXPIRED'])
    second = data['second'] = dict(original, job_id='second', objects=remaining,
                                  **{'scheduler-id': 'second', 'scheduled-at': stamp(32)})
    data['completed'] = dict(second, status='SUCCESSFUL', worker_id='successor', attempt=1, deleted=remaining,
                             started_at=stamp(33), finished_at=stamp(34), deleted_object_count=len(remaining),
                             actions=active['actions'] + ['WORKER_SUCCEEDED'])
    call(0, 'POST', path + 'metadata', {'retain-recent-metadata-files': 0})
    call(0, 'GET', path + 'config')
    call(0, 'PUT', path + 'config', data['config'])
    call(1, 'GET', path + 'config')
    call(0, 'POST', path + 'scheduler/run', {'scheduler-id': 'first'})
    call(0, 'GET', named)
    call(1, 'GET', named)
    call(2, 'GET', path + 'jobs/current')
    call(1, 'GET', path + 'scheduler')
    call(1, 'POST', path + 'scheduler/run', {'scheduler-id': 'second'})
    call(1, 'GET', next_job)
    call(2, 'GET', named)
    call(0, 'POST', named + '/heartbeat', 'lease', 409)
    call(2, 'GET', named)
    call(0, 'POST', path + 'worker/run', claim, 409)
    call(2, 'GET', named)
    for i in (1, 0):
        call(i, 'POST', path + 'worker/run', scheduler.condition('successor', 'second'))
    for i, target in ((2, next_job), (3, path + 'jobs/latest'), (0, path + 'jobs/current'), (1, named)):
        call(i, 'GET', target)
    call(3, 'POST', path + 'metadata', {'retain-recent-metadata-files': 0})
    for i in (2, 1, 3, 0):
        call(i, 'GET', table)
    for target in (ns, tables, table):
        call(0, 'GET', target)
    for target in (table, ns):
        call(0, 'DELETE', target, status=204)
        call(0, 'HEAD', target, status=404)
    for i, row in enumerate(data['requests'], 1):
        row['finished_ns'] = i * 1_000_000
    return data


def automatic_fixture(*, fast_attempts=()):
    data = fixture('auto-quarantine', ['http://127.0.0.1:9000'])
    bucket, ns = data['warehouse'], data['namespace']
    call, _, _, table = receipts(data)
    path = table + '/maintenance/'
    job = path + 'jobs/job'
    worker_path = path + 'worker/run'
    source = data['prefix'] + 'events/data/a.parquet'
    key = data['prefix'] + 'events/data/' + str(uuid4()) + '.parquet'
    pointer = f's3://{bucket}/.rustfs-table/warehouses/default/namespaces/{ns}/tables/events/metadata/00003.metadata.json'
    arn = 'arn:aws:s3tables:us-east-1:123456789012:bucket/' + bucket
    data.update(private_disks_removed=True, binary_sha256='a' * 64, job_id='job', pointer={'metadata-location': pointer},
                key=key, policy=automatic.POLICY.copy(), backoff='RETRY_DEFERRED', before_decision=409,
                attempts=[], readbacks=data['readbacks'] * 2, plans={'young': dict(candidates=[key], objects=[], safety=900, at=101)},
                isolation=dict(active=True, status='QUARANTINED', source_job_id='job', retention_seconds=3600,
                               enabled=True, quarantined_object_count=1),
                bucket_requests=[dict(status=200, request_id=f'b-{i}', arn=arn, operation=action)
                                 for i, action in enumerate(('create', 'get', 'get'))])
    actions = ['PLANNED', 'SCHEDULER_QUEUED']
    data['queued'] = dict(job_id='job', status='QUEUED', attempt=0, actions=actions,
                          event=dict(actor='SCHEDULER', action='SCHEDULER_QUEUED', timestamp=stamp(1)),
                          quarantined_object_count=0, deleted_object_count=0)
    call(0, 'GET', table + '/metadata-location')
    call(0, 'GET', table)
    call(0, 'POST', path + 'metadata', {'retain-recent-metadata-files': 0})
    after_plan = len(data['requests'])
    call(0, 'GET', path + 'config')
    call(0, 'PUT', path + 'config', data['policy'])
    call(0, 'GET', path + 'config')
    call(0, 'POST', path + 'scheduler/run', automatic.QUEUE)
    call(0, 'GET', job)
    removal = len(data['requests'])
    call(0, 'GET', '/iceberg/v1/config')
    call(0, 'GET', '/iceberg/v1/config')
    call(0, 'GET', job)
    for number in (1, 2):
        request = automatic.claim('job', number)
        started = {'actor': 'WORKER', 'action': 'WORKER_STARTED', 'timestamp': stamp(3 * number), 'reason': None,
                   'before-status': 'QUEUED' if number == 1 else 'FAILED', 'after-status': 'RUNNING',
                   'before-quarantined-object-count': 0, 'after-quarantined-object-count': 0}
        active = dict(status='RUNNING', attempt=number, job_id='job', worker_id=request['worker-id'],
                      started_at=stamp(3 * number), finished_at=None, failure_reason=None,
                      actions=actions + ['WORKER_STARTED'], event=started)
        actions = active['actions'] + ['WORKER_FAILED']
        failed = dict(active, status='FAILED', failure_reason=automatic.reason(data), finished_at=stamp(3 * number + 1),
                      actions=actions, quarantined_object_count=number - 1, deleted_object_count=0, started_event=started.copy(),
                      event={'before-quarantined-object-count': 0, 'after-quarantined-object-count': number - 1,
                             'before-status': 'RUNNING', 'after-status': 'FAILED', 'reason': automatic.reason(data),
                             'actor': 'WORKER', 'action': 'WORKER_FAILED', 'timestamp': stamp(3 * number + 1)},
                      **{'next-retry-after': stamp(6) if number == 1 else None})
        if number in fast_attempts:
            data['attempts'].append(dict(polls=['FAILED'], failed_poll_sha256=automatic.checksum(failed), failed=failed))
            call(0, 'POST', worker_path, request, 404)
            call(0, 'GET', job)
        else:
            data['attempts'].append(dict(polls=['RUNNING'], running=active, failed=failed))
            call(0, 'GET', job)
            call(0, 'POST', worker_path, request, 404)
        call(0, 'GET', job)
        call(0, 'POST', worker_path, request)
        call(0, 'GET', path + 'jobs/current')
        call(0, 'GET', path + 'jobs/latest')
        if number == 1:
            call(0, 'GET', path + 'scheduler')
            call(0, 'POST', worker_path, automatic.claim('job', 2), 409)
            call(0, 'GET', job)
    call(0, 'POST', job + '/quarantine', quarantine.INSPECT)
    call(0, 'GET', path + 'scheduler')
    restoration = len(data['requests'])
    call(0, 'GET', '/iceberg/v1/config')
    call(0, 'GET', job)
    call(0, 'GET', table + '/metadata-location')
    call(0, 'GET', table)
    call(0, 'POST', worker_path, automatic.claim('job', 3), 409)
    call(0, 'GET', job)
    call(0, 'POST', job + '/quarantine', automatic.RETRY)
    call(0, 'GET', job)
    data['released'] = dict(failed, actions=actions + ['QUARANTINE_RETRY'], quarantined_object_count=0,
                            failure_reason='maintenance quarantine released for retry by operator: exercise-retry',
                            event={'actor': 'OPERATOR', 'action': 'QUARANTINE_RETRY', 'reason': automatic.RETRY['reason'],
                            'before-quarantined-object-count': 1, 'after-quarantined-object-count': 0, 'timestamp': stamp(8)})
    call(0, 'POST', worker_path, automatic.claim('job', 3), 409)
    call(0, 'GET', job)
    phase = automatic.RESCHEDULE
    queued = data[phase] = dict(job_id='replacement', status='QUEUED', attempt=0, deleted_object_count=0,
                                worker_id=None, started_at=None, finished_at=None, failure_reason=None,
                                actions=['PLANNED', 'SCHEDULER_QUEUED'], deleted=[], objects=[key],
                                **{'scheduler-id': phase, 'scheduled-at': stamp(9)})
    call(0, 'POST', path + 'scheduler/run', {'scheduler-id': phase})
    call(0, 'GET', path + 'jobs/replacement')
    data['completed'] = dict(queued, status='SUCCESSFUL', worker_id=phase, attempt=1, deleted_object_count=1,
                             deleted=[key], quarantined_object_count=0, event={'after-quarantined-object-count': 0,
                             'actor': 'WORKER', 'action': 'WORKER_SUCCEEDED', 'timestamp': stamp(11)},
                             actions=queued['actions'] + ['WORKER_STARTED', 'WORKER_SUCCEEDED'],
                             started_at=stamp(10), finished_at=stamp(11), failure_reason=None)
    for _ in range(2):
        call(0, 'POST', worker_path, scheduler.condition(phase, 'replacement'))
    for label in ('replacement', 'current', 'latest', 'job'):
        call(0, 'GET', path + 'jobs/' + label)
    call(0, 'GET', table)
    later = 901 * 10**9
    data['processes'] = [dict(pid=2, request_start=0, start_ns=1, ready_ns=2, stopped_ns=later, returncode=-9),
                         dict(pid=3, request_start=removal, start_ns=later+2, ready_ns=later+3, stopped_ns=later+100, returncode=-9),
                         dict(pid=4, request_start=restoration, start_ns=later+102, ready_ns=later+103,
                              stopped_ns=later+250, returncode=0)]
    for i, row in enumerate(data['requests']):
        if i < removal:
            row['monotonic_end_ns'] = (i + 1) * 10 + (900 * 10**9 if i >= after_plan else 0)
        elif i < restoration:
            row['monotonic_end_ns'] += later
        else:
            row['monotonic_end_ns'] = later + 104 + 5 * (i - restoration)
    data['moves'] = [dict(key=pointer[5:], action=operation, drives=4, at_ns=later + 1 + i * 100)
                     for i, operation in enumerate(('remove', 'restore'))]
    objects(data, [(0, 'get_object', source, 200, 91), (0, 'put_object', key, 200, 92),
                   (0, 'get_object', key, 200, later + 120), (0, 'get_object', key, 404, later + 192)])
    return data


class WorkerLifecycleTests(TestCase):
    def test_interrupt_and_recovery_fit_the_runner_cancellation_deadline(self):
        from protocol.qualification import CLEANUP_GRACE_SECONDS

        endpoint = 'http://10.10.3.4:9000'
        replies = [dict(stopped_pid=42), dict(endpoint=endpoint, pid=43)]
        with patch.object(takeover.subprocess, 'run', side_effect=[
                SimpleNamespace(stdout=json.dumps(r)) for r in replies]) as invoke:
            for action in ('interrupt', 'recover'):
                takeover.control(Path('/test/controller'), action, endpoint, 42)
        interrupt, recover = [call.kwargs['timeout'] for call in invoke.call_args_list]
        self.assertGreater(recover, interrupt)
        self.assertLess(5 + takeover.INTERRUPT_SECONDS + interrupt + 20 + recover, CLEANUP_GRACE_SECONDS)

    def test_renewal_must_exclude_a_competitor_after_the_original_deadline(self):
        initial, current, expiry = stamp(1), stamp(4), stamp(9)
        event = dict(action='WORKER_HEARTBEAT', actor='WORKER', timestamp=current,
                     **{'before-status': 'RUNNING', 'after-status': 'RUNNING'})
        receipt = dict(before=initial, heartbeat_at=current, event=event, http_status=200, status='RUNNING',
                       scheduler='BACKPRESSURED', worker_status=409, observed_ns=1, sent_ns=2_000_000_001,
                       claim_ns=5_100_000_000, checked_ns=5_200_000_000)
        worker.verify_renewal(receipt, initial, expiry)
        for changed in (dict(sent_ns=2), dict(claim_ns=5_000_000_001), dict(checked_ns=7_000_000_001),
                        dict(worker_status=200), dict(scheduler='QUEUED'), dict(event=dict(event, actor='OPERATOR'))):
            with self.subTest(changed=changed), self.assertRaises(SmokeFailure):
                worker.verify_renewal(dict(receipt, **changed), initial, expiry)
        with self.assertRaises(SmokeFailure):
            worker.verify_renewal(receipt, initial, stamp(8))

    def test_controller_requires_the_expected_service_and_a_new_process(self):
        endpoint = 'http://10.1.2.3:9000'
        for action, response in (('status', dict(endpoint='other', pid=20)), ('interrupt', dict(stopped_pid=20)),
                                 ('recover', dict(pid=10, endpoint=endpoint))):
            with patch.object(takeover.subprocess, 'run', return_value=SimpleNamespace(stdout=json.dumps(response))), \
                    self.assertRaises(SmokeFailure):
                takeover.control(Path('/test/controller'), action, endpoint, None if action == 'status' else 10)
        with self.assertRaises(SmokeFailure):
            takeover.hosts([f'http://10.1.2.3:{port}' for port in range(1, 5)])

    def test_recovery_requires_real_partial_deletion_distinct_hosts_and_no_repeated_work(self):
        data = takeover_fixture()
        calls = data['requests']
        self.assertTrue(takeover.complete(data, calls))
        replacement = next(row for row in calls if row['path'].endswith('/worker/run') and row['status'] == 200)
        marker = data['observations'][2 * takeover.COUNT + 1]
        for row, edit in [(data['interrupted'], dict(replacement_pid=19)), (data['interrupted'], dict(disconnect='timeout')),
                          (marker, dict(status=200)), (marker, dict(code='AccessDenied')), (replacement, dict(node=calls[0]['node'])),
                          (data['completed'], dict(deleted=data['keys'])), (data['completed'], dict(attempt=2)),
                          (data, dict(remaining=[])), (data['expired'], dict(finished_at=stamp(2))),
                          (data['observations'][-1], dict(sha256='0' * 64)), (data['plans']['recent'], dict(safety=1200))]:
            with self.subTest(edit=edit), patch.dict(row, edit):
                self.assertFalse(takeover.complete(data, calls))
        self.assertFalse(takeover.complete(dict(data, requests=calls[:-1]), calls[:-1]))

    def test_takeover_requires_causal_receipts_and_distinct_request_ids(self):
        data = takeover_fixture()
        calls, objects = data['requests'], data['observations']
        queued, successor, replay = calls[16], calls[23], calls[24]
        self.assertTrue(queued['path'].endswith('/scheduler/run'))
        self.assertTrue(successor['path'].endswith('/worker/run'))
        for row, edit in ((successor, dict(finished_ns=queued['finished_ns'] - 1)),
                          (replay, dict(finished_ns=successor['finished_ns'])),
                          (calls[0], dict(finished_ns=0)), (calls[-1], dict(finished_ns=None)),
                          (objects[0], dict(request_id=calls[0]['request_id'])),
                          (objects[-1], dict(request_id=objects[0]['request_id']))):
            with self.subTest(edit=edit), patch.dict(row, edit):
                self.assertFalse(takeover.complete(data, calls))

        plan, first_read, last_read, cleanup = calls[29], calls[30], calls[33], calls[34]
        with patch.dict(first_read, finished_ns=last_read['finished_ns'] + 1):
            self.assertTrue(takeover.complete(data, calls))
            with patch.dict(cleanup, finished_ns=first_read['finished_ns']):
                self.assertFalse(takeover.complete(data, calls))
        with patch.dict(last_read, finished_ns=plan['finished_ns'] - 1):
            self.assertFalse(takeover.complete(data, calls))

    def test_release_and_abandon_must_use_different_scoped_administrators(self):
        endpoint = 'http://127.0.0.1:9000'
        data = fixture('quarantine', [endpoint])
        server = SimpleNamespace(address='127.0.0.1:9000', child=SimpleNamespace(poll=lambda: None))
        pair = []
        with patch('protocol.oidc.access.signed') as signed:
            request = SimpleNamespace(headers={'Authorization': 'AWS4-HMAC-SHA256 test'})
            signed.return_value.__enter__.return_value = SimpleNamespace(status_code=200, request=request)
            with quarantine.administrators(server, data) as users:
                for action, actor in users.items():
                    pair.append(dict(principal_sha256=sha256(actor['aws_access_key_id'].encode()).hexdigest(),
                                     request_sha256=heartbeat.digest(quarantine.command(action)),
                                     finished_ns=10_000, monotonic_end_ns=monotonic_ns(), latency_us=1,
                                     status=200 if action == 'RELEASE' else 409))
            self.assertEqual(signed.call_count, 10)
            self.assertTrue(all(user['aws_secret_access_key'] not in json.dumps(data) for user in users.values()))
            quarantine.verify_administrators(data, pair, 'RELEASE')
            self.assertEqual(signed.call_count, 10)
        for row, changes in [(pair[1], dict(principal_sha256=pair[0]['principal_sha256'])),
                             (pair[1], dict(request_sha256=pair[0]['request_sha256'])), (pair[0], dict(status=409)),
                             (data, dict(probes=data['probes'][:-1])), (data['probes'][0], dict(policy_sha256='foreign')),
                             (pair[1], dict(finished_ns=20_000))]:
            with self.subTest(changes=changes), patch.dict(row, changes), self.assertRaises(SmokeFailure):
                quarantine.verify_administrators(data, pair, 'RELEASE')

    def test_released_delete_rejects_an_exhausted_claim_and_only_runs_the_original_candidate(self):
        data = automatic_fixture()
        path = 'maintenance/'
        phase, key = automatic.RESCHEDULE, data['key']
        fresh = data.pop(phase)
        done = data.pop('completed')

        def report(record):
            job = dict(record, table_bucket=data['warehouse'], namespace=data['namespace'], table='events',
                       config_source='TABLE_OVERRIDE', operation='DELETE', deleted_metadata_file_count=0)
            return {'job': job, 'deletable_metadata_locations': [], 'deletable-object-locations': record['objects'],
                    'audit-events': [dict(action=action) for action in record['actions']],
                    'object-cleanup-reports': [dict(object_location=k, state='DELETED', reasons=['DELETED_BY_MAINTENANCE'])
                                               for k in record['deleted']]}

        released = data['released']
        stale = {'error': {'type': 'CommitFailedException'}}
        queued = report(fresh)
        scheduled = dict(scheduler=dict(status='QUEUED'), report=queued)
        completed = report(done)
        completed['audit-events'][-1].update(done['event'])
        replies = [stale, released, scheduled, queued] + [completed] * 5 + [released]
        with patch.object(automatic, 'rest', side_effect=replies) as invoke, patch.object(takeover, 'rest', invoke):
            automatic.retry_released(None, data, path, released)
        claims = [args.args[3] for args in invoke.call_args_list if args.args[1] == path + 'worker/run']
        self.assertEqual(claims, [automatic.claim('job', 3)] + [scheduler.condition(phase, 'replacement')] * 2)
        self.assertEqual(data['completed']['deleted'], [key])
        self.assertEqual(invoke.call_args_list[-1].args[1], path + 'jobs/job')
        for reasons in ([], ['DELETED_BY_MAINTENANCE']):
            wrong = report(done)
            wrong['object-cleanup-reports'].append(dict(object_location='unrelated.parquet', state='DELETED', reasons=reasons))
            with self.subTest(reasons=reasons), self.assertRaises(SmokeFailure):
                takeover.capture(wrong, data)
        for change in ({'job_id': 'job'}, {'objects': [key, 'unrelated.parquet']}, {'worker_id': 'already-running'},
                       {'started_at': stamp(1)}, {'finished_at': stamp(2)}, {'failure_reason': 'failed'}):
            wrong = report(dict(fresh, **change))
            with self.subTest(change=change), patch.object(automatic, 'rest', side_effect=[
                    stale, released, dict(scheduled, report=wrong), wrong]) as invoke, patch.object(takeover, 'rest', invoke):
                with self.assertRaises(SmokeFailure):
                    automatic.retry_released(None, data, path, released)
                self.assertEqual(invoke.call_count, 4)

    def test_automatic_quarantine_preserves_the_exhausted_job_and_requires_a_fresh_claim(self):
        data = automatic_fixture()
        calls = data['requests']
        self.assertTrue(automatic.complete(data, calls))
        first, last = data['attempts']
        for row, edit in [(first['failed'], {'next-retry-after': stamp(7)}), (last['failed'], dict(quarantined_object_count=0)),
                          (first['running'], dict(attempt=True)),
                          (first['running']['event'], {'before-quarantined-object-count': False}),
                          (last['running'], dict(attempt=1)), (last['running']['event'], dict(timestamp=stamp(5))),
                          (last, dict(polls=['FAILED'])), (data['completed'], dict(job_id='new')),
                          (data[automatic.RESCHEDULE], dict(job_id='job')), (data[automatic.RESCHEDULE], dict(objects=['other'])),
                          (data['completed'], dict(attempt=3)), (data['completed'], dict(deleted=['other'])),
                          (data[automatic.RESCHEDULE], dict(worker_id='already-running')),
                          (data['released'], dict(started_at=stamp(1))), (data['released'], dict(worker_id='other')),
                          (data['released']['event'], dict(action='QUARANTINE_RELEASE')),
                          (data['completed']['event'], dict(actor='OPERATOR', action='WORKER_FAILED')),
                          (data['completed'], dict(quarantined_object_count=7)),
                          (calls[-2], dict(path=calls[-3]['path'])),
                          (calls[-7], dict(request_sha256=heartbeat.digest(automatic.claim('job', 3)))),
                          (calls[-11], dict(status=200, error_type=None)),
                          (data['completed']['event'], {'after-quarantined-object-count': 1}),
                          (data['released'], dict(attempt=1)), (data, dict(fixture=dict(injected_digest='abc'))),
                          (data['isolation'], dict(active=False)), (data['moves'][0], dict(drives=3)),
                          (data['observations'][-1], dict(status=200)), (calls[-1], dict(path='other'))]:
            with self.subTest(edit=edit), patch.dict(row, edit):
                self.assertFalse(automatic.complete(data, calls))
        self.assertFalse(automatic.complete(dict(data, requests=calls[:-1]), calls[:-1]))

    def test_fast_failures_require_matching_polls_and_ordered_worker_audits(self):
        mixed = automatic_fixture(fast_attempts=(1,))
        self.assertTrue(automatic.complete(mixed, mixed['requests']))
        data = automatic_fixture(fast_attempts=(1, 2))
        calls = data['requests']
        self.assertTrue(automatic.complete(data, calls))
        first, last = data['attempts']
        row = last['failed']
        started = row['started_event']
        for target, change in [(row, dict(attempt=1)), (row, dict(worker_id='attempt-1')), (row, dict(job_id='other')),
                               (row, dict(actions=row['actions'][:-2] + ['WORKER_FAILED', 'WORKER_STARTED'])),
                               (row, dict(started_event=first['failed']['started_event'])),
                               (started, dict(actor='OPERATOR')), (started, dict(action='WORKER_FAILED')),
                               (started, {'before-status': 'QUEUED'}), (started, {'after-status': 'FAILED'}),
                               (started, {'before-quarantined-object-count': False}),
                               (started, {'after-quarantined-object-count': 0.0}),
                               (row['event'], {'before-status': 'QUEUED'}), (row['event'], dict(reason='other')),
                               (row['event'], {'before-quarantined-object-count': False}),
                               (row['event'], {'after-quarantined-object-count': True}),
                               (row, dict(quarantined_object_count=True)), (row, dict(deleted_object_count=False)),
                               (row['event'], {'after-quarantined-object-count': 0})]:
            with self.subTest(change=change), patch.dict(target, change):
                with patch.dict(last, failed_poll_sha256=automatic.checksum(row)):
                    self.assertFalse(automatic.complete(data, calls))
        for target, change in [(first, dict(polls=['PREVIOUS'])), (data['queued']['event'], dict(timestamp=stamp(4))),
                               (last, dict(failed_poll_sha256=first['failed_poll_sha256'])),
                               (data['isolation'], dict(active=False)), (data, dict(backoff='READY')),
                               (data['completed'], dict(status='FAILED'))]:
            with self.subTest(change=change), patch.dict(target, change):
                self.assertFalse(automatic.complete(data, calls))
        del row['started_event']
        last['failed_poll_sha256'] = automatic.checksum(row)
        self.assertFalse(automatic.complete(data, calls))

    def test_poll_rechecks_a_stale_job_and_rejects_a_different_failed_claim(self):
        data = automatic_fixture()
        row = data['attempts'][0]['failed']
        previous = {'job': dict(data['queued'], lease_id=''),
                    'audit-events': [dict(action=a) for a in data['queued']['actions']]}
        job = dict(row, table_bucket=data['warehouse'], namespace=data['namespace'], table='events',
                   operation='DELETE', lease_id='lease', deleted_metadata_file_count=0,
                   **{'quarantine-enabled': True, 'max-retry-attempts': 2})
        failed = {'job': job, 'deletable-object-locations': [data['key']], 'deletable_metadata_locations': [],
                  'audit-events': previous['audit-events'] + [row['started_event'], row['event']]}

        def rest(node, path, *args, status=200):
            if status == 404:
                return {'error': {'type': 'NoSuchResourceException'}}
            if node == 'observer' and path == 'jobs/job':
                return next(polls)
            return failed

        with patch.object(automatic, 'rest', side_effect=rest), patch.object(heartbeat, 'MAX_POLLS', 2):
            polls = iter([previous, failed])
            self.assertEqual(automatic.fail_attempt('node', 'observer', data, '', previous, 1), failed)
            self.assertEqual(data['attempts'][-1], dict(polls=['PREVIOUS', 'FAILED'], failed=row,
                                                       failed_poll_sha256=automatic.checksum(row)))
            for observed in (previous, dict(failed, job=dict(job, worker_id='other')),
                             dict(failed, job=dict(job, lease_id='other'))):
                polls = iter([previous, observed])
                with self.assertRaises(SmokeFailure):
                    automatic.fail_attempt('node', 'observer', data, '', previous, 1)

    def test_quarantine_object_checks_bracket_the_actual_retry_and_replay(self):
        data = automatic_fixture()
        calls = data['requests']
        source, copy, retained, deleted = data['observations']
        original, missing, restored = data['processes']
        retry = calls[restored['request_start']:]
        self.assertTrue(automatic.complete(data, calls))
        for row, when in ((source, original['ready_ns']), (source, copy['at_ns']),
                          (copy, data['plans']['young']['at']), (copy, missing['ready_ns']),
                          (retained, missing['stopped_ns'] - 1), (retained, restored['ready_ns']),
                          (retained, retry[4]['monotonic_end_ns']), (deleted, 1),
                          (deleted, retry[-5]['monotonic_end_ns']), (deleted, retry[-2]['monotonic_end_ns']),
                          (deleted, retry[-1]['monotonic_end_ns']), (deleted, restored['stopped_ns'])):
            with self.subTest(request=row['request_id'], at=when), patch.dict(row, at_ns=when):
                self.assertFalse(automatic.complete(data, calls))
        with patch.dict(retry[-5], monotonic_end_ns=deleted['at_ns'] + 1):
            self.assertFalse(automatic.complete(data, calls))
        with patch.dict(deleted, sha256=copy['sha256']):
            self.assertFalse(automatic.complete(data, calls))
