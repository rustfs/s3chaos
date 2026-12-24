"""Maintenance lease renewal, completion and evidence checks."""

from copy import deepcopy
from hashlib import sha256
import json
from threading import Event
from time import time_ns
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from . import heartbeat, qualification
from .buckets import defer_mutation_interrupt
from .smoke import SmokeFailure


class HeartbeatTests(TestCase):
    def setUp(self):
        run = uuid4().hex
        endpoints = [f'http://n{i}:9000' for i in range(4)]
        location = f's3://warehouse/test-{run}/events'
        rows = [{'id': i, 'value': f'event_{i}'} for i in (1, 2)]
        first, second = [location + f'/data/{name}.parquet' for name in ('a', 'b')]
        self.data = dict(run_id=run, warehouse='warehouse', namespace='s3chaos_' + run, endpoints=endpoints,
                         case='heartbeat', status='passed', phase='finished', cleanup='passed', prefix=f'test-{run}/',
                         table_uuid=str(uuid4()), location=location, requests=[],
                         history=[dict(id=10, parent=None, rows=rows[:1], files={first: 1}),
                                  dict(id=20, parent=10, rows=rows, files={first: 1, second: 1})])
        self.ns = self.data['namespace']
        self.table = self.ns + '/tables/events'
        self.receipts = self.data['requests']
        self.outcomes = ['renewed']
        self.leases = []
        self.initial_deletions = 0
        self.change = lambda report: None

    def record(self, node, method, route, status=200, payload=None):
        body = b'' if payload is None else json.dumps(payload).encode()
        path = '/iceberg/v1/warehouse/namespaces' + ('/' + route if route else '')
        finished = time_ns()
        latency = (finished - self.worker_start) // 1000 if route.endswith('/metadata') else 1
        self.receipts.append(dict(finished_ns=finished, latency_us=latency, method=method, node=f'n{node}:9000',
                                  path=path, status=status, request_id=uuid4().hex,
                                  operation_id=uuid4().hex, request_sha256=sha256(body).hexdigest(),
                                  error_type='CommitFailedException' if status == 409 else None))

    def rest(self, node, route, method='GET', payload=None, *, status=200):
        if route.endswith('/metadata'):
            self.worker_start = time_ns()
            self.start, self.renewed, self.terminal = Event(), Event(), Event()
            self.outcome = self.outcomes.pop(0) if payload else 'finished'
            self.queued = {'table_bucket': 'warehouse', 'namespace': self.ns, 'table': 'events', 'table_id': 'table',
                           'job_id': uuid4().hex, 'operation': 'DRY_RUN'}
            self.leases.append(str(uuid4()))
            started = '2026-01-01T10:00:00.1Z'
            running = dict(self.queued, status='RUNNING', lease_id=self.leases[-1], worker_id='rustfs-admin',
                           attempt=1, started_at=started, heartbeat_at=started)
            if self.outcome == 'conflict':
                running['heartbeat_at'] = '2026-01-01T10:00:00.11Z'
            self.active = {'job': running, 'audit-events': [{'action': 'WORKER_STARTED'}]}
            done = dict(running, status='SUCCESSFUL', finished_at='2026-01-01T10:00:01Z',
                        deleted_metadata_file_count=0, deleted_object_count=0 if payload else self.initial_deletions)
            self.finished = {'job': done, 'snapshot-expiration': {'expired_snapshot_ids': []},
                             'audit-events': [{'action': 'WORKER_SUCCEEDED'}]}
            self.start.set()
            if self.outcome != 'finished':
                self.assertTrue(self.renewed.wait(2))
            self.record(node, method, route, status, payload)
            self.terminal.set()
            return self.finished
        self.assertTrue(self.start.wait(2))
        if route.endswith('/heartbeat'):
            if self.data['case'] == 'heartbeat-ownership':
                self.assertEqual(status, 409)
                expected = {'lease-id': self.leases[-1], 'worker-id': 'rustfs-admin'}
                kind = 'worker' if self.outcome == 'missed' else self.outcome
                expected[kind + '-id'] = 's3chaos-foreign' if kind == 'worker' else self.queued['job_id']
                self.assertEqual(payload, expected)
                reason = 'maintenance job is not running' if self.outcome == 'missed' else f'maintenance {kind} does not match'
                self.record(node, method, route, status, payload)
                self.renewed.set()
                return {'error': {'type': 'CommitFailedException', 'message': reason}}
            self.assertEqual(payload, {'worker-id': self.active['job']['worker_id'], 'lease-id': self.leases[-1]})
            if status == 409:
                self.assertTrue(self.terminal.is_set())
                self.record(node, method, route, status, payload)
                return {'error': {'type': 'CommitFailedException'}}
            if self.outcome == 'conflict':
                self.renewed.set()
                self.assertTrue(self.terminal.wait(2))
                self.record(node, method, route, 409, payload)
                raise SmokeFailure('job already finished', {'status': 409, 'error_type': 'CommitFailedException'})
            updated = {'equal': '2026-01-01T10:00:01Z', 'late': '2026-01-01T10:00:01.000000001Z',
                       'early': '2026-01-01T10:00:00.999999999Z'}.get(self.outcome, '2026-01-01T10:00:00.2Z')
            response = deepcopy(self.active)
            response['job']['heartbeat_at'] = updated
            response['audit-events'].append({'timestamp': updated, 'action': 'WORKER_HEARTBEAT',
                                             'actor': 'WORKER', 'before-status': 'RUNNING', 'after-status': 'RUNNING'})
            if self.outcome == 'different_event':
                event = dict(response['audit-events'][-1], timestamp=self.active['job']['started_at'])
                self.finished['audit-events'].insert(0, event)
            self.change(response)
            self.record(node, method, route, status, payload)
            self.renewed.set()
            return response
        self.record(node, method, route)
        return self.finished if self.terminal.is_set() or self.outcome == 'finished' else self.active

    def exercise(self):
        self.record(0, 'POST', '')
        self.record(0, 'GET', self.ns)
        self.record(0, 'POST', self.ns + '/tables')
        for method in ('GET', 'POST', 'POST', 'GET'):
            self.record(0, method, self.table)
        with patch.object(heartbeat, 'rest', self.rest), patch.object(heartbeat, 'seed'), \
                patch.object(heartbeat.commits, 'readback'):
            heartbeat.run(range(4), self.data)
        nodes = [e + '/iceberg' for e in self.data['endpoints']]
        self.data['readbacks'] = [dict(nodes=nodes, snapshot_count=2, current=20)]
        for node in range(4):
            self.record(node, 'GET', self.table)
        for route in (self.ns, self.ns + '/tables', self.table):
            self.record(0, 'GET', route)
        for route in (self.table, self.ns):
            self.record(0, 'DELETE', route, 204)
            self.record(0, 'HEAD', route, 404)
        self.assertTrue(heartbeat.complete(self.data, self.receipts))

    def test_foreign_worker_and_lease_need_independent_active_job_rejections(self):
        self.data['case'] = 'heartbeat-ownership'
        self.outcomes = ['missed', 'worker', 'finished', 'lease']
        self.exercise()
        self.assertEqual([job['in_window'] for job in self.data['heartbeat_jobs']], [False, True, False, True])
        for lease in self.leases:
            self.assertNotIn(lease, json.dumps(self.data))
        _, worker, _, lease = self.data['heartbeat_jobs']
        for item, changes in [(worker['renewal'], dict(reason='maintenance job is not running')),
                              (lease['renewal'], dict(reason='maintenance worker does not match')),
                              (worker, dict(terminal_heartbeats=[{'action': 'WORKER_HEARTBEAT'}])),
                              (worker, dict(completed_heartbeat_at='2026-01-01T10:00:00.2Z')),
                              (lease['renewal'], dict(request_sha256=lease['request_sha256'])),
                              (worker['renewal'], dict(worker_pending=False)), (worker, dict(mismatch='lease'))]:
            with self.subTest(changes=changes), patch.dict(item, changes):
                self.assertFalse(heartbeat.complete(self.data, self.receipts))

    def test_foreign_worker_cannot_reuse_the_known_wrong_lease_request(self):
        self.data['case'] = 'heartbeat-ownership'
        self.outcomes = ['worker', 'lease']
        self.exercise()
        worker, lease = self.data['heartbeat_jobs']
        for trial, selector in ((worker, 'rustfs-admin'), (worker, 's3chaos-foreign'), (lease, 's3chaos-foreign')):
            fingerprint = heartbeat.digest({'lease-id': trial['job'], 'worker-id': selector})
            call, = [r for r in self.receipts if r['path'].endswith('/' + trial['job'] + '/heartbeat')]
            with self.subTest(selector=selector), patch.dict(trial['renewal'], request_sha256=fingerprint), \
                    patch.dict(call, request_sha256=fingerprint):
                self.assertFalse(heartbeat.complete(self.data, self.receipts))

    def test_completed_job_conflict_does_not_prove_ownership(self):
        self.data['case'] = 'heartbeat-ownership'
        self.outcomes = ['missed']
        with patch.object(heartbeat, 'MAX_JOBS', 1), self.assertRaisesRegex(SmokeFailure, 'foreign worker'):
            self.exercise()

    def test_only_successful_renewal_counts_and_no_lease_is_saved(self):
        self.outcomes = ['finished', 'conflict', 'renewed']
        self.exercise()
        for lease in self.leases:
            self.assertNotIn(lease, json.dumps(self.data))
        self.assertNotIn('renewal', self.data['heartbeat_jobs'][0])
        self.assertEqual(self.data['heartbeat_jobs'][1]['renewal']['http_status'], 409)
        self.assertEqual(self.data['heartbeat_jobs'][2]['renewal']['http_status'], 200)

    def test_poll_storage_failure_fails_without_retry(self):
        self.outcomes = ['finished']
        rest = self.rest

        def unavailable(node, route, *args, **kwargs):
            if route.endswith('/jobs/latest'):
                raise SmokeFailure('HTTP 503', {'status': 503, 'error_type': 'RESTException'})
            return rest(node, route, *args, **kwargs)

        with patch.object(self, 'rest', unavailable), self.assertRaisesRegex(SmokeFailure, '503'):
            self.exercise()
        self.assertEqual(len(self.data['heartbeat_jobs']), 1)

    def test_initial_job_cannot_delete_files(self):
        self.initial_deletions = 3
        with self.assertRaisesRegex(SmokeFailure, 'deleted data'):
            self.exercise()
        self.assertEqual(self.data['heartbeat_jobs'], [])

    def test_interrupt_during_poll_or_renewal_drains_worker_then_cleans_up(self):
        for reply in ('PREVIOUS', 'RUNNING', 'CONFLICT'):
            state = dict(case='heartbeat')
            args = SimpleNamespace(case='heartbeat', endpoint=self.data['endpoints'], stage='run',
                                   state=None, region='us-east-1', warehouse='warehouse')
            first = Mock()
            def create_namespace(ns, properties):
                first.load_namespace_properties.return_value = properties

            first.create_namespace.side_effect = create_namespace
            first.list_tables.side_effect = lambda ns: [(ns, 'events')]
            first.table_exists.return_value = first.namespace_exists.return_value = False
            started, cancelled, drained = Event(), Event(), Event()
            first.drop_table.side_effect = lambda target: self.assertTrue(drained.is_set())
            calls = []

            def request(node, route, method='GET', payload=None, **kwargs):
                calls.append(route.rsplit('/maintenance/', 1)[-1])
                if route.endswith('/metadata') and not payload:
                    result = self.rest(0, route, method, payload)
                    result['job']['namespace'] = state['namespace']
                    self.active['job'].update(job_id=uuid4().hex, namespace=state['namespace'])
                    return result
                if route.endswith('/metadata'):
                    started.set()
                    self.assertTrue(cancelled.wait(2))
                    drained.set()
                    return self.finished
                if reply == 'CONFLICT' and route.endswith('/heartbeat'):
                    self.assertTrue(defer_mutation_interrupt())
                    cancelled.set()
                    raise SmokeFailure('job completed', {'status': 409, 'error_type': 'CommitFailedException'})
                self.assertEqual(route, state['namespace'] + '/tables/events/maintenance/jobs/latest')
                self.assertTrue(started.wait(2))
                if reply == 'CONFLICT':
                    return self.active
                self.assertTrue(defer_mutation_interrupt())
                cancelled.set()
                return self.finished if reply == 'PREVIOUS' else self.active

            with self.subTest(reply=reply), patch.object(heartbeat, 'rest', request), patch.object(heartbeat, 'seed'), \
                    patch.object(qualification, 'make_catalog', side_effect=[first, Mock(), Mock(), Mock()]), \
                    patch.object(qualification.catalog, 'instrument'), patch.object(qualification.catalog, 'load'), \
                    patch.object(qualification, 'client'), patch.object(qualification, 'empty_prefix') as empty, \
                    self.assertRaises(KeyboardInterrupt):
                qualification.run(args, state)
            self.assertTrue(drained.is_set())
            expected = ['metadata', 'metadata', 'jobs/latest']
            if reply == 'CONFLICT':
                expected.append('jobs/' + self.active['job']['job_id'] + '/heartbeat')
            self.assertCountEqual(calls, expected)
            self.assertEqual(state['primary_failure'], 'KeyboardInterrupt')
            self.assertEqual(state['cleanup'], 'passed')
            first.drop_table.assert_called_once_with((state['namespace'], 'events'))
            first.drop_namespace.assert_called_once_with(state['namespace'])
            empty.assert_called_once()

    def test_retention_requires_the_exact_heartbeat_event(self):
        self.outcomes = ['different_event']
        self.exercise()
        job, = self.data['heartbeat_jobs']
        self.assertFalse(job['heartbeat_retained'])
        with patch.dict(job, heartbeat_retained=True):
            self.assertFalse(heartbeat.complete(self.data, self.receipts))
            with patch.dict(job['terminal_heartbeats'][0], timestamp=job['renewal']['heartbeat_at']):
                self.assertTrue(heartbeat.complete(self.data, self.receipts))

    def test_heartbeat_must_start_before_the_client_observes_completion(self):
        self.exercise()
        _, worker = [r for r in self.receipts if r['path'].endswith('/maintenance/metadata')]
        accepted, _ = [r for r in self.receipts if r['path'].endswith('/heartbeat')]
        job, = self.data['heartbeat_jobs']
        with patch.dict(job['renewal'], worker_pending=False):
            self.assertFalse(heartbeat.complete(self.data, self.receipts))
        for delta in (0, 1):
            time = worker['finished_ns'] + 1000 * accepted['latency_us'] + delta
            with patch.dict(accepted, finished_ns=time):
                self.assertFalse(heartbeat.complete(self.data, self.receipts))
        with patch.dict(accepted, latency_us=0):
            self.assertFalse(heartbeat.complete(self.data, self.receipts))

    def test_retry_accepted_heartbeats_at_or_after_job_completion(self):
        self.outcomes = ['late', 'equal', 'early']
        self.exercise()
        jobs = self.data['heartbeat_jobs']
        self.assertEqual([job['in_window'] for job in jobs], [False, False, True])
        self.assertTrue(all(job['renewal']['http_status'] == 200 and not job['heartbeat_retained'] for job in jobs))
        for delta in ('999999999', '999999998'):
            with self.subTest(delta=delta), patch.dict(jobs[-1], finished_at=f'2026-01-01T10:00:00.{delta}Z'):
                self.assertFalse(heartbeat.complete(self.data, self.receipts))
        with patch.dict(jobs[-1], finished_at='2026-01-01T10:00:01.000000001Z'):
            self.assertTrue(heartbeat.complete(self.data, self.receipts))

    def test_only_late_200_responses_fail_the_run(self):
        self.outcomes = ['late', 'equal']
        with patch.object(heartbeat, 'MAX_JOBS', 2), self.assertRaisesRegex(SmokeFailure, 'no running'):
            self.exercise()
        self.assertTrue(all(not job['in_window'] for job in self.data['heartbeat_jobs']))

    def test_missing_running_job_and_conflicts_alone_fail(self):
        self.outcomes = ['finished', 'conflict']
        with patch.object(heartbeat, 'MAX_JOBS', 2), self.assertRaisesRegex(SmokeFailure, 'no running'):
            self.exercise()
        self.assertTrue(self.receipts[-1]['path'].endswith('/jobs/current'))

    def test_live_renewal_rejects_other_lease(self):
        self.change = lambda report: report['job'].update(lease_id='different')
        with self.assertRaisesRegex(SmokeFailure, 'changed the job'):
            self.exercise()

    def test_all_receipts_and_distinct_endpoint_pairs_required(self):
        self.exercise()
        for i in range(len(self.receipts)):
            request = self.receipts.pop(i)
            with self.subTest(i=i):
                self.assertFalse(heartbeat.complete(self.data, self.receipts))
            self.receipts.insert(i, request)
        self.data['endpoints'][1] = 'https://n0:9000'
        with self.assertRaisesRegex(SmokeFailure, 'distinct host and port'):
            qualification.run(SimpleNamespace(case='heartbeat', endpoint=self.data['endpoints']), {})
        self.assertFalse(heartbeat.complete(self.data, self.receipts))

    def test_receipts_bind_lease_to_both_heartbeats(self):
        self.exercise()
        accepted, rejected = [r for r in self.receipts if r['path'].endswith('/heartbeat')]
        job, = self.data['heartbeat_jobs']
        for row in (accepted, rejected, job, job['renewal']):
            with patch.dict(row, request_sha256='f' * 64):
                self.assertFalse(heartbeat.complete(self.data, self.receipts))
        for row in (accepted, rejected, job, job['renewal']):
            row['request_sha256'] = sha256(b'').hexdigest()
        self.assertFalse(heartbeat.complete(self.data, self.receipts))

    def test_timestamp_event_completion_and_cleanup_are_mandatory(self):
        self.exercise()
        job, = self.data['heartbeat_jobs']
        renewal = job['renewal']
        for record, change in [(self.data, dict(cleanup='pending')), (job, dict(status='RUNNING')),
                               (self.data['initial_job'], dict(deleted_object_count=3)),
                               (job, dict(current_status='RUNNING')), (job, dict(unchanged=False)),
                               (job, dict(deleted_object_count=1)), (job, dict(late_heartbeat=200)),
                               (job, dict(completion_event='WORKER_FAILED')), (renewal, dict(http_status=409)),
                               (renewal, dict(heartbeat_at=renewal['before'])), (renewal, dict(event={})),
                               (renewal['event'], dict(action='WORKER_STARTED')),
                               (renewal['event'], dict(actor='OPERATOR')),
                               (renewal['event'], dict(timestamp=renewal['before'])),
                               (renewal['event'], {'after-status': 'SUCCESSFUL'})]:
            with self.subTest(change=change), patch.dict(record, change):
                self.assertFalse(heartbeat.complete(self.data, self.receipts))
