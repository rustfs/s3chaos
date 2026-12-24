"""Check the process boundary and the persisted Iceberg catalog evidence."""

from hashlib import sha256
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from . import restart
from .smoke import SmokeFailure


class RestartTests(TestCase):
    def test_supplied_endpoint_or_warehouse_never_starts_a_server(self):
        for endpoint, bucket in ((['http://127.0.0.1:9000'], None), (None, 'other')):
            args = SimpleNamespace(endpoint=endpoint, warehouse=bucket)
            with patch.object(restart.private_server, 'private') as child, self.assertRaises(SmokeFailure):
                restart.run(args, {})
            child.assert_not_called()

    def test_process_identity_cleanup_and_restart_boundary_are_required(self):
        data = report()
        self.assertTrue(restart.complete(data, data['requests']))
        for item, edit in ((data['processes'][1], dict(pid=1)), (data, dict(private_disks_removed=False)),
                           (data['processes'][0], dict(returncode=0)), (data['processes'][1], dict(request_start=0)),
                           (data['checks'][0], dict(boundary=1)), (data['processes'][1], dict(ready_ns=10**15))):
            with self.subTest(edit=edit), patch.dict(item, edit):
                self.assertFalse(restart.complete(data, data['requests']))

    def test_review_each_exchange_and_reject_changed_replay(self):
        data = report()
        requests = data['requests']
        for index in range(len(requests)):
            dropped = requests.pop(index)
            self.assertFalse(restart.complete(data, requests), index)
            requests.insert(index, dropped)
        for receipt in requests:
            if receipt['request_sha256'] == data['commit_digest']:
                with patch.dict(receipt, request_sha256='0'*64):
                    self.assertFalse(restart.complete(data, requests))

    def test_configuration_history_and_worker_results_are_independently_verified(self):
        data = report()
        for item, edit in ((data['checks'][1], dict(view_digest='0'*64)), (data, dict(last_page=128)),
                           (data['terminal'], dict(attempt=2)), (data['terminal'], dict(deleted_object_count=1)),
                           (data['history'][1], dict(parent=42)), (data['history'][2], dict(rows=[])),
                           (data['policy'], {'delete-enabled': True}), (data['checks'][1], dict(job_digest='0'*64)),
                           (data['commits'][1], dict(idempotency_key=str(uuid4()))), (data['queue'], dict(job='other'))):
            with self.subTest(edit=edit), patch.dict(item, edit):
                self.assertFalse(restart.complete(data, data['requests']))


def report():
    run = '4' * 32
    bucket, ns = 'restart-' + run, 's3chaos_' + run
    host = '127.0.0.1:19000'
    endpoint = 'http://' + host
    uri = endpoint + '/iceberg'
    location = f's3://{bucket}/test-{run}/events'
    meta = f's3://{bucket}/namespaces/{ns}/tables/events/metadata/'
    arn = f'arn:aws:s3tables:us-east-1:123456789012:bucket/{bucket}'
    data = dict(case='restart', status='passed', phase='finished', cleanup='passed', run_id=run, namespace=ns,
                warehouse=bucket, prefix='test-' + run + '/', endpoints=[endpoint], region='us-east-1',
                location=location, pointer=meta + '2.json', rollback=dict(generation=5, location=meta + '1.json'),
                first_page=128, last_page=9, binary_sha256='1'*64, private_disks_removed=True, checks=[],
                table_uuid=str(uuid4()), view=dict(uuid=str(uuid4()), digest='2'*64), bridge_digest='3'*64,
                queue=dict(job='saved', digest='4'*64), commit_digest='5'*64, commits=[], history=[], requests=[],
                readbacks=[dict(nodes=[uri], snapshot_count=3, current=3)]*3,
                bucket_requests=[dict(arn=arn, request_id=str(uuid4()), operation=k, status=200) for k in ('create', 'get')],
                terminal=dict(job='saved', worker=restart.WORKER, attempt=1, status='SUCCESSFUL',
                              deleted_metadata_file_count=0, deleted_object_count=0, completion_event='WORKER_SUCCEEDED',
                              started_at='2026-01-01T10:00:00Z', finished_at='2026-01-01T10:00:01Z'))
    data['policy'] = {'worker-paused': False, 'background-enabled': True, 'delete-enabled': False,
                      'worker-lease-timeout-seconds': 900, 'retain-recent-metadata-files': 3}
    rows = [dict(id=1, value='event_1'), dict(id=2, value='event_2'), dict(id=3, value='writer-3')]
    for i in (1, 2, 3):
        files = {f'{location}/data/part-{j}.parquet': 1 for j in range(i)}
        data['history'].append(dict(id=i, parent=i-1 or None, rows=rows[:i], files=files))
    root = '/iceberg/v1/' + bucket
    namespaces = root + '/namespaces'
    name = namespaces + '/' + ns
    table = name + '/tables/events'
    view = name + '/views/view_a'
    path = table + '/maintenance/'
    directory = root + '/catalog/directory'
    job = path + 'jobs/saved'
    receipts = data['requests']
    key = str(uuid4())

    def call(method, route, body=None):
        stamp = (1 + len(receipts)) * 10**6
        receipts.append(dict(method=method, path=route, status=200, node=host, operation_id=uuid4().hex,
                             request_id=uuid4().hex, latency_us=1, monotonic_end_ns=stamp,
                             request_sha256=sha256(b'').hexdigest() if body is None else restart.heartbeat.digest(body)))

    def discover():
        call('GET', '/iceberg/v1/config')
        receipts[-1]['config'] = dict(warehouse=bucket, prefix=bucket, base='/iceberg/v1',
                                      endpoints=restart.discovery.ADVERTISED)

    def commit():
        call('POST', table)
        receipts[-1]['request_sha256'] = data['commit_digest']
        data['commits'].append(dict(status=200, kind='append', snapshot_id=3, node=uri, idempotency_key=key,
                                    request_id=receipts[-1]['request_id']))

    def inspect():
        for target in (namespaces, name, name + '/tables', view, table + '/metadata-location', table + '/catalog/external',
                       path + 'config', directory, job, path + 'jobs/current', path + 'scheduler', table):
            call('GET', target)
        data['checks'].append(dict(job_digest='4'*64, config_digest=restart.checksum(data['policy']), view_digest='2'*64,
                                   bridge_digest='3'*64, generation=6, pointer=data['pointer'], namespace_count=131,
                                   directory='building'))

    discover()
    call('POST', namespaces)
    call('GET', name)
    call('POST', name + '/tables')
    for method in ('GET', 'POST', 'POST', 'GET', 'GET', 'POST'):
        call(method, table)
    call('GET', table + '/metadata-location')
    call('POST', table + '/catalog/rollback')
    call('GET', table)
    commit()
    call('GET', table)
    call('POST', name + '/views')
    for method in ('GET', 'POST', 'GET', 'POST', 'GET'):
        call(method, view)
    call('PUT', table + '/catalog/external', restart.source(data, data['pointer']))
    call('GET', path + 'config')
    call('PUT', path + 'config', data['policy'])
    for _ in range(130):
        call('POST', namespaces)
    for method in ('GET', 'POST', 'POST'):
        call(method, directory)
    call('POST', path + 'scheduler/run', restart.SCHEDULER)
    inspect()
    boundary = len(receipts)
    data['checks'][0]['boundary'] = boundary
    stopped = receipts[-1]['monotonic_end_ns'] + 1
    discover()
    inspect()
    commit()
    call('GET', table + '/metadata-location')
    call('POST', directory)
    call('GET', directory)
    call('POST', path + 'worker/run', restart.scheduler.condition(restart.WORKER, 'saved'))
    for target in (job, path + 'jobs/current', table):
        call('GET', target)
    call('DELETE', directory)
    call('GET', directory)
    data['processes'] = [dict(request_start=0, pid=1, start_ns=1, ready_ns=2, stopped_ns=stopped, returncode=-9),
                         dict(request_start=boundary, pid=2, start_ns=stopped+1, ready_ns=stopped+2,
                              stopped_ns=receipts[-1]['monotonic_end_ns']+1, returncode=0)]
    return data
