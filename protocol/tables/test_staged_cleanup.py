"""Verify the ordered maintenance actions for a rejected commit."""

from copy import deepcopy
from unittest import TestCase
from uuid import uuid4

from . import heartbeat, scheduler, staged_cleanup
from .test_operators import report


def example():
    f = report()
    endpoint = f['endpoints'][0]
    f['readbacks'] = [dict(nodes=[endpoint + '/iceberg'], snapshot_count=2, current=20)]
    path = '/iceberg/v1/warehouse/namespaces/' + f['namespace'] + '/tables/events'
    key = f['prefix'] + 'events/data/orphan.parquet'
    history = []

    def request(method, suffix='', payload=None, status=200):
        row = dict(node='n0:9000', path=path + suffix, method=method, status=status, monotonic_end_ns=(len(history) + 1) * 2_000_000_000,
                   operation_id=uuid4().hex, request_id=uuid4().hex, request_sha256=heartbeat.digest(payload))
        history.append(row)
        return row

    ns = '/iceberg/v1/warehouse/namespaces/' + f['namespace']
    for method, route in [('GET', '/iceberg/v1/config'), ('POST', '/iceberg/v1/warehouse/namespaces'),
                          ('POST', ns + '/tables'), ('GET', path), ('POST', ns + '/views'), ('GET', ns + '/views/view_a'),
                          ('POST', path), ('POST', path), ('GET', ns + '/views/view_a'), ('GET', path), ('GET', path),
                          ('GET', '/iceberg/v1/config'), ('GET', path), ('POST', path), ('GET', path)]:
        request(method)['path'] = route
    denied = request('POST', status=409)
    denied['error_type'] = 'CommitFailedException'
    request('GET')
    request('POST')
    request('GET')

    def plan(candidates, objects):
        req = request('POST', '/maintenance/metadata', {'retain-recent-metadata-files': 0})
        return dict(safety=1, at=req['monotonic_end_ns'] + 1, candidates=candidates, objects=objects, deletable=[])

    plans = dict(recent=plan([key], []), aged=plan([key], [key]))
    request('GET', '/maintenance/config')
    request('PUT', '/maintenance/config')
    request('POST', '/maintenance/scheduler/run', {'scheduler-id': 'rejected-append'})
    request('POST', '/maintenance/worker/run', scheduler.condition('staged-worker', 'job'))
    request('GET', '/maintenance/jobs/job')
    plans['cleaned'] = plan([], [])
    request('GET')
    refs = dict(main=20, protected=10, review=10)
    job = dict(job_id='job', status='SUCCESSFUL', operation='DELETE', worker_id='staged-worker',
               deleted_metadata_file_count=0, deleted_object_count=1)
    receipt = dict(method='get_object', key=key, retries=0)
    return dict(case='staged-cleanup', phase='finished', status='passed', cleanup='passed', requests=history,
                fixtures=[f], endpoints=[endpoint], plans=plans, job=job, private_disks_removed=True,
                processes=[dict(ready_ns=1, stopped_ns=60_000_000_000, returncode=0)], binary_sha256='a' * 64,
                before=refs, after=refs, original=dict(refs, retire=10), conflict=denied, digest=denied['request_sha256'],
                observations=[dict(receipt, status=200, sha256='b' * 64, request_id='first'),
                              dict(receipt, status=404, code='NoSuchKey', request_id='last')],
                rejected=dict(row=dict(id=3, value='writer-3'), sha256='b' * 64))


class StagedCleanupTests(TestCase):
    def test_maintenance_order_identity_timing_and_final_read(self):
        data = example()
        self.assertTrue(staged_cleanup.complete(data, data['requests']))
        for change in (lambda d: d['requests'].pop(-1), lambda d: d['requests'].pop(-7),
                       lambda d: d['requests'].pop(-5), lambda d: d['requests'].insert(0, d['requests'].pop(-4)),
                       lambda d: d['requests'][0].update(node='other:9000'),
                       lambda d: d['requests'].pop(13), lambda d: d['requests'][-4].update(request_sha256=heartbeat.digest(
                           scheduler.condition('staged-worker', 'other'))),
                       lambda d: d['plans']['cleaned'].update(at=62_000_000_000)):
            altered = deepcopy(data)
            change(altered)
            self.assertFalse(staged_cleanup.complete(altered, altered['requests']))
