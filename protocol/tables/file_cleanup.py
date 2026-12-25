"""Observe the real retention window, republish one candidate and delete only unreferenced files."""

from contextlib import closing
from hashlib import sha256
import re
import shutil
import sys
import time
from urllib.parse import urlsplit
from uuid import uuid4

from botocore.exceptions import ClientError

from protocol.cross_node import client, require
from protocol.s3 import restart as private_server
from . import catalog, discovery, permissions, restart, scheduler
from .buckets import finish_mutation
from .evidence import http_receipts, two_snapshot_history
from .smoke import SmokeFailure


def clone_metadata(host, state, fixture, location):
    """Seed a detached metadata object on the four private drives while the process is stopped."""
    path = urlsplit(location)
    bucket, ns = fixture['warehouse'], fixture['namespace']
    prefix = f'.rustfs-table/warehouses/default/namespaces/{ns}/tables/events/metadata/'
    require(path.scheme == 's3' and path.netloc == bucket and not path.query and not path.fragment
            and re.fullmatch('/' + re.escape(prefix) + r'[a-f0-9-]+\.metadata\.json', path.path),
            'Unexpected metadata source')
    orphan = prefix + str(uuid4()) + '.metadata.json'
    host.result['requests'] = len(state['requests'])
    with finish_mutation():
        host.stop()
        try:
            require(len(host.disks) == 4 and host.child.poll() == 0, 'Expected four stopped private drives')
            for i, disk in enumerate(host.disks):
                source = disk / bucket / path.path[1:]
                target = disk / bucket / orphan
                require(disk == host.root / f'disk{i}' and source.resolve(strict=True) == source
                        and source.parent == target.parent and not target.exists() and (source / 'xl.meta').is_file()
                        and not any(p.is_symlink() for p in source.rglob('*')), 'Unexpected private metadata directory')
                shutil.copytree(source, target)
            state.update(detached=orphan, copied_at=time.monotonic_ns())
        finally:
            host.start()


def object_call(state, s3, method, key, status=200, body=None):
    params = dict(Bucket=state['fixtures'][0]['warehouse'], Key=key)
    if body is not None:
        params['Body'] = body
    data = None
    try:
        reply = getattr(s3, method)(**params)
    except ClientError as exc:
        reply = exc.response
    if 'Body' in reply:
        with closing(reply['Body']) as stream:
            data = stream.read()
    meta = reply['ResponseMetadata']
    receipt = dict(method=method, key=key, status=meta['HTTPStatusCode'], request_id=meta.get('RequestId'),
                   endpoint=s3.meta.endpoint_url, at_ns=time.monotonic_ns(),
                   code=reply.get('Error', {}).get('Code'), retries=meta['RetryAttempts'])
    if data is not None or body is not None:
        receipt['sha256'] = sha256(data if data is not None else body).hexdigest()
    state['observations'].append(receipt)
    allowed = status if isinstance(status, tuple) else (status,)
    require(receipt['status'] in allowed and receipt['request_id'] and not receipt['retries']
            and receipt['code'] == ('NoSuchKey' if receipt['status'] == 404 else None)
            and (method != 'get_object' or (data is None) == (receipt['status'] == 404)), 'Unexpected object state')
    return data


def plan(node, path, state, phase):
    report = catalog.rest(node, path + 'metadata', 'POST', {'retain-recent-metadata-files': 0})
    summary = state['plans'][phase] = dict(
        safety=report['job']['safety_window_seconds'], at=time.monotonic_ns(),
        candidates=sorted(report['cleanup-object-candidate-locations']), metadata=report['cleanup_candidate_locations'],
        objects=sorted(report['deletable-object-locations']), deletable=report['deletable_metadata_locations'])
    require(report['job']['operation'] == 'DRY_RUN' and report['job']['status'] == 'SUCCESSFUL'
            and report['job']['deleted_object_count'] == report['job']['deleted_metadata_file_count'] == 0
            and 1 <= summary['safety'] <= 1200, 'Unexpected dry run or retention window')
    return summary


def exercise(node, host, state, s3):
    fixture = state['fixtures'][0]
    bucket = fixture['warehouse']
    source, = fixture['history'][0]['files']
    key = urlsplit(source).path[1:]
    base = key.rsplit('/', 1)[0] + '/'
    require(base == fixture['prefix'] + 'events/data/', 'Incorrect file prefix')
    path = fixture['namespace'] + '/tables/events/maintenance/'
    payload = object_call(state, s3, 'get_object', key)
    require(sha256(payload).hexdigest() == fixture['expected_files'][source]['sha256'], 'Incorrect initial Parquet file')
    retired, reused, recent = state['keys'] = [base + str(uuid4()) + '.parquet' for _ in range(3)]
    for name in (retired, reused):
        object_call(state, s3, 'put_object', name, body=payload)
    table = catalog.load(node, fixture)
    clone_metadata(host, state, fixture, table.metadata.metadata_log[0].metadata_file)
    first = plan(node, path, state, 'recent')
    require(first['candidates'] == sorted([retired, reused]) and first['metadata'] == [state['detached']]
            and not first['objects'] and not first['deletable'], 'Expected three young unreferenced objects')
    print('Waiting for the reported file safety window:', first['safety'], 'seconds', file=sys.stderr, flush=True)
    time.sleep(first['safety'] + 3)
    aged = plan(node, path, state, 'aged')
    require(aged['objects'] == first['candidates'] and aged['deletable'] == first['metadata'], 'Files did not age')
    object_call(state, s3, 'put_object', recent, body=payload)
    table = catalog.load(node, fixture)
    table.add_files([f's3://{bucket}/{reused}'])
    state['committed'] = table.current_snapshot().snapshot_id
    updated = plan(node, path, state, 'committed')
    require(updated['objects'] == [retired] and updated['deletable'] == first['metadata']
            and updated['candidates'] == sorted([retired, recent]), 'A stale candidate remained eligible')
    config = catalog.rest(node, path + 'config')
    config.update({'retain-recent-metadata-files': 0, 'background-enabled': True,
                   'delete-enabled': True, 'worker-paused': False})
    catalog.rest(node, path + 'config', 'PUT', config)
    scheduled = catalog.rest(node, path + 'scheduler/run', 'POST', {'scheduler-id': 'cleanup-test'})
    task = scheduled['report']['job']
    require(task['status'] == 'QUEUED' and task['operation'] == 'DELETE', 'Cleanup not queued')
    terminal = catalog.rest(node, path + 'worker/run', 'POST', scheduler.condition('cleanup-worker', task['job_id']))
    saved = catalog.rest(node, path + 'jobs/' + task['job_id'])
    require(terminal == saved, 'Persisted worker result differs')
    fields = ('operation', 'status', 'worker_id', 'job_id', 'deleted_object_count', 'deleted_metadata_file_count')
    state['terminal'] = {k: saved['job'][k] for k in fields}
    object_call(state, s3, 'get_object', retired, 404)
    # Protected metadata is not addressable via S3. Check the new plan and the physical object on every drive.
    plan(node, path, state, 'cleaned')
    state['remaining_metadata'] = [(disk / bucket / state['detached'] / 'xl.meta').exists() for disk in host.disks]
    for name in (key, reused, recent):
        require(object_call(state, s3, 'get_object', name) == payload, 'Referenced or new file changed')
    loaded = catalog.load(node, fixture)
    state['rows'] = sorted(loaded.scan().to_arrow().to_pylist(), key=lambda row: row['id'])
    for snapshot in fixture['history']:
        require(sorted(loaded.scan(snapshot_id=snapshot['id']).to_arrow().to_pylist(), key=lambda row: row['id'])
                == snapshot['rows'], 'Cleanup changed historical rows')
    verify(state)


def run(args, state):
    require(not args.endpoint and not args.warehouse, 'Requires a private binary')
    local = dict(requests=0)
    state.update(status='running', phase='cleanup', requests=restart.Exchanges(), fixtures=[], observations=[],
                 plans={}, cleanup='pending')
    try:
        with private_server.private(args, local) as host:
            state.update(region=local['region'], endpoints=local['endpoints'])
            endpoint = state['endpoints'][0]
            for _ in range(2):
                permissions.prepare(state, endpoint, state['region'])
            fixture, peer = state['fixtures']
            with closing(discovery.connect(endpoint, fixture, state['requests'])) as node, \
                    closing(client('s3', endpoint, fixture)) as s3:
                exercise(node, host, state, s3)
            with closing(discovery.connect(endpoint, peer, state['requests'])) as other:
                catalog.check_history(catalog.load(other, peer), peer)
    finally:
        state.update({k: v for k, v in local.items() if k != 'requests'})
        state['cleanup'] = 'passed' if local.get('private_disks_removed') else 'failed'
    state.update(phase='finished', status='passed')


def verify(state):
    retired, reused, recent = state['keys']
    primary, _ = state['fixtures']
    plans = state['plans']
    window = plans['recent']['safety']
    require(1 <= window <= 1200 and all(row['safety'] == window for row in plans.values())
            and plans['aged']['at'] - plans['recent']['at'] > window * 10**9 and plans['committed']['at'] > plans['aged']['at']
            and not plans['recent']['objects'] and not plans['recent']['deletable']
            and plans['recent']['candidates'] == plans['aged']['objects'] == sorted([retired, reused])
            and plans['recent']['metadata'] == plans['aged']['deletable'] == [state['detached']]
            and plans['committed']['objects'] == [retired] and plans['committed']['candidates'] == sorted([retired, recent]),
            'Invalid eligibility history')
    final = plans['cleaned']
    require(final['at'] > plans['committed']['at'] and not final['metadata'] and not final['deletable']
            and final['candidates'] == [recent] and not final['objects'] and state['remaining_metadata'] == [False] * 4,
            'Deleted files remain or a new candidate is missing')
    rows = catalog.seed_rows(primary)
    require(state['committed'] not in (s['id'] for s in primary['history']) and state['rows'] == [rows[0], *rows],
            'Rows changed after cleanup')
    terminal = state['terminal']
    require(terminal['status'] == 'SUCCESSFUL' and terminal['operation'] == 'DELETE' and terminal['job_id']
            and terminal['worker_id'] == 'cleanup-worker'
            and terminal['deleted_object_count'] == terminal['deleted_metadata_file_count'] == 1, 'Wrong cleanup totals')
    uri, = primary['history'][0]['files']
    existing = urlsplit(uri).path[1:]
    expected = [('get_object', existing, 200), *(('put_object', k, 200) for k in state['keys']),
                ('get_object', retired, 404),
                *(('get_object', k, 200) for k in (existing, reused, recent))]
    for record, (op, key, status) in zip(state['observations'], expected, strict=True):
        require(record['method'] == op and record['key'] == key and record['status'] == status and record['request_id']
                and not record['retries'] and (record['code'] == 'NoSuchKey' if status == 404 else
                                               record['sha256'] == primary['expected_files'][uri]['sha256']),
                'Missing cleanup evidence')


def complete(data, history):
    try:
        verify(data)
        before, after = data['processes']
        return (data['status'] == data['cleanup'] == 'passed' and data['phase'] == 'finished'
                and data['case'] == 'file-cleanup' and data['private_disks_removed'] and not data.get('failure')
                and data['requests'] == history and http_receipts(history)
                and before['pid'] != after['pid'] and before['returncode'] == after['returncode'] == 0
                and before['stopped_ns'] < data['copied_at'] < after['start_ns']
                and after['ready_ns'] < data['plans']['recent']['at'] < data['plans']['cleaned']['at'] < after['stopped_ns']
                and all(two_snapshot_history(fixture, data['endpoints'], 1) for fixture in data['fixtures'])
                and len([r for r in history if r['path'].endswith('/worker/run') and r['status'] == 200]) == 1)
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, SmokeFailure):
        return False
