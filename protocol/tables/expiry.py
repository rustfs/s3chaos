"""Compare a live table bucket with an ordinary bucket under the same past-date lifecycle rule."""

from contextlib import closing
from datetime import datetime, timedelta
import re
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import OWNER, require
from protocol.s3 import protection, restart as private_server
from protocol.s3.cycles import Flow
from protocol.s3.fixture import Node, etag
from . import catalog, commits, discovery, restart
from .buckets import finish_mutation
from .evidence import http_receipts, two_snapshot_history
from .smoke import SmokeFailure, step


def protected(flow, keys):
    page = flow.call(0, 'list_object_versions', Prefix=flow.row['prefix'] + 'events/data/')
    require(page['IsTruncated'] is False and not page.get('DeleteMarkers')
            and [r['Key'] for r in page['Versions']] == keys, 'protected version inventory changed')
    inventory = {}
    for key in [*keys, urlsplit(flow.row['pointer']).path[1:]]:
        item = flow.call(0, 'get_object', Key=key)
        require(item['ContentLength'] > 8 and re.fullmatch(r'[A-Za-z0-9+/]{43}=', item['body_sha256']),
                'missing or truncated protected file')
        inventory[key] = (item['ContentLength'], item['body_sha256'], etag(item))
    require(len({v[1] for v in inventory.values()}) == 3, 'protected files are not distinct')
    for entry in page['Versions']:
        size, _, tag = inventory[entry['Key']]
        require(entry['IsLatest'] is True and entry['Size'] == size and etag(entry) == tag and entry['VersionId'],
                'protected version differs from its object')
    return inventory


def compare(flow, host=None):
    state = flow.row
    warehouse = state['warehouse']
    ordinary = 'control-' + state['run_id']
    keys = sorted(urlsplit(path).path[1:] for path in state['history'][-1]['files'])
    original = protected(flow, keys)
    flow.bucket = ordinary
    flow.call(0, 'create_bucket')
    for key in [*keys, 'control']:
        flow.call(0, 'put_object', Key=key, Body=key.encode())
        item = flow.read(0, key, key.encode())
    past = (datetime.fromisoformat(item['LastModified']) - timedelta(days=1)).replace(
        hour=0, minute=0, second=0, microsecond=0)
    rules = [dict(ID='expired', Filter={'Prefix': state['prefix']}, Status='Enabled', Expiration={'Date': past})]
    flow.bucket = warehouse
    protection.install(flow, rules)
    if host:
        state['checks'] = [dict(boundary=flow.count)]
        host.result['requests'] = flow.count
        with finish_mutation():
            host.restart()
    else:
        require(state['checks'] == [dict(boundary=flow.count)], 'wrong lifecycle restart position')
    protection.check_rules(flow, rules)
    flow.bucket = ordinary
    protection.install(flow, rules)
    protection.scan(flow, set(keys), {'control'})
    flow.bucket = warehouse
    protection.check_rules(flow, rules)
    require(protected(flow, keys) == original, 'active table changed during ordinary lifecycle expiration')


def run(args, state):
    require(not args.endpoint and not args.warehouse, 'expiry requires a private RustFS binary')
    run_id = uuid4().hex
    name = 'expiry-' + run_id
    host = {'requests': 0}
    state.update(run_id=run_id, namespace='s3chaos_' + run_id, warehouse=name, prefix=f'test-{run_id}/',
                 location=f's3://{name}/test-{run_id}/events', history=[], requests=restart.Exchanges(),
                 status='running', phase='boot', cleanup='pending', s3_calls=[])

    def log(row):
        if 'event' not in row:
            state['s3_calls'].append(row)

    try:
        with private_server.private(args, host, protection.SCANNER) as process:
            state.update(endpoints=host['endpoints'], region=host['region'])
            endpoint = state['endpoints'][0]
            for initial in (True, False):
                with step('verify active snapshots before and after scanner expiry'):
                    restart.bucket(state, initial)
                    with closing(discovery.connect(endpoint, state, state['requests'])) as node:
                        if initial:
                            node.create_namespace(state['namespace'], {OWNER: run_id})
                            catalog.seed(node, state)
                            state['pointer'] = catalog.owned_metadata(catalog.load(node, state), state)
                        commits.readback([node], state)
                if initial:
                    with step('expire ordinary copies and verify the protected versions'):
                        s3 = Node(endpoint, name, state['region'], log)
                        with closing(s3.client):
                            compare(Flow(state['endpoints'], name, state, nodes=[s3]), process)
    finally:
        state.update({k: host[k] for k in ('processes', 'private_disks_removed', 'binary_sha256') if k in host})
        state['cleanup'] = 'passed' if host.get('private_disks_removed') else 'failed'
    state.update(status='passed', phase='finished')


def complete(data, history):
    try:
        calls, bucket, ns = data['s3_calls'], data['warehouse'], data['namespace']
        native = data['bucket_requests']
        ids = [r['request_id'] for r in [*calls, *history, *native]]
        if (data['case'] != 'expiry' or data['status'] != 'passed' or data['phase'] != 'finished'
                or data['cleanup'] != 'passed' or data['requests'] != history or not http_receipts(history)
                or any(data.get(k) for k in ('failure', 'error', 'cleanup_failure', 'failed_readbacks'))
                or not private_server.validate(data, calls) or not two_snapshot_history(data, data['endpoints'], 2)
                or bucket != 'expiry-' + data['run_id'] or not data['pointer'].startswith('s3://' + bucket + '/')
                or f'/{ns}/tables/events/metadata/' not in data['pointer'] or '..' in data['pointer']
                or not all(ids) or len(set(ids)) != len(ids) or len({r['operation_id'] for r in calls}) != len(calls)
                or any(r.get('exception') or r['outcome'] != ('acknowledged' if r['http_status'] < 300 else 'rejected')
                       for r in calls)):
            return False
        arn = 'arn:aws:s3tables:us-east-1:123456789012:bucket/' + bucket
        if [(r['arn'], r['operation'], r['status']) for r in native] != [(arn, 'create', 200), (arn, 'get', 200)]:
            return False
        endpoint = urlsplit(data['endpoints'][0]).netloc
        root = '/iceberg/v1/' + bucket + '/namespaces'
        tables = root + '/' + ns + '/tables'
        table = tables + '/events'
        config = 'GET', '/iceberg/v1/config'
        expected = [config, ('POST', root), ('POST', tables), *((m, table) for m in ('GET', 'POST', 'POST', 'GET',
                    'GET', 'GET')), config, ('GET', table)]
        for i, (record, (method, path)) in enumerate(zip(history, expected, strict=True)):
            process = data['processes'][int(i >= len(expected) - 2)]
            if ((record['node'], record['method'], record['path'], record['status']) != (endpoint, method, path, 200)
                    or not process['ready_ns'] < record['monotonic_end_ns'] < process['stopped_ns']):
                return False
            if (method, path) == config and record['config'] != dict(warehouse=bucket, prefix=bucket,
                    base=discovery.ROOT, endpoints=discovery.ADVERTISED):
                return False
        if (history[-3]['monotonic_end_ns'] >= calls[0]['sent_ns']
                or calls[-1]['finished_ns'] >= history[-2]['monotonic_end_ns']):
            return False
        flow = Flow(data['endpoints'], bucket, data, calls=calls)
        compare(flow)
        return next(flow.calls, None) is None
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure, StopIteration):
        return False
