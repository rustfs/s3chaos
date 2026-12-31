"""Check table bucket creation and paged visibility as a named user's access changes."""

from contextlib import ExitStack, closing
import os
import re
import secrets
from threading import Barrier
from time import monotonic_ns
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import OWNER, client, require
from protocol.s3 import accounts, restart as private_server
from protocol.s3.cycles import Flow
from protocol.s3.fixture import Node
from . import bucket_races, commits, permissions, restart
from .activation import identity
from .buckets import TABLE_BUCKET_ACCOUNT_ID, finish_mutation
from .evidence import http_receipts, two_snapshot_history
from .smoke import SmokeFailure, step


def policy(*blocked):
    action = 'admin:GetTableBucket'
    rights = [dict(Effect='Allow', Action=action), dict(Effect='Allow', Action=action, Resource='arn:aws:s3:::*')]
    rights.extend(dict(Effect='Deny', Action=action, Resource='arn:aws:s3:::' + name) for name in blocked)
    return dict(Version='2012-10-17', Statement=rights)


def arn(name):
    return f'arn:aws:s3tables:us-east-1:{TABLE_BUCKET_ACCOUNT_ID}:bucket/{name}'


def observe(action, response):
    if action == 'list_table_buckets':
        return dict(items=[identity(item) for item in response['tableBuckets']],
                    cursor=response.get('continuationToken'))
    if action == 'get_table_bucket':
        return identity(response)
    if action == 'create_table_bucket':
        return response['arn']
    if action == 'create_vector_bucket':
        return response['vectorBucketArn']
    if action == 'get_vector_bucket':
        return {k: response['vectorBucket'][k] for k in ('vectorBucketName', 'vectorBucketArn')}
    return None


class Inventory:
    def __init__(self, flow, user, clients):
        self.flow, self.user, self.clients = flow, user, clients
        self.records = flow.row['native']
        self.index = 0

    def send(self, actor, action, args, barrier):
        from botocore.exceptions import ClientError

        sdk = self.clients[actor]
        endpoint = self.flow.endpoints[0]
        expected = self.user if actor == 'reader' else os.environ['AWS_ACCESS_KEY_ID']
        row = dict(actor=actor, operation_id=uuid4().hex, operation=action, endpoint=endpoint,
                   request_sha256=restart.checksum(args))

        def witness(request, **kwargs):
            auth = request.headers['Authorization'].decode()
            require('sent_ns' not in row and request.url.startswith(endpoint + '/'), 'unexpected request destination')
            row.update(signed=('Credential=' + expected + '/') in auth, method=request.method)
            if barrier:
                barrier.wait(timeout=10)
            row['sent_ns'] = monotonic_ns()

        sdk.meta.events.register('before-send', witness)
        try:
            response = getattr(sdk, action)(**args)
        except ClientError as exc:
            response = exc.response
        finally:
            sdk.meta.events.unregister('before-send', witness)
        meta = response['ResponseMetadata']
        row.update(finished_ns=monotonic_ns(), status=meta['HTTPStatusCode'],
                   request_id=meta.get('RequestId') or meta.get('HTTPHeaders', {}).get('x-amz-request-id'),
                   retries=meta['RetryAttempts'], error_type=response.get('Error', {}).get('Code'))
        row['value'] = observe(action, response) if row['status'] == 200 else None
        return row

    def group(self, *operations):
        flow = self.flow
        if flow.nodes:
            barrier = Barrier(2) if len(operations) > 1 else None
            with finish_mutation():
                if barrier:
                    records = commits.overlap([lambda op=op: self.send(*op[:3], barrier) for op in operations])
                else:
                    records = [self.send(*operations[0][:3], None)]
            self.records.extend(records)
        records = self.records[self.index:self.index + len(operations)]
        for record, (actor, action, args, code) in zip(records, operations, strict=True):
            method = ('POST' if actor == 'vectors' else 'DELETE' if action.startswith('delete')
                      else 'PUT' if action.startswith('create') else 'GET')
            require(record['actor'] == actor and record['method'] == method and record['operation'] == action
                    and record['request_sha256'] == restart.checksum(args) and record['signed'] is True
                    and record['endpoint'] == flow.endpoints[0] and record['retries'] == 0
                    and (record['request_id'] or code in (403, 404)) and record['status'] == code
                    and record['error_type'] == {403: 'AccessDeniedException', 404: 'NotFoundException'}.get(code)
                    and flow.previous <= record['sent_ns'] < record['finished_ns']
                    and (code == 200 or record['value'] is None),
                    f"{actor} {action} expected HTTP {code}, received {record['status']} {record['error_type']}")
        require(max(r['sent_ns'] for r in records) < min(r['finished_ns'] for r in records),
                'bucket requests did not overlap')
        self.index += len(records)
        flow.previous = max(r['finished_ns'] for r in records)
        return [r['value'] for r in records]

    def one(self, actor, action, status=200, **args):
        return self.group((actor, action, args, status))[0]

    def get(self, actor, name, status=200):
        value = self.one(actor, 'get_table_bucket', status, tableBucketARN=arn(name))
        if status == 200:
            require(value['name'] == name and value['arn'] == arn(name)
                    and value['ownerAccountId'] == TABLE_BUCKET_ACCOUNT_ID and value['created'], 'wrong owner or ARN')
        return value

    def page(self, actor, expected, *, previous=None, more=False):
        args = {'maxBuckets': 1}
        if previous:
            args['continuationToken'] = previous
        result = self.one(actor, 'list_table_buckets', **args)
        require(result['items'] == [expected] and result['cursor'] == (expected['name'] if more else None),
                'wrong table bucket identity, page boundary or authorization')
        return result['cursor']

    def inventory(self, actor, expected):
        cursor = None
        for i, item in enumerate(expected):
            cursor = self.page(actor, item, previous=cursor, more=i + 1 < len(expected))
            require(self.get(actor, item['name']) == item, 'bucket changed between listing and lookup')


def exercise(flow):
    state = flow.row
    fixture, = state['fixtures']
    owner, hidden = fixture['run_id'], fixture['warehouse']
    user = 'reader' + owner[:16]
    first, inserted, removed, last, ordinary, vector = [label + '-' + owner for label in ('a', 'b', 'c', 'd', 'o', 'v')]
    secret = secrets.token_hex(24) if flow.nodes else None
    with ExitStack() as stack:
        accounts.admin(flow, 'add-canned-policy', user, policy=policy(hidden))
        stack.callback(accounts.admin, flow, 'remove-canned-policy', user)
        accounts.admin(flow, 'add-user', user, secret=secret)
        stack.callback(accounts.admin, flow, 'remove-user', user)
        accounts.admin(flow, 'idp/builtin/policy/attach', user)
        stack.callback(accounts.admin, flow, 'detach', user)
        clients = {}
        if flow.nodes:
            import boto3
            from botocore.config import Config
            endpoint = flow.endpoints[0]
            for role, service in [('owner', 's3tables'), ('vectors', 's3vectors')]:
                clients[role] = stack.enter_context(closing(client(service, endpoint, state)))
            reader = boto3.client('s3tables', endpoint_url=endpoint, region_name=state['region'],
                                  aws_access_key_id=user, aws_secret_access_key=secret,
                                  config=Config(connect_timeout=5, read_timeout=20, retries={'total_max_attempts': 1}))
            clients['reader'] = stack.enter_context(closing(reader))
        inventory = Inventory(flow, user, clients)
        created, denied = inventory.group(('owner', 'create_table_bucket', {'name': first}, 200),
                                           ('reader', 'create_table_bucket', {'name': first}, 403))
        require(created == arn(first) and denied is None, 'concurrent creation returned a different owner')
        ops = bucket_races.Operations(dict(state, namespace=fixture['namespace'], run_id=owner,
                                           requests=state['catalog']), flow, getattr(flow, 'host', None))
        bucket = bucket_races.Bucket(ops, first)
        original = dict(namespace=[fixture['namespace']], owner=owner)
        require(ops.one(bucket.create_ns) == original, 'wrong catalog owner')
        for name in (removed, last):
            require(inventory.one('owner', 'create_table_bucket', name=name) == arn(name), 'wrong table bucket ARN')
        flow.call(0, 'create_bucket', Bucket=ordinary)
        flow.call(0, 'put_object', Bucket=ordinary, Key='control', Body=owner.encode())
        target = {'vectorBucketName': vector}
        vector_arn = inventory.one('vectors', 'create_vector_bucket', **target)
        require(re.fullmatch(r'arn:aws:s3vectors:us-east-1:(?:[0-9]{12})?:bucket/' + vector, vector_arn),
                'wrong vector bucket identity')
        a, c, d, protected = [inventory.get('owner', name) for name in (first, removed, last, hidden)]
        inventory.get('reader', hidden, 403)
        inventory.inventory('reader', [a, c, d])
        cursor = inventory.page('owner', a, more=True)
        inventory.one('owner', 'delete_table_bucket', 204, tableBucketARN=arn(removed))
        require(inventory.one('owner', 'create_table_bucket', name=inserted) == arn(inserted), 'wrong inserted bucket')
        inventory.get('owner', removed, 404)
        b = inventory.get('owner', inserted)
        for item in (b, d, protected):
            cursor = inventory.page('owner', item, previous=cursor, more=item != protected)
        inventory.inventory('owner', [a, b, d, protected])
        inventory.inventory('reader', [a, b, d])
        cursor = inventory.page('reader', a, more=True)
        accounts.admin(flow, 'update-policy', user, policy=policy(hidden, inserted))
        inventory.get('reader', inserted, 403)
        inventory.get('reader', hidden, 403)
        inventory.page('reader', d, previous=cursor)
        inventory.inventory('reader', [a, d])
        inventory.inventory('owner', [a, b, d, protected])
        require(ops.one(bucket_races.command('GET', bucket.namespace)) == original, 'catalog owner changed')
        require(inventory.one('vectors', 'get_vector_bucket', **target) == dict(target, vectorBucketArn=vector_arn),
                'vector bucket changed')
        flow.read(0, 'control', owner.encode(), Bucket=ordinary)
        require(ops.index == len(state['catalog']) and inventory.index == len(state['native']), 'unexpected receipt')


def run(args, state):
    require(not args.endpoint and not args.warehouse, 'bucket access requires a private RustFS process')
    local = {'requests': 0}
    state.update(status='running', phase='bucket-access', cleanup='pending', fixtures=[], requests=restart.Exchanges(),
                 native=[], catalog=[], s3_calls=[])

    def log(row):
        if 'event' not in row:
            state['s3_calls'].append(row)

    try:
        with private_server.private(args, local, dict(permissions.SETTINGS, RUSTFS_S3VECTORS_ENABLE='true'), management=True) as host:
            state.update(endpoints=local['endpoints'], region=local['region'])
            endpoint = state['endpoints'][0]
            with step('prepare a populated private table bucket'):
                permissions.prepare(state, endpoint, state['region'])
            name = state['fixtures'][0]['warehouse']
            node = Node(endpoint, name, state['region'], log)
            with closing(node.client), step('verify bucket visibility with a named identity'):
                flow = Flow(state['endpoints'], name, state, nodes=[node])
                flow.host, flow.region = host, state['region']
                exercise(flow)
    finally:
        state.update({k: local[k] for k in ('processes', 'binary_sha256', 'private_disks_removed') if k in local})
        state['cleanup'] = 'passed' if local.get('private_disks_removed') is True else 'failed'
    state.update(status='passed', phase='finished')


def complete(data, history):
    try:
        server, = data['processes']
        endpoint, = data['endpoints']
        fixture, = data['fixtures']
        records = [*data['catalog'], *data['native'], *data['s3_calls'], *history]
        ids = [r['request_id'] or r['operation_id'] for r in records]
        if (data['case'] != 'bucket-access' or data['status'] != 'passed' or data['phase'] != 'finished'
                or data['cleanup'] != 'passed' or any(data.get(k) for k in ('failure', 'error', 'cleanup_failure'))
                or data['requests'] != history or not http_receipts(history) or len(history) != 11
                or not all(r['status'] == 200 and r['request_id'] for r in history)
                or len(set(ids)) != len(records) or len({r['operation_id'] for r in records}) != len(records)
                or data['private_disks_removed'] is not True or not re.fullmatch('http://127[.]0[.]0[.]1:[0-9]+', endpoint)
                or data['region'] != 'us-east-1' or not re.fullmatch('[a-f0-9]{64}', data['binary_sha256'])
                or server['returncode'] != 0 or not 0 < server['start_ns'] < server['ready_ns'] < history[0]['monotonic_end_ns']
                or fixture['warehouse'] != 'permissions-' + fixture['run_id'] or fixture['endpoints'] != [endpoint]
                or not two_snapshot_history(fixture, [endpoint], 1)):
            return False
        root = '/iceberg/v1/' + fixture['warehouse'] + '/namespaces'
        namespace = root + '/' + fixture['namespace']
        table, view = namespace + '/tables/events', namespace + '/views/view_a'
        expected = [('GET', '/iceberg/v1/config'), ('POST', root), ('POST', namespace + '/tables'),
                    ('GET', table), ('POST', namespace + '/views'), ('GET', view), ('POST', table),
                    ('POST', table), ('GET', view), ('GET', table), ('GET', table)]
        if ([(r['method'], r['path']) for r in history] != expected
                or not all(r['node'] == urlsplit(endpoint).netloc for r in history)
                or any(l['monotonic_end_ns'] >= r['monotonic_end_ns'] for l, r in zip(history, history[1:]))
                or fixture['bucket_requests'][0]['arn'] != arn(fixture['warehouse'])
                or fixture['bucket_requests'][0]['status'] != 200
                or any(r.get('exception') or r['outcome'] != 'acknowledged' or not r['request_id']
                       for r in data['s3_calls'])):
            return False
        flow = Flow([endpoint], fixture['warehouse'], data, calls=data['s3_calls'])
        flow.previous = history[-1]['monotonic_end_ns']
        exercise(flow)
        return (flow.previous < server['stopped_ns'] and next(flow.probes, None) is None
                and next(flow.calls, None) is None)
    except (KeyError, IndexError, ValueError, TypeError, AttributeError, StopIteration, SmokeFailure):
        return False
