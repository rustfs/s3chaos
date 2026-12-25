"""Interrupt table bucket changes on private drives and race deletion against publication."""

from contextlib import ExitStack, closing
from hashlib import sha256
from http.client import HTTPConnection, RemoteDisconnected
import json
import os
import re
from select import select
from time import monotonic_ns
from urllib.parse import quote, urlsplit
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, require
from protocol.s3 import restart as private_server
from protocol.s3.cycles import Flow
from protocol.s3.fixture import Node, etag
from .activation import selected
from .buckets import TABLE_BUCKET_ACCOUNT_ID, finish_mutation
from .evidence import http_receipts
from .smoke import SmokeFailure, step


def command(method, path, payload=None):
    return method, path, json.dumps(payload).encode() if payload is not None else b''


def descriptor(endpoint, call):
    method, path, body = call
    return dict(node=urlsplit(endpoint).netloc, method=method, path=path, request_sha256=sha256(body).hexdigest(),
                service='s3tables' if path.startswith('/buckets') else 's3')


def prepare(stack, host, call):
    """Connect and sign before either competitor can submit its operation."""
    from botocore.auth import SigV4Auth, S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    endpoint = host.result['endpoints'][0]
    method, path, body = call
    entry = descriptor(endpoint, call)
    entry.update(operation_id=uuid4().hex)
    require(endpoint == 'http://' + host.address and host.child.poll() is None, 'expected the private process')
    headers = {'Content-Length': str(len(body)), 'Content-Type': 'application/json', 'Connection': 'close',
               'amz-sdk-invocation-id': entry['operation_id']}
    request = AWSRequest(method=method, url=endpoint + path, data=body, headers=headers)
    credentials = Credentials(os.environ['AWS_ACCESS_KEY_ID'], os.environ['AWS_SECRET_ACCESS_KEY'])
    signer = SigV4Auth if entry['service'] == 's3tables' else S3SigV4Auth
    signer(credentials, entry['service'], host.result['region']).add_auth(request)
    entry['signed'] = request.headers['Authorization'].startswith('AWS4-HMAC-SHA256 ')
    connection = stack.enter_context(closing(HTTPConnection(host.address, timeout=15)))
    connection.connect()
    connection.putrequest(method, path, skip_accept_encoding=True)
    for name, value in request.headers.items():
        connection.putheader(name, value)
    return connection, entry


def receive(conn, row):
    with conn.getresponse() as response:
        raw = response.read()
        identifier = (response.getheader('x-amz-request-id') or response.getheader('x-amzn-requestid')
                      or response.getheader('x-request-id'))
        row.update(finished_ns=monotonic_ns(), status=response.status, request_id=identifier)
        if response.status >= 400:
            code = response.getheader('x-amzn-errortype')
            if not code:
                failure = json.loads(raw)
                code = failure.get('error', {}).get('type') or failure.get('__type') or failure.get('code')
            row['error_type'] = code
        elif response.status == 200:
            result = json.loads(raw)
            if row['service'] == 's3tables':
                row['value'] = result
            else:
                row['value'] = selected(result)


def dispatch(host, calls, receipts, *, interrupt):
    with ExitStack() as stack:
        pending = [prepare(stack, host, call) for call in calls]
        for (conn, row), (_, _, body) in zip(pending, calls, strict=True):
            row['sent_ns'] = monotonic_ns()
            conn.endheaders(body)
            row['dispatched_ns'] = monotonic_ns()
            receipts.append(row)
        # A completed response buffered by the kernel cannot prove overlap or interruption.
        if len(calls) > 1:
            require(not select([c.sock for c, _ in pending], [], [], 0)[0], 'a request finished before overlap')
        if interrupt:
            host.stop(abrupt=True)
            try:
                for conn, row in pending:
                    try:
                        conn.getresponse().close()
                    except (ConnectionResetError, RemoteDisconnected):
                        row.update(disconnected=True, finished_ns=monotonic_ns())
                    else:
                        require(False, 'a bucket mutation returned before interruption')
            finally:
                host.start()
        else:
            for conn, row in pending:
                receive(conn, row)


class Operations:
    def __init__(self, state, flow, host=None):
        self.state, self.flow, self.host = state, flow, host
        self.endpoint, = state['endpoints']
        self.history = state['requests']
        self.index = 0

    def exchange(self, *calls, interrupt=False):
        receipts = self.state['interrupted'] if interrupt else self.history
        start = 0 if interrupt else self.index
        if self.host:
            with finish_mutation():
                dispatch(self.host, calls, receipts, interrupt=interrupt)
        rows = receipts[start:start + len(calls)]
        for row, call in zip(rows, calls, strict=True):
            require(all(row[k] == v for k, v in descriptor(self.endpoint, call).items()) and row['signed'] is True
                    and re.fullmatch('[a-f0-9]{32}', row['operation_id'])
                    and self.flow.previous < row['sent_ns'] < row['dispatched_ns'] < row['finished_ns'],
                    'invalid table bucket exchange')
            if interrupt:
                old, new = self.state['processes']
                require(row['disconnected'] is True and 'status' not in row
                        and old['ready_ns'] < row['sent_ns'] < row['dispatched_ns'] < old['stopped_ns']
                        < row['finished_ns'] < new['start_ns'], 'missing connection loss at restart')
            else:
                require(row['request_id'] or (row['service'] == 's3tables' and row['status'] in (404, 409)),
                        'missing response identity')
        require(max(r['dispatched_ns'] for r in rows) < min(r['finished_ns'] for r in rows),
                'bucket operations did not overlap')
        self.flow.previous = max(r['finished_ns'] for r in rows)
        if not interrupt:
            self.index += len(rows)
        return rows

    def one(self, call, status=200):
        row, = self.exchange(call)
        verify(row, status)
        return row.get('value')


def verify(row, status):
    error = {400: 'BadRequestException', 404: 'NotFoundException', 409: 'ConflictException'}.get(status)
    if status == 409 and row['service'] == 's3':
        error = 'CommitFailedException'
    require(row['status'] == status and row.get('error_type') == error,
            f"{row['method']} {row['path']} expected {status}, received {row['status']} {row.get('error_type')}")


class Bucket:
    def __init__(self, ops, name):
        self.ops, self.name = ops, name
        self.owner = ops.state['run_id']
        self.ns = ops.state['namespace']
        self.arn = f'arn:aws:s3tables:{ops.state["region"]}:{TABLE_BUCKET_ACCOUNT_ID}:bucket/{name}'
        self.path = '/buckets/' + quote(self.arn, safe='')
        self.toggle = '/iceberg/v1/buckets/' + name
        self.root = '/iceberg/v1/' + name + '/namespaces'
        self.namespace = self.root + '/' + self.ns
        self.collection = self.namespace + '/tables'
        self.table = self.collection + '/events'
        self.create = command('PUT', '/buckets', {'name': name})
        self.delete = command('DELETE', self.path)
        self.enable = command('PUT', self.toggle)
        self.disable = command('DELETE', self.toggle + '?cleanup=true')
        self.create_ns = command('POST', self.root, {'namespace': [self.ns], 'properties': {OWNER: self.owner}})
        definition = {'name': 'events', 'properties': {OWNER: self.owner}, 'schema': {'type': 'struct', 'schema-id': 0,
                      'fields': [{'id': 1, 'name': 'id', 'type': 'long', 'required': True}]}}
        self.create_table = command('POST', self.collection, definition)

    def register(self):
        require(self.ops.one(self.create) == {'arn': self.arn}, 'unexpected bucket ARN')

    def switch(self, call, enabled):
        require(self.ops.one(call) == {'table-bucket': self.name, 'warehouse': self.name, 'enabled': enabled},
                'incorrect enablement response')

    def check(self, *, present=True, enabled=None, populated=False):
        entries = self.ops.one(command('GET', '/buckets?prefix=' + self.name))
        visible = entries['tableBuckets']
        require(not entries.get('continuationToken') and len(visible) <= 1
                and (enabled is None or bool(visible) is enabled), 'unexpected table bucket listing')
        enabled = bool(visible)
        if enabled:
            result = self.ops.one(command('GET', self.path))
            require(result == visible[0] and result['name'] == self.name and result['arn'] == self.arn
                    and result['ownerAccountId'] == TABLE_BUCKET_ACCOUNT_ID and result['createdAt'],
                    'table bucket identity differs from its listing')
        else:
            self.ops.one(command('GET', self.path), 404)
        if not present:
            require(not enabled, 'listed a deleted table bucket')
            self.ops.flow.call(0, 'head_bucket', Bucket=self.name, error=(404, '404'))
            return False
        self.ops.flow.call(0, 'head_bucket', Bucket=self.name)
        self.switch(command('GET', self.toggle), enabled)
        if enabled:
            expected = [[self.ns]] if populated else []
            require(self.ops.one(command('GET', self.root)) == dict(namespaces=expected), 'wrong catalog inventory')
        else:
            self.ops.one(self.create_table, 400)
        return enabled

    def publish(self, *, race=False):
        if race:
            table, deletion = self.ops.exchange(self.create_table, self.delete)
            verify(deletion, 409)
            verify(table, 200)
            created = table['value']
        else:
            created = self.ops.one(self.create_table)
        require(UUID(created['uuid']).int and created['owner'] == self.owner and created['snapshots'] == 0
                and re.fullmatch('s3://' + self.name + '/tables/[a-f0-9-]+', created['location'])
                and created['pointer'].startswith('s3://' + self.name + '/')
                and f'/{self.ns}/tables/events/metadata/' in created['pointer'] and '..' not in created['pointer'],
                'unexpected table owner or metadata')
        self.check(enabled=True, populated=True)
        require(self.ops.one(command('GET', self.collection)) == {'identifiers': [
            {'namespace': [self.ns], 'name': 'events'}]} and self.ops.one(command('GET', self.table)) == created,
                'published table disappeared or changed')
        return urlsplit(created['pointer']).path[1:]

    def drop(self):
        self.ops.one(command('DELETE', self.table), 204)
        self.ops.one(command('DELETE', self.namespace), 204)


def namespace_race(bucket):
    ops = bucket.ops
    creation, deletion = ops.exchange(bucket.create_ns, bucket.delete)
    if deletion['status'] == 204:
        verify(deletion, 204)
        require((creation['status'], creation.get('error_type')) in (
            (400, 'BadRequestException'), (404, 'NoSuchResourceException')), 'unexpected namespace outcome')
        bucket.check(present=False)
        bucket.register()
        bucket.check(enabled=True)
        namespace = ops.one(bucket.create_ns)
    else:
        verify(deletion, 409)
        verify(creation, 200)
        namespace = creation['value']
    expected = dict(namespace=[bucket.ns], owner=bucket.owner)
    require(namespace == expected and ops.one(command('GET', bucket.namespace)) == expected,
            'namespace ownership changed after deletion race')
    bucket.check(enabled=True, populated=True)


def metadata(flow, bucket, key):
    obj = dict(Bucket=bucket.name, Key=key)
    flow.call(0, 'get_object', **obj, anonymous=True, error=(403, 'AccessDenied'))
    flow.call(0, 'get_object', **obj, error=(403, 'AccessDenied'))


def exercise(ops):
    state, flow = ops.state, ops.flow
    primary, deletion, ordinary, retired = [
        Bucket(ops, label + '-' + state['run_id']) for label in ('race', 'delete', 'enable', 'disable')]
    key = 'ordinary'
    payload = state['run_id'].encode()
    primary.check(present=False)
    deletion.register()
    deletion.check(enabled=True)
    flow.call(0, 'create_bucket', Bucket=ordinary.name)
    control = etag(flow.call(0, 'put_object', Bucket=ordinary.name, Key=key, Body=payload))
    ordinary.check(enabled=False)
    flow.read(0, key, payload, Bucket=ordinary.name, tag=control)
    retired.register()
    require(ops.one(retired.create_ns) == dict(namespace=[retired.ns], owner=retired.owner),
            'retired namespace has the wrong owner')
    pointer = retired.publish()
    retired.drop()
    ops.one(command('DELETE', retired.toggle), 409)
    metadata(flow, retired, pointer)

    boundary = [dict(boundary=flow.count, exchanges=ops.index)]
    if ops.host:
        state['checks'] = boundary
        ops.host.result['requests'] = flow.count
    require(state['checks'] == boundary, 'unexpected restart boundary')
    ops.exchange(primary.create, deletion.delete, ordinary.enable, retired.disable, interrupt=True)
    flow.previous = state['processes'][1]['ready_ns']
    require(flow.previous > max(r['finished_ns'] for r in state['interrupted']), 'premature restart')

    # Recover both unacknowledged outcomes, including a committed change with a lost response.
    inventory = flow.call(0, 'list_buckets')
    names = inventory['names']
    require('cursor_sha256' not in inventory and len(names) == len(set(names)), 'incomplete bucket inventory')
    if primary.name in names:
        primary.check(enabled=True)
        ops.one(primary.create, 409)
    else:
        primary.check(present=False)
        primary.register()
    primary.check(enabled=True)
    flow.call(0, 'put_object', Key=key, Body=payload)
    flow.read(0, key, payload)
    flow.call(0, 'delete_object', Key=key, expected=204)

    if deletion.name in names:
        deletion.check(enabled=True)
        ops.one(deletion.delete, 204)
    else:
        deletion.check(present=False)
        ops.one(deletion.delete, 404)
    deletion.check(present=False)
    deletion.register()
    deletion.check(enabled=True)
    fresh = etag(flow.call(0, 'put_object', Bucket=deletion.name, Key=key, Body=b'new generation'))
    require(ordinary.name in names and retired.name in names, 'toggle removed an ordinary bucket')
    ordinary.check()
    ordinary.switch(ordinary.enable, True)
    ordinary.check(enabled=True)
    flow.read(0, key, payload, Bucket=ordinary.name, tag=control)
    require(ops.one(ordinary.create_ns) == dict(namespace=[ordinary.ns], owner=ordinary.owner),
            'enabled bucket rejected a namespace')
    ordinary.publish()
    flow.read(0, key, payload, Bucket=ordinary.name, tag=control)

    if retired.check():
        metadata(flow, retired, pointer)
    retired.switch(retired.disable, False)
    retired.check(enabled=False)
    inventory = flow.call(0, 'list_object_versions', Bucket=retired.name)
    require(inventory['IsTruncated'] is False and not inventory.get('Versions') and not inventory.get('DeleteMarkers'),
            'retired table bucket still contains objects')
    retired.switch(retired.enable, True)
    retired.check(enabled=True)
    ops.one(retired.delete, 204)
    retired.check(present=False)

    namespace_race(primary)
    primary.publish(race=True)
    flow.read(0, key, b'new generation', Bucket=deletion.name, tag=fresh)
    deletion.check(enabled=True)
    flow.read(0, key, payload, Bucket=ordinary.name, tag=control)


def run(args, state):
    require(not args.endpoint and not args.warehouse, 'bucket races require a private RustFS binary')
    owner = uuid4().hex
    local = {'requests': 0}
    state.update(warehouse='race-' + owner, run_id=owner, namespace='s3chaos_' + owner, requests=[], s3_calls=[],
                 interrupted=[], status='running', phase='bucket-races', cleanup='pending')

    def log(row):
        if 'event' not in row:
            state['s3_calls'].append(row)

    try:
        with private_server.private(args, local, {'RUSTFS_TABLE_CATALOG_PUBLICATION_FENCE_FLEET_CONFIRMED': 'true'}) as process:
            state.update(endpoints=local['endpoints'], region=local['region'], processes=local['processes'])
            node = Node(state['endpoints'][0], state['warehouse'], state['region'], log)
            with closing(node.client), step('interrupt bucket changes and race deletion against publication'):
                flow = Flow(state['endpoints'], state['warehouse'], state, nodes=[node])
                exercise(Operations(state, flow, process))
    finally:
        state.update({k: local[k] for k in ('processes', 'private_disks_removed', 'binary_sha256') if k in local})
        state['cleanup'] = 'passed' if local.get('private_disks_removed') else 'failed'
    state.update(status='passed', phase='finished')


def complete(data, history):
    try:
        calls, lost, owner = data['s3_calls'], data['interrupted'], data['run_id']
        records = [*history, *calls, *lost]
        ids = [r['request_id'] or r['operation_id'] for r in [*history, *calls]]
        if (data['case'] != 'bucket-races' or data['status'] != 'passed' or data['phase'] != 'finished'
                or data['cleanup'] != 'passed' or any(data.get(k) for k in ('failure', 'error', 'cleanup_failure'))
                or not re.fullmatch('[a-f0-9]{32}', owner) or data['warehouse'] != 'race-' + owner
                or data['namespace'] != 's3chaos_' + owner or data['requests'] != history or not http_receipts(history)
                or len(lost) != 4 or len({r['operation_id'] for r in records}) != len(records)
                or not all(ids) or len(set(ids)) != len(ids) or not private_server.validate(data, calls)
                or any(not r['request_id'] or r.get('exception')
                       or r['outcome'] != ('acknowledged' if r['http_status'] < 300 else 'rejected') for r in calls)):
            return False
        flow = Flow(data['endpoints'], data['warehouse'], data, calls=calls)
        flow.previous = data['processes'][0]['ready_ns']
        replay = Operations(data, flow)
        exercise(replay)
        return (replay.index == len(history) and next(flow.calls, None) is None
                and flow.previous < data['processes'][1]['stopped_ns'])
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure, StopIteration):
        return False
