"""Enable and retire an ordinary S3 bucket through four catalog front ends."""

from contextlib import ExitStack, closing
from functools import partial
from hashlib import sha256
import json
import re
from time import time_ns
from urllib.parse import quote, urlsplit
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, client, require
from protocol.s3.cycles import Flow
from protocol.s3.fixture import Node, checksum, etag
from . import catalog, commits
from .buckets import TABLE_BUCKET_ACCOUNT_ID, finish_mutation
from .evidence import http_receipts
from .heartbeat import digest
from .smoke import SmokeFailure, make_catalog, step
from .warehouse_trace import require_http_overlap


def identity(value):
    return {k: value[k] for k in ('name', 'arn', 'ownerAccountId')} | {'created': value['createdAt'].isoformat()}


def selected(body):
    # LoadTable may include storage credentials. Persist only identity and ownership.
    if 'metadata' in body:
        m = body['metadata']
        return dict(uuid=m['table-uuid'], location=m['location'], pointer=body['metadata-location'],
                    owner=m['properties'][OWNER], snapshots=len(m.get('snapshots', [])))
    if 'enabled' in body:
        return {k: body[k] for k in ('table-bucket', 'warehouse', 'enabled')}
    if 'namespace' in body:
        return dict(namespace=body['namespace'], owner=body['properties'][OWNER])
    return {k: body[k] for k in ('namespaces', 'identifiers', 'next-page-token') if k in body and body[k] is not None}


def prepare_append(node, state, created):
    """Stage an unpublished PyIceberg append and identify exactly its three immutable files."""
    from .smoke import check_table_target

    table = check_table_target(node.load_table((state['namespace'], 'events')), state['endpoints'][1], state['warehouse'])
    require(str(table.metadata.table_uuid) == created['uuid'] and not table.snapshots()
            and table.location().rstrip('/') == created['location'] and table.metadata_location == created['pointer']
            and table.properties.get(OWNER) == state['run_id'], 'wrong append target')
    txn = table.transaction()
    txn.append(catalog.row_table(table, [dict(id=1)]))
    # Preserve the local transaction's inventory through a failed remote read.
    return partial(append_receipt, table.io, txn.table_metadata.current_snapshot(), created['location'])


def append_receipt(io, snap, location):
    prefix = re.escape(location)
    require(re.fullmatch(prefix + r'/metadata/[\w.-]+\.avro', snap.manifest_list), 'unexpected staged list')
    manifest, = snap.manifests(io)
    require(re.fullmatch(prefix + r'/metadata/[\w.-]+\.avro', manifest.manifest_path), 'unexpected staged manifest')
    entry, = manifest.fetch_manifest_entry(io)
    files = [entry.data_file.file_path, manifest.manifest_path, snap.manifest_list]
    require(entry.data_file.record_count == 1 and re.fullmatch(prefix + r'/data/[\w.-]+\.parquet', files[0]), 'wrong staged file')
    result = {}
    for path in files:
        with io.new_input(path).open() as stream:
            body = stream.read(1 << 20)
        require(0 < len(body) < 1 << 20, 'invalid staged file size')
        result[urlsplit(path).path[1:]] = checksum(body)
    return dict(snapshot=snap.snapshot_id, files=result)


class Activation:
    """Replay the same sequence of S3, S3 Tables and catalog observations offline."""

    def __init__(self, state, *, nodes=None, tables=None, s3=None):
        self.state, self.nodes, self.tables = state, nodes, tables
        self.bucket, self.ns = state['warehouse'], state['namespace']
        self.hosts = [urlsplit(e).netloc for e in catalog.operator_endpoints(state['endpoints'])]
        self.arn = f"arn:aws:s3tables:{state['region']}:{TABLE_BUCKET_ACCOUNT_ID}:bucket/{self.bucket}"
        self.root = f'/iceberg/v1/{self.bucket}/namespaces'
        self.toggle = '/iceberg/v1/buckets/' + self.bucket
        self.namespace = self.root + '/' + self.ns
        self.collection = self.namespace + '/tables'
        self.table = self.collection + '/events'
        self.events, self.at = state['requests'], 0
        self.creating = self.owned = self.tag_attempted = False
        self.staged = {}
        self.pending_append = None
        self.s3 = Flow(state['endpoints'], self.bucket, state, nodes=s3, calls=None if nodes else state['s3_calls'])
        self.tags = [{'Key': OWNER, 'Value': state['run_id']}]
        self.key = state['control']
        self.payload = state['run_id'].encode()
        self.definition = {'name': 'events', 'properties': {OWNER: state['run_id']},
                           'schema': {'type': 'struct', 'schema-id': 0, 'fields': [
                               {'id': 1, 'name': 'id', 'type': 'long', 'required': True}]}}

    def record(self, i, method, path, checksum, expected, value=None, **response):
        if self.nodes:
            entry = dict(operation_id=uuid4().hex, node=self.hosts[i], method=method, path=path,
                         request_sha256=checksum, value=value, **response)
            self.events.append(entry)
        else:
            entry = self.events[self.at]
            self.at += 1
        request_id = entry['request_id']
        if request_id is None and method.endswith('_table_bucket') and expected in (404, 409):
            # The native error path can omit a response ID. Keep the signed SDK invocation ID separately.
            request_id = str(UUID(entry['sdk_invocation_id'])) == entry['sdk_invocation_id']
        require((entry['node'], entry['method'], entry['path'], entry['request_sha256']) ==
                (self.hosts[i], method, path, checksum) and request_id and entry['status'] == expected,
                f"{method} {path} expected HTTP {expected}, observed {entry['status']}")
        return entry

    def native(self, i, op, status=200):
        args = {'name': self.bucket} if op == 'create_table_bucket' else (
            {'prefix': self.bucket} if op == 'list_table_buckets' else {'tableBucketARN': self.arn})
        observed = {}
        if self.nodes:
            from botocore.exceptions import ClientError
            sdk = self.tables[i]
            invocation = None

            def witness(request, **kwargs):
                nonlocal invocation
                expected = self.state['endpoints'][i] + '/buckets'
                if 'prefix' in args:
                    expected += '?prefix=' + self.bucket
                if 'tableBucketARN' in args:
                    expected += '/' + quote(self.arn, safe='')
                require(not invocation and request.url == expected and request.headers.get('Authorization')
                        and ('name' not in args or json.loads(request.body) == args), 'wrong native bucket request')
                invocation = request.headers['amz-sdk-invocation-id'].decode()

            sdk.meta.events.register('before-send.s3tables', witness)
            try:
                reply = getattr(sdk, op)(**args)
            except ClientError as exc:
                reply = exc.response
            finally:
                sdk.meta.events.unregister('before-send.s3tables', witness)
            meta = reply['ResponseMetadata']
            require(meta['RetryAttempts'] == 0, 'native table request was retried')
            value = None
            if meta['HTTPStatusCode'] == 200:
                if op == 'list_table_buckets':
                    require(not reply.get('continuationToken'), 'unexpected continuation for the generated name')
                    value = [identity(v) for v in reply['tableBuckets']]
                elif op == 'create_table_bucket':
                    value = reply['arn']
                else:
                    value = identity(reply)
            if op == 'delete_table_bucket' and meta['HTTPStatusCode'] == 409:
                value = {'nonempty': 'not empty' in reply.get('Error', {}).get('Message', '').lower()}
            observed = dict(status=meta['HTTPStatusCode'], request_id=meta.get('RequestId'), sdk_invocation_id=invocation,
                            error_type=reply.get('Error', {}).get('Code'), value=value)
        record = self.record(i, op, self.arn, digest(args), status, **observed)
        require(record['error_type'] == {404: 'NotFoundException', 409: 'ConflictException'}.get(status),
                'wrong native table bucket result')
        if op == 'delete_table_bucket' and status == 409:
            require(record['value'] == {'nonempty': True}, 'delete conflict did not identify a nonempty bucket')
        return record['value']

    def ice(self, i, method, path, status=200, body=None):
        checksum = digest(body) if body is not None else sha256(b'').hexdigest()
        observed = {}
        if self.nodes:
            url = self.state['endpoints'][i] + path
            with finish_mutation(), self.nodes[i]._session.request(
                    method, url, json=body, allow_redirects=False, timeout=(5, 25)) as response:
                observed = dict(**catalog.response_receipt(response), finished_ns=time_ns(),
                                latency_us=int(response.elapsed.total_seconds() * 1e6))
                actual = response.request.body or b''
                if isinstance(actual, str):
                    actual = actual.encode()
                require(response.request.url == url and response.request.method == method
                        and sha256(actual).hexdigest() == checksum, 'catalog request changed in transit')
                if response.status_code == 200:
                    observed['value'] = selected(response.json())
        entry = self.record(i, method, path, checksum, status, **observed)
        require(entry.get('error_type') == {400: 'BadRequestException', 409: 'CommitFailedException'}.get(status),
                f'unexpected catalog response to {method} {path}')
        if path.startswith(self.toggle) and status == 200:
            reply = entry['value']
            require(reply['warehouse'] == reply['table-bucket'] == self.bucket and type(reply['enabled']) is bool
                    and (method == 'GET' or reply['enabled'] is (method == 'PUT')), 'incorrect table bucket state')
            return reply['enabled']
        return entry['value']

    def check(self, enabled):
        observed = self.native(2, 'get_table_bucket', 200 if enabled else 404)
        if enabled:
            require(observed['name'] == self.bucket and observed['arn'] == self.arn
                    and observed['ownerAccountId'] == TABLE_BUCKET_ACCOUNT_ID and observed['created'],
                    'wrong table bucket identity')
        require(self.native(3, 'list_table_buckets') == ([observed] if enabled else []),
                'native listing differs from the current table bucket')
        for i in range(4):
            require(self.ice(i, 'GET', self.toggle) is enabled, 'stale catalog enablement')
        self.s3.call(1, 'head_bucket')
        if enabled:
            require(self.ice(2, 'GET', self.root) == {'namespaces': []}, 'catalog inherited a namespace')
        else:
            self.ice(2, 'POST', self.collection, 400, self.definition)

    def transition(self, enabled):
        method = 'PUT' if enabled else 'DELETE'
        start = len(self.events) if self.nodes else self.at
        if self.nodes:
            with finish_mutation():
                commits.overlap([lambda: {'enabled': self.ice(0, method, self.toggle)},
                                 lambda: {'enabled': self.ice(1, 'GET', self.toggle)}])
        else:
            order = (0, 1) if self.events[start]['method'] == method else (1, 0)
            for i in order:
                self.ice(i, method if i == 0 else 'GET', self.toggle)
        require_http_overlap(self.events[start:start + 2])
        self.check(enabled)

    def mark(self):
        self.creating = False
        self.owned = True
        # A lost reply still permits a readback of the exact ownership tag.
        self.tag_attempted = True
        self.s3.call(0, 'put_bucket_tagging', Tagging={'TagSet': self.tags})

    def owner(self):
        require(self.tag_attempted and self.s3.call(0, 'get_bucket_tagging')['TagSet'] == self.tags, 'bucket owner changed')

    def stage(self, created):
        with finish_mutation():
            if self.nodes:
                self.pending_append = prepare_append(self.nodes[1], self.state, created)
                self.state['append'] = self.pending_append()
            append = self.state['append']
            prefix = urlsplit(created['location']).path[1:]
            files = append['files']
            require(type(append['snapshot']) is int and append['snapshot'] > 0 and len(files) == 3
                    and sum(k.endswith('.parquet') for k in files) == 1
                    and all(re.fullmatch(re.escape(prefix) + r'/(data/[\w.-]+\.parquet|metadata/[\w.-]+\.avro)', k)
                            and re.fullmatch(r'[a-zA-Z0-9+/]{43}=', digest) for k, digest in files.items()),
                    'wrong staged append inventory')
            self.staged = dict(files)
            self.pending_append = None
        self.verify_files()
        self.ice(2, 'DELETE', self.toggle, 409)
        require(self.ice(3, 'GET', self.table) == created, 'unpublished append became visible')

    def verify_files(self, remove=False):
        for key in sorted(self.staged):
            observed = self.s3.call(0, 'get_object', Key=key, allow=(404,) if remove else ())
            if remove and observed['http'] == 404:
                require(observed['code'] == 'NoSuchKey', 'unexpected staged file absence')
                continue
            require(observed['body_sha256'] == self.staged[key], 'staged file content changed')
            if remove:
                self.s3.call(0, 'delete_object', Key=key, expected=204)
        if remove:
            self.staged.clear()

    def grant_control(self):
        statement = dict(Effect='Allow', Principal='*', Action='s3:GetObject',
                         Resource=f'arn:aws:s3:::{self.bucket}/{self.key}')
        policy = json.dumps(dict(Version='2012-10-17', Statement=[statement]), sort_keys=True)
        self.s3.call(0, 'put_bucket_policy', Policy=policy, expected=204)
        self.s3.read(0, self.key, self.payload, anonymous=True)

    def table_cycle(self, first):
        owner = self.state['run_id']
        props = {'namespace': [self.ns], 'properties': {OWNER: owner}}
        require(self.ice(1, 'POST', self.root, body=props) == dict(namespace=[self.ns], owner=owner),
                'new namespace has the wrong owner')
        if first:
            self.ice(2, 'DELETE', self.toggle, 409)
        created = self.ice(1, 'POST', self.collection, body=self.definition)
        require(UUID(created['uuid']).int and created['owner'] == owner and created['snapshots'] == 0
                and re.fullmatch(re.escape('s3://' + self.bucket) + '/tables/[a-f0-9-]+', created['location'])
                and created['pointer'].startswith('s3://' + self.bucket + '/')
                and '/' + self.ns + '/tables/events/metadata/' in created['pointer']
                and '..' not in created['pointer'], 'wrong empty table identity or warehouse')
        if first:
            self.ice(3, 'PUT', self.toggle)
            self.ice(2, 'DELETE', self.toggle, 409)
            self.native(3, 'delete_table_bucket', 409)
            self.stage(created)
        entries = self.ice(2, 'GET', self.collection)
        require(entries == {'identifiers': [{'namespace': [self.ns], 'name': 'events'}]}, 'unexpected table inventory')
        for i in range(4):
            require(self.ice(i, 'GET', self.table) == created, 'table identity changed during enablement')
        if first:
            self.s3.read(1, self.key, self.payload)
        self.ice(3, 'DELETE', self.table, 204)
        self.ice(3, 'DELETE', self.namespace, 204)
        self.ice(0, 'DELETE', self.toggle, 409)
        return created

    def retire(self):
        self.owner()
        self.native(0, 'delete_table_bucket', 409)
        self.ice(1, 'DELETE', self.toggle + '?cleanup=true')
        self.check(False)
        self.ice(0, 'PUT', self.toggle)
        self.check(True)
        with finish_mutation():
            self.native(3, 'delete_table_bucket', 204)
            self.owned = self.tag_attempted = False
        self.native(2, 'get_table_bucket', 404)
        self.s3.call(0, 'head_bucket', error=(404, '404'))

    def execute(self):
        self.s3.call(0, 'head_bucket', error=(404, '404'))
        region = self.state['region']
        options = {} if region == 'us-east-1' else {'CreateBucketConfiguration': {'LocationConstraint': region}}
        with finish_mutation():
            self.creating = True
            self.s3.call(0, 'create_bucket', **options)
            self.mark()
        with finish_mutation():
            tag = etag(self.s3.call(0, 'put_object', Key=self.key, Body=self.payload))
        self.native(1, 'create_table_bucket', 409)
        self.check(False)
        self.s3.read(3, self.key, self.payload, tag=tag)
        self.transition(True)
        self.s3.read(2, self.key, self.payload, tag=tag)
        self.transition(False)
        self.s3.read(3, self.key, self.payload, tag=tag)
        self.grant_control()
        self.ice(0, 'PUT', self.toggle)
        original = self.table_cycle(True)
        self.ice(1, 'DELETE', self.toggle + '?cleanup=true', 400)
        self.s3.read(2, self.key, self.payload, tag=tag)
        with finish_mutation():
            self.s3.call(3, 'delete_object', Key=self.key, expected=204)
        require(self.ice(3, 'GET', self.root) == {'namespaces': []}, 'namespace still present after drop')
        self.native(0, 'delete_table_bucket', 409)
        self.verify_files()
        self.owner()
        self.verify_files(remove=True)
        self.retire()

        with finish_mutation():
            self.creating = True
            require(self.native(0, 'create_table_bucket') == self.arn, 'recreated table bucket has the wrong ARN')
            self.owned = True
            self.s3.call(2, 'get_bucket_tagging', error=(404, 'NoSuchTagSet'))
            self.s3.call(2, 'get_object', Key=self.key, error=(404, 'NoSuchKey'))
            self.mark()
        self.s3.call(0, 'get_bucket_policy', error=(404, 'NoSuchBucketPolicy'))
        for key in sorted(self.state['append']['files']):
            self.s3.call(0, 'get_object', Key=key, error=(404, 'NoSuchKey'))
        self.s3.call(0, 'put_object', Key=self.key, Body=self.payload)
        self.s3.call(0, 'get_object', Key=self.key, anonymous=True, error=(403, 'AccessDenied'))
        self.s3.read(0, self.key, self.payload)
        self.s3.call(0, 'delete_object', Key=self.key, expected=204)
        self.check(True)
        replacement = self.table_cycle(False)
        require(all(replacement[k] != original[k] for k in ('uuid', 'location', 'pointer')),
                'same-name table reused the previous identity or files')
        self.retire()

    def rescue(self):
        """Only release positively owned resources after a failed operation."""
        if not self.owned:
            return
        self.owner()
        first = self.nodes[0]
        if self.pending_append is not None:
            self.staged = self.pending_append()['files']
            self.pending_append = None
        enabled = self.ice(0, 'GET', self.toggle)
        if enabled and first.namespace_exists(self.ns):
            require(first.load_namespace_properties(self.ns) == {OWNER: self.state['run_id']}, 'foreign namespace')
            target = self.ns, 'events'
            if first.table_exists(target):
                table = first.load_table(target)
                require(table.properties.get(OWNER) == self.state['run_id'] and not table.snapshots(), 'foreign table')
                first.drop_table(target)
            first.drop_namespace(self.ns)
        self.verify_files(remove=True)
        page = self.s3.call(0, 'list_objects_v2', Prefix=self.key)
        if page.get('Contents'):
            self.s3.read(0, self.key, self.payload)
            self.s3.call(0, 'delete_object', Key=self.key, expected=204)
        if enabled:
            self.ice(0, 'DELETE', self.toggle + '?cleanup=true')
        self.s3.call(0, 'delete_bucket', expected=204)
        self.owned = False


def run(endpoints, state):
    with ExitStack() as stack:
        bucket = state['warehouse']
        calls = state['s3_calls'] = []

        def log(row):
            if 'event' not in row:
                calls.append(row)

        tables, nodes, storage = [], [], []
        for endpoint in endpoints:
            nodes.append(stack.enter_context(closing(make_catalog(endpoint, bucket, state['region']))))
            tables.append(stack.enter_context(closing(client('s3tables', endpoint, state))))
            s3 = Node(endpoint, bucket, state['region'], log)
            stack.enter_context(closing(s3.client))
            storage.append(s3)
        exercise = Activation(state, nodes=nodes, tables=tables, s3=storage)
        try:
            with step('enable, retire and recreate a generated ordinary bucket'):
                exercise.execute()
        finally:
            if exercise.owned:
                state['cleanup'] = 'running'
                try:
                    with finish_mutation(), step('release generated table bucket'):
                        exercise.rescue()
                except SmokeFailure as exc:
                    state.update(cleanup='failed', cleanup_failure=str(exc))
            if not exercise.owned:
                state['cleanup'] = 'pending' if exercise.creating else 'passed'
    state.update(status='passed', phase='finished')


def complete(data, history):
    try:
        run_id = data['run_id']
        calls = data['s3_calls']
        identifiers = [r['request_id'] or r.get('sdk_invocation_id') for r in [*history, *calls]]
        if (data['case'] != 'activation' or data['status'] != 'passed' or data['phase'] != 'finished'
                or data['cleanup'] != 'passed' or any(data.get(k) for k in ('failure', 'error', 'cleanup_failure'))
                or not re.fullmatch('[0-9a-f]{32}', run_id) or data['warehouse'] != 'table-test-' + run_id
                or data['namespace'] != 's3chaos_' + run_id or data['control'] != f'test-{run_id}/control'
                or data['requests'] != history or not http_receipts(history)
                or not all(identifiers) or len(set(identifiers)) != len(identifiers)
                or len({r['operation_id'] for r in calls}) != len(calls)
                or any(r.get('exception') or r['outcome'] != ('acknowledged' if r['http_status'] < 300 else 'rejected')
                       for r in calls)):
            return False
        replay = Activation(data)
        replay.execute()
        return replay.at == len(history) and next(replay.s3.calls, None) is None and not replay.owned
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure, StopIteration):
        return False
