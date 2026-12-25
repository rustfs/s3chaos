"""Verify the activation and re-creation sequence without provisioning a cluster."""

from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import json
import os
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from urllib.parse import urlsplit
from uuid import uuid4

from botocore.awsrequest import AWSResponse

from protocol.cross_node import OWNER
from protocol.s3.test_cycles import Raw
from . import activation
from .smoke import SmokeFailure


class Service:
    def __init__(self):
        run = uuid4().hex
        self.bucket = 'table-test-' + run
        self.arn = 'arn:aws:s3tables:us-east-1:123456789012:bucket/' + self.bucket
        self.state = dict(case='activation', region='us-east-1', warehouse=self.bucket, requests=[], run_id=run,
                          namespace='s3chaos_' + run, control=f'test-{run}/control',
                          endpoints=[f'http://n{i}.test:9000' for i in range(4)])
        self.exists = self.enabled = self.tags = self.ns = self.retained = False
        self.table = self.content = None
        self.files = {}
        self.public = False

    def stage(self, node, state, created):
        prefix = urlsplit(created['location']).path[1:]
        self.files = {prefix + '/' + name: name.encode() for name in
                      ('data/one.parquet', 'metadata/one.avro', 'metadata/snap.avro')}
        return lambda: dict(snapshot=12, files={k: activation.checksum(v) for k, v in self.files.items()})

    def s3(self, request):
        url = urlsplit(request.url)
        headers = {'x-amz-request-id': uuid4().hex}
        code, body = 200, b''
        if request.method == 'HEAD':
            code = 200 if self.exists else 404
        elif 'tagging' in url.query:
            if request.method == 'PUT':
                self.tags = True
            elif self.tags:
                body = (f'<Tagging><TagSet><Tag><Key>{OWNER}</Key><Value>{self.state["run_id"]}</Value>'
                        '</Tag></TagSet></Tagging>').encode()
            else:
                code, body = 404, b'<Error><Code>NoSuchTagSet</Code></Error>'
        elif 'list-type=2' in url.query:
            body = b'<ListBucketResult><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>'
        elif 'policy' in url.query:
            if request.method == 'PUT':
                self.public, code = True, 204
            else:
                assert not self.public
                code, body = 404, b'<Error><Code>NoSuchBucketPolicy</Code></Error>'
        elif '/tables/' in url.path:
            name = url.path.split('/', 2)[2]
            if request.method == 'DELETE':
                del self.files[name]
                code = 204
            elif name in self.files:
                body = self.files[name]
            else:
                code, body = 404, b'<Error><Code>NoSuchKey</Code></Error>'
        elif request.method == 'DELETE' and not url.path.endswith('/control'):
            code, self.exists = 204, False
        elif url.path.endswith('/control'):
            if request.method == 'PUT':
                self.content = request.body.read()
                headers['etag'] = '"saved"'
            elif request.method == 'DELETE':
                code, self.content = 204, None
            elif not request.headers.get('Authorization') and not self.public:
                code, body = 403, b'<Error><Code>AccessDenied</Code></Error>'
            elif self.content:
                body, headers['etag'] = self.content, '"saved"'
            else:
                code, body = 404, b'<Error><Code>NoSuchKey</Code></Error>'
        elif request.method == 'PUT':
            self.exists = True
        else:
            raise AssertionError(request.method)
        headers['content-length'] = str(len(body))
        return AWSResponse(request.url, code, headers, Raw(body))

    def native(self, operation):
        summary = dict(arn=self.arn, name=self.bucket, ownerAccountId='123456789012',
                       createdAt=datetime(2026, 1, 1, tzinfo=timezone.utc))
        code, body = 200, {}
        if operation == 'get':
            if self.enabled:
                body = summary
            else:
                code = 404
        elif operation == 'list':
            body = {'tableBuckets': [summary] if self.enabled else []}
        elif operation == 'create':
            if self.exists:
                code = 409
            else:
                body['arn'] = self.arn
                self.enabled = self.exists = True
        elif self.retained:
            code = 409
        else:
            code = 204
            self.exists = self.enabled = self.tags = self.public = False
        if code >= 400:
            body['Error'] = {'Code': 'NotFoundException' if code == 404 else 'ConflictException',
                             'Message': 'table bucket is not empty' if code == 409 else 'not found'}
        body['ResponseMetadata'] = dict(HTTPStatusCode=code, RetryAttempts=0, RequestId=uuid4().hex)
        return body

    def catalog(self, method, url, **kwargs):
        payload = kwargs['json']
        code, body = 200, {}
        if '/buckets/' in url:
            if method == 'PUT':
                self.enabled = True
            elif method == 'DELETE':
                if 'cleanup=true' in url:
                    if self.content:
                        code = 400
                    else:
                        self.enabled = self.retained = False
                elif self.ns or self.retained:
                    code = 409
                else:
                    self.enabled = False
            body = {'enabled': self.enabled, 'warehouse': self.bucket, 'table-bucket': self.bucket}
        elif method == 'DELETE':
            code = 204
            if url.endswith('/events'):
                self.table = None
            else:
                self.ns = False
        elif url.endswith('/namespaces'):
            if method == 'POST':
                self.ns, body = True, payload
            else:
                body = {'namespaces': [], 'next-page-token': None}
        elif url.endswith('/tables') and method == 'POST':
            if not self.enabled:
                code = 400
            else:
                self.retained = True
                ns = self.state['namespace']
                root = f's3://{self.bucket}'
                pointer = f'{root}/namespaces/{ns}/tables/events/metadata/{uuid4()}.json'
                self.table = body = {'metadata-location': pointer, 'metadata': {
                    'table-uuid': str(uuid4()), 'properties': payload['properties'], 'location': f'{root}/tables/{uuid4()}'},
                    'config': {'s3.session-token': 'fixture-token'}}
        elif url.endswith('/tables'):
            body = {'identifiers': [{'namespace': [self.state['namespace']], 'name': 'events'}], 'next-page-token': None}
        else:
            body = self.table
        if code >= 400:
            body = {'error': {'type': 'BadRequestException' if code == 400 else 'CommitFailedException'}}
        req = SimpleNamespace(method=method, url=url, body=json.dumps(payload) if payload else None)
        return nullcontext(SimpleNamespace(request=req, headers={'x-amz-request-id': uuid4().hex}, status_code=code,
                                           elapsed=timedelta(seconds=1), json=lambda: body))

    def execute(self):
        api = Mock()
        for name in ('create', 'get', 'delete', 'list'):
            method = name + ('_table_buckets' if name == 'list' else '_table_bucket')
            getattr(api, method).side_effect = lambda op=name, **kwargs: self.native(op)
        node = Mock()
        node._session.request.side_effect = self.catalog
        env = dict(AWS_ACCESS_KEY_ID='test-id', AWS_SECRET_ACCESS_KEY='test-secret',
                   AWS_SHARED_CREDENTIALS_FILE=os.devnull, AWS_CONFIG_FILE=os.devnull)
        with patch.dict(os.environ, env, clear=True), patch('boto3.DEFAULT_SESSION', None), \
                patch.object(activation, 'prepare_append', side_effect=self.stage), \
                patch.object(activation, 'make_catalog', return_value=node), patch.object(activation, 'client', return_value=api), \
                patch('botocore.httpsession.URLLib3Session.send', side_effect=self.s3), \
                patch.object(activation.commits, 'overlap', side_effect=lambda ops: [op() for op in reversed(ops)]):
            activation.run(self.state['endpoints'], self.state)
        return self.state


class ActivationTests(TestCase):
    def test_read_timeout_preserves_the_local_inventory_for_cleanup(self):
        service = Service()
        flow = activation.Activation(service.state, nodes=[Mock(), Mock()], s3=[Mock()] * 4)
        flow.owned = True
        key = 'tables/abc/data/file.parquet'
        read = Mock(side_effect=[TimeoutError(), dict(snapshot=7, files={key: activation.checksum(b'row')})])
        with patch.object(activation, 'prepare_append', return_value=read), self.assertRaises(TimeoutError):
            flow.stage({})
        flow.owner = Mock()
        flow.ice = Mock(return_value=False)
        flow.s3.call = Mock(side_effect=[dict(http=200, body_sha256=activation.checksum(b'row')), {}, {}, {}])
        flow.rescue()
        self.assertEqual(read.call_count, 2)
        self.assertEqual(flow.s3.call.call_args_list[1].args, (0, 'delete_object'))
        self.assertEqual(flow.s3.call.call_args_list[1].kwargs['Key'], key)
        self.assertFalse(flow.owned)

    def test_unconfirmed_bucket_creation_does_not_allow_removal_or_claim_cleanup(self):
        service = Service()
        send = service.s3

        def timeout(request):
            reply = send(request)
            if request.method == 'PUT':
                raise TimeoutError
            return reply

        service.s3 = timeout
        with self.assertRaises(SmokeFailure):
            service.execute()
        self.assertTrue(service.exists)
        self.assertFalse(service.tags)
        self.assertEqual(service.state['cleanup'], 'pending')

    def test_tag_timeout_requires_readback_before_rescue(self):
        for applied in (False, True):
            service = Service()
            send = service.s3

            def timeout(request):
                if request.method == 'PUT' and 'tagging' in urlsplit(request.url).query:
                    if applied:
                        send(request)
                    raise TimeoutError
                return send(request)

            service.s3 = timeout
            with self.subTest(applied=applied), self.assertRaises(SmokeFailure):
                service.execute()
            self.assertEqual(service.exists, not applied)
            self.assertEqual(service.state['cleanup'], 'passed' if applied else 'failed')

    def test_ordinary_object_protection_recreation_and_every_receipt(self):
        service = Service()
        data = service.execute()
        self.assertFalse(service.exists)
        self.assertNotIn('fixture-token', json.dumps(data))
        self.assertTrue(activation.complete(data, data['requests']))
        for name in ('requests', 's3_calls'):
            records = data[name]
            for i in range(len(records)):
                saved = records.pop(i)
                with self.subTest(group=name, index=i):
                    self.assertFalse(activation.complete(data, data['requests']))
                records.insert(i, saved)

    def test_serial_queries_stale_state_and_foreign_tables_are_rejected(self):
        d = Service().execute()
        calls = d['requests']
        first_put = next(r for r in calls if r['method'] == 'PUT')
        got = next(r for r in calls if r['method'] == 'GET' and r['path'].endswith('/events'))
        cleanup = next(r for r in calls if 'cleanup=true' in r['path'] and r['status'] == 200)
        for item, edit in ((first_put, dict(finished_ns=2_000_000_000)), (first_put['value'], dict(enabled=False)),
                           (got['value'], dict(owner='other')), (got['value'], dict(snapshots=1)),
                           (cleanup, dict(path=cleanup['path'].split('?')[0])), (d, dict(cleanup='failed'))):
            with self.subTest(change=edit), patch.dict(item, edit):
                self.assertFalse(activation.complete(d, calls))

    def test_foreign_owner_blocks_cleanup(self):
        d = Service().state
        d['s3_calls'] = []
        flow = activation.Activation(d)
        flow.owned = flow.tag_attempted = True
        with patch.object(flow.s3, 'call', return_value={'TagSet': []}) as call, self.assertRaises(SmokeFailure):
            flow.rescue()
        call.assert_called_once_with(0, 'get_bucket_tagging')

    def test_native_denial_without_response_id_requires_a_real_sdk_request(self):
        from protocol.cross_node import client
        from contextlib import closing
        state = Service().state
        state['s3_calls'] = []
        env = dict(AWS_ACCESS_KEY_ID='fixture', AWS_SECRET_ACCESS_KEY='secret',
                   AWS_SHARED_CREDENTIALS_FILE=os.devnull, AWS_CONFIG_FILE=os.devnull)

        def reject(request):
            body = b'{"__type":"ConflictException","message":"exists"}'
            return AWSResponse(request.url, 409, {'content-length': str(len(body))}, Raw(body))

        with patch.dict(os.environ, env, clear=True), patch('boto3.DEFAULT_SESSION', None), \
                patch('botocore.httpsession.URLLib3Session.send', side_effect=reject), \
                closing(client('s3tables', state['endpoints'][0], state)) as api:
            activation.Activation(state, nodes=[True], tables=[api]).native(0, 'create_table_bucket', 409)
        entry, = state['requests']
        self.assertIsNone(entry['request_id'])
        self.assertTrue(entry['sdk_invocation_id'])
        activation.Activation(state).native(0, 'create_table_bucket', 409)
        with patch.dict(entry, sdk_invocation_id=''), self.assertRaises((SmokeFailure, ValueError)):
            activation.Activation(state).native(0, 'create_table_bucket', 409)

    def test_staged_file_identity_nonempty_conflict_and_revoked_policy_are_required(self):
        data = Service().execute()
        self.assertTrue(activation.complete(data, data['requests']))
        blocked = next(r for r in data['requests'] if r['method'] == 'delete_table_bucket' and r['status'] == 409)
        key = next(iter(data['append']['files']))
        denied = next(r for r in data['s3_calls'] if not r['signed'] and r['http_status'] == 403)
        for item, change in ((blocked, dict(value={'nonempty': False})), (data['append'], dict(snapshot=0)),
                             (data['append']['files'], {key: activation.checksum(b'changed')}),
                             (denied, dict(signed=True))):
            with self.subTest(change=change), patch.dict(item, change):
                self.assertFalse(activation.complete(data, data['requests']))
