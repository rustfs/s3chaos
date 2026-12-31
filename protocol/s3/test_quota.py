"""Exercise quota evidence, including the owner signature and the four-writer decision."""

from contextlib import ExitStack, closing
from copy import deepcopy
from io import BytesIO
import json
import os
from threading import Barrier, Lock
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from botocore.awsrequest import AWSResponse
from requests import Response

from protocol.cross_node import SmokeFailure
from protocol.s3 import cycles, quota
from protocol.s3.fixture import Node, checksum


class Raw(BytesIO):
    def stream(self):
        yield self.read()


class QuotaTests(unittest.TestCase):
    def setUp(self):
        self.endpoints = ['http://127.0.0.1:9000'] + [f'http://node{i}.test:9000' for i in range(2, 5)]
        self.run_id = uuid4().hex
        self.bucket = 'qualification-' + self.run_id
        self.data = dict(endpoints=self.endpoints, bucket=self.bucket, case='s3-quota-cycle', run_id=self.run_id)
        self.row = {'name': 'quota-cycle/race'}
        self.objects = {}
        self.limit = None
        self.calls = []
        self.writers = Barrier(4)
        self.guard = Lock()
        self.racing = True
        self.ready = False

    def admin(self, request, **kwargs):
        self.assertIn('Credential=owner-id/', request.headers['Authorization'])
        self.assertFalse(kwargs['proxies'])
        url = urlsplit(request.url)
        self.assertEqual(url.netloc, '127.0.0.1:9001')
        name = f'buckets/{self.bucket}/quota'
        revision = '"' + ('a' if self.limit else 'b') * 64 + '"'
        if url.path.endswith('/quotaStats'):
            self.assertEqual(url.path, '/rustfs/admin/v5/' + name + 'Stats')
            output = dict(name=name+'Stats', limitBytes=str(self.limit), usedBytes=str(sum(map(len, self.objects.values()))),
                          usageState='MEASURED')
        else:
            self.assertEqual(url.path, '/rustfs/admin/v5/' + name + (':clear' if request.method == 'POST' else ''))
            if request.method == 'PATCH':
                self.assertEqual(url.query, 'updateMask=limitBytes')
                self.assertEqual(json.loads(request.body), dict(name=name, etag=revision, limitBytes=str(quota.LIMIT)))
                self.limit = quota.LIMIT
            elif request.method == 'POST':
                self.assertEqual(json.loads(request.body), dict(etag=revision))
                self.limit = None
            else:
                self.assertEqual((request.method, url.query), ('GET', 'view=CONFIG'))
            output = dict(name=name, etag='"' + ('a' if self.limit else 'b') * 64 + '"',
                          mode='HARD' if self.limit else 'UNLIMITED')
            if self.limit:
                output['limitBytes'] = str(self.limit)
        response = Response()
        response.status_code = 200
        response.request = request
        response._content = json.dumps({**output, 'extra': 'discard-this-field'}).encode()
        response._content_consumed = True
        return response

    def send(self, request):
        key = urlsplit(request.url).path.split('/')[-1]
        status, body = 200, b''
        headers = {'x-amz-request-id': uuid4().hex}
        if request.method == 'PUT' and not self.ready:
            self.ready = True
            status, body = 503, b'<Error><Code>SlowDown</Code></Error>'
        elif request.method == 'PUT':
            if key.startswith('writer-') and self.racing:
                self.writers.wait(timeout=5)
            copy = request.headers.get('x-amz-copy-source')
            content = self.objects[copy.decode().split('/')[-1]] if copy else request.body.read()
            with self.guard:
                prior = len(self.objects.get(key, b''))
                if sum(map(len, self.objects.values())) + len(content) - prior > self.limit:
                    status = 400
                    body = (b'<Error><Code>InvalidRequest</Code><Message>Bucket quota exceeded. '
                            b'Current usage: private-detail</Message></Error>')
                else:
                    self.objects[key] = content
                    if copy:
                        body = f'<CopyObjectResult><ETag>{checksum(content)}</ETag></CopyObjectResult>'.encode()
                    else:
                        headers['ETag'] = checksum(content)
        elif request.method == 'DELETE':
            self.racing = False
            del self.objects[key]
            status = 204
        elif request.method == 'POST':
            rows = ''.join(f'<Deleted><Key>{k}</Key></Deleted>' for k in self.objects)
            self.objects.clear()
            body = f'<DeleteResult>{rows}</DeleteResult>'.encode()
        elif key == self.bucket:
            rows = ''.join(f'<Contents><Key>{k}</Key><Size>{len(v)}</Size><ETag>{checksum(v)}</ETag></Contents>'
                           for k, v in sorted(self.objects.items()))
            body = (f'<ListBucketResult><IsTruncated>false</IsTruncated><KeyCount>{len(self.objects)}</KeyCount>'
                    f'{rows}</ListBucketResult>').encode()
        elif key in self.objects:
            body = self.objects[key]
            headers['ETag'] = checksum(body)
        else:
            status, body = 404, b'<Error><Code>NoSuchKey</Code></Error>'
        headers['content-length'] = str(len(body))
        return AWSResponse(request.url, status, headers, Raw(b'' if request.method == 'HEAD' else body))

    def log(self, row):
        if 'event' not in row:
            self.calls.append(dict(row, run_id=self.run_id))

    def exercise(self, step='race'):
        self.row['name'] = 'quota-cycle/' + step
        settings = dict(AWS_ACCESS_KEY_ID='owner-id', AWS_SECRET_ACCESS_KEY='owner-secret',
                        AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull)
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, settings, clear=True))
            stack.enter_context(patch('boto3.DEFAULT_SESSION', None))
            stack.enter_context(patch('protocol.s3.quota.time.sleep'))
            stack.enter_context(patch('requests.Session.send', side_effect=self.admin))
            stack.enter_context(patch('botocore.httpsession.URLLib3Session.send', side_effect=self.send))
            nodes = [Node(endpoint, self.bucket, 'us-east-1', self.log) for endpoint in self.endpoints]
            for node in nodes:
                stack.enter_context(closing(node.client))
            flow = cycles.Flow(self.endpoints, self.bucket, self.row, nodes=nodes)
            flow.region = 'us-east-1'
            self.row['inventory'] = quota.run(flow, step)

    def test_race_receipts_require_the_limit_owner_and_distinct_decisions(self):
        self.exercise()
        self.assertEqual(self.objects, {})
        self.assertIsNone(self.limit)
        self.assertTrue(cycles.check_receipts(self.data, self.row, self.calls))
        for secret in ('owner-id', 'owner-secret', 'Authorization', 'private-detail', 'discard-this-field'):
            self.assertNotIn(secret, json.dumps([self.row, self.calls]))
        for key, value in [('endpoint', self.endpoints[0]), ('signed', False), ('path', '/other'), ('body_sha256', checksum(b'wrong'))]:
            row = deepcopy(self.row)
            row['probes'][0][key] = value
            with self.subTest(key=key), self.assertRaises(SmokeFailure):
                cycles.check_receipts(self.data, row, self.calls)
        calls = deepcopy(self.calls)
        next(r for r in calls if r['http_status'] == 503)['code'] = 'ServiceUnavailable'
        with self.assertRaises(SmokeFailure):
            cycles.check_receipts(self.data, self.row, calls)
        for change in ({'response': {}}, {'http_status': 200, 'code': None, 'response': {'ETag': 'extra-winner'}}):
            calls = deepcopy(self.calls)
            next(r for r in calls if r['http_status'] == 400).update(change)
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                cycles.check_receipts(self.data, self.row, calls)
        row = deepcopy(self.row)
        next(p for p in row['probes'] if p['path'].endswith('/quotaStats'))['response']['remaining_quota'] = 1
        with self.assertRaises(SmokeFailure):
            cycles.check_receipts(self.data, row, self.calls)

    def test_full_bucket_does_not_replace_original_on_copy_or_put(self):
        self.exercise('limits')
        self.assertIsNone(self.limit)
        self.assertEqual(self.objects, {})
        self.assertTrue(cycles.check_receipts(self.data, self.row, self.calls))
        for field in ('content', 'absence'):
            history = deepcopy(self.calls)
            if field == 'content':
                original = next(r for r in history if r['operation'] == 'get_object' and r['http_status'] == 200)
                original['response']['body_sha256'] = checksum(b'changed')
            else:
                history = [r for r in history if r['params'].get('Key') != 'extra-copy' or r['http_status'] != 404]
            with self.subTest(field=field), self.assertRaises(SmokeFailure):
                cycles.check_receipts(self.data, self.row, history)

    def test_unrelated_invalid_request_cannot_pass_quota_check(self):
        flow = cycles.Flow(self.endpoints, self.bucket, self.row, calls=[])
        observed = flow.observe(dict(Error={'Message': 'Invalid payload'}, ResponseMetadata={}))
        with self.assertRaises(SmokeFailure):
            quota.rejected(dict(observed, http=400, code='InvalidRequest'))

    def test_admin_restricted_to_local_owned_fixture(self):
        for endpoints, bucket in [(self.endpoints[1:] + self.endpoints[:1], self.bucket),
                                  (self.endpoints, 'other-bucket')]:
            with self.assertRaises(SmokeFailure):
                quota.run(cycles.Flow(endpoints, bucket, self.row, calls=[]), 'race')


if __name__ == '__main__':
    unittest.main()
