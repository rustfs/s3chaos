"""Verify table history and ordinary lifecycle removal on both sides of a private restart."""

from contextlib import closing
from hashlib import sha256
import os
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from botocore.awsrequest import AWSResponse

from protocol.s3.test_cycles import Raw
from . import expiry
from .smoke import SmokeFailure


class ExpiryTests(TestCase):
    def test_external_endpoints_are_rejected_before_process_start(self):
        for endpoint, bucket in ((['http://node:9000'], None), (None, 'external')):
            with patch.object(expiry.private_server, 'private') as start, self.assertRaises(SmokeFailure):
                expiry.run(SimpleNamespace(endpoint=endpoint, warehouse=bucket), {})
            start.assert_not_called()

    def test_each_request_scanner_control_and_all_snapshot_files_are_required(self):
        data = report()
        self.assertTrue(expiry.complete(data, data['requests']))
        for group in ('requests', 's3_calls', 'bucket_requests'):
            sequence = data[group]
            for i in range(len(sequence)):
                removed = sequence.pop(i)
                with self.subTest(group=group, index=i):
                    self.assertFalse(expiry.complete(data, data['requests']))
                sequence.insert(i, removed)
        calls = data['s3_calls']
        missing = next(r for r in calls if r['http_status'] == 404)
        for record, edit in ((missing, dict(code='NoSuchBucket')), (calls[-1]['response'], dict(body_sha256='A'*43+'=')),
                             (data['checks'][0], dict(boundary=0)), (data['history'][-1], dict(parent=9)),
                             (data, dict(private_disks_removed=False)), (data['processes'][0], dict(returncode=0))):
            with self.subTest(edit=edit), patch.dict(record, edit):
                self.assertFalse(expiry.complete(data, data['requests']))


def report():
    run = uuid4().hex
    endpoint, ns, name = 'http://127.0.0.1:9900', 's3chaos_' + run, 'expiry-' + run
    prefix = 'test-' + run + '/'
    location = f's3://{name}/{prefix}events'
    pointer = f's3://{name}/metadata/{ns}/tables/events/metadata/file.json'
    keys = [prefix + 'events/data/' + p + '.parquet' for p in ('a', 'b')]
    rows = [dict(id=i, value=f'event_{i}') for i in (1, 2)]
    history = [dict(id=i, parent=i-1 or None, rows=rows[:i], files={f's3://{name}/{p}': 1 for p in keys[:i]})
               for i in (1, 2)]
    data = dict(run_id=run, warehouse=name, namespace=ns, prefix=prefix, case='expiry', status='passed',
                cleanup='passed', phase='finished', region='us-east-1', endpoints=[endpoint], history=history,
                table_uuid=str(uuid4()), location=location, pointer=pointer, requests=[], s3_calls=[],
                binary_sha256='f'*64, private_disks_removed=True,
                readbacks=[dict(nodes=[endpoint + '/iceberg'], snapshot_count=2, current=2)]*2,
                bucket_requests=[dict(operation=op, request_id=uuid4().hex, status=200,
                    arn=f'arn:aws:s3tables:us-east-1:123456789012:bucket/{name}') for op in ('create', 'get')])
    rules = {}

    def send(request):
        address = urlsplit(request.url)
        bucket, _, key = address.path[1:].partition('/')
        headers = {'x-amz-request-id': uuid4().hex, 'etag': '"fixture"', 'last-modified': 'Thu, 24 Dec 2026 10:00:00 GMT'}
        body, status = b'', 200
        if 'lifecycle' in address.query:
            if request.method == 'PUT':
                rules[bucket] = request.body
            else:
                body = rules[bucket]
        elif 'versions' in address.query:
            items = ''.join(f'<Version><IsLatest>true</IsLatest><VersionId>null</VersionId><Size>{len(k)}</Size>'
                            f'<Key>{k}</Key><ETag>"fixture"</ETag></Version>' for k in keys)
            body = f'<ListVersionsResult><IsTruncated>false</IsTruncated>{items}</ListVersionsResult>'.encode()
        elif 'list-type' in address.query:
            body = (b'<ListBucketResult><IsTruncated>false</IsTruncated><KeyCount>1</KeyCount>'
                    b'<Contents><Key>control</Key></Contents></ListBucketResult>')
        elif request.method == 'GET' and bucket in rules and bucket != name and key in keys:
            status, body = 404, b'<Error><Code>NoSuchKey</Code></Error>'
        elif request.method == 'GET':
            body = key.encode()
        headers['content-length'] = str(len(body))
        return AWSResponse(request.url, status, headers, Raw(body))

    calls = data['s3_calls']
    env = dict(AWS_ACCESS_KEY_ID='test-id', AWS_SECRET_ACCESS_KEY='test-secret',
               AWS_SHARED_CREDENTIALS_FILE=os.devnull, AWS_CONFIG_FILE=os.devnull)
    with patch.dict(os.environ, env, clear=True), patch('boto3.DEFAULT_SESSION', None), \
            patch('botocore.httpsession.URLLib3Session.send', side_effect=send):
        node = expiry.Node(endpoint, name, 'us-east-1', lambda row: None if 'event' in row else calls.append(row))
        with closing(node.client):
            expiry.compare(expiry.Flow([endpoint], name, data, nodes=[node]), SimpleNamespace(result={}, restart=lambda: None))
    boundary = data['checks'][0]['boundary']
    stopped = calls[boundary-1]['finished_ns'] + 1
    data['processes'] = [dict(pid=1, request_start=0, start_ns=1, ready_ns=2, returncode=-9, stopped_ns=stopped),
                         dict(pid=2, request_start=boundary, start_ns=stopped+1, ready_ns=stopped+2, returncode=0,
                              stopped_ns=calls[-1]['finished_ns']+100)]
    root = '/iceberg/v1/' + name + '/namespaces'
    tables = root + '/' + ns + '/tables'
    table = tables + '/events'
    config = 'GET', '/iceberg/v1/config'
    actions = [config, ('POST', root), ('POST', tables), ('GET', table), ('POST', table), ('POST', table),
               ('GET', table), ('GET', table), ('GET', table), config, ('GET', table)]
    for i, (method, route) in enumerate(actions):
        item = dict(method=method, path=route, node='127.0.0.1:9900', status=200, request_sha256=sha256(b'').hexdigest(),
                    request_id=uuid4().hex, operation_id=uuid4().hex,
                    monotonic_end_ns=10+i if i < 9 else calls[-1]['finished_ns']+i)
        if route == config[1]:
            item['config'] = dict(warehouse=name, prefix=name, base='/iceberg/v1', endpoints=expiry.discovery.ADVERTISED)
        data['requests'].append(item)
    return data
