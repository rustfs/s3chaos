"""Exercise S3 cycle evidence with an in-memory transport and independent receipt mutations."""

from contextlib import ExitStack, closing
from copy import deepcopy
from io import BytesIO
import json
import os
from pathlib import Path
import signal
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from botocore.awsrequest import AWSResponse

from protocol.cross_node import SmokeFailure
from protocol.s3 import buckets, cycles, interruptions, pages, restart, sessions
from protocol.s3.fixture import Node, checksum

NODES = ['http://node1.test:9000', 'http://node2.test:9000']


class Raw(BytesIO):
    def stream(self):
        yield self.read()


class CycleTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        credentials = dict(AWS_ACCESS_KEY_ID='test-access', AWS_SECRET_ACCESS_KEY='test-secret',
                           AWS_SHARED_CREDENTIALS_FILE=os.devnull, AWS_CONFIG_FILE=os.devnull)
        self.stack.enter_context(patch.dict(os.environ, credentials, clear=True))
        self.stack.enter_context(patch('boto3.DEFAULT_SESSION', None))
        self.run_id = uuid4().hex
        self.bucket = 'qualification-' + self.run_id
        self.calls = []
        self.row = {'name': 'website-cycle/delete'}
        self.data = dict(case='s3-website-cycle', bucket=self.bucket, endpoints=NODES, run_id=self.run_id)

    def node(self, endpoint, **options):
        def append(row):
            if 'event' not in row:
                self.calls.append(dict(row, run_id=self.run_id))
        node = Node(endpoint, self.bucket, 'us-east-1', append, **options)
        self.stack.enter_context(closing(node.client))
        return node

    def test_bucket_setting_receipts_capture_real_sdk_fields_and_replay_without_sleep(self):
        from .evidence import check_nodes

        values = {
            'website': [None, '<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument></WebsiteConfiguration>',
                        None, '<Error><Code>NoSuchWebsiteConfiguration</Code></Error>'],
            'accelerate': [None, '<AccelerateConfiguration><Status>Enabled</Status></AccelerateConfiguration>'],
            'payment': [None, '<RequestPaymentConfiguration><Payer>BucketOwner</Payer></RequestPaymentConfiguration>',
                        '<RequestPaymentConfiguration><Payer>Requester</Payer></RequestPaymentConfiguration>', None],
            'notification': [None, '<NotificationConfiguration><EventBridgeConfiguration/></NotificationConfiguration>',
                             None, '<NotificationConfiguration/>'],
        }
        nodes = [self.node(n) for n in NODES]
        self.data.update(case='s3-bucket')

        def send(request):
            value = responses.pop(0)
            self.assertEqual(request.method == 'GET', value is not None)
            self.assertEqual(urlsplit(request.url).netloc, urlsplit(NODES[-1 if value else 0]).netloc)
            body = (value or '').encode()
            status = 404 if body.startswith(b'<Error>') else 204 if request.method == 'DELETE' else 200
            return AWSResponse(request.url, status, {'x-amz-request-id': uuid4().hex}, Raw(body))

        for step, responses in values.items():
            with self.subTest(step=step), patch('botocore.httpsession.URLLib3Session.send', side_effect=send):
                self.calls.clear()
                row = dict(name='bucket/' + step)
                with patch.object(buckets.time, 'sleep'):
                    buckets.bucket_setting(cycles.Flow(NODES, self.bucket, row, nodes=nodes), step)
                self.assertEqual(responses, [])
                self.assertTrue(all(call['signed'] and call['input_sha256'] for call in self.calls))
                with patch.object(buckets.time, 'sleep', side_effect=AssertionError('offline replay waited')):
                    self.assertTrue(check_nodes(self.data, row, self.calls))
                with patch.dict(self.calls[1], response={'Payer': 'unknown'}), self.assertRaises((SmokeFailure, StopIteration)):
                    check_nodes(self.data, row, self.calls)

    def test_log_cleanup_batches_match_the_returned_inventory(self):
        from .evidence import log_cleanup_page

        self.assertTrue(log_cleanup_page(dict(entries=65, IsTruncated=False), [64, 1]))
        self.assertTrue(log_cleanup_page(dict(entries=0, IsTruncated=False), []))
        self.assertFalse(log_cleanup_page(dict(entries=2, IsTruncated=False), [1]))
        self.assertFalse(log_cleanup_page(dict(entries=1, IsTruncated=False), []))
        self.assertFalse(log_cleanup_page(dict(entries=0, IsTruncated=True), []))

    def test_late_logs_must_match_the_test_prefix_and_retain_observed_keys(self):
        from .evidence import log_cleanup

        report = dict(run_id='owner', keys=['access/owner/fixture'])
        late = 'access/owner/late'
        self.assertTrue(log_cleanup(report, [*report['keys'], late]))
        self.assertFalse(log_cleanup(report, [late]))
        self.assertFalse(log_cleanup(report, [*report['keys'], late, late]))
        self.assertFalse(log_cleanup(report, [*report['keys'], 'access/elsewhere/late']))

    def test_logging_deletion_reaches_every_member_and_preserves_the_destination(self):
        endpoints = [f'http://node{i}.test:9000' for i in range(4)]
        owner = uuid4().hex
        peer = 'qualification-peer-' + owner
        prefix = f'access/{owner}/'
        key = prefix + 'prior-fixture.log'
        self.data.update(case='s3-bucket-isolation', endpoints=endpoints)
        self.row.update(name='bucket-isolation/logging', secondary=dict(bucket=peer, run_id=owner))
        active = False
        content = b''

        def send(request):
            nonlocal active, content
            url = urlsplit(request.url)
            headers = {'x-amz-request-id': uuid4().hex}
            status, body = 200, b''
            if 'logging' in url.query:
                if request.method == 'DELETE':
                    self.assertTrue(active)
                    self.assertEqual(url.query, 'logging')
                    self.assertEqual(url.netloc, 'node0.test:9000')
                    active, status = False, 204
                elif request.method == 'PUT':
                    self.assertEqual(url.netloc, 'node3.test:9000')
                    self.assertIn(peer.encode(), request.body)
                    self.assertIn(prefix.encode(), request.body)
                    active = True
                else:
                    config = (f'<LoggingEnabled><TargetBucket>{peer}</TargetBucket>'
                              f'<TargetPrefix>{prefix}</TargetPrefix></LoggingEnabled>') if active else ''
                    body = f'<BucketLoggingStatus>{config}</BucketLoggingStatus>'.encode()
            elif 'list-type=2' in url.query:
                body = ('<ListBucketResult><IsTruncated>false</IsTruncated><KeyCount>1</KeyCount>'
                        f'<Contents><Key>{key}</Key></Contents></ListBucketResult>').encode()
            else:
                self.assertEqual(url.path, f'/{peer}/{key}')
                headers['etag'] = '"prior"'
                if request.method == 'PUT':
                    content = request.body.read()
                else:
                    body = content
            headers['content-length'] = str(len(body))
            return AWSResponse(request.url, status, headers, Raw(body))

        flow = cycles.Flow(endpoints, self.bucket, self.row, nodes=[self.node(n) for n in endpoints])
        with patch('botocore.httpsession.URLLib3Session.send', side_effect=send):
            self.row['inventory'] = cycles.isolation.run(flow, 'logging')
        self.assertFalse(active)
        self.assertEqual(self.row['log_keys'], [key])
        self.assertTrue(cycles.check_receipts(self.data, self.row, self.calls))
        deleted, = [i for i, r in enumerate(self.calls) if r['operation'] == 'delete_bucket_logging']
        checks = self.calls[deleted+1:deleted+5]
        self.assertEqual([(r['operation'], r['endpoint']) for r in checks],
                         [('get_bucket_logging', url) for url in endpoints])
        for index, edit in [(deleted, dict(signed=False)), (deleted, dict(http_status=200)),
                            (deleted + 1, dict(response=self.calls[deleted - 1]['response'])),
                            (deleted + 3, dict(endpoint=endpoints[0])),
                            (-2, dict(response={'ContentLength': 3, 'body_sha256': checksum(b'bad')}))]:
            with self.subTest(index=index, edit=edit), self.assertRaises(SmokeFailure):
                changed = deepcopy(self.calls)
                changed[index].update(edit)
                cycles.check_receipts(self.data, self.row, changed)
        with self.assertRaises(SmokeFailure):
            cycles.check_receipts(self.data, self.row, self.calls[:deleted] + self.calls[deleted+1:])
        for edit in (dict(log_keys=['foreign']), dict(stale_after_put=[2]), dict(stale_after_delete=[3])):
            with self.subTest(edit=edit), self.assertRaises(SmokeFailure):
                cycles.check_receipts(self.data, dict(self.row, **edit), self.calls)

    def test_website_delete_uses_fresh_configuration_and_verifies_original_bytes(self):
        objects = {}

        def send(request):
            url = urlsplit(request.url)
            headers = {'x-amz-request-id': uuid4().hex}
            key = url.path.split('/')[-1]
            status, body = 200, b''
            if 'website' in url.query:
                if request.method == 'DELETE':
                    status = 204
                elif request.method == 'GET':
                    status, body = 404, b'<Error><Code>NoSuchWebsiteConfiguration</Code></Error>'
                else:
                    self.assertIn(b'index.html', request.body)
            elif request.method == 'PUT':
                objects[key] = request.body.read()
            else:
                body = objects[key]
            headers['content-length'] = str(len(body))
            return AWSResponse(request.url, status, headers, Raw(body))

        flow = cycles.Flow(NODES, self.bucket, self.row, nodes=[self.node(n) for n in NODES])
        with patch('botocore.httpsession.URLLib3Session.send', side_effect=send):
            self.row['inventory'] = cycles.website(flow, 'delete')
        self.assertEqual(objects, cycles.WEBSITE)
        self.assertEqual([r['operation'] for r in self.calls[4:7]],
                         ['put_bucket_website', 'delete_bucket_website', 'get_bucket_website'])
        self.assertTrue(cycles.check_receipts(self.data, self.row, self.calls))
        self.assertFalse(cycles.check_receipts(self.data, self.row, self.calls * 2))
        for index, change in [(5, {'http_status': 200}), (5, {'signed': False}), (6, {'code': 'NoSuchKey'}),
                              (-1, {'response': {'ContentLength': 7, 'body_sha256': checksum(b'changed')}}),
                              (-1, {'endpoint': NODES[0]}), (-1, {'sent_ns': 0})]:
            with self.subTest(change=change):
                history = deepcopy(self.calls)
                history[index].update(change)
                with self.assertRaises(SmokeFailure):
                    cycles.check_receipts(self.data, self.row, history)
        history = deepcopy(self.calls)
        del history[5]
        with self.assertRaises(SmokeFailure):
            cycles.check_receipts(self.data, self.row, history)

    def test_missing_session_receipt_reports_invalid_evidence(self):
        flow = cycles.Flow(NODES, self.bucket, self.row, calls=[])
        with self.assertRaisesRegex(SmokeFailure, 'missing STS request receipt'):
            with sessions.clients(flow, ('user', [])):
                self.fail('accepted a session without its STS receipt')

    def test_actual_session_signer_and_digest_required_in_replay(self):
        credentials = dict(aws_access_key_id='test-session', aws_secret_access_key='test-session-secret',
                           aws_session_token='fixture-token')
        node = self.node(NODES[0], credentials=credentials)

        def send(request):
            self.assertEqual(request.headers['X-Amz-Security-Token'], b'fixture-token')
            headers = {'x-amz-request-id': uuid4().hex, 'content-length': '4'}
            return AWSResponse(request.url, 200, headers, Raw(b'data'))

        flow = cycles.Flow(NODES, self.bucket, self.row, nodes=[node])
        flow.sessions[0] = node.session_id
        with patch('botocore.httpsession.URLLib3Session.send', side_effect=send):
            flow.read(0, 'scope/a', b'data')
        for value in credentials.values():
            self.assertNotIn(value, json.dumps(self.calls))
        replay = cycles.Flow(NODES, self.bucket, self.row, calls=self.calls)
        replay.sessions[0] = node.session_id
        replay.read(0, 'scope/a', b'data')
        with self.assertRaises(SmokeFailure):
            cycles.Flow(NODES, self.bucket, self.row, calls=self.calls).read(0, 'scope/a', b'data')

    def test_cancel_requires_server_acknowledgement_and_partial_bytes(self):
        flow = cycles.Flow(NODES, self.bucket, self.row, nodes=[self.node(NODES[0])])
        with patch.object(interruptions, 'HTTPConnection') as factory:
            conn = factory.return_value
            conn.sock.recv.return_value = b'HTTP/1.1 100 Continue\r\n\r\n'
            interruptions.interrupt(flow, 'put_object', Key='incomplete')
            conn.send.assert_called_once_with(interruptions.PAYLOAD[:interruptions.PARTIAL])
            conn.close.assert_called_once()
            conn.sock.recv.return_value = b'HTTP/1.1 403 Forbidden\r\n\r\n'
            with self.assertRaises(SmokeFailure):
                interruptions.interrupt(flow, 'put_object', Key='rejected')
            self.assertEqual(conn.send.call_count, 1)
        self.assertNotIn('test-access', json.dumps(self.row))
        replay = cycles.Flow(NODES, self.bucket, self.row, calls=[])
        interruptions.interrupt(replay, 'put_object', Key='incomplete')
        self.row['probes'][0]['file_bytes_sent'] = 0
        with self.assertRaises(SmokeFailure):
            interruptions.interrupt(cycles.Flow(NODES, self.bucket, self.row, calls=[]), 'put_object', Key='incomplete')

    def test_restart_requires_distinct_processes_and_requests_on_both_sides(self):
        data = dict(endpoints=['http://127.0.0.1:9000'], region='us-east-1', binary_sha256='1' * 64,
                    private_disks_removed=True, checks=[{'boundary': 1}], processes=[
                        dict(pid=1, request_start=0, start_ns=1, ready_ns=2, stopped_ns=5, returncode=-signal.SIGKILL),
                        dict(pid=2, request_start=1, start_ns=6, ready_ns=7, stopped_ns=10, returncode=0)])
        calls = [dict(sent_ns=3, finished_ns=4), dict(sent_ns=8, finished_ns=9)]
        self.assertTrue(restart.validate(data, calls))
        self.assertFalse(restart.validate(dict(data, private_disks_removed=False), calls))
        for change in [dict(pid=1), dict(request_start=0), dict(ready_ns=9), dict(returncode=1)]:
            bad = deepcopy(data)
            bad['processes'][1].update(change)
            self.assertFalse(restart.validate(bad, calls))

    def test_pagination_requires_complete_order_and_progress(self):
        class Script:
            calls = ()

            def __init__(self, names):
                self.responses = iter([{'names': ['one'], 'cursor_sha256': 'token'}, {'names': names}])

            def call(self, *args, **kwargs):
                return next(self.responses)

        pages.bucket_pages(Script(['two']), '', ['one', 'two'])
        for page in (['one'], ['unrelated'], [], ['one', 'two']):
            with self.assertRaises(SmokeFailure):
                pages.bucket_pages(Script(page), '', ['one', 'two'])

    def page_buckets(self, faults):
        from . import __main__ as cli

        buckets, deleted = {}, []
        intents = []

        def send(request):
            url = urlsplit(request.url)
            name = url.path.lstrip('/')
            fault = faults.get(name.partition('-page-')[2])
            method = request.method
            status, body = 200, b''
            if not name:
                params = parse_qs(url.query)
                prefix = params['prefix'][0]
                start = int(params.get('continuation-token', [0])[0])
                end = start + int(params['max-buckets'][0])
                names = sorted(k for k in buckets if k.startswith(prefix))
                if not names and faults.get('000') == 'stale-list':
                    names = [prefix + '000']
                contents = ''.join(f'<Bucket><Name>{k}</Name></Bucket>' for k in names[start:end])
                cursor = f'<ContinuationToken>{end}</ContinuationToken>' if end < len(names) else ''
                body = (f'<ListAllMyBucketsResult><Buckets>{contents}</Buckets>{cursor}</ListAllMyBucketsResult>').encode()
            elif method == 'HEAD':
                if name in deleted and fault == 'lost-head':
                    raise TimeoutError
                if name in deleted and fault == 'cancel-head':
                    raise KeyboardInterrupt
                status = 200 if name in buckets else 404
            elif method == 'PUT' and 'tagging' not in url.query:
                buckets[name] = None
                if fault in ('lost-create', 'cancel-create'):
                    events = next(Path(tmp).glob('*/events.jsonl'))
                    intents.append(json.loads(events.read_text().splitlines()[-1]))
                    raise TimeoutError if fault == 'lost-create' else KeyboardInterrupt
            elif method == 'PUT':
                if fault == 'no-tag':
                    status, body = 403, b'<Error><Code>AccessDenied</Code></Error>'
                else:
                    buckets[name] = request.body
                    if fault == 'lost-tag':
                        raise TimeoutError
            elif method == 'DELETE':
                deleted.append(name)
                if fault == 'rejected':
                    status, body = 409, b'<Error><Code>BucketNotEmpty</Code></Error>'
                else:
                    status = 204
                    if fault != 'remains':
                        del buckets[name]
                    if fault == 'lost-delete':
                        raise TimeoutError
            elif 'tagging' in url.query:
                body = buckets[name]
                if body is None:
                    status, body = 404, b'<Error><Code>NoSuchTagSet</Code></Error>'
                elif fault == 'foreign':
                    body = body.replace(b's3chaos-owner', b'other')
            else:
                tag = 'ListMultipartUploadsResult' if 'uploads' in url.query else 'ListVersionsResult'
                body = f'<{tag}><IsTruncated>false</IsTruncated></{tag}>'.encode()
            return AWSResponse(request.url, status, {'x-amz-request-id': uuid4().hex}, Raw(body))

        with TemporaryDirectory() as tmp, patch.dict(cycles.CHECKS, {'page-cycle': 'buckets'}), \
                patch('botocore.httpsession.URLLib3Session.send', side_effect=send):
            endpoints = [f'http://node{i}.test:9000' for i in range(4)]
            result = cli.run(SimpleNamespace(case='page-cycle', endpoint=endpoints, region='us-east-1',
                                             output=Path(tmp), seed=17, rounds=1))
            path = Path(result['evidence_path'])
            self.assertEqual(json.loads((path / 'summary.json').read_text()), result)
            history = [json.loads(line) for line in (path / 'requests.jsonl').read_text().splitlines()]
        self.assertEqual(deleted[-1], result['bucket'])
        self.assertEqual(len(deleted), len(set(deleted)))
        planned = {i['params']['Bucket'] for i in intents if i['event'] == 'intent' and i['operation'] == 'create_bucket'}
        self.assertEqual(planned, {result['bucket'] + '-page-' + k for k, v in faults.items()
                                   if v in ('lost-create', 'cancel-create')})
        return result, history, set(buckets), deleted

    def test_page_bucket_cleanup_requires_ownership_and_verified_absence_on_replay(self):
        from .evidence import check_nodes, cleanup_receipts

        data, history, remaining, deleted = self.page_buckets({})
        row, = data['checks']
        self.assertEqual((data['status'], data['cleanup'], row['pending_buckets']), ('passed', 'passed', {}))
        self.assertEqual((remaining, len(deleted)), (set(), 43))
        self.assertTrue(cleanup_receipts(data, history))
        calls = history[row['request_start']:row['request_end']]
        self.assertTrue(check_nodes(data, row, calls))
        with patch.dict(row, pending_buckets={deleted[0]: 'unresolved'}), self.assertRaises(SmokeFailure):
            check_nodes(data, row, calls)
        legacy = dict(row)
        del legacy['pending_buckets']
        self.assertTrue(check_nodes(data, legacy, calls))
        for index, edit in [(-4, dict(response={'TagSet': []})), (-3, dict(http_status=409)), (-2, dict(http_status=200))]:
            with self.subTest(index=index), patch.dict(calls[index], edit), self.assertRaises(SmokeFailure):
                check_nodes(data, row, calls)
            with self.subTest(missing=index), self.assertRaises(SmokeFailure):
                check_nodes(data, legacy, calls[:index] + calls[index+1:])

    def test_page_bucket_unknown_ownership_blocks_deletion_and_preserves_cancellation(self):
        for fault, status in [('lost-create', 'failed'), ('no-tag', 'failed'), ('cancel-create', 'interrupted')]:
            with self.subTest(fault=fault):
                data, _, remaining, deleted = self.page_buckets({'000': 'foreign', '002': fault})
                prefix = data['bucket'] + '-page-'
                self.assertEqual((data['status'], data['cleanup']), (status, 'unresolved'))
                self.assertEqual(remaining, {prefix + '000', prefix + '002'})
                self.assertEqual(data['checks'][0]['pending_buckets'], dict.fromkeys(remaining, 'unresolved'))
                self.assertEqual(deleted, [prefix + '001', data['bucket']])
        data, _, remaining, _ = self.page_buckets({'001': 'lost-tag'})
        self.assertEqual((data['status'], data['cleanup'], remaining), ('failed', 'passed', set()))

    def test_page_bucket_cleanup_retains_all_failures_after_primary_cleanup(self):
        faults = {'000': 'lost-delete', '001': 'lost-head', '002': 'rejected', '039': 'cancel-head'}
        data, _, remaining, _ = self.page_buckets(faults)
        prefix = data['bucket'] + '-page-'
        self.assertEqual((data['status'], data['checks'][0]['status'], data['cleanup']),
                         ('interrupted', 'interrupted', 'failed'))
        self.assertEqual(remaining, {prefix + '002'})
        self.assertEqual(data['checks'][0]['pending_buckets'],
                         {prefix + k: 'failed' if k == '002' else 'unresolved' for k in faults})
        for fault, cleanup in [('lost-head', 'unresolved'), ('remains', 'failed'), ('stale-list', 'unresolved')]:
            with self.subTest(fault=fault):
                data, _, _, _ = self.page_buckets({'000': fault})
                self.assertEqual((data['status'], data['cleanup']), ('failed', cleanup))
                self.assertEqual(data['checks'][0]['pending_buckets'], {data['bucket'] + '-page-000': cleanup})
        data, _, _, _ = self.page_buckets({'': 'rejected', '000': 'lost-create'})
        self.assertEqual(data['cleanup'], 'failed')
        self.assertIn('409', data['cleanup_error'])
        self.assertEqual(data['checks'][0]['pending_buckets'], {data['bucket'] + '-page-000': 'unresolved'})


if __name__ == '__main__':
    unittest.main()
