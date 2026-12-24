"""Run the cache worker and its evidence checker with an in-memory transport."""

from copy import deepcopy
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from botocore.awsrequest import AWSResponse

from protocol import qualification
from protocol.cross_node import SmokeFailure
from protocol.s3 import __main__ as cli, evidence, kv_cache

NODES = [f'http://node{i}.test:9000' for i in range(4)]


class CacheTests(unittest.TestCase):
    def execute(self, *, owner_changed=None, lost=None, corrupt=False, endpoints=NODES, existing=False):
        entries = {}
        owner_reads = 0
        tags = b'<Tagging><TagSet><Tag><Key>prior</Key><Value>data</Value></Tag></TagSet></Tagging>' if existing else None

        def send(request):
            nonlocal tags, owner_reads
            url = urlsplit(request.url)
            method = request.method
            status, body = 200, b''
            headers = {'x-amz-request-id': uuid4().hex}
            if 'Authorization' not in request.headers:
                self.assertEqual(method, 'POST')
                self.assertIn(parse_qs(url.query)['x-rustfs-engine-op'][0], ('prefix-query', 'batch-write'))
                status, body = 403, b'<Error><Code>AccessDenied</Code></Error>'
            elif method == 'HEAD':
                status = 404
            elif method == 'PUT' and 'tagging' not in url.query:
                self.assertEqual(request.headers[kv_cache.HEADER], b'kv-cache')
                self.assertIn(b'x-rustfs-bucket-engine', request.headers['Authorization'])
            elif method == 'PUT':
                tags = request.body
                if lost == 'put':
                    raise TimeoutError('lost tagging response')
            elif method == 'GET' and 'tagging' in url.query:
                if tags is None:
                    status, body = 404, b'<Error><Code>NoSuchTagSet</Code></Error>'
                else:
                    owner_reads += 1
                    if lost == 'get' and owner_reads == 1:
                        raise TimeoutError('lost ownership response')
                    body = tags.replace(b's3chaos-owner', b'other') if owner_changed == owner_reads else tags
            elif method == 'GET':
                self.assertIn('list-type=2', url.query)
                body = (b'<ListBucketResult><KeyCount>0</KeyCount>'
                        b'<IsTruncated>false</IsTruncated></ListBucketResult>')
            elif method == 'DELETE':
                status = 204
                _, _, key = url.path.lstrip('/').partition('/')
                if key:
                    entries.pop(key, None)
                else:
                    self.assertFalse(entries)
            else:
                self.assertEqual(method, 'POST')
                op = parse_qs(url.query)['x-rustfs-engine-op'][0]
                data = request.body
                if op == 'batch-write':
                    start = 4 + struct.unpack_from('<I', data)[0]
                    results = []
                    for item in json.loads(data[4:start])['items']:
                        key, size = item['key'], item['size']
                        results.append({'result': 'exists' if key in entries else 'written'})
                        entries.setdefault(key, data[start:start + size])
                        start += size
                    self.assertEqual(start, len(data))
                    body = json.dumps({'results': results}).encode()
                else:
                    keys = json.loads(data)['keys']
                    self.assertEqual(keys, [f'prompt/page-{i}' for i in range(4)])
                    if op == 'prefix-query':
                        present = [key in entries for key in keys]
                        hits = (present + [False]).index(False)
                        headers['x-rustfs-engine-hits'] = str(hits)
                        body = json.dumps({'hits': 3 if corrupt and hits == 1 else hits, 'present': present}).encode()
                    else:
                        self.assertEqual(op, 'batch-read')
                        sizes = [len(entries[k]) if k in entries else None for k in keys]
                        header = json.dumps({'sizes': sizes}).encode()
                        body = struct.pack('<I', len(header)) + header + b''.join(entries.get(k, b'') for k in keys)
            return AWSResponse(request.url, status, headers, SimpleNamespace(stream=lambda: [body]))

        credentials = dict(AWS_ACCESS_KEY_ID='test-access', AWS_SECRET_ACCESS_KEY='test-secret',
                           AWS_SESSION_TOKEN='test-token', AWS_SHARED_CREDENTIALS_FILE=os.devnull, AWS_CONFIG_FILE=os.devnull)
        with TemporaryDirectory() as tmp, patch.dict(os.environ, credentials, clear=True), \
                patch('boto3.DEFAULT_SESSION', None), patch('botocore.httpsession.URLLib3Session.send', side_effect=send):
            args = SimpleNamespace(case='kv-cache', endpoint=endpoints, region='us-east-1', output=Path(tmp),
                                   seed=17, rounds=1)
            result = cli.run(args)
            path = Path(result['evidence_path'])
            if not (path / 'requests.jsonl').exists():
                return result, []
            for filename in ('requests.jsonl', 'events.jsonl'):
                text = (path / filename).read_text()
                for marker in ('test-access', 'test-secret', 'test-token', 'Authorization', 'third page'):
                    self.assertNotIn(marker, text)
            history = [json.loads(line) for line in (path / 'requests.jsonl').read_text().splitlines()]
            if result['status'] == 'passed':
                view = qualification.inspect(path / 'summary.json', qualification.catalog())
                self.assertEqual(view['counts'], {'passed': 1})
            return result, history

    def test_signed_engine_operations(self):
        report, history = self.execute()
        self.assertEqual(report['status'], 'passed', (report, history[-1:]))
        self.assertEqual([row['hits'] for row in report['checks']], [0, 4, 1, 4])
        self.assertEqual(history[1]['engine'], 'kv-cache')
        self.assertTrue(evidence.complete_checks(report, history))

    def test_check_receipts_reject_missing_calls_and_inconsistent_results(self):
        report, history = self.execute()
        self.assertTrue(evidence.complete_checks(report, history))
        for row in report['checks']:
            calls = history[row['request_start']:row['request_end']]
            for index in range(len(calls)):
                with self.subTest(phase=row['name'], missing=index):
                    self.assertFalse(kv_cache.check_receipts(report, row, calls[:index] + calls[index+1:]))
        empty, filled, gap, restored = [row['request_start'] for row in report['checks']]
        for index, field, value in (
                (1, 'engine', 'object'), (3, 'response.entries', 1), (4, 'owner_sha256', []), (5, 'owner_sha256', []),
                (empty, 'response.hits', False), (empty, 'response.present', [0] * 4),
                (filled, 'body_sha256', 'wrong'), (filled, 'response.results', ['written'] * 3),
                (filled+1, 'method', 'GET'), (filled+1, 'response.header_hits', '0'),
                (filled+1, 'params.Anonymous', True), (filled+1, 'params.x-rustfs-engine-op', 'batch-read'),
                (filled+1, 'http_status', 204), (filled+1, 'path', '/different'),
                (filled+2, 'response.sha256', [None] * 4), (gap, 'params.Key', kv_cache.KEYS[0]),
                (gap+1, 'response.present', [True, False, False, True]), (gap+3, 'response.hits', 3),
                (gap+4, 'response.sizes', [5, 6, 10, 4]), (gap+9, 'code', 'NotImplemented'),
                (gap+10, 'params.Anonymous', False), (gap+11, 'body_sha256', 'wrong'), (restored, 'response.results', ['written'] * 4),
                (restored+7, 'retries', 1), (restored+8, 'params.Bucket', 'other'),
                (-7, 'owner_sha256', []), (-3, 'params.Key', kv_cache.KEYS[1])):
            with self.subTest(index=index, field=field):
                broken = deepcopy(history)
                obj = broken[index]
                keys = field.split('.')
                for key in keys[:-1]:
                    obj = obj[key]
                obj[keys[-1]] = value
                self.assertFalse(evidence.complete_checks(report, broken))
        broken = deepcopy(history)
        broken[gap+3].update(endpoint=NODES[0], host='node0.test:9000')
        self.assertFalse(evidence.complete_checks(report, broken))
        report['checks'][2]['hits'] = 3
        self.assertFalse(evidence.complete_checks(report, history))

    def test_gap_failure_still_cleans_owned_data_and_changed_owner_stops_cleanup(self):
        report, history = self.execute(corrupt=True)
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['checks'][-1]['reason'], 'gap prefix-query hits mismatch')
        self.assertEqual(report['cleanup'], 'passed')
        self.assertEqual(history[-2]['operation'], 'delete_bucket')
        report, history = self.execute(owner_changed=2)
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['cleanup'], 'failed')
        self.assertEqual(history[-1]['operation'], 'get_bucket_tagging')

    def test_mismatched_ownership_after_tagging_stops_before_mutations(self):
        report, history = self.execute(owner_changed=1)
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['cleanup'], 'unresolved')
        self.assertEqual([r['operation'] for r in history], [
            'head_bucket', 'create_bucket', 'get_bucket_tagging', 'list_objects_v2',
            'put_bucket_tagging', 'get_bucket_tagging'])

    def test_lost_tag_response_only_cleans_an_owned_empty_bucket(self):
        for lost in ('put', 'get'):
            with self.subTest(lost=lost):
                report, history = self.execute(lost=lost)
                self.assertEqual(report['status'], 'failed')
                self.assertEqual(report['cleanup'], 'passed')
                self.assertEqual([r['operation'] for r in history[-3:]],
                                 ['get_bucket_tagging', 'delete_bucket', 'head_bucket'])
                self.assertFalse(any(r['operation'] == 'delete_object' for r in history))
        report, history = self.execute(lost='put', owner_changed=1)
        self.assertEqual(report['cleanup'], 'failed')
        self.assertFalse(any(r['method'] == 'DELETE' for r in history))

    def test_tagged_duplicate_create_cannot_be_claimed_or_cleaned(self):
        report, history = self.execute(existing=True)
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['cleanup'], 'unresolved')
        self.assertEqual([r['operation'] for r in history], ['head_bucket', 'create_bucket', 'get_bucket_tagging'])

    def test_presence_and_hits_require_distinct_types_and_header(self):
        for hits, present, header in [(True, [True, False, True, True], '1'), (1, [1, 0, 1, 1], '1'),
                                      (4, [True] * 3, '4'), (4, [True] * 4, None)]:
            response = SimpleNamespace(content=json.dumps({'hits': hits, 'present': present}).encode(),
                                       headers={'x-rustfs-engine-hits': header})
            with self.subTest(hits=hits, present=present, header=header), self.assertRaises(SmokeFailure):
                kv_cache.decode_prefix(response)

    def test_truncated_and_extra_bytes_are_rejected(self):
        header = b'{"sizes":[1,2,null,3]}'
        packet = struct.pack('<I', len(header)) + header + b'abcdef'
        for bad in (b'', b'\xff' * 4, packet[:-1], packet + b'x'):
            with self.subTest(data=bad), self.assertRaises(SmokeFailure):
                kv_cache.decode_read(SimpleNamespace(content=bad))

    def test_explicit_four_node_selection(self):
        report, history = self.execute(endpoints=NODES[:3])
        self.assertEqual(report['status'], 'failed')
        self.assertFalse(history)
        for cases, expected in ((['--case', 'all'], False), (['--case', 'all', '--case', 'kv-cache'], True)):
            selected = []
            with patch('sys.argv', ['protocol.s3', *cases]), patch('signal.signal'), patch('builtins.print'), \
                    patch.object(cli, 'run', side_effect=lambda args: selected.append(args.case) or {'status': 'passed'}):
                self.assertEqual(cli.main(), 0)
            self.assertEqual(selected, [c for c in cli.CASES if c not in cli.EXPLICIT or (c == 'kv-cache' and expected)])
