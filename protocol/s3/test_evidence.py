"""Regression controls for standalone inspection of S3 reports."""

from copy import deepcopy
from random import Random
import unittest
from unittest.mock import patch
from urllib.parse import quote, urlsplit

from protocol.s3.evidence import check_names, check_nodes, complete_checks
from protocol.s3.fixture import checksum
from protocol.s3.objects import BOUNDARY_KEY, OBJECT_CASES


NODES = [f'https://node{n}:9000' for n in range(4)]


def call(node, operation, **fields):
    return dict(endpoint=node, host=urlsplit(node).netloc, operation=operation, http_status=200,
                outcome='acknowledged') | fields


def single(case, nodes, history, **fields):
    data = dict(case='s3-' + case, endpoints=nodes, bucket='source', rounds=1, checks=[{}])
    data['checks'] = [dict(name=check_names(data)[0], status='passed', request_start=0, request_end=len(history), **fields)]
    return data


def object_request(node, key, payload, method, hosted=False):
    params = dict(Bucket='source', Key=key)
    row = call(node, 'put_object' if method == 'PUT' else 'get_object', method=method, params=params,
               path='/' + key if hosted else '/source/' + key, response=dict(ETag=checksum(payload)))
    if hosted:
        row['host'] = 'source.' + row['host']
    if method == 'PUT':
        row['body_sha256'] = checksum(payload)
    else:
        row['response']['ContentLength'] = len(payload)
    return row


class EvidenceTests(unittest.TestCase):
    def test_bucket_inventory_ranges_and_logging(self):
        endpoints = ['http://a:9000', 'http://b:9000']
        data = dict(case='s3-bucket', bucket='source', endpoints=endpoints, checks=[])
        history = []
        for name in check_names(data):
            start = len(history)
            check = dict(name=name, request_start=start, status='passed')
            if name == 'bucket/logging':
                check.update(destination=dict(run_id='id', bucket='qualification-logs-id', cleanup='passed'),
                             configuration=dict(TargetBucket='qualification-logs-id', TargetPrefix='access/id/'),
                             observed_log_objects=0)
                for phase, suffix in [('enabled', ''), ('disabled', '_deleted')]:
                    check[phase] = [{'endpoint': n, 'status': 'passed', 'get_bucket_logging' + suffix: {'attempts': 1, 'seconds': 0.1}}
                                    for n in endpoints]
                    state = {'LoggingEnabled': check['configuration']} if phase == 'enabled' else {}
                    history.append(call(endpoints[0], 'put_bucket_logging', params=dict(Bucket='source', BucketLoggingStatus=state)))
                    history.extend(call(node, 'get_bucket_logging', params=dict(Bucket='source'), response=state)
                                   for node in endpoints)
            else:
                history.extend(call(node, name) for node in endpoints)
            data['checks'].append(dict(check, request_end=len(history)))

        self.assertTrue(complete_checks(data, history))
        read = next(r for r in history if r['operation'] == 'get_bucket_logging' and r['endpoint'] == endpoints[-1])
        state = read['response']
        read['response'] = {}
        self.assertFalse(complete_checks(data, history))
        read['response'] = state
        for mutation in ('identity-only', 'one-node', 'cleanup', 'overlap', 'duplicate'):
            bad = deepcopy(data)
            checks = bad['checks']
            logging = next(c for c in checks if c['name'] == 'bucket/logging')
            if mutation == 'identity-only':
                del checks[1:]
            elif mutation == 'one-node':
                logging['disabled'].pop()
            elif mutation == 'cleanup':
                logging['destination']['cleanup'] = 'failed'
            elif mutation == 'overlap':
                checks[-1]['request_start'] -= 1
            elif mutation == 'duplicate':
                checks.append(checks[0])
            with self.subTest(mutation=mutation):
                self.assertFalse(complete_checks(bad, history))

    def test_boundary_binds_all_three_receipts_to_the_same_valid_key(self):
        data = dict(endpoints=NODES, bucket='source', seed=17)
        digest = checksum(Random(17).randbytes(1024))
        row = dict(name='objects/boundary', etag='tag', length=1024, sha256=digest)
        calls = [call(node, op, method=method, path='/source/' + quote(BOUNDARY_KEY),
                      params=dict(Bucket='source', Key=BOUNDARY_KEY, **extra),
                      response=dict(ETag='tag', ContentLength=1024, ChecksumSHA256=digest))
                 for node, op, method, extra in [(NODES[0], 'put_object', 'PUT', dict(ChecksumSHA256=digest)),
                                                 (NODES[-1], 'head_object', 'HEAD', {}),
                                                 (NODES[-1], 'get_object', 'GET', dict(IfMatch='tag'))]]
        self.assertTrue(check_nodes(data, row, calls))
        self.assertFalse(check_nodes(data | dict(seed=42), row, calls))
        for i, original in enumerate(calls):
            for change in (dict(http_status=400, outcome='rejected'), dict(path='/source/foo'),
                           dict(params=original['params'] | dict(Key='foo')), dict(method='DELETE'),
                           dict(response=original['response'] | dict(ETag='wrong'))):
                modified = calls.copy()
                modified[i] = original | change
                self.assertFalse(check_nodes(data, row, modified))

    def test_objects_need_distinct_receipts_and_consistent_status(self):
        data = dict(case='s3-objects', endpoints=NODES, checks=[], bucket='source')
        history = []
        for op, method, status in [('head_bucket', 'HEAD', 404), ('create_bucket', 'PUT', 200),
                                   ('put_bucket_tagging', 'PUT', 200)]:
            n = len(history)
            history.append(call(NODES[0], op, method=method, http_status=status, params=dict(Bucket='source'),
                                path='/source', operation_id=f'op-{n}', request_id=f'req-{n}',
                                code='404' if status == 404 else None,
                                outcome='rejected' if status == 404 else 'acknowledged'))
        for i, name in enumerate(check_names(data), start=3):
            data['checks'].append(dict(name=name, status='passed', request_start=i, request_end=i + 1))
            history.append(call(NODES[0], name, operation_id=f'op-{i}', request_id=f'req-{i}'))
        keys = [key for key, _ in OBJECT_CASES.values()]
        keys.extend(['conditions', 'destination', 'escaped-source', 'standard', 'tags'])
        for op, method, status in [('get_bucket_tagging', 'GET', 200), ('list_multipart_uploads', 'GET', 200),
                                   ('list_object_versions', 'GET', 200), ('delete_objects', 'POST', 200),
                                   ('list_object_versions', 'GET', 200), ('delete_bucket', 'DELETE', 204),
                                   ('head_bucket', 'HEAD', 404)]:
            n = len(history)
            history.append(call(NODES[0], op, method=method, http_status=status, params=dict(Bucket='source'),
                                path='/source', operation_id=f'op-{n}', request_id=f'req-{n}', code='404' if status == 404 else None,
                                outcome='rejected' if status == 404 else 'acknowledged'))
        history[-4]['params']['Delete'] = dict(Objects=[dict(Key=key) for key in keys])
        with patch('protocol.s3.evidence.check_nodes', return_value=True):
            self.assertTrue(complete_checks(data, history))
            self.assertFalse(complete_checks(data, history[:-1]))
            self.assertFalse(complete_checks(data, history[:-7]))
            changed = deepcopy(history)
            changed[-4]['params']['Delete']['Objects'].pop()
            self.assertFalse(complete_checks(data, changed))
            for i in (0, -1):
                changed = deepcopy(history)
                changed[i]['path'] = '/other'
                self.assertFalse(complete_checks(data, changed))
            for status, outcome in ((304, 'acknowledged'), (404, 'rejected')):
                receipt = history[3] | dict(http_status=status, code=str(status), outcome=outcome)
                self.assertTrue(complete_checks(data, [*history[:3], receipt, *history[4:]]))
            for change in (dict(operation_id=''), dict(operation_id='op-1'), dict(request_id='req-1'),
                           dict(request_id=None), dict(code='NotImplemented'), dict(exception='SmokeFailure'),
                           dict(outcome='rejected'), dict(http_status=304, outcome='rejected'),
                           dict(http_status=404, code='NoSuchKey'), dict(http_status=503, outcome='rejected'),
                           dict(http_status=304, code='NotImplemented'),
                           dict(http_status=404, outcome='rejected', code=' '),
                           dict(operation='head_bucket', http_status=200),
                           dict(operation='head_bucket', http_status=404, outcome='rejected', code='AccessDenied')):
                self.assertFalse(complete_checks(data, [*history[:3], history[3] | change, *history[4:]]))

    def test_object_errors_cannot_be_replaced_by_a_success(self):
        data = dict(endpoints=NODES, bucket='source')

        def receipt(node, op, method, key, http=200, code=None, **extra):
            return call(node, op, method=method, path='/source/' + key, http_status=http, code=code,
                        params=dict(Bucket='source', Key=key, **extra), response={'ETag': 'tag'})

        first, last = NODES[0], NODES[-1]
        reads = [receipt(first, 'put_object', 'PUT', 'conditions'),
                 receipt(last, 'get_object', 'GET', 'conditions', 304, '304', IfNoneMatch='tag'),
                 receipt(last, 'get_object', 'GET', 'conditions', 412, 'PreconditionFailed', IfMatch='"outdated"'),
                 receipt(last, 'get_object', 'GET', 'conditions', 416, 'InvalidRange', Range='bytes=7-')]
        reads.extend(receipt(last, 'get_object', 'GET', 'conditions', 206, Range=span)
                     for span in ('bytes=0-0', 'bytes=5-', 'bytes=-3'))
        reads.extend(receipt(last, 'get_object', 'GET', key) for key in ('large/data', 'conditions'))
        restore = [receipt(first, 'put_object', 'PUT', 'standard'),
                   receipt(last, 'restore_object', 'POST', 'standard', 403, 'InvalidObjectState'),
                   receipt(first, 'get_object_torrent', 'GET', 'standard', 404, 'NoSuchKey'),
                   receipt(last, 'get_object', 'GET', 'standard')]
        for r, size in zip(reads[4:], [1, 2, 3, 8388621, 7]):
            r['response']['ContentLength'] = size
        restore[-1]['response']['ContentLength'] = 8
        for name, calls in [('conditions', reads), ('restore-and-torrent', restore)]:
            row = dict(name='objects/' + name)
            self.assertTrue(check_nodes(data, row, calls))
            for field, value in [('ContentLength', 1234), ('ETag', 'other')]:
                modified = deepcopy(calls)
                modified[-1]['response'][field] = value
                self.assertFalse(check_nodes(data, row, modified))
            for i, r in enumerate(calls):
                if r['http_status'] != 200:
                    modified = calls.copy()
                    modified[i] = r | dict(http_status=200, code=None)
                    self.assertFalse(check_nodes(data, row, modified))

    def test_oversized_object_rejection_keeps_the_valid_key_as_control(self):
        valid = BOUNDARY_KEY
        row = dict(name='objects/key-too-long', truncated=False, listed=[valid], key_count=1)
        put = call(NODES[0], 'put_object', method='PUT', http_status=400, code='KeyTooLongError',
                   params={'Bucket': 'source', 'Key': valid + 'a'}, path='/source/' + quote(valid + 'a'),
                   outcome='rejected')
        listing = call(NODES[-1], 'list_objects_v2', method='GET', path='/source',
                       params={'Prefix': 'a', 'Bucket': 'source'})
        data = dict(endpoints=NODES, bucket='source')
        self.assertTrue(check_nodes(data, row, [put, listing]))
        for change in (dict(listed=[]), dict(listed=[valid+'a']), dict(key_count=True), dict(truncated=True)):
            self.assertFalse(check_nodes(data, row | change, [put, listing]))
        for change in (dict(http_status=501), dict(params={'Prefix': 'b', 'Bucket': 'source'}), dict(endpoint=NODES[0]),
                       dict(path='/other'), dict(params={'Prefix': 'a', 'Bucket': 'other'}), dict(outcome='unknown')):
            self.assertFalse(check_nodes(data, row, [put, listing | change]))

    def test_missing_round_or_empty_history(self):
        data = dict(case='s3-conditional', rounds=3,
                    checks=[dict(name='conditional/0/create', request_start=0, request_end=1, status='passed')])
        self.assertFalse(complete_checks(data, [dict(http_status=200)]))
        data.update(case='s3-select', checks=[dict(name='select/csv', request_start=0, request_end=1, status='passed')])
        self.assertFalse(complete_checks(data, []))

    def test_virtual_requires_both_host_styles_and_both_matching_reads(self):
        node = NODES[0]
        history = [object_request(node, 'style/data', payload, method, hosted)
                   for payload, method, hosted in [(b'virtual', 'PUT', True), (b'virtual', 'GET', False),
                                                   (b'path', 'PUT', False), (b'path', 'GET', True)]]
        data = single('virtual', [node], history, host=history[0]['host'])
        self.assertTrue(complete_checks(data, history))
        head = [call(node, 'head_bucket')]
        self.assertFalse(complete_checks(single('virtual', [node], head, host=history[0]['host']), head))
        for i, change in [(0, dict(host='node0:9000')), (1, dict(path='/style/data')),
                          (2, dict(body_sha256=checksum(b'virtual'))), (3, dict(operation='head_object')),
                          (3, dict(response=history[1]['response'])), (3, dict(method='HEAD'))]:
            with self.subTest(change=change), patch.dict(history[i], change):
                self.assertFalse(complete_checks(data, history))
        with patch.dict(data['checks'][0], host='wrong'):
            self.assertFalse(complete_checks(data, history))

    def test_sse_c_requires_https_missing_key_rejection_and_every_read(self):
        body = b'round trip after server-side encryption'
        for count in (1, 2, 4):
            nodes = NODES[:count]
            denied = object_request(nodes[-1], 'encrypted', body, 'GET')
            denied.update(http_status=400, code='InvalidRequest', outcome='rejected', response={})
            history = [object_request(nodes[0], 'encrypted', body, 'PUT'), denied]
            history.extend(object_request(node, 'encrypted', body, 'GET') for node in nodes)
            data = single('sse-c', nodes, history, etag=checksum(body))
            self.assertTrue(complete_checks(data, history))
            for shortened in ([call(nodes[0], 'head_bucket')], history[:1] + history[2:], history[:-1]):
                self.assertFalse(complete_checks(single('sse-c', nodes, shortened, etag=checksum(body)), shortened))
            for i, change in [(0, dict(body_sha256='wrong')), (1, dict(http_status=200)),
                              (1, dict(code='BadRequest')), (1, dict(outcome='acknowledged')),
                              (-1, dict(method='HEAD')), (-1, dict(response=dict(ETag='wrong', ContentLength=39)))]:
                with self.subTest(count=count, change=change), patch.dict(history[i], change):
                    self.assertFalse(complete_checks(data, history))
            data['endpoints'] = [n.replace('https:', 'http:') for n in nodes]
            for r in history:
                r['endpoint'] = r['endpoint'].replace('https:', 'http:')
            self.assertFalse(complete_checks(data, history))

    def test_races_require_actual_distinct_actors_and_all_observers(self):
        for nodes in (NODES[:2], NODES):
            for case, operations, other, reads in [
                    ('bucket-race', ('create_bucket', 'delete_bucket'), nodes[-1], ['get_object']),
                    ('multipart-race', ('complete_multipart_upload', 'abort_multipart_upload'), nodes[1],
                     ['list_object_versions', 'get_object', 'list_parts'])]:
                history = [call(nodes[0], operations[0]), call(other, operations[1])]
                history.extend(call(node, op) for node in nodes for op in reads)
                data = single(case, nodes, history)
                self.assertTrue(complete_checks(data, history))
                with patch.dict(data, endpoints=list(reversed(nodes))):
                    self.assertFalse(complete_checks(data, history))
                with patch.dict(history[1], host='wrong:9000'):
                    self.assertFalse(complete_checks(data, history))
                for i in (1, -1):
                    with self.subTest(case=case, index=i), patch.dict(history[i], endpoint=nodes[0], host=history[0]['host']):
                        self.assertFalse(complete_checks(data, history))
                for r in history:
                    r.update(endpoint=nodes[0], host=history[0]['host'])
                self.assertFalse(complete_checks(data, history))
                self.assertFalse(complete_checks(data | dict(endpoints=nodes[:1]), history))

    def test_presigned_requests_omit_host_but_sdk_reads_use_the_peer(self):
        for nodes in (NODES[:1], NODES[:2], NODES):
            history, checks = [], []
            for name, methods in [('presign/url', ['PUT', 'GET']), ('presign/post', ['POST'])]:
                start = len(history)
                history.extend(dict(endpoint=nodes[0], operation='presigned', method=method) for method in methods)
                history.append(call(nodes[-1], 'get_object'))
                checks.append(dict(name=name, status='passed', request_start=start, request_end=len(history)))
            data = dict(case='s3-presign', checks=checks, endpoints=nodes)
            self.assertTrue(complete_checks(data, history))
            with patch.dict(history[0], host='other'):
                self.assertFalse(complete_checks(data, history))
            with patch.dict(history[-1], host=None):
                self.assertFalse(complete_checks(data, history))

    def test_conditional_writer_rotation_and_receipts(self):
        readers = NODES[1:] + NODES[:1]
        evidence = dict(name='conditional/1/create', participants=readers, responses=[200, 412, 412, 412])
        writes = [call(node, 'put_object', http_status=code, params={'IfNoneMatch': '*'})
                  for node, code in zip(readers, evidence['responses'])]
        calls = writes[::-1] + [call(n, op) for n in readers for op in ('list_object_versions', 'get_object')]
        data = dict(endpoints=NODES)
        self.assertTrue(check_nodes(data, evidence, calls))
        self.assertFalse(check_nodes(data, evidence | dict(participants=NODES), calls))
        self.assertFalse(check_nodes(data, evidence | dict(responses=[412, 200, 412, 412]), calls))
        with patch.dict(writes[1], endpoint=readers[0]):
            self.assertFalse(check_nodes(data, evidence, calls))

    def test_rotating_listing_writes_and_page_readers(self):
        for nodes in (NODES[:1], NODES[:2], NODES):
            for size, case, pages in [(9, 's3-listing', 5), (1003, 's3-listing-large', 2)]:
                data = dict(endpoints=nodes, case=case)
                writes = [call(nodes[i % len(nodes)], 'put_object', params=dict(Key=f'list/{i:04d}'))
                          for i in reversed(range(size))]
                reads = [call(nodes[i % len(nodes)], op, params=dict(Prefix='list/'))
                         for op in ('list_objects', 'list_objects_v2') for i in range(pages)]
                mutation = [call(nodes[-1], 'put_object'), call(nodes[0], 'delete_object')]
                history = writes + reads + reads[pages:pages+1] + mutation + reads[pages+1:] + reads[pages:]
                data['checks'] = [dict(name='listing/ordered', status='passed', request_start=0, request_end=size+2*pages),
                                  dict(name='listing/mutation', status='passed', request_start=size+2*pages, request_end=len(history))]
                self.assertTrue(complete_checks(data, history))
                if len(nodes) > 1:
                    for r in (writes[-2], reads[1], mutation[0], history[-pages+1]):
                        with patch.dict(r, endpoint=nodes[0], host=writes[-1]['host']):
                            self.assertFalse(complete_checks(data, history))

    def test_inventory_and_versioning_use_different_reader_sets(self):
        for nodes in (NODES[:2], NODES):
            data = dict(endpoints=nodes)
            for label, op, locations in [('multipart/active-inventory', 'list_parts', (nodes * 2)[:3]),
                                         ('versioning/suspended', 'get_bucket_versioning', nodes * 2)]:
                history = [call(n, op) for n in locations]
                self.assertTrue(check_nodes(data, dict(name=label), history))
                with patch.dict(history[1], endpoint=nodes[0]):
                    self.assertFalse(check_nodes(data, dict(name=label), history))
