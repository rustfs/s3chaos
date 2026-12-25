"""Regression controls for standalone inspection of S3 reports."""

from copy import deepcopy
from random import Random
import unittest
from unittest.mock import patch
from urllib.parse import quote, urlsplit

from protocol.s3.conditional import part_checksum
from protocol.s3.cycles import canonical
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


def recording(data, calls, entries=None):
    """Wrap a case's requests in the fixture receipts emitted by the CLI."""
    case, nodes = data['case'], data['endpoints']
    bucket = data.get('bucket', 'source')

    def operation(op, method='GET', status=200, node=nodes[0], **params):
        return call(node, op, method=method, http_status=status, params=dict(Bucket=bucket, **params),
                    path='/' + bucket + ('/' + params['Key'] if 'Key' in params else ''),
                    code='404' if status == 404 else None, outcome='rejected' if status == 404 else 'acknowledged')

    setup = [operation('head_bucket', 'HEAD', 404), operation('create_bucket', 'PUT'),
             operation('put_bucket_tagging', 'PUT')]
    if case in ('s3-conditional', 's3-versioning', 's3-multipart', 's3-multipart-race'):
        setup.append(operation('put_bucket_versioning', 'PUT', VersioningConfiguration={'Status': 'Enabled'}))
        setup.extend(operation('get_bucket_versioning', node=n) for n in nodes)
    if case == 's3-bucket-race':
        setup.append(operation('put_object', 'PUT', Key='sentinel'))
    checks = [dict(c, request_start=c['request_start']+len(setup), request_end=c['request_end']+len(setup))
              for c in data['checks']]
    tail = [operation('get_bucket_tagging'), operation('list_multipart_uploads'), operation('list_object_versions')]
    if entries is None:
        if case == 's3-multipart-race':
            entries = []
        elif case in ('s3-listing', 's3-listing-large'):
            size = 1003 if case == 's3-listing-large' else 9
            entries = [dict(Key=f'list/{i:04d}') for i in range(size - 1)] + [dict(Key='list/later')]
        else:
            names = {'s3-bucket': ['logging-sentinel'], 's3-bucket-race': ['sentinel'],
                     's3-presign': ['form/upload.txt', 'signed/空间 +?#%'], 's3-select': ['input.csv'],
                     's3-virtual': ['style/data'], 's3-sse-c': ['encrypted']}
            entries = [dict(Key=k) for k in names[case]]
    for start in range(0, len(entries), 1000):
        page = entries[start:start+1000]
        tail.extend(operation('delete_objects', 'POST', Delete={'Objects': page[i:i+64]})
                    for i in range(0, len(page), 64))
        tail.append(operation('list_object_versions'))
    tail += [operation('delete_bucket', 'DELETE', 204), operation('head_bucket', 'HEAD', 404)]
    history = []
    for i, r in enumerate(setup + calls + tail):
        status = r.get('http_status', 200)
        history.append(dict({'http_status': status, 'outcome': 'acknowledged', 'retries': 0,
                             'expected_status': [status]} | r, operation_id=f'op-{i}', request_id=f'req-{i}'))
    return dict(data, checks=checks, bucket=bucket, cleanup='passed', requests=len(history)), history


def checked(data, calls):
    return complete_checks(*recording(data, calls))


def bucket_setting_calls(endpoints, check):
    calls = []

    def append(operation, response=None, status=200, **params):
        method = operation.partition('_')[0].upper()
        website = operation == 'get_bucket_website'
        sent = len(calls) * 100_000_000
        calls.append(call(endpoints[-1 if method == 'GET' else 0], operation, method=method,
                          params=dict(Bucket='source'), path='/source', signed=True, sent_ns=sent, finished_ns=sent + 1,
                          input_sha256=checksum(canonical(dict(Bucket='source', **params)).encode()),
                          http_status=status, expected_status=[200, 404] if website else [status],
                          outcome='rejected' if status == 404 else 'acknowledged', response=response or {},
                          code='NoSuchWebsiteConfiguration' if status == 404 else None))
        if method == 'GET':
            key = operation + ('_deleted' if not response else '')
            check[key] = dict(attempts=1, seconds=0.1)

    if check['name'] == 'bucket/website':
        setting = dict(IndexDocument=dict(Suffix='index.html'))
        append('put_bucket_website', WebsiteConfiguration=setting)
        append('get_bucket_website', setting)
        append('delete_bucket_website', status=204)
        append('get_bucket_website', status=404)
    elif check['name'] == 'bucket/accelerate':
        append('put_bucket_accelerate_configuration', AccelerateConfiguration=dict(Status='Enabled'))
        append('get_bucket_accelerate_configuration', dict(Status='Enabled'))
    elif check['name'] == 'bucket/payment':
        append('put_bucket_request_payment', RequestPaymentConfiguration=dict(Payer='Requester'))
        append('get_bucket_request_payment', dict(Payer='BucketOwner'))
        append('get_bucket_request_payment', dict(Payer='Requester'))
        check['get_bucket_request_payment'].update(attempts=2, seconds=0.2)
        append('put_bucket_request_payment', RequestPaymentConfiguration=dict(Payer='BucketOwner'))
    else:
        append('put_bucket_notification_configuration', NotificationConfiguration=dict(EventBridgeConfiguration={}))
        append('get_bucket_notification_configuration', dict(EventBridgeConfiguration={}))
        append('put_bucket_notification_configuration', NotificationConfiguration={})
        append('get_bucket_notification_configuration')
    return calls


def conditional_recording(nodes):
    data = dict(case='s3-conditional', seed=17, rounds=2, checks=[{}, {}], endpoints=nodes)
    names = check_names(data)
    checks, calls, entries = [], [], []

    def send(node, op, method, status=200, response=None, body=None, start=None, **params):
        path = '/source'
        if op != 'list_object_versions':
            path += '/' + key
            params['Key'] = key
        t = 10 * len(calls) if start is None else start
        r = call(node, op, method=method, http_status=status, path=path, params=dict(Bucket='source', **params),
                 sent_ns=t, finished_ns=t+5, response=response or {}, outcome='rejected' if status >= 400 else 'acknowledged',
                 code={412: 'PreconditionFailed', 404: 'NoSuchKey'}.get(status))
        if body is not None:
            r['body_sha256'] = r['params']['ChecksumSHA256'] = checksum(body)
        calls.append(r)

    for key in names:
        _, index, mode = key.split('/')
        index = int(index)
        if mode == 'create':
            rng = Random(data['seed'] + index)
        readers = nodes[index:] + nodes[:index]
        actors = readers[:2] if mode == 'delete' else readers
        lost, multi = mode.startswith('lost-'), mode.endswith('complete')
        first = readers[0]
        row = dict(name=key, status='passed', seed=data['seed']+index, participants=actors, request_start=len(calls))
        versions = []
        condition = {'IfNoneMatch': '*'}
        if not lost and mode != 'create':
            original = rng.randbytes(512)
            initial = dict(VersionId=key+'-old', ETag='old', ChecksumSHA256=checksum(original))
            versions.append((initial, 512))
            send(first, 'put_object', 'PUT', response=initial, body=original)
            condition = {'IfMatch': 'old'}
        bodies = [rng.randbytes(2048)] if lost else [rng.randbytes(4096+i) for i in range(len(actors))]
        body = bodies[0]
        if multi:
            part = dict(ETag='part', ChecksumSHA256=checksum(body))
            send(first, 'create_multipart_upload', 'POST', response=dict(UploadId='id'))
            send(first, 'upload_part', 'PUT', response=part, body=body, UploadId='id', PartNumber=1)
            params = dict(UploadId='id', MultipartUpload={'Parts': [dict(part, PartNumber=1)]})
        latest = dict(VersionId=key+'-new', ETag='new', ChecksumSHA256=part_checksum([body]) if multi else checksum(body))
        versions.append((latest, len(body)))
        start = 10 * len(calls)
        if not lost:
            row.update(marker=None, responses=[200] + [412] * (len(actors)-1))
            for i in reversed(range(1, len(actors))):
                if mode == 'delete':
                    row.update(marker='marker', responses=[200, 204])
                    send(actors[i], 'delete_object', 'DELETE', 204, dict(DeleteMarker=True, VersionId='marker'), start=start)
                    entries.append(dict(Key=key, VersionId='marker'))
                else:
                    send(actors[i], 'put_object', 'PUT', 412, body=bodies[i], start=start, **condition)
        else:
            row.update(verified_before_retry=True, responses=[200, 200 if multi else 412])
        for attempt in range(2 if lost else 1):
            if multi:
                send(readers[attempt], 'complete_multipart_upload', 'POST', response=latest,
                     start=None if attempt else start, **params, **({} if lost else condition))
            else:
                send(readers[attempt], 'put_object', 'PUT', 412 if attempt else 200, None if attempt else latest,
                     body, None if attempt else start, **condition)
            for n in readers:
                send(n, 'list_object_versions', 'GET', Prefix=key)
                for result, size in reversed(versions):
                    send(n, 'get_object', 'GET', response=dict(result, ContentLength=size), VersionId=result['VersionId'])
                if mode == 'delete':
                    send(n, 'get_object', 'GET', 404)
                else:
                    send(n, 'get_object', 'GET', response=dict(latest, ContentLength=len(body)))
        row.update(versions=[v['VersionId'] for v, _ in versions], request_end=len(calls))
        entries.extend(dict(Key=key, VersionId=v) for v in row['versions'])
        checks.append(row)
    return recording(dict(data, checks=checks), calls, entries)


class EvidenceTests(unittest.TestCase):
    def test_bucket_inventory_ranges_and_logging(self):
        endpoints = ['http://a:9000', 'http://b:9000']
        data = dict(case='s3-bucket', bucket='source', endpoints=endpoints, checks=[])
        history = []
        for name in check_names(data):
            start = len(history)
            check = dict(name=name, request_start=start, status='passed')
            if name in ('bucket/website', 'bucket/accelerate', 'bucket/payment', 'bucket/notification'):
                history.extend(bucket_setting_calls(endpoints, check))
            elif name == 'bucket/logging':
                check.update(destination=dict(run_id='id', bucket='qualification-logs-id', cleanup='passed'),
                             configuration=dict(TargetBucket='qualification-logs-id', TargetPrefix='access/id/'),
                             observed_log_objects=0)

                destination = check['destination']['bucket']
                objects = [(destination, 'sentinel', b'destination'), ('source', 'logging-sentinel', b'source')]
                for bucket, key, body in objects:
                    history.append(call(endpoints[0], 'put_object', method='PUT', path=f'/{bucket}/{key}',
                                        params=dict(Bucket=bucket, Key=key), body_sha256=checksum(body),
                                        response=dict(ETag=checksum(body))))

                def logging_read(node, state):
                    sent = 2 * len(history)
                    history.append(call(node, 'get_bucket_logging', method='GET', path='/source',
                                        params=dict(Bucket='source'), response=state, sent_ns=sent, finished_ns=sent + 1))

                for node in endpoints:
                    logging_read(node, {})
                for phase, suffix in [('enabled', ''), ('disabled', '_deleted')]:
                    check[phase] = [{'endpoint': n, 'status': 'passed', 'get_bucket_logging' + suffix: {'attempts': 2, 'seconds': 0.1}}
                                    for n in endpoints]
                    state = {'LoggingEnabled': check['configuration']} if phase == 'enabled' else {}
                    sent = 2 * len(history)
                    history.append(call(endpoints[0], 'put_bucket_logging', method='PUT', path='/source', sent_ns=sent,
                                        finished_ns=sent + 1, params=dict(Bucket='source', BucketLoggingStatus=state)))
                    for node in endpoints:
                        logging_read(node, {} if phase == 'enabled' else {'LoggingEnabled': check['configuration']})
                        logging_read(node, state)
                for node in endpoints:
                    for bucket, key, body in reversed(objects):
                        history.append(call(node, 'get_object', method='GET', path=f'/{bucket}/{key}',
                                            params=dict(Bucket=bucket, Key=key),
                                            response=dict(ETag=checksum(body), ContentLength=len(body))))
                history.append(call(endpoints[0], 'list_objects_v2', method='GET', path='/' + destination,
                                    params=dict(Bucket=destination), sent_ns=1000, finished_ns=1001, code=None,
                                    signed=True, input_sha256=checksum(canonical(dict(Bucket=destination)).encode()),
                                    response=dict(IsTruncated=False, KeyCount=1, Contents=[dict(Key='sentinel')])))
                target = dict(case='logging-target', endpoints=endpoints, checks=[], bucket=destination)
                _, history[start:] = recording(target, history[start:], [dict(Key='sentinel')])
                for r in history[start:]:
                    if r['operation'] in ('put_bucket_tagging', 'get_bucket_tagging'):
                        r['owner_sha256'] = [checksum(b'id')]
            else:
                op = 'head_bucket' if name == 'bucket/identity' else name
                history.extend(call(node, op) for node in endpoints)
            data['checks'].append(dict(check, request_end=len(history)))

        self.assertTrue(checked(data, history))
        for op, index, edit in [('get_bucket_website', 0, dict(response={})),
                                ('get_bucket_website', 1, dict(code='NoSuchBucket')),
                                ('put_bucket_accelerate_configuration', 0, dict(input_sha256='different')),
                                ('get_bucket_accelerate_configuration', 0, dict(response=dict(Status='Suspended'))),
                                ('get_bucket_request_payment', 0, dict(response=dict(Payer='unknown'))),
                                ('get_bucket_request_payment', 1, dict(response=dict(Payer='BucketOwner'))),
                                ('get_bucket_request_payment', 1, dict(endpoint=endpoints[0], host='a:9000')),
                                ('put_bucket_request_payment', 1, dict(signed=False)),
                                ('get_bucket_notification_configuration', 0, dict(response={})),
                                ('get_bucket_notification_configuration', 1, dict(response=dict(EventBridgeConfiguration={})))]:
            receipt = [r for r in history if r['operation'] == op][index]
            with self.subTest(operation=op, index=index, edit=edit), patch.dict(receipt, edit):
                self.assertFalse(checked(data, history))
        payment = next(c for c in data['checks'] if c['name'] == 'bucket/payment')
        for change in (dict(attempts=1), dict(seconds=5.1), dict(seconds=0)):
            with self.subTest(change=change), patch.dict(payment['get_bucket_request_payment'], change):
                self.assertFalse(checked(data, history))
        acceleration = next(r for r in history if r['operation'] == 'get_bucket_accelerate_configuration')
        with patch.dict(acceleration, finished_ns=acceleration['sent_ns'] + 5_000_000_001):
            self.assertFalse(checked(data, history))
        with patch.dict(acceleration):
            del acceleration['input_sha256'], acceleration['signed']
            self.assertFalse(checked(data, history))
        before, retry, read, *_ = [r for r in history if r['operation'] == 'get_bucket_logging' and r['endpoint'] == endpoints[-1]]
        for receipt in (before, retry):
            with patch.dict(receipt, response=dict(LoggingEnabled=dict(TargetBucket='foreign'))):
                self.assertFalse(checked(data, history))
        with patch.dict(retry, sent_ns=before['sent_ns']):
            self.assertFalse(checked(data, history))
        logged = next(c for c in data['checks'] if c['name'] == 'bucket/logging')
        for receipt in (r for r in history if 'owner_sha256' in r):
            with patch.dict(receipt, owner_sha256=[checksum(b'different')]):
                self.assertFalse(checked(data, history))
        with patch.dict(logged, observed_log_objects=1):
            self.assertFalse(checked(data, history))
        for op in ('get_object', 'put_object', 'list_objects_v2'):
            receipt = next(r for r in history if r['operation'] == op)
            with self.subTest(operation=op), patch.dict(receipt, path='/wrong'):
                self.assertFalse(checked(data, history))
        inventory = next(r['response'] for r in history if r['operation'] == 'list_objects_v2')
        with patch.dict(inventory, KeyCount=2):
            self.assertFalse(checked(data, history))
        batch = next(r['params']['Delete'] for r in history if r['operation'] == 'delete_objects')
        with patch.dict(batch, Objects=[dict(Key='sentinel'), dict(Key='access/id/late')]):
            self.assertTrue(checked(data, history))
            with patch.dict(logged, observed_log_objects=1), patch.dict(inventory, KeyCount=2, Contents=batch['Objects']):
                self.assertTrue(checked(data, history))
                with patch.dict(inventory, Contents=[dict(Key='sentinel'), dict(Key='access/id/missing')]):
                    self.assertFalse(checked(data, history))
        target_head = next(r for r in reversed(history) if r['operation'] == 'head_bucket')
        with patch.dict(target_head, path='/different-bucket'):
            self.assertFalse(checked(data, history))
        state = read['response']
        read['response'] = {}
        self.assertFalse(checked(data, history))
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
                self.assertFalse(checked(bad, history))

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
        for i, name in enumerate(check_names(data)):
            data['checks'].append(dict(name=name, status='passed', request_start=i, request_end=i + 1))
            history.append(call(NODES[0], name))
        keys = [key for key, _ in OBJECT_CASES.values()]
        keys.extend(['conditions', 'destination', 'escaped-source', 'standard', 'tags'])
        data, history = recording(data, history, [dict(Key=k) for k in keys])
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
        self.assertTrue(checked(data, history))
        head = [call(node, 'head_bucket')]
        self.assertFalse(checked(single('virtual', [node], head, host=history[0]['host']), head))
        for i, change in [(0, dict(host='node0:9000')), (1, dict(path='/style/data')),
                          (2, dict(body_sha256=checksum(b'virtual'))), (3, dict(operation='head_object')),
                          (3, dict(response=history[1]['response'])), (3, dict(method='HEAD'))]:
            with self.subTest(change=change), patch.dict(history[i], change):
                self.assertFalse(checked(data, history))
        with patch.dict(data['checks'][0], host='wrong'):
            self.assertFalse(checked(data, history))

    def test_sse_c_requires_https_missing_key_rejection_and_every_read(self):
        body = b'round trip after server-side encryption'
        for count in (1, 2, 4):
            nodes = NODES[:count]
            denied = object_request(nodes[-1], 'encrypted', body, 'GET')
            denied.update(http_status=400, code='InvalidRequest', outcome='rejected', response={})
            history = [object_request(nodes[0], 'encrypted', body, 'PUT'), denied]
            history.extend(object_request(node, 'encrypted', body, 'GET') for node in nodes)
            data = single('sse-c', nodes, history, etag=checksum(body))
            self.assertTrue(checked(data, history))
            for shortened in ([call(nodes[0], 'head_bucket')], history[:1] + history[2:], history[:-1]):
                self.assertFalse(checked(single('sse-c', nodes, shortened, etag=checksum(body)), shortened))
            for i, change in [(0, dict(body_sha256='wrong')), (1, dict(http_status=200)),
                              (1, dict(code='BadRequest')), (1, dict(outcome='acknowledged')),
                              (-1, dict(method='HEAD')), (-1, dict(response=dict(ETag='wrong', ContentLength=39)))]:
                with self.subTest(count=count, change=change), patch.dict(history[i], change):
                    self.assertFalse(checked(data, history))
            data['endpoints'] = [n.replace('https:', 'http:') for n in nodes]
            for r in history:
                r['endpoint'] = r['endpoint'].replace('https:', 'http:')
            self.assertFalse(checked(data, history))

    def test_races_require_actual_distinct_actors_and_all_observers(self):
        for nodes in (NODES[:2], NODES):
            for case, operations, other, reads in [
                    ('bucket-race', ('create_bucket', 'delete_bucket'), nodes[-1], ['get_object']),
                    ('multipart-race', ('complete_multipart_upload', 'abort_multipart_upload'), nodes[1],
                     ['list_object_versions', 'get_object', 'list_parts'])]:
                history = [call(nodes[0], operations[0]), call(other, operations[1])]
                history.extend(call(node, op) for node in nodes for op in reads)
                data = single(case, nodes, history)
                self.assertTrue(checked(data, history))
                with patch.dict(data, endpoints=list(reversed(nodes))):
                    self.assertFalse(checked(data, history))
                with patch.dict(history[1], host='wrong:9000'):
                    self.assertFalse(checked(data, history))
                for i in (1, -1):
                    with self.subTest(case=case, index=i), patch.dict(history[i], endpoint=nodes[0], host=history[0]['host']):
                        self.assertFalse(checked(data, history))
                for r in history:
                    r.update(endpoint=nodes[0], host=history[0]['host'])
                self.assertFalse(checked(data, history))
                self.assertFalse(checked(data | dict(endpoints=nodes[:1]), history))

    def test_presigned_requests_omit_host_but_sdk_reads_use_the_peer(self):
        for nodes in (NODES[:1], NODES[:2], NODES):
            history, checks = [], []
            for name, methods in [('presign/url', ['PUT', 'GET']), ('presign/post', ['POST'])]:
                start = len(history)
                history.extend(dict(endpoint=nodes[0], operation='presigned', method=method) for method in methods)
                history.append(call(nodes[-1], 'get_object'))
                checks.append(dict(name=name, status='passed', request_start=start, request_end=len(history)))
            data = dict(case='s3-presign', checks=checks, endpoints=nodes)
            self.assertTrue(checked(data, history))
            with patch.dict(history[0], host='other'):
                self.assertFalse(checked(data, history))
            with patch.dict(history[-1], host=None):
                self.assertFalse(checked(data, history))

    def test_conditional_writer_rotation_and_receipts(self):
        for nodes in (NODES[:2], NODES[:3], NODES):
            data, history = conditional_recording(nodes)
            self.assertTrue(complete_checks(data, history))
            create, match, complete, delete, lost_put, lost_complete = data['checks'][6:]
            start = create['request_start']
            loser, winner = history[start], history[start+len(nodes)-1]
            for row, edit in [
                    (create, dict(participants=nodes)), (create, dict(versions=[])),
                    (match, dict(seed=77)), (delete, dict(marker='other')),
                    (lost_put, dict(verified_before_retry=False)),
                    (loser, dict(sent_ns=winner['finished_ns'], finished_ns=winner['finished_ns']+1)),
                    (loser, dict(code='WrongError')), (winner, dict(response={})),
                    (winner, dict(body_sha256='wrong')), (winner['params'], dict(Key='other')),
                    (history[match['request_start']+1]['params'], dict(IfMatch='other')),
                    (history[complete['request_start']+2]['params'], dict(UploadId='other')),
                    (history[lost_complete['request_end']-1]['response'], dict(VersionId='other')),
                    (history[lost_put['request_start']+2]['response'], dict(ETag='other')),
                    (history[-4]['params']['Delete']['Objects'][0], dict(VersionId='other')),
            ]:
                with self.subTest(nodes=len(nodes), edit=edit), patch.dict(row, edit):
                    self.assertFalse(complete_checks(data, history))
            with patch.dict(loser, http_status=200, outcome='acknowledged', code=None,
                            response=winner['response'], expected_status=[200]), patch.dict(
                    create, responses=[200] + [412] * (len(nodes)-2) + [200]):
                self.assertFalse(complete_checks(data, history))
            with patch.dict(loser, http_status=409, code='ConditionalRequestConflict'), patch.dict(
                    create, responses=[200] + [412] * (len(nodes)-2) + [409]):
                self.assertTrue(complete_checks(data, history))

    def test_inspection_requires_owned_setup_and_cleanup_receipts(self):
        calls = [call(NODES[0], 'put_object')]
        data, history = recording(single('select', NODES[:1], calls), calls)
        self.assertTrue(complete_checks(data, history))
        for index in range(len(history)):
            if index != data['checks'][0]['request_start']:
                with patch.dict(history[index], path='/other'):
                    self.assertFalse(complete_checks(data, history))
        with patch.dict(history[-1], http_status=200, outcome='acknowledged', expected_status=[200], code=None):
            self.assertFalse(complete_checks(data, history))
        for n in range(1, 8):
            truncated = history[:-n]
            self.assertFalse(complete_checks(data | dict(requests=len(truncated)), truncated))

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
                self.assertTrue(checked(data, history))
                if len(nodes) > 1:
                    for r in (writes[-2], reads[1], mutation[0], history[-pages+1]):
                        with patch.dict(r, endpoint=nodes[0], host=writes[-1]['host']):
                            self.assertFalse(checked(data, history))

    def test_inventory_and_versioning_use_different_reader_sets(self):
        for nodes in (NODES[:2], NODES):
            data = dict(endpoints=nodes)
            for label, op, locations in [('multipart/active-inventory', 'list_parts', (nodes * 2)[:3]),
                                         ('versioning/suspended', 'get_bucket_versioning', nodes * 2)]:
                history = [call(n, op) for n in locations]
                self.assertTrue(check_nodes(data, dict(name=label), history))
                with patch.dict(history[1], endpoint=nodes[0]):
                    self.assertFalse(check_nodes(data, dict(name=label), history))

    def test_delete_preconditions_and_sparse_multipart_evidence_checks(self):
        nodes = NODES[:2]
        data = dict(endpoints=nodes)
        mismatch_calls = [
            call(nodes[0], 'put_object'), call(nodes[0], 'put_object'),
            call(nodes[-1], 'head_object'), call(nodes[-1], 'head_object'),
            call(nodes[-1], 'delete_objects'),
            call(nodes[0], 'get_object'), call(nodes[-1], 'get_object'),
        ]
        self.assertTrue(check_nodes(data, dict(name='delete-preconditions/mismatch-preserved'), mismatch_calls))
        self.assertFalse(check_nodes(data, dict(name='delete-preconditions/mismatch-preserved'), mismatch_calls[:-1]))

        sparse_calls = [
            call(nodes[0], 'create_multipart_upload'),
            call(nodes[0], 'upload_part', params=dict(PartNumber=2)),
            call(nodes[-1], 'upload_part', params=dict(PartNumber=5)),
            call(nodes[-1], 'complete_multipart_upload'),
            call(nodes[0], 'get_object', params=dict(Key='multipart-sparse/zero-tail'),
                 response=dict(ContentLength=320)),
            call(nodes[-1], 'get_object', params=dict(Key='multipart-sparse/zero-tail'),
                 response=dict(ContentLength=320)),
            call(nodes[0], 'head_object', http_status=206, params=dict(Key='multipart-sparse/zero-tail', PartNumber=2),
                 response=dict(ContentLength=320, ContentRange='bytes 0-319/320', PartsCount=2)),
            call(nodes[0], 'get_object', http_status=206, params=dict(Key='multipart-sparse/zero-tail', PartNumber=2),
                 response=dict(ContentLength=320, ContentRange='bytes 0-319/320', PartsCount=2)),
            call(nodes[-1], 'head_object', http_status=206, params=dict(Key='multipart-sparse/zero-tail', PartNumber=2),
                 response=dict(ContentLength=320, ContentRange='bytes 0-319/320', PartsCount=2)),
            call(nodes[-1], 'get_object', http_status=206, params=dict(Key='multipart-sparse/zero-tail', PartNumber=2),
                 response=dict(ContentLength=320, ContentRange='bytes 0-319/320', PartsCount=2)),
            call(nodes[0], 'head_object', http_status=200, params=dict(Key='multipart-sparse/zero-tail', PartNumber=5),
                 response=dict(ContentLength=0, PartsCount=2)),
            call(nodes[0], 'get_object', http_status=200, params=dict(Key='multipart-sparse/zero-tail', PartNumber=5),
                 response=dict(ContentLength=0, PartsCount=2)),
            call(nodes[-1], 'head_object', http_status=200, params=dict(Key='multipart-sparse/zero-tail', PartNumber=5),
                 response=dict(ContentLength=0, PartsCount=2)),
            call(nodes[-1], 'get_object', http_status=200, params=dict(Key='multipart-sparse/zero-tail', PartNumber=5),
                 response=dict(ContentLength=0, PartsCount=2)),
            call(nodes[0], 'get_object', http_status=400, outcome='rejected', code='InvalidPart',
                 params=dict(Key='multipart-sparse/zero-tail', PartNumber=1)),
            call(nodes[0], 'get_object', http_status=400, outcome='rejected', code='InvalidPart',
                 params=dict(Key='multipart-sparse/zero-tail', PartNumber=3)),
            call(nodes[0], 'get_object', http_status=400, outcome='rejected', code='InvalidPart',
                 params=dict(Key='multipart-sparse/zero-tail', PartNumber=999)),
            call(nodes[-1], 'get_object', http_status=400, outcome='rejected', code='InvalidPart',
                 params=dict(Key='multipart-sparse/zero-tail', PartNumber=1)),
            call(nodes[-1], 'get_object', http_status=400, outcome='rejected', code='InvalidPart',
                 params=dict(Key='multipart-sparse/zero-tail', PartNumber=3)),
            call(nodes[-1], 'get_object', http_status=400, outcome='rejected', code='InvalidPart',
                 params=dict(Key='multipart-sparse/zero-tail', PartNumber=999)),
        ]
        sparse_row = dict(
            name='multipart-sparse/upload-and-part-reads',
            uploaded_parts=[2, 5],
            parts_count=2,
            part2_size=320,
            part5_size=0,
            part2_content_range='bytes 0-319/320',
        )
        self.assertTrue(check_nodes(data, sparse_row, sparse_calls))
        # Missing HEAD receipt on one endpoint must fail closed.
        self.assertFalse(check_nodes(data, sparse_row, [c for i, c in enumerate(sparse_calls) if i != 6]))
        # Missing GET receipt for 0-byte tail on second endpoint must fail closed.
        self.assertFalse(check_nodes(data, sparse_row, [c for i, c in enumerate(sparse_calls) if i != 13]))
        # Wrong ContentRange / ContentLength / PartsCount or unexpected ContentRange on Part 5 must fail closed.
        for idx, bad_resp in [
            (6, dict(ContentLength=320, ContentRange='bytes 0-1/320', PartsCount=2)),
            (7, dict(ContentLength=319, ContentRange='bytes 0-319/320', PartsCount=2)),
            (8, dict(ContentLength=320, ContentRange='bytes 0-319/320', PartsCount=5)),
            (10, dict(ContentLength=0, ContentRange='bytes 0-0/320', PartsCount=2)),
            (11, dict(ContentLength=1, PartsCount=2)),
        ]:
            mutated = deepcopy(sparse_calls)
            mutated[idx]['response'] = bad_resp
            with self.subTest(bad_response_index=idx):
                self.assertFalse(check_nodes(data, sparse_row, mutated))
        # Missing-part rejection with AccessDenied (instead of InvalidPart/InvalidPartNumber/InvalidRange) must fail.
        for bad_code in ('AccessDenied', 'NoSuchKey', ''):
            mutated = deepcopy(sparse_calls)
            mutated[14]['code'] = bad_code
            with self.subTest(bad_missing_part_code=bad_code):
                self.assertFalse(check_nodes(data, sparse_row, mutated))
