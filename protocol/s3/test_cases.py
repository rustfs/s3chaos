"""Control and corruption tests for the S3 SDK workload."""

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
from io import BytesIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

from protocol.s3 import __main__ as cli, buckets, clients, conditional, fixture, multipart, objects
from protocol.tables.smoke import SmokeFailure


def reply(code=200, error=None, **params):
    if error:
        params['Error'] = {'Code': error}
    return dict(ResponseMetadata={'HTTPStatusCode': code, 'RetryAttempts': 0, 'RequestId': 'request'}, **params)


def write(identity, data, *, multipart_upload=False):
    digest = conditional.part_checksum([data]) if multipart_upload else fixture.checksum(data)
    return reply(VersionId=identity, ETag=f'"{identity}"', ChecksumSHA256=digest)


def get(identity, data):
    return {**write(identity, data), 'Body': BytesIO(data), 'ContentLength': len(data)}


def fake(*responses):
    return SimpleNamespace(call=Mock(side_effect=list(responses)))


class ConditionalTests(unittest.TestCase):
    def test_race_has_one_winner_and_exact_error_codes(self):
        winner = write('one', b'first')
        conflict = reply(409, 'ConditionalRequestConflict')
        stale = reply(412, 'PreconditionFailed')
        values = [b'first', b'second']
        for mode in ('create', 'match', 'complete'):
            good = write('one', b'first', multipart_upload=mode == 'complete')
            for error in (stale, conflict):
                won, marker = conditional.resolve(mode, [good, error], values)
                self.assertEqual([row[0] for row in won], ['one'])
                self.assertIsNone(marker)
            for pair in ([stale, conflict], [good, write('two', b'second')], [good, reply(412, 'AccessDenied')],
                         [good, reply(500, 'PreconditionFailed')], [{**good, 'VersionId': 'null'}, stale],
                         [{**good, 'ChecksumSHA256': 'wrong'}, stale], [{**good, 'ETag': ''}, stale]):
                with self.subTest(mode=mode, pair=pair), self.assertRaises(SmokeFailure):
                    conditional.resolve(mode, pair, values)
        marker = reply(204, VersionId='marker', DeleteMarker=True)
        for first in (winner, reply(404, 'NoSuchKey'), conflict):
            won, deleted = conditional.resolve('delete', [first, marker], values)
            self.assertEqual(deleted, 'marker')
            self.assertEqual(bool(won), first is winner)
        with self.assertRaises(SmokeFailure):
            conditional.resolve('delete', [winner, {**marker, 'DeleteMarker': False}], values)

    def test_every_version_and_latest_have_expected_bytes(self):
        record = conditional.receipt(write('a', b'value'), b'value')
        row = {'Key': 'key', 'VersionId': 'a', 'IsLatest': True, 'Size': 5, 'ETag': '"a"'}
        listing = reply(IsTruncated=False, Versions=[row])
        valid = lambda: get('a', b'value')
        conditional.verify_history(fake(listing, valid(), valid()), 'key', [record])
        for changed in [reply(IsTruncated=False), {**listing, 'Versions': [row, row]},
                        {**listing, 'Versions': [{**row, 'IsLatest': False}]},
                        {**listing, 'IsTruncated': True}, {**listing, 'DeleteMarkers': [{}]}]:
            with self.assertRaises(SmokeFailure):
                conditional.verify_history(fake(changed, valid(), valid()), 'key', [record])
        for bad in [get('a', b'other'), get('old', b'value'), {**valid(), 'ChecksumSHA256': 'wrong'}]:
            with self.assertRaises(SmokeFailure):
                conditional.verify_history(fake(listing, valid(), bad), 'key', [record])
        with self.assertRaises(SmokeFailure):
            conditional.verify_history(fake(listing, get('old', b'value'), valid()), 'key', [record])

    def test_withheld_write_must_be_visible_before_replay(self):
        from random import Random
        data = Random(8).randbytes(2048)
        first = fake(write('a', data), reply(IsTruncated=False, Versions=[]))
        first.local = SimpleNamespace(record={'operation_id': 'test'})
        first.log = Mock()
        second = fake()
        with self.assertRaises(SmokeFailure):
            conditional.lost_reply([first, second], 'key', Random(8))
        second.call.assert_not_called()
        self.assertEqual(first.log.call_args.args[0]['outcome'], 'unknown')

    def test_observe_every_reader_even_if_one_is_unavailable(self):
        failed = SimpleNamespace(endpoint='a', call=Mock(side_effect=TimeoutError()))
        peer = fake(reply(IsTruncated=False, Versions=[{'Key': 'k', 'VersionId': 'v', 'IsLatest': True}]),
                    get('v', b'value'))
        peer.endpoint = 'b'
        rows = conditional.observe_after_failure([failed, peer], 'k')
        self.assertEqual(rows[0]['error'], 'TimeoutError')
        self.assertEqual(rows[1]['versions'][0]['sha256'], fixture.checksum(b'value'))

    def test_before_send_records_mutation_without_credentials(self):
        log = []
        with patch.object(fixture, 'sdk'):
            node = fixture.Node('https://test', 'bucket', 'us-east-1', log.append)

        def request(**kwargs):
            node.before_send(SimpleNamespace(method='PUT', url='https://test/bucket/key?signature=private'))
            return reply()

        node.client.put_object.side_effect = request
        node.call('put_object', Key='key', Body=b'plaintext', SSECustomerKey=b'private')
        intent, completed = log
        self.assertEqual(intent['event'], 'intent')
        self.assertEqual(intent['operation_id'], completed['operation_id'])
        self.assertEqual(completed['outcome'], 'acknowledged')
        self.assertNotIn('private', json.dumps(log))
        self.assertNotIn('plaintext', json.dumps(log))
        for metadata in ({'RequestId': None}, {'RetryAttempts': 1}):
            def incomplete(**kwargs):
                result = request()
                result['ResponseMetadata'].update(metadata)
                return result

            node.client.put_object.side_effect = incomplete
            with self.assertRaisesRegex(SmokeFailure, 'evidence'):
                node.call('put_object', Key='key', Body=b'value')

    def test_serial_writes_cannot_prove_a_race(self):
        a, b = fake(reply()), fake(reply())
        a.local = SimpleNamespace(record={'sent_ns': 1, 'finished_ns': 2})
        b.local = SimpleNamespace(record={'sent_ns': 2, 'finished_ns': 3})
        with self.assertRaisesRegex(SmokeFailure, 'overlap'):
            fixture.race([(a, 'put_object', {}), (b, 'put_object', {})])


class ClientTests(unittest.TestCase):
    def test_rclone_uses_its_transport_for_the_configured_ca(self):
        @contextmanager
        def check(name):
            yield {}

        for ca in ('', '/tmp/private trust.pem', 'test trust.pem'):
            with self.subTest(ca=ca), patch.dict(os.environ, S3CHAOS_CLIENTS='rclone', AWS_CA_BUNDLE=ca), \
                 patch.object(clients.subprocess, 'run', return_value=SimpleNamespace(returncode=0)) as send:
                node = fake(get('one', b'bucket/rclone/payload'))
                node.endpoint, node.bucket = 'https://node.test', 'bucket'
                clients.external([node], SimpleNamespace(region='us-east-1'), check)
                args = send.call_args.args[0]
                self.assertNotIn('AWS_CA_BUNDLE', send.call_args.kwargs['env'])
                self.assertEqual(os.environ['AWS_CA_BUNDLE'], ca)
                self.assertNotIn('--no-check-certificate', args)
                self.assertEqual('--ca-cert' in args, bool(ca))
                if ca:
                    self.assertEqual(args[args.index('--ca-cert') + 1], os.path.abspath(ca))

    def test_presign_aged_post_backdates_timestamp_and_includes_session_token(self):
        fixed_now = datetime(2026, 12, 23, 0, 15, 0, tzinfo=timezone.utc)

        class FixedDateTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is not None else fixed_now.replace(tzinfo=None)

        for token in (None, 'session-token-10856'):
            with self.subTest(token=token):
                captured = []
                evidences = {}

                @contextmanager
                def recording_check(name):
                    ev = {}
                    evidences[name] = ev
                    yield ev

                @contextmanager
                def fake_request(method, url, allow_redirects=False, timeout=None, **options):
                    captured.append((method, url, options))
                    status = 204 if method == 'POST' else 200
                    body = b'signed bytes' if method == 'GET' else b''
                    yield SimpleNamespace(status_code=status, headers={'x-amz-request-id': f'req-{len(captured)}'}, content=body)

                creds = SimpleNamespace(access_key='ak-test', secret_key='sk-test', token=token)
                client = SimpleNamespace(
                    _request_signer=SimpleNamespace(_credentials=SimpleNamespace(get_frozen_credentials=lambda: creds)),
                    generate_presigned_url=lambda op, Params, ExpiresIn: f'http://node1:9000/{Params["Bucket"]}/{Params["Key"]}',
                    generate_presigned_post=lambda Bucket, Key, ExpiresIn, Fields, Conditions: {
                        'url': f'http://node1:9000/{Bucket}',
                        'fields': {'key': Key, **Fields},
                    },
                )
                first = SimpleNamespace(endpoint='http://node1:9000', bucket='trial', client=client, log=Mock(), call=Mock())
                peer = fake(
                    get('u1', b'signed bytes'),
                    get('p1', b'form payload'),
                    get('p2', b'aged form payload'),
                )
                peer.endpoint = 'http://node2:9000'

                with patch.object(clients, 'datetime', FixedDateTime), \
                        patch.dict('sys.modules', {'requests': SimpleNamespace(request=fake_request)}):
                    clients.presign([first, peer], SimpleNamespace(region='us-east-1'), recording_check)

                aged_posts = [
                    (url, opts) for method, url, opts in captured
                    if method == 'POST' and opts.get('data', {}).get('key') == 'form/aged-upload.txt'
                ]
                self.assertEqual(len(aged_posts), 1)
                url, opts = aged_posts[0]
                self.assertEqual(url, 'http://node1:9000/trial')
                fields = opts['data']
                self.assertEqual(fields['x-amz-date'], '20261222T234500Z')
                self.assertEqual(fields['x-amz-credential'], 'ak-test/20261222/us-east-1/s3/aws4_request')
                policy = json.loads(base64.b64decode(fields['policy']).decode('utf-8'))
                self.assertEqual(policy['expiration'], '2026-12-23T01:45:00Z')
                self.assertIn({'x-amz-date': '20261222T234500Z'}, policy['conditions'])
                self.assertIn({'x-amz-credential': 'ak-test/20261222/us-east-1/s3/aws4_request'}, policy['conditions'])
                if token:
                    self.assertEqual(fields.get('x-amz-security-token'), token)
                    self.assertIn({'x-amz-security-token': token}, policy['conditions'])
                else:
                    self.assertNotIn('x-amz-security-token', fields)
                    self.assertFalse(any('x-amz-security-token' in c for c in policy['conditions'] if isinstance(c, dict)))
                k = b'AWS4sk-test'
                for part in ('20261222', 'us-east-1', 's3', 'aws4_request'):
                    k = hmac.new(k, part.encode('utf-8'), hashlib.sha256).digest()
                expected_sig = hmac.new(k, fields['policy'].encode('ascii'), hashlib.sha256).hexdigest()
                self.assertEqual(fields['x-amz-signature'], expected_sig)
                self.assertEqual(peer.call.call_args_list[-1].kwargs['Key'], 'form/aged-upload.txt')
                # Non-secret age/expiry/key metadata recorded in both evidence & journal without secrets
                expected_meta = {
                    'key': 'form/aged-upload.txt',
                    'signed_at': '2026-12-22T23:45:00Z',
                    'policy_expiration': '2026-12-23T01:45:00Z',
                }
                self.assertEqual(evidences['presign/post-aged'], expected_meta)
                logged_json = json.dumps([c.args[0] for c in first.log.call_args_list])
                for secret_val in ('ak-test', 'sk-test', 'session-token-10856', expected_sig, fields['policy']):
                    self.assertNotIn(secret_val, logged_json)
                aged_log = first.log.call_args_list[-1].args[0]
                for mk, mv in expected_meta.items():
                    self.assertEqual(aged_log.get(mk), mv)


class IntegrityTests(unittest.TestCase):
    def test_bucket_configuration_waits_only_for_the_prior_state(self):
        evidence = {}
        with patch.object(buckets.time, 'sleep'):
            buckets.propagated(fake(reply(), reply(Status='Enabled')).call, 'config', 'Status', 'Enabled', None, evidence)
            self.assertEqual(evidence['config']['attempts'], 2)
            with self.assertRaises(SmokeFailure):
                buckets.propagated(fake(reply(Status='other')).call, 'config', 'Status', 'Enabled', None, evidence)
            with patch.object(buckets.time, 'monotonic', side_effect=[0, 5.01]), self.assertRaises(SmokeFailure):
                buckets.propagated(fake(reply()).call, 'config', 'Status', 'Enabled', None, evidence)

    def test_protected_batch_cannot_report_partial_or_extra_results(self):
        free = {'Key': 'free', 'VersionId': '1'}
        held = {'Key': 'held', 'VersionId': '2'}
        error = {**held, 'Code': 'AccessDenied'}
        result = reply(Deleted=[free], Errors=[error])
        buckets.check_batch(result, free, held)
        for changed in [{'Deleted': []}, {'Deleted': [free, free]}, {'Deleted': [held]}, {'Errors': []},
                        {'Errors': [{**error, 'VersionId': 'other'}]}, {'Errors': [{**error, 'Code': 'NotFound'}]}]:
            with self.assertRaises(SmokeFailure):
                buckets.check_batch({**result, **changed}, free, held)

    def test_listing_requires_continuation_and_stable_order(self):
        def page(keys, token=None, truncated=False):
            data = {'IsTruncated': truncated, 'KeyCount': len(keys), 'Contents': [{'Key': key} for key in keys]}
            if token:
                data['NextContinuationToken'] = token
            return data

        start = page(['a'], 'next', True)
        end = page(['b'])
        self.assertEqual(objects.pages([fake(start), fake(end)], '', 2, True, page_size=1), ['a', 'b'])
        for bad in [page(['b'], 'next', True), page(['b'], truncated=True), page(['a']), page(['b'], 'extra'),
                    {**end, 'KeyCount': 2}, {**end, 'IsTruncated': None}]:
            with self.assertRaises(SmokeFailure):
                objects.pages([fake(start, bad)], '', 2, True, page_size=1)

    def test_version_marker_identity_and_paging(self):
        page = {'IsTruncated': True, 'NextKeyMarker': 'k', 'NextVersionIdMarker': 'm',
                'DeleteMarkers': [{'Key': 'k', 'VersionId': 'm', 'IsLatest': True}]}
        final = {'IsTruncated': False, 'Versions': [{'Key': 'k', 'VersionId': 'v', 'IsLatest': False}]}
        expected = [('m', True), ('v', False)]
        objects.version_pages([fake(page), fake(final)], 'k', expected)
        for pair in [(page, page), ({**page, 'NextVersionIdMarker': ''}, final), (final, final)]:
            with self.assertRaises(SmokeFailure):
                objects.version_pages([fake(*pair)], 'k', expected)

    def test_multipart_attributes_cover_every_part(self):
        bodies = [b'abc', b'xyz']
        digest = conditional.part_checksum(bodies)
        whole = ('version', '"etag"', b''.join(bodies), digest)
        rows = [{'PartNumber': i + 1, 'Size': 3, 'ChecksumSHA256': fixture.checksum(data)}
                for i, data in enumerate(bodies)]
        attrs = {'ETag': 'etag', 'VersionId': 'version', 'ObjectSize': 6,
                 'Checksum': {'ChecksumSHA256': digest.removesuffix('-2'), 'ChecksumType': 'COMPOSITE'},
                 'ObjectParts': {'TotalPartsCount': 2, 'IsTruncated': False, 'Parts': rows}}
        multipart.verify_attributes(attrs, bodies, whole)
        for bad in [rows[:-1], rows[::-1], [{**rows[0], 'ChecksumSHA256': 'x'}, rows[1]]]:
            with self.assertRaises(SmokeFailure):
                multipart.verify_attributes({**attrs, 'ObjectParts': {**attrs['ObjectParts'], 'Parts': bad}}, bodies, whole)
        for field, value in [('ChecksumSHA256', 'x'), ('ChecksumSHA256', digest), ('ChecksumType', 'FULL_OBJECT')]:
            with self.subTest(field=field, value=value), self.assertRaisesRegex(SmokeFailure, field):
                multipart.verify_attributes({**attrs, 'Checksum': {**attrs['Checksum'], field: value}}, bodies, whole)
        for field, value in [('VersionId', 'stale'), ('ETag', 'old'), ('ObjectSize', 3)]:
            with self.subTest(field=field), self.assertRaisesRegex(SmokeFailure, field):
                multipart.verify_attributes({**attrs, field: value}, bodies, whole)

    def test_fixture_does_not_delete_unowned_or_truncated_data(self):
        node = fake(reply(TagSet=[]))
        with self.assertRaisesRegex(SmokeFailure, 'ownership'):
            fixture.cleanup(node, 'mine')
        self.assertEqual(node.call.call_count, 1)
        node = fake(reply(TagSet=[{'Key': 's3chaos-owner', 'Value': 'mine'}]), reply(IsTruncated=True))
        with self.assertRaisesRegex(SmokeFailure, 'upload count'):
            fixture.cleanup(node, 'mine')
        self.assertEqual(node.call.call_count, 2)

    def test_failed_check_and_cleanup_are_both_retained(self):
        @contextmanager
        def owned(result, *args, **kwargs):
            yield []
            result['cleanup'] = 'failed'

        def run(nodes, args, check):
            with check('empty'):
                pass
            with check('other'):
                raise SmokeFailure('wrong payload')

        with TemporaryDirectory() as folder, patch.dict(os.environ, AWS_ACCESS_KEY_ID='sample', AWS_SECRET_ACCESS_KEY='sample'), \
                patch.object(cli, 'fixture', owned), patch.dict(cli.CASES, objects=run):
            args = SimpleNamespace(output=Path(folder), case='objects', region='us-east-1', seed=17,
                                   rounds=1, endpoint=['http://127.0.0.1:9000'])
            result = cli.run(args)
            self.assertEqual(result['status'], 'failed')
            self.assertEqual(result['cleanup'], 'failed')
            self.assertEqual([r['reason'] for r in result['checks']], ['missing request evidence', 'wrong payload'])
            self.assertEqual(json.loads((Path(result['evidence_path']) / 'summary.json').read_text()), result)


class LoggingTests(unittest.TestCase):
    def test_logging_transitions_preserve_both_sentinels_and_clean_destination(self):
        for fault in ('none', 'wrong-target', 'wrong-prefix', 'failed-disable', 'unexpected-log', 'bad-count', 'cleanup'):
            with self.subTest(fault=fault):
                state, evidence, writes = {}, {}, []
                target = Mock(bucket='logs')

                def destination(action, **params):
                    if action == 'list_objects_v2':
                        key = 'other' if fault == 'unexpected-log' else state['prefix'] + 'log'
                        return reply(IsTruncated=False, KeyCount=3 if fault == 'bad-count' else 2,
                                     Contents=[{'Key': 'sentinel'}, {'Key': key}])
                    return reply()

                def node_call(peer, action, **params):
                    if action == 'put_bucket_logging':
                        config = params['BucketLoggingStatus'].get('LoggingEnabled')
                        writes.append(config)
                        if config:
                            state['prefix'] = config['TargetPrefix']
                        state['config'] = config
                    elif action == 'get_bucket_logging':
                        observed = state.get('config')
                        if peer and observed and fault in ('wrong-target', 'wrong-prefix'):
                            field = 'TargetBucket' if fault == 'wrong-target' else 'TargetPrefix'
                            observed = {**observed, field: 'wrong'}
                        if peer and len(writes) == 2 and fault == 'failed-disable':
                            observed = {'TargetBucket': 'unexpected', 'TargetPrefix': 'bad/'}
                        return reply(LoggingEnabled=observed) if observed else reply()
                    elif action == 'get_object':
                        return get('v', b'destination' if params.get('Bucket') == 'logs' else b'source')
                    return reply()

                @contextmanager
                def owned(node, result, region):
                    self.assertIs(node, target)
                    try:
                        yield
                    finally:
                        result['cleanup'] = 'failed' if fault == 'cleanup' else 'passed'

                target.call.side_effect = destination
                readers = [Mock(endpoint='first'), Mock(endpoint='peer')]
                readers[0].call.side_effect = lambda op, **kwargs: node_call(False, op, **kwargs)
                readers[1].call.side_effect = lambda op, **kwargs: node_call(True, op, **kwargs)
                with patch.object(buckets, 'Node', return_value=target), patch.object(buckets, 'owned_bucket', owned):
                    if fault == 'none':
                        buckets.bucket_logging(readers, 'us-east-1', evidence)
                        self.assertEqual(evidence['observed_log_objects'], 1)
                    else:
                        with self.assertRaises(SmokeFailure):
                            buckets.bucket_logging(readers, 'us-east-1', evidence)
                self.assertEqual(writes, [evidence['configuration'], None])
                self.assertEqual(len(evidence['enabled']), 2)
                self.assertEqual(len(evidence['disabled']), 2)
                self.assertEqual(evidence['destination']['cleanup'], 'failed' if fault == 'cleanup' else 'passed')
                target.client.close.assert_called_once()


class DeletePreconditionsAndSparsePartTests(unittest.TestCase):
    def test_delete_objects_batch_preconditions_preserve_mismatch_and_delete_match(self):
        from datetime import datetime, timezone

        for fault in ('none', 'ignore-preconditions', 'delete-on-rejected', 'wrong-error-code'):
            with self.subTest(fault=fault):
                mtime_a = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
                mtime_b = datetime(2026, 1, 1, 12, 5, 0, tzinfo=timezone.utc)
                store = {}

                def handle(op, **params):
                    if op == 'put_object':
                        key = params['Key']
                        store[key] = (params['Body'], mtime_a if key.endswith('alpha') else mtime_b)
                        return reply(ETag=f'"{key}"')
                    if op == 'head_object':
                        body, mtime = store[params['Key']]
                        return reply(ContentLength=len(body), LastModified=mtime, ETag=f'"{params["Key"]}"')
                    if op == 'get_object':
                        key = params['Key']
                        if key not in store:
                            if 404 not in params.get('allow', ()):
                                raise SmokeFailure('get_object unexpected HTTP 404 (NoSuchKey)')
                            return reply(404, 'NoSuchKey')
                        body, _ = store[key]
                        return reply(Body=BytesIO(body), ContentLength=len(body), ETag=f'"{key}"')
                    if op == 'delete_objects':
                        deleted, errors = [], []
                        for item in params['Delete']['Objects']:
                            key = item['Key']
                            if key not in store:
                                deleted.append({'Key': key})
                                continue
                            body, mtime = store[key]
                            matches = (item.get('LastModifiedTime') == mtime
                                       and item.get('Size') == len(body))
                            if matches or fault == 'ignore-preconditions':
                                del store[key]
                                deleted.append({'Key': key})
                            else:
                                if fault == 'delete-on-rejected':
                                    del store[key]
                                code = 'AccessDenied' if fault == 'wrong-error-code' else 'PreconditionFailed'
                                errors.append({'Key': key, 'Code': code})
                        return reply(Deleted=deleted, Errors=errors)
                    raise AssertionError(f'unexpected op {op}')

                nodes = [SimpleNamespace(endpoint=f'http://n{i}', call=Mock(side_effect=handle)) for i in range(2)]
                checks = []

                @contextmanager
                def check(name):
                    row = {'name': name}
                    checks.append(row)
                    yield row

                if fault == 'none':
                    conditional.delete_objects_preconditions(nodes, SimpleNamespace(seed=7), check)
                    self.assertEqual([c['name'] for c in checks], [
                        'delete-preconditions/mismatch-preserved',
                        'delete-preconditions/mixed-and-matching',
                    ])
                    self.assertEqual(store, {})
                else:
                    with self.assertRaises(SmokeFailure):
                        conditional.delete_objects_preconditions(nodes, SimpleNamespace(seed=7), check)

    def test_sparse_multipart_zero_byte_tail_uploaded_part_reads(self):
        for fault in ('none', 'ordinal-part-number-lookup', 'reject-zero-tail',
                      'zero-tail-206-with-range', 'wrong-parts-count', 'wrong-content-range'):
            with self.subTest(fault=fault):
                uploads = {}
                completed = {}

                def handle(op, **params):
                    if op == 'create_multipart_upload':
                        uploads['u1'] = {}
                        return reply(UploadId='u1')
                    if op == 'upload_part':
                        uploads[params['UploadId']][params['PartNumber']] = params['Body']
                        return reply(ETag=f'"p{params["PartNumber"]}"')
                    if op == 'complete_multipart_upload':
                        parts = [(p['PartNumber'], uploads[params['UploadId']][p['PartNumber']])
                                 for p in params['MultipartUpload']['Parts']]
                        completed[params['Key']] = parts
                        return reply(ETag='"complete"')
                    if op in ('head_object', 'get_object'):
                        parts = completed[params['Key']]
                        total_size = sum(len(body) for _, body in parts)
                        part_num = params.get('PartNumber')
                        if part_num is None:
                            whole = b''.join(body for _, body in parts)
                            return reply(Body=BytesIO(whole), ContentLength=len(whole), ETag='"complete"')
                        if fault == 'ordinal-part-number-lookup':
                            idx = part_num - 1
                            if 0 <= idx < len(parts):
                                offset = sum(len(body) for _, body in parts[:idx])
                                match = (offset, parts[idx][1])
                            else:
                                match = None
                        else:
                            offset = 0
                            match = None
                            for num, body in parts:
                                if num == part_num:
                                    match = (offset, body)
                                    break
                                offset += len(body)
                        if match is None:
                            if 400 not in params.get('allow', ()):
                                raise SmokeFailure(f'{op} unexpected HTTP 400 (InvalidPart)')
                            return reply(400, 'InvalidPart')
                        offset, body = match
                        if fault == 'reject-zero-tail' and len(body) == 0:
                            if 416 not in params.get('allow', ()):
                                raise SmokeFailure(f'{op} unexpected HTTP 416 (InvalidRange)')
                            return reply(416, 'InvalidRange')
                        parts_count = len(parts) + 1 if fault == 'wrong-parts-count' else len(parts)
                        if len(body) == 0:
                            if fault == 'zero-tail-206-with-range':
                                res = reply(206, ContentLength=0, ContentRange=f'bytes {offset}-{offset}/{total_size}',
                                            PartsCount=parts_count, ETag='"complete"')
                            else:
                                res = reply(200, ContentLength=0, PartsCount=parts_count, ETag='"complete"')
                        else:
                            rng = f'bytes {offset}-{offset + len(body) - 1}/{total_size}'
                            if fault == 'wrong-content-range':
                                rng = f'bytes 0-0/{total_size}'
                            res = reply(206, ContentLength=len(body), ContentRange=rng,
                                        PartsCount=parts_count, ETag='"complete"')
                        if op == 'get_object':
                            res['Body'] = BytesIO(body)
                        return res
                    raise AssertionError(f'unexpected op {op}')

                nodes = [SimpleNamespace(endpoint=f'http://n{i}', call=Mock(side_effect=handle)) for i in range(2)]
                checks = []

                @contextmanager
                def check(name):
                    row = {'name': name}
                    checks.append(row)
                    yield row

                with patch.object(multipart, 'MIB', 64):
                    if fault == 'none':
                        multipart.sparse_tail_part_read(nodes, SimpleNamespace(seed=11), check)
                        self.assertEqual(checks[0]['uploaded_parts'], [2, 5])
                        self.assertEqual(checks[0]['parts_count'], 2)
                        self.assertEqual(checks[0]['part2_size'], 320)
                        self.assertEqual(checks[0]['part5_size'], 0)
                        self.assertEqual(checks[0]['part2_content_range'], 'bytes 0-319/320')
                    else:
                        with self.assertRaises(SmokeFailure):
                            multipart.sparse_tail_part_read(nodes, SimpleNamespace(seed=11), check)

    def test_fixture_log_serializes_datetime_in_conditional_delete_params(self):
        from datetime import datetime, timezone

        mtime = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        with TemporaryDirectory() as folder:
            directory = Path(folder)
            result = {
                'run_id': 'run-dt',
                'case': 's3-delete-preconditions',
                'bucket': 'bkt-dt',
                'region': 'us-east-1',
                'requests': 0,
                'cleanup': 'not_run',
            }
            fake_client = Mock()
            callbacks = {}
            fake_client.meta.events.register.side_effect = lambda name, fn: callbacks.__setitem__(name, fn)

            def handle_op(op):
                def inner(**kwargs):
                    method = {'head_bucket': 'HEAD', 'create_bucket': 'PUT', 'put_bucket_tagging': 'PUT',
                              'head_object': 'HEAD', 'delete_objects': 'POST', 'get_bucket_tagging': 'GET',
                              'list_multipart_uploads': 'GET', 'list_object_versions': 'GET',
                              'delete_bucket': 'DELETE'}[op]
                    callbacks['before-send.s3'](SimpleNamespace(method=method, url='https://node0/bkt-dt'))
                    if op == 'head_bucket':
                        return reply(404, 'NotFound')
                    if op == 'head_object':
                        return reply(ContentLength=10, LastModified=mtime)
                    if op == 'get_bucket_tagging':
                        return reply(TagSet=[{'Key': 's3chaos-owner', 'Value': 'run-dt'}])
                    if op == 'list_multipart_uploads':
                        return reply(IsTruncated=False, Uploads=[])
                    if op == 'list_object_versions':
                        return reply(IsTruncated=False, Versions=[], DeleteMarkers=[])
                    if op == 'delete_bucket':
                        return reply(204)
                    if op == 'delete_objects':
                        return reply(Deleted=[{'Key': 'k'}], Errors=[{'Key': 'm', 'Code': 'PreconditionFailed'}])
                    return reply()
                return inner

            for op_name in ('head_bucket', 'create_bucket', 'put_bucket_tagging', 'head_object',
                            'delete_objects', 'get_bucket_tagging', 'list_multipart_uploads',
                            'list_object_versions', 'delete_bucket'):
                getattr(fake_client, op_name).side_effect = handle_op(op_name)

            with patch.object(fixture, 'sdk', return_value=fake_client):
                with fixture.fixture(result, directory, ['https://node0']) as nodes:
                    nodes[0].call('head_object', Key='k')
                    nodes[0].call('delete_objects', Delete={'Objects': [
                        {'Key': 'k', 'LastModifiedTime': mtime, 'Size': 10},
                    ]})

            events = [json.loads(line) for line in (directory / 'events.jsonl').read_text().splitlines()]
            requests = [json.loads(line) for line in (directory / 'requests.jsonl').read_text().splitlines()]
            head_req = next(r for r in requests if r['operation'] == 'head_object')
            del_event = next(e for e in events if e['operation'] == 'delete_objects')
            del_req = next(r for r in requests if r['operation'] == 'delete_objects')
            self.assertEqual(head_req['response']['LastModified'], '2026-01-01T12:00:00Z')
            self.assertEqual(head_req['response']['ContentLength'], 10)
            self.assertEqual(del_event['params']['Delete']['Objects'][0]['LastModifiedTime'], '2026-01-01T12:00:00Z')
            self.assertEqual(del_req['params']['Delete']['Objects'][0]['LastModifiedTime'], '2026-01-01T12:00:00Z')
            self.assertEqual(del_req['response']['Deleted'], [{'Key': 'k'}])
            self.assertEqual(del_req['response']['Errors'], [{'Key': 'm', 'Code': 'PreconditionFailed'}])
