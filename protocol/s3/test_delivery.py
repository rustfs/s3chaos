"""Verify request correlation, target changes and receiver errors in the offline checker."""

import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from protocol.cross_node import SmokeFailure
from protocol.s3 import delivery, extensions
from protocol.s3.fixture import checksum


class Replay:
    nodes = None
    bucket = 'test-bucket'

    def __init__(self):
        self.row = {'events': []}
        self.request_id = ''
        self.calls = 0
        self.rules = []
        self.generated = []

    def delete_configuration(self, operation):
        self.rules, self.config = [], {}

    def reboot(self):
        self.rebooted = True

    def call(self, index, action, **kwargs):
        self.calls += 1
        self.request_id = 'request-' + str(self.calls)
        if action == 'put_bucket_notification_configuration':
            self.rules = kwargs['NotificationConfiguration']['QueueConfigurations']
        elif action == 'get_bucket_notification_configuration':
            return {'QueueConfigurations': self.rules}
        elif action == 'create_multipart_upload':
            return {'UploadId': 'upload'}
        elif action == 'upload_part':
            return {'ETag': '"part"'}
        else:
            event = {'put_object': 'Created:Put', 'copy_object': 'Created:Copy', 'delete_object': 'Removed:Delete',
                     'complete_multipart_upload': 'Created:CompleteMultipartUpload'}[action]
            for rule in self.rules:
                statuses = [503, 200] if kwargs['Key'] == 'retry' else [200]
                for status in statuses:
                    self.generated.append(dict(target=rule['Id'], key=kwargs['Key'], event='s3:Object' + event,
                                               request_id=self.request_id, http=status, bucket=self.bucket))
            if not self.row['events']:
                self.row['events'] = self.generated


class DeliveryTests(unittest.TestCase):
    def test_registration_requires_the_private_management_listener(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        with TemporaryDirectory() as path, patch('protocol.oidc.access.signed') as signed:
            host = SimpleNamespace(address='127.0.0.1:9000', settings={'RUSTFS_CONSOLE_ADDRESS': '127.0.0.1:9001'},
                                   child=SimpleNamespace(poll=lambda: None), root=Path(path), origin='http://127.0.0.1:9090')
            reply = signed.return_value.__enter__.return_value
            reply.status_code = 200
            reply.json.return_value = {'name': 'notificationTargets/webhook:a', 'etag': 'rev'}
            delivery.register(host, 'http://' + host.address, 'a')
            self.assertEqual(signed.call_args.args, ('http://127.0.0.1:9001', 'us-east-1', 'POST',
                                                     '/rustfs/admin/v5/notificationTargets'))
            self.assertEqual(signed.call_args.kwargs['query'], {'targetId': 'webhook:a'})
            with self.assertRaises(SmokeFailure):
                delivery.register(host, 'http://' + host.address, 'b')
            host.settings['RUSTFS_CONSOLE_ADDRESS'] = host.address
            with self.assertRaises(SmokeFailure):
                delivery.register(host, 'http://' + host.address, 'c')
            self.assertEqual(signed.call_count, 2)

    def test_multiple_destinations_and_retried_events(self):
        source = Replay()
        keys = delivery.notifications(source)
        self.assertTrue(source.rebooted)
        self.assertEqual(len(source.generated), 9)
        self.assertIn('retry', keys)
        self.assertNotIn('first', keys)
        self.assertFalse(any(r['key'] in ('disabled', 'native-disabled') for r in source.generated))
        self.assertEqual([r['target'] for r in source.generated if r['key'] == 'retargeted'], ['b'])
        for index in range(len(source.generated)):
            with self.subTest(index=index), self.assertRaises(SmokeFailure):
                changed = Replay()
                changed.row['events'] = source.generated[:index] + source.generated[index+1:]
                delivery.notifications(changed)
        for field in ('bucket', 'key', 'target', 'request_id', 'event', 'http'):
            with self.subTest(field=field), self.assertRaises(SmokeFailure):
                changed = Replay()
                changed.row['events'] = [source.generated[0] | {field: 'bad'}, *source.generated[1:]]
                delivery.notifications(changed)

    def test_configuration_deletion_requires_the_matching_signed_extension(self):
        endpoint = 'http://127.0.0.1:9000'
        for operation, query in extensions.DELETE_CONFIG.items():
            row = dict(operation=operation, http_status=204, expected_status=[204], response={'body_sha256': checksum(b'')},
                       method='DELETE', path='/generated', endpoint=endpoint, signed=True, retries=0,
                       params={'Bucket': 'generated', 'Anonymous': False, query: ''}, sent_ns=2, finished_ns=3,
                       request_id='request')
            flow = delivery.Delivery([endpoint], 'generated', {}, calls=[row])
            flow.delete_configuration(operation)
            self.assertEqual((flow.count, flow.previous), (1, 3))
            for edit in (dict(signed=False), dict(params={}), dict(path='/other'), dict(method='PUT'),
                         dict(http_status=200), dict(retries=1), dict(request_id=''), dict(finished_ns=2)):
                with self.subTest(operation=operation, edit=edit), self.assertRaises(SmokeFailure):
                    replay = delivery.Delivery([endpoint], 'generated', {}, calls=[dict(row, **edit)])
                    replay.delete_configuration(operation)

    def test_mixed_batch_has_exactly_one_event_for_the_successful_item(self):
        class Batch(Replay):
            def __init__(self, *, extra=False, skip=False):
                super().__init__()
                self.extra, self.skip = extra, skip
                self.latest, self.hold = {}, False

            def read(self, index, key, payload, identity):
                if payload != b'current' or self.latest[key] != identity:
                    raise AssertionError('wrong readback')

            def call(self, index, action, **kwargs):
                self.calls += 1
                self.request_id = f'request-{self.calls}'
                if action == 'put_bucket_notification_configuration':
                    self.rules = kwargs['NotificationConfiguration']
                if action == 'get_bucket_notification_configuration':
                    return self.rules
                if action == 'put_object':
                    self.latest[kwargs['Key']] = f'v{self.calls}'
                    return {'VersionId': self.latest[kwargs['Key']]}
                if action == 'put_object_legal_hold':
                    self.hold = kwargs['LegalHold']['Status'] == 'ON'
                if action == 'delete_objects':
                    removed, errors = [], []
                    for item in kwargs['Delete']['Objects']:
                        key = item['Key']
                        blocked = self.hold and key == 'batch-z'
                        if blocked:
                            errors.append(dict(item, Code='AccessDenied'))
                        else:
                            removed.append(item)
                            if self.latest[key] == item['VersionId']:
                                del self.latest[key]
                        if (blocked and self.extra) or (not blocked and not (self.skip and self.hold)):
                            self.row['events'].append(dict(bucket=self.bucket, key=key, target='a',
                                version=item['VersionId'], request_id=self.request_id,
                                event='s3:ObjectRemoved:Delete', http=200))
                    return dict(Deleted=removed, Errors=errors)
                if action == 'list_object_versions':
                    return dict(IsTruncated=False, Versions=[dict(Key=k, VersionId=v, IsLatest=True)
                                                           for k, v in sorted(self.latest.items())])

        source = Batch()
        self.assertEqual(len(delivery.batch(source)), 3)
        self.assertFalse(source.hold)
        for edits in (dict(extra=True), dict(skip=True)):
            with self.subTest(edits=edits), self.assertRaisesRegex(SmokeFailure, 'batch event'):
                delivery.batch(Batch(**edits))

    def test_log_identity_operation_and_status_are_exact(self):
        line = 'owner source [24/Dec/2026:12:00:00 +0000] ip user req REST.GET.OBJECT first "GET /first HTTP/1.1" 200 -'
        expected = {'req': ('first', 'REST.GET.OBJECT', 200)}
        self.assertEqual(delivery.log_matches(line.encode(), 'source', expected),
                         [['req', 'source', 'REST.GET.OBJECT', 'first', 200]])
        for actual, invalid in (('source', 'other'), ('first', 'wrong-first'), ('GET', 'HEAD'), ('200', '404')):
            with self.subTest(field=actual), self.assertRaises(SmokeFailure):
                delivery.log_matches(line.replace(actual, invalid).encode(), 'source', expected)

    def test_no_delivery_cannot_pass_with_matching_configuration(self):
        with self.assertRaisesRegex(SmokeFailure, 'missing log records'):
            delivery.logs(LogReplay(deliver=False))

    def test_log_inventory_and_partial_delivery(self):
        class Partial(LogReplay):
            def call(self, index, action, **kwargs):
                response = super().call(index, action, **kwargs)
                if action == 'list_objects_v2':
                    response.update(self.edit)
                if response and 'records' in response:
                    response['records'] = [row for row in response['records'] if row[3] != 'reenabled']
                return response

        for edit in (dict(KeyCount=0), dict(Contents=[dict(Key='elsewhere/log')]), dict(IsTruncated=True),
                     dict(KeyCount=2, Contents=[dict(Key='access/log')] * 2)):
            replay = Partial()
            replay.edit = edit
            with self.subTest(edit=edit), self.assertRaisesRegex(SmokeFailure, 'invalid log inventory'):
                delivery.logs(replay)
        replay = Partial()
        replay.edit = {}
        with self.assertRaisesRegex(SmokeFailure, 'missing log records for reenabled$'):
            delivery.logs(replay)

    def test_correlated_diagnostics_exclude_target_probe_and_previous_errors(self):
        event = dict(level='ERROR', operation='AccessLogDelivery', source_request_id='put',
                     source_bucket='origin', target_bucket='dest', error_code='NoSuchBucket')
        with TemporaryDirectory() as path:
            directory = Path(path)
            active = directory / 'rustfs.log'
            active.write_text(json.dumps(event) + '\n')
            offsets = delivery.log_offsets(directory)
            with active.open('a') as stream:
                for update in (dict(level='INFO'), dict(operation='HeadBucket'), dict(source_bucket='other'),
                               dict(target_bucket='other'), dict(source_request_id='probe'), dict(error_code='404')):
                    print(json.dumps(event | update), file=stream)
                print('malformed', file=stream)
            proof = delivery.read_diagnostics(directory, offsets, 'origin', 'dest', ['put'])
            self.assertEqual(proof, dict(files=1, events=6, failures=[]))
            line = json.dumps(dict(event, message='private diagnostic text')) + '\n'
            (directory / 'rolled').write_text(line)
            proof = delivery.read_diagnostics(directory, offsets, 'origin', 'dest', ['put'])
            self.assertEqual(proof['failures'], [dict(event, line_sha256=sha256(line.encode()).hexdigest())])
            traced = dict(level='ERROR', fields=event)
            self.assertEqual(delivery.delivery_error(traced, 'origin', 'dest', ['put']), event)
            self.assertIsNone(delivery.delivery_error(dict(traced, level='INFO'), 'origin', 'dest', ['put']))

    def outage_evidence(self):
        replay = LogReplay()
        with self.assertRaisesRegex(SmokeFailure, 'missing correlated RustFS'):
            delivery.logs(replay)
        source = replay.bucket
        ids = [rid for rid, (key, _, _) in replay.log_requests.items() if key == 'unavailable']
        target = source + '-outage'
        error = dict(level='ERROR', operation='access log delivery', source_request_id=ids[1],
                     source_bucket=source, target_bucket=target, error_code='NoSuchBucket')
        with TemporaryDirectory() as path:
            directory = Path(path)
            (directory / 'rustfs.log').write_text(json.dumps(error) + '\n')
            proof = delivery.read_diagnostics(directory, {}, source, target, ids)
        return dict(proof, source=source, target=target, requests=ids, observed_ns=replay.deleted_at + 30_000_000_000)

    def test_delivery_after_recovery_cannot_replace_outage_diagnostics(self):
        evidence = self.outage_evidence()
        ids = evidence['requests']
        error, = evidence['failures']
        self.assertEqual(delivery.logs(LogReplay(evidence)), [])
        for change in (dict(requests=ids[::-1]), dict(events=0), dict(files=0),
                       dict(observed_ns=evidence['observed_ns'] - 1), dict(observed_ns=evidence['observed_ns'] + 1),
                       dict(failures=[dict(error, error_code='404')]), dict(failures=[dict(error, operation='GetObject')]),
                       dict(failures=[dict(error, line_sha256="bad")]),
                       dict(failures=[dict(error, source_request_id='another')]), dict(failures=[])):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                delivery.logs(LogReplay(evidence | change))

    def test_all_destinations_are_checked_again_after_delayed_delivery(self):
        class Delayed(LogReplay):
            def call(self, index, action, **kwargs):
                result = super().call(index, action, **kwargs)
                if action == 'get_object' and kwargs.get('Bucket') == self.bucket + '-b' and len(self.listed) == 2:
                    result['records'] = []
                return result

        evidence = self.outage_evidence()
        flow = Delayed(evidence)
        self.assertEqual(delivery.logs(flow), [])
        self.assertEqual(flow.listed, [flow.bucket + suffix for suffix in ('-a', '-b', '-outage')] * 3)
        early = LogReplay(evidence)
        early.delay_ns -= 1
        with self.assertRaisesRegex(SmokeFailure, 'inventory started too early'):
            delivery.logs(early)

    def test_late_logs_cannot_reach_an_old_destination(self):
        class Late(LogReplay):
            def call(self, index, action, **kwargs):
                result = super().call(index, action, **kwargs)
                if action == 'list_objects_v2' and kwargs['Bucket'] == self.bucket + '-b':
                    # The first destination has already returned all its expected records.
                    for rid, (key, _, _) in self.log_requests.items():
                        if key == self.late_key:
                            self.destination[rid] = self.bucket + '-a'
                return result

        evidence = self.outage_evidence()
        for key in ('disabled', 'native-disabled', 'unavailable'):
            with self.subTest(key=key), self.assertRaisesRegex(SmokeFailure, 'stale target'):
                flow = Late(evidence)
                flow.late_key = key
                delivery.logs(flow)


class LogReplay(Replay):
    delay_ns = 30_000_000_000

    def __init__(self, proof=None, *, deliver=True):
        super().__init__()
        self.row['outage'] = proof
        self.previous = 0
        self.deliver = deliver
        self.destination = {}
        self.listed = []

    def call(self, index, action, **kwargs):
        self.calls += 1
        self.request_id = str(self.calls)
        self.last_sent = self.previous
        self.previous += 1
        if action == 'put_bucket_logging':
            self.config = kwargs['BucketLoggingStatus']
        if action == 'get_bucket_logging':
            return self.config
        if action == 'list_objects_v2':
            if self.listed and kwargs['Bucket'] == self.listed[0]:
                self.last_sent += self.delay_ns
                self.previous += self.delay_ns
            self.listed.append(kwargs['Bucket'])
            contents = [{'Key': 'access/log'}] if self.deliver else []
            return dict(IsTruncated=False, KeyCount=len(contents), Contents=contents)
        if action == 'get_object' and kwargs.get('Key') == 'access/log':
            records = [[rid, self.bucket, op, key, status]
                       for rid, (key, op, status) in self.log_requests.items()
                       if self.destination.get(rid) == kwargs['Bucket']]
            return dict(ContentLength=1, body_sha256='x', records=records)
        if action == 'get_object' and kwargs.get('error') == (404, 'NoSuchKey'):
            self.deleted_at = self.previous
        elif action in ('put_object', 'get_object', 'delete_object') and kwargs.get('Key') != 'unavailable':
            self.destination[self.request_id] = self.config.get('LoggingEnabled', {}).get('TargetBucket')
        if action == 'head_bucket' and hasattr(self, 'deleted_at'):
            self.last_sent += 30_000_000_000
            self.previous += 30_000_000_000

    def read(self, index, key, payload):
        self.call(index, 'get_object', Key=key)
