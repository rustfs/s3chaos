"""Exercise archive replay, target ownership and replica receipts without external credentials."""

from copy import deepcopy
from types import SimpleNamespace
import io
import os
import signal
import unittest
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError

from protocol.cross_node import SmokeFailure
from protocol.s3 import remote
from protocol.s3.cycles import Flow, REQUEST_FIELDS
from protocol.s3.fixture import checksum, sdk


def metadata(code=200):
    return {'ResponseMetadata': {'HTTPStatusCode': code, 'RequestId': 'request'}}


def missing(code):
    return ClientError(dict(metadata(404), Error={'Code': code}), 'probe')


class RemoteTests(unittest.TestCase):
    def test_loopback_ignores_environment_proxies_without_affecting_remote_endpoints(self):
        for host in ('127.0.0.1', '[::1]', 'localhost', 'storage.test'):
            with self.subTest(host=host), patch('boto3.client') as make_client:
                sdk(f'http://{host}:9000', 'us-east-1')
                proxies = make_client.call_args.kwargs['config'].proxies
                self.assertEqual(proxies, None if host == 'storage.test' else {})

    def test_v5_registration_is_bound_to_the_source_and_destination(self):
        flow = SimpleNamespace(endpoints=['http://127.0.0.1:9000'], bucket='source')
        client = SimpleNamespace(meta=SimpleNamespace(endpoint_url='https://target.test/', region_name='us-east-1'))
        target = {'bucket': 'replica'}
        arn = 'arn:rustfs:replication:us-east-1:aabbccdd-1122-3344-5566-778899aabbcc:replica'
        settings = {'S3CHAOS_REPLICA_ACCESS_KEY_ID': 'fixture', 'S3CHAOS_REPLICA_SECRET_ACCESS_KEY': 'fixture',
                    'S3CHAOS_RUSTFS_ADMIN_ENDPOINT': 'https://admin.test:9443'}
        with patch.dict(os.environ, settings), patch('protocol.oidc.access.signed') as signed:
            reply = signed.return_value.__enter__.return_value
            reply.status_code = 200
            reply.json.return_value = {'name': 'buckets/source/replicationTargets/' + arn, 'arn': arn}
            remote.register(flow, target, client)
            self.assertEqual(target, {'bucket': 'replica', 'arn': arn, 'http': 200})
            self.assertEqual(signed.call_args.args, ('https://admin.test:9443', 'us-east-1', 'POST',
                                                       '/rustfs/admin/v5/buckets/source/replicationTargets'))
            self.assertEqual(signed.call_args.kwargs['payload']['source'],
                             {'provider': 'S3', 'endpoint': 'https://target.test', 'bucket': 'replica'})
            reply.json.return_value['name'] = 'buckets/foreign/replicationTargets/' + arn
            with self.assertRaises(SmokeFailure):
                remote.register(flow, target, client)
            for value in (flow.endpoints[0], 'http://admin.test:9001', 'https://TARGET.TEST:443/'):
                with patch.dict(os.environ, S3CHAOS_RUSTFS_ADMIN_ENDPOINT=value), self.assertRaises(SmokeFailure):
                    remote.register(flow, target, client)
            self.assertEqual(signed.call_count, 2)

    def test_transition_preserves_signal_mask_and_defers_cancellation(self):
        before = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        handler = signal.getsignal(signal.SIGINT)
        actions = []
        with self.assertRaises(KeyboardInterrupt):
            with remote.defer_cancellation():
                self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, []), before)
                signal.raise_signal(signal.SIGINT)
                actions.append('started')
        self.assertEqual(actions, ['started'])
        self.assertIs(signal.getsignal(signal.SIGINT), handler)

    def test_remote_registration_and_target_binding(self):
        for origin in ('https://source.example', 'http://127.0.0.1:9000', 'http://[::1]'):
            self.assertTrue(remote.safe_registration(origin))
        for origin in ('http://source.example', 'http://127.0.0.1.example', 'http://127.0.0.1@example.com'):
            self.assertFalse(remote.safe_registration(origin))
        arn = 'arn:rustfs:replication:us-east-1:aabbccdd-1122-3344-5566-778899aabbcc:replica'
        self.assertTrue(remote.valid_arn(arn, 'replica'))
        for changed in (arn + '2', arn + '/sub', arn.replace('replication', 's3'), arn.replace('aabbccdd', 'secret')):
            self.assertFalse(remote.valid_arn(changed, 'replica'))

    def test_replica_requires_exact_target_version_data_status_and_request_ids(self):
        flow = SimpleNamespace(nodes=[1])
        client = Mock()
        client.list_object_versions.return_value = dict(metadata(), IsTruncated=False,
                                                          Versions=[dict(Key='key', VersionId='v1')])
        client.get_object.return_value = dict(metadata(), Body=io.BytesIO(b'data'), VersionId='v1', ContentLength=4)
        client.head_object.return_value = dict(metadata(), ReplicationStatus='REPLICA')
        target = dict(bucket='replica', owned=[])
        receipt = {}
        remote.replica(flow, client, target, 'key', 'v1', b'data', receipt)
        self.assertEqual(receipt['sha256'], checksum(b'data'))
        for name, value in dict(bucket='foreign', key='moved', version='old', sha256=checksum(b'bad'),
                                bytes=1, get=404, head=403, state='PENDING', request_ids=['one', '']).items():
            with self.subTest(name=name), self.assertRaises(SmokeFailure):
                remote.replica(flow, None, target, 'key', 'v1', b'data', receipt | {name: value})

    def test_foreign_tag_or_version_prevents_target_cleanup(self):
        for foreign in ('tag', 'object', 'existing', 'marker', 'truncated'):
            client = Mock()
            client.meta.region_name = 'us-east-1'
            client.head_bucket.side_effect = missing('404')
            client.create_bucket.return_value = metadata()
            client.get_bucket_versioning.side_effect = [{}, {'Status': 'Enabled'}]
            client.get_bucket_tagging.side_effect = [missing('NoSuchTagSet'), dict(TagSet=[dict(Key=remote.OWNER, Value='id')]),
                                                     dict(TagSet=[] if foreign == 'tag' else [dict(Key=remote.OWNER, Value='id')])]
            empty = dict(metadata(), IsTruncated=False, Versions=[])
            unknown = dict(empty, Versions=[dict(Key='other', VersionId='v1')])
            closing_inventory = dict(empty, DeleteMarkers=[{}]) if foreign == 'marker' else unknown
            if foreign == 'truncated':
                closing_inventory = dict(empty, IsTruncated=True)
            client.list_object_versions.side_effect = [unknown if foreign == 'existing' else empty, closing_inventory]
            with self.subTest(foreign=foreign), patch.object(remote, 'uuid4', return_value=SimpleNamespace(hex='id')):
                with self.assertRaises(SmokeFailure):
                    with remote.owned_destination(client, {'bucket': 'target'}):
                        self.assertNotEqual(foreign, 'existing')
                client.delete_object.assert_not_called()
                client.delete_bucket.assert_not_called()
                if foreign == 'existing':
                    client.put_bucket_tagging.assert_not_called()

    def test_restarts_destination_even_if_assertion_fails(self):
        flow = SimpleNamespace(nodes=[1], row={'control': []})
        with patch.dict(os.environ, S3CHAOS_TIER_CONTROL='/test-only'), patch.object(os, 'access', return_value=True), \
                patch.object(remote.subprocess, 'run') as invoke:
            with self.assertRaises(TimeoutError):
                with remote.unavailable(flow):
                    raise TimeoutError()
            self.assertEqual(flow.row['control'], ['stop', 'start'])
            self.assertEqual([v.args[0] for v in invoke.call_args_list], [['/test-only', 'stop'], ['/test-only', 'start']])

    def test_archive_location_requires_a_new_key_matching_bytes_and_independent_reads(self):
        key, body = checksum(b'cold-key'), b'archive-bytes'
        endpoint, bucket = 'https://cold.test', 'cold-backend'
        reads = [dict(status=200, retries=0, request_id=str(i), endpoint=endpoint, bucket=bucket,
                      operation='GetObject' if i == 2 else 'ListObjectsV2', key=key if i == 2 else None)
                 for i in range(3)]
        proof = dict(key=key, before=[], after=[key], size=len(body), sha256=checksum(body), reads=reads)
        remote.verify_location(proof, body, endpoint, bucket)
        for change in (dict(before=[key]), dict(before=[checksum(b'old')]), dict(after=[key, key]),
                       dict(after=[]), dict(after=[key, checksum(b'other')]),
                       dict(size=0), dict(sha256=key), dict(reads=reads[:2]), dict(reads=[reads[0]] * 3),
                       dict(reads=[dict(reads[0], bucket='other'), *reads[1:]]),
                       dict(reads=[*reads[:2], dict(reads[2], endpoint='https://elsewhere.test')]),
                       dict(reads=[*reads[:2], dict(reads[2], key='wrong')]),
                       dict(reads=[reads[0], reads[1], dict(reads[2], retries=1)])):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                remote.verify_location(proof | change, body, endpoint, bucket)

    def test_restore_reprobes_the_interrupted_generation_and_requires_completion(self):
        active = 'ongoing-request="true"'
        restored = 'ongoing-request="false", expiry-date="Thu, 01 Jan 2026 00:00:00 GMT"'
        for status, sequence, count in ((202, [active, active, restored], 1),
                                        (409, [active, active, '', restored], 2),
                                        (409, [active, restored, restored], 1),
                                        (202, ['', restored], 1), (202, [restored, restored], 0)):
            flow = Mock(nodes=None)
            flow.call.return_value = dict(http=status, code='RestoreAlreadyInProgress' if status == 409 else None)
            remote.resume_restore(flow, Mock(side_effect=sequence))
            self.assertEqual(flow.call.call_count, count)
            if sequence[0] == active:
                self.assertEqual(flow.call.call_args_list[0].kwargs['allow'], (409,))
        flow = Mock(nodes=None)
        flow.call.return_value = dict(http=409, code='OtherConflict')
        with self.assertRaises(SmokeFailure):
            remote.resume_restore(flow, lambda: active)
        flow.call.return_value = dict(http=202)
        with self.assertRaisesRegex(SmokeFailure, 'did not converge'):
            remote.resume_restore(flow, lambda: active)

    def test_replay_requires_all_restore_phases(self):
        data = dict(case='s3-archive-cycle', run_id='abc', bucket='qualification-abc',
                    endpoints=['http://node%d:9000' % n for n in range(4)])
        row = dict(name='archive-cycle/restore', tier='COLD', version='null', control=['stop', 'start'] * 2)
        tag = '"etag"'
        key, body = remote.ARCHIVE_KEY, remote.ARCHIVE
        rules = [dict(ID='archive', Status='Enabled', Filter={'Prefix': 'archive/'},
                      Transitions=[dict(Days=0, StorageClass='COLD')])]
        current = dict(ETag=tag, Metadata={'origin': 'archive'}, StorageClass='COLD', ContentLength=len(body))
        restored = dict(current, Restore='ongoing-request="false", expiry-date="Thu, 01 Jan 2026 00:00:00 GMT"')
        payload = dict(current, body_sha256=checksum(body))
        calls = []
        replay = Flow(data['endpoints'], data['bucket'], row, calls=[])

        def add(i, op, response=None, expected=200, error=None, **params):
            params['Bucket'] = data['bucket']
            path = '/' + data['bucket'] + ('/' + key if 'Key' in params else '')
            method = 'POST' if op == 'restore_object' else op.split('_')[0].upper()
            calls.append(dict(run_id='abc', sent_ns=len(calls) * 2, finished_ns=len(calls) * 2 + 1,
                              operation=op, method=method, endpoint=data['endpoints'][i], path=path, signed=True,
                              input_sha256=replay.fingerprint(params), body_sha256=checksum(body),
                              params={k: params[k] for k in REQUEST_FIELDS if k in params},
                              retries=0, expected_status=[expected, 409] if error else [expected],
                              http_status=409 if error else expected, code=error, response=response or {}))

        def request(i, error=None):
            add(i, 'restore_object', expected=202, Key=key, RestoreRequest={'Days': 1}, error=error)

        add(0, 'put_bucket_lifecycle_configuration', LifecycleConfiguration={'Rules': rules})
        add(1, 'get_bucket_lifecycle_configuration', {'Rules': rules})
        add(0, 'put_object', {'ETag': tag}, Key=key, Body=body, Metadata={'origin': 'archive'})
        add(1, 'head_object', current, Key=key)
        add(2, 'get_object', payload, Key=key)
        request(0)
        add(1, 'head_object', dict(current, Restore='ongoing-request="true"'), Key=key)
        request(0, 'RestoreAlreadyInProgress')
        add(1, 'head_object', current, Key=key)
        request(2)
        add(1, 'head_object', restored, Key=key)
        for i in range(4):
            add(i, 'get_object', payload, Key=key)
        add(1, 'head_object', current, Key=key)
        add(3, 'get_object', payload, Key=key)
        request(3)
        add(1, 'head_object', restored, Key=key)
        add(0, 'get_object', payload, Key=key)
        add(0, 'delete_bucket_lifecycle', expected=204)
        self.assertTrue(remote.check_receipts(data, row, calls))
        self.assertFalse(remote.check_receipts(data, row | {'control': []}, calls))
        for index in range(len(calls)):
            with self.subTest(index=index), self.assertRaises((SmokeFailure, StopIteration)):
                remote.check_receipts(data, row, calls[:index] + calls[index+1:])
        altered = deepcopy(calls)
        altered[11]['response']['body_sha256'] = 'different'
        with self.assertRaises(SmokeFailure):
            remote.check_receipts(data, row, altered)


class RetentionCleanupTests(unittest.TestCase):
    key = 'replicate/protected'
    owner = '1' * 32

    def setUp(self):
        self.saved = {}
        self.removals = []
        bucket = 'qualification-' + self.owner
        replica = bucket + '-a'
        self.target = dict(bucket=replica, owned=[], http=200,
                           arn='arn:rustfs:replication:us-east-1:aabbccdd-1122-3344-5566-778899aabbcc:' + replica)
        self.flow = Mock(bucket=bucket, row=dict(targets=[self.target], replicas=[]))
        self.flow.read.return_value = {'LastModified': '2026-12-24T10:00:00+00:00'}

    def execute(self, *, fail='protected', signal_loss=False, rule_failure=False):
        def call(node, action, **params):
            if action == 'put_bucket_replication':
                return {}
            if action == 'put_object':
                if params['Key'] == 'unlocked':
                    return dict(VersionId='control')
                self.assertEqual(params['Key'], self.key)
                identity = 'protected' if params.get('ObjectLockMode') == 'GOVERNANCE' else 'current'
                self.saved[identity] = params['Metadata']
                if fail == identity:
                    if signal_loss:
                        signal.raise_signal(signal.SIGINT)
                    else:
                        raise TimeoutError('lost response')
                return dict(VersionId=identity)
            if action == 'delete_bucket_replication':
                if rule_failure:
                    raise SmokeFailure('rule deletion failed')
                return {}
            if action == 'list_object_versions':
                self.assertEqual(params['Prefix'], self.key)
                return dict(IsTruncated=False, Versions=[dict(Key=self.key, VersionId=v) for v in self.saved])
            if action == 'get_bucket_tagging':
                return dict(TagSet=[dict(Key=remote.OWNER, Value=self.owner)])
            if action == 'head_object':
                value = params['VersionId']
                return dict(VersionId=value, Metadata=self.saved[value])
            if action == 'delete_object':
                self.removals.append(params)
                return {}
            raise AssertionError(action)

        self.flow.call.side_effect = call
        with patch.object(remote, 'register'), patch.object(remote, 'replica'):
            remote.retention(self.flow, Mock())

    def test_timeout_recovers_the_committed_version_and_preserves_the_failure(self):
        with self.assertRaisesRegex(TimeoutError, 'lost response'):
            self.execute()
        self.assertEqual(self.target['owned'], [[self.key, 'protected']])
        self.assertEqual(self.target['recovered'], dict(key=self.key, version='protected', metadata=self.saved['protected']))
        self.assertEqual(self.saved['protected'][remote.OWNER], self.owner)
        self.assertEqual(self.removals, [dict(Key=self.key, VersionId='protected',
                                              BypassGovernanceRetention=True, expected=204)])

    def test_sigint_after_put_is_delivered_only_after_recording_the_version(self):
        with self.assertRaises(KeyboardInterrupt):
            self.execute(signal_loss=True)
        self.assertNotIn('recovered', self.target)
        self.assertEqual(self.target['owned'], [[self.key, 'protected']])
        self.assertEqual([v['VersionId'] for v in self.removals], ['protected'])

    def test_replacement_timeout_never_bypasses_the_replacement(self):
        with self.assertRaises(TimeoutError):
            self.execute(fail='current')
        self.assertNotEqual(self.saved['protected'], self.saved['current'])
        self.assertEqual(self.target['owned'], [[self.key, 'protected'], [self.key, 'current']])
        self.assertEqual(self.target['recovered']['version'], 'current')
        self.assertEqual([v['VersionId'] for v in self.removals], ['protected'])

    def test_rule_deletion_failure_still_cleans_the_governance_version(self):
        with self.assertRaisesRegex(SmokeFailure, 'rule deletion failed'):
            self.execute(rule_failure=True)
        self.assertEqual([v['VersionId'] for v in self.removals], ['protected'])
        self.assertEqual(self.target['owned'], [[self.key, 'protected']])

    def test_unproven_versions_are_never_claimed(self):
        marker = {remote.OWNER: self.owner, 's3chaos-write': 'this-run'}
        item = dict(Key=self.key, VersionId='v')
        page = dict(IsTruncated=False, Versions=[item])
        tags = dict(TagSet=[dict(Key=remote.OWNER, Value=self.owner)])
        head = dict(VersionId='v', Metadata=marker)
        for records in ([dict(page, IsTruncated=True)], [dict(page, DeleteMarkers=[item])],
                        [dict(page, Versions=[item, dict(item, VersionId='other')])],
                        [page, dict(TagSet=[])], [page, tags, dict(head, VersionId='other')],
                        [page, tags, dict(head, Metadata={remote.OWNER: self.owner})]):
            self.flow.call.side_effect = records
            with self.subTest(records=records), self.assertRaises(SmokeFailure):
                remote.recover_retention_write(self.flow, self.target, self.key, marker)
            self.assertEqual(self.target['owned'], [])
        self.flow.call.side_effect = [dict(page, Versions=[dict(item, Key=self.key + '-other')])]
        self.assertIsNone(remote.recover_retention_write(self.flow, self.target, self.key, marker))
        self.assertNotIn('recovered', self.target)

    def test_target_refuses_an_unverified_replica_even_after_source_recovery(self):
        marker = {remote.OWNER: self.owner, 's3chaos-write': 'this-run'}
        for edit in ({'Metadata': {}}, {'VersionId': 'other'}, {'ReplicationStatus': 'PENDING'}, {}):
            client = Mock()
            client.meta.region_name = 'us-east-1'
            client.head_bucket.side_effect = missing('404')
            client.create_bucket.return_value = metadata()
            client.get_bucket_versioning.return_value = {'Status': 'Enabled'}
            tags = dict(TagSet=[dict(Key=remote.OWNER, Value='target-owner')])
            client.get_bucket_tagging.side_effect = [missing('NoSuchTagSet'), tags, tags, tags]
            empty = dict(metadata(), IsTruncated=False, Versions=[])
            client.list_object_versions.side_effect = [empty, dict(empty, Versions=[dict(Key=self.key, VersionId='v')]), empty]
            client.head_object.return_value = dict(metadata(), VersionId='v', Metadata=marker, ReplicationStatus='REPLICA') | edit
            client.delete_bucket.return_value = metadata(204)

            def cleanup():
                with remote.owned_destination(client, self.target, lock=True):
                    self.target['owned'].append([self.key, 'v'])
                    self.target['recovered'] = dict(key=self.key, version='v', metadata=marker)

            with self.subTest(edit=edit), patch.object(remote, 'uuid4', return_value=SimpleNamespace(hex='target-owner')):
                if edit:
                    with self.assertRaisesRegex(SmokeFailure, 'unverified recovered replica'):
                        cleanup()
                    client.delete_object.assert_not_called()
                    client.delete_bucket.assert_not_called()
                else:
                    cleanup()
                    client.delete_object.assert_called_once_with(Bucket=self.target['bucket'], Key=self.key, VersionId='v',
                                                                  BypassGovernanceRetention=True)
