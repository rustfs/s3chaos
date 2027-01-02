"""Reject incomplete KMS transitions, premature compliance deletes and unintended expiry."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from protocol.cross_node import SmokeFailure
from protocol.s3 import protection
from protocol.s3.fixture import checksum


class ProtectionTests(unittest.TestCase):
    def test_stopped_key_service_must_be_confirmed_by_owner(self):
        endpoint = 'http://127.0.0.1:9090'
        probe = dict(endpoint=endpoint, path='/rustfs/admin/v3/kms/stop', method='POST',
                     success=True, signed=True, http_status=200, status='Configured', sent_ns=10, finished_ns=20)

        def check(**changes):
            flow = SimpleNamespace(endpoints=[endpoint], calls=[], previous=5, probes=iter([dict(probe, **changes)]))
            protection.control(flow, 'stop')
            self.assertEqual(flow.previous, 20)

        check()
        for change in (dict(status='Running'), dict(signed=False), dict(success=False), dict(sent_ns=2)):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                check(**change)

    def test_v5_stop_is_bound_to_the_running_service(self):
        endpoint = 'http://127.0.0.1:9090'
        revision = '"' + 'a' * 64 + '"'
        read = dict(endpoint=endpoint, path='/rustfs/admin/v5/kms', method='GET', status='RUNNING',
                    signed=True, http_status=200, resource='kms', sent_ns=6, finished_ns=9,
                    expected_revision=None, etag=revision)
        probe = dict(read, method='POST', path='/rustfs/admin/v5/kms:stop', expected_revision=revision,
                     status='CONFIGURED', sent_ns=10, finished_ns=20, etag='"' + 'b' * 64 + '"')

        def check(**changes):
            flow = SimpleNamespace(endpoints=['http://127.0.0.1:9000'], row={'kms_admin': endpoint},
                                   calls=[], previous=5, probes=iter([read, dict(probe, **changes)]))
            protection.control(flow, 'stop')
            self.assertEqual(flow.previous, 20)

        check()
        for change in (dict(status='RUNNING'), dict(signed=False), dict(resource='other'), dict(sent_ns=2),
                       dict(expected_revision=None), dict(endpoint='http://127.0.0.1:9000')):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                check(**change)

    def test_kms_version_must_use_the_expected_key(self):
        reply = dict(VersionId='v1', ContentLength=5, ServerSideEncryption='aws:kms', kms_id_sha256=checksum(b'first'))
        flow = Mock()
        flow.call.return_value = reply
        flow.read.return_value = reply
        protection.encrypted(flow, 'item', 'v1', 'first', b'bytes')
        for change in (dict(kms_id_sha256=checksum(b'second')), dict(VersionId='v2'), dict(ContentLength=4)):
            flow.read.return_value = dict(reply, **change)
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                protection.encrypted(flow, 'item', 'v1', 'first', b'bytes')

    def test_ordinary_delete_must_follow_expiry(self):
        created = datetime(2026, 1, 1, tzinfo=timezone.utc)
        until = created + timedelta(seconds=12)
        rule = dict(ObjectLockEnabled='Enabled', Rule={'DefaultRetention': {'Mode': 'GOVERNANCE', 'Days': 1}})
        governed = dict(Mode='GOVERNANCE', RetainUntilDate=(created + timedelta(days=1)).isoformat())
        saved = dict(Mode='COMPLIANCE', RetainUntilDate=until.isoformat())
        replies = {
            'get_object_lock_configuration': {'ObjectLockConfiguration': rule},
            'get_object_retention': None,
            'put_object': None,
        }

        def run(started):
            iterator = iter(['governed', 'held', 'current', 'compliance'])
            flow = Mock(calls=[], indices=[0], row={'boundary': 4, 'request_start': 3},
                        started_at=started, finished_at=created + timedelta(seconds=1))

            def call(node, op, **params):
                if op == 'put_object':
                    return {'VersionId': next(iterator)}
                if op == 'get_object_retention':
                    return {'Retention': governed if params['Key'] == 'governed' else saved}
                if op == 'list_object_versions':
                    versions = [dict(Key='held', VersionId='current', IsLatest=True)] if params['Prefix'] == 'held' else []
                    return {'Versions': versions, 'IsTruncated': False}
                return replies.get(op, {})

            flow.count = 1
            flow.call.side_effect = call
            flow.read.return_value = {'LastModified': created.isoformat()}
            return protection.expiry(flow)

        self.assertEqual(run(until + timedelta(seconds=1)), [['held', 'current']])
        with self.assertRaisesRegex(SmokeFailure, 'delete did not follow expiry'):
            run(until - timedelta(seconds=1))

    def test_expiry_requires_surviving_controls_and_actual_absence(self):
        def sample(*keys):
            return dict(IsTruncated=False, KeyCount=len(keys), Contents=[{'Key': k} for k in keys])

        flow = Mock(calls=[])
        flow.call.side_effect = [sample('gone', 'kept'), sample('kept'), {}]
        protection.scan(flow, {'gone'}, {'kept'})
        flow.read.assert_called_once_with(0, 'kept', b'kept')
        for page in (sample(), sample('other'), sample('kept', 'kept'), sample('gone', 'kept')):
            flow.call.side_effect = None
            flow.call.return_value = page
            with self.subTest(page=page), self.assertRaises(SmokeFailure):
                protection.scan(flow, {'gone'}, {'kept'})


if __name__ == '__main__':
    unittest.main()
