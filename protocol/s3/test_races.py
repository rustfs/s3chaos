"""Exercise rejection of incomplete race receipts and mistimed process-loss evidence."""

from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from protocol.cross_node import SmokeFailure
from protocol.s3 import cycles, identity_races, sessions, version_races, write_crash
from protocol.s3.fixture import checksum


NODES = [f'http://node{i}.test:9000' for i in range(4)]


class WriteCrashTests(unittest.TestCase):
    def test_only_signed_prefix_transfers_accepted_before_process_loss_count(self):
        endpoint = 'http://127.0.0.1:9000'
        data = b'01234567'
        probe = dict(operation='put_object', method='PUT', path='/bucket/item', signed=True, operation_id='unique',
                     endpoint=endpoint, query_sha256=checksum(b''), body_sha256=checksum(data), content_length=8,
                     partial_sha256=checksum(data[:4]), sent_ns=1, accepted_ns=3, dispatched_ns=4, closed_ns=6,
                     sent_bytes=4, interim_status=100, final_status=None)

        def check(**changes):
            row = dict(boundary=3, request_start=3, stopped_ns=5, probes=[dict(probe, **changes)])
            flow = cycles.Flow([endpoint], 'bucket', row, calls=[])
            item = write_crash.pending(flow, None, 'put_object', 'PUT', '/bucket/item', body=data)
            write_crash.interrupt(flow, [item])
            self.assertEqual(flow.previous, 6)

        check()
        for change in (dict(signed=False), dict(interim_status=403), dict(sent_bytes=8), dict(sent_bytes=0),
                       dict(partial_sha256=checksum(data)), dict(path='/other/item'), dict(final_status=200),
                       dict(endpoint=NODES[1]), dict(dispatched_ns=5), dict(accepted_ns=0), dict(closed_ns=4)):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                check(**change)

    def test_crash_requires_distinct_requests_and_correct_restart_boundary(self):
        probes = [(None, dict(method='DELETE', operation='delete_object', operation_id='delete', final_status=204, closed_ns=7)),
                  (None, dict(method='DELETE', operation='abort_multipart_upload', operation_id='abort', final_status=None, closed_ns=8))]
        row = dict(boundary=8, request_start=3, stopped_ns=6)
        flow = cycles.Flow([], 'bucket', row, calls=[])
        flow.count = 5
        write_crash.interrupt(flow, probes)
        for edits in (dict(operation_id='delete'), dict(final_status=403), dict(closed_ns=7)):
            flow.previous = 0
            altered = deepcopy(probes)
            altered[1][1].update(edits)
            with self.subTest(edits=edits), self.assertRaises(SmokeFailure):
                write_crash.interrupt(flow, altered)
        flow.previous = 0
        flow.count -= 1
        with self.assertRaisesRegex(SmokeFailure, 'restart'):
            write_crash.interrupt(flow, probes)

    def test_staged_parts_must_match_complete_inventory_and_downloads(self):
        data = b'prefix'
        part = dict(ETag='"part"', PartNumber=1, ChecksumSHA256=checksum(data))
        listed = dict(ETag=part['ETag'], PartNumber=1, Size=len(data))
        read = dict(ETag=part['ETag'], ContentLength=len(data), body_sha256=checksum(data))

        def check(parts, payload):
            flow = Mock()
            flow.call.side_effect = [dict(Parts=parts, IsTruncated=False), payload]
            write_crash.staged(flow, dict(Key='key', UploadId='upload'), [part], [data])

        check([listed], read)
        with self.assertRaises(SmokeFailure):
            check([listed, listed], read)
        with self.assertRaises(SmokeFailure):
            check([listed], dict(read, body_sha256=checksum(b'broken')))


class RaceTests(unittest.TestCase):
    def test_completion_uses_copy_receipts_for_encrypted_parts(self):
        row = {'name': 'version-races/parts'}
        flow = cycles.Flow(NODES, 'bucket', row)
        copied = dict(ETag='"part"', ChecksumSHA256=checksum(b'service checksum'))
        receipt = flow.observe(dict(CopyPartResult=copied, ResponseMetadata={}))
        actual = version_races.copied_part(receipt, 2)
        self.assertEqual(actual, dict(copied, PartNumber=2))
        for change in (dict(ChecksumSHA256='missing'), dict(ETag='')):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                version_races.copied_part({'CopyPartResult': dict(copied, **change)}, 2)

    def test_query_closed_before_end_includes_only_the_consumed_prefix(self):
        events = [dict(Records={'Payload': b'first\n'}), dict(Records={'Payload': b'second\n'}), dict(End={})]
        flow = cycles.Flow(NODES, 'bucket', {})
        for partial in (True, False):
            stream = Mock()
            stream.__iter__ = lambda _: iter(events)
            flow.interrupt_select = partial
            receipt = flow.observe(dict(Payload=stream, ResponseMetadata={}))
            stream.close.assert_called_once()
            self.assertEqual(receipt['events'], ['Records'] if partial else ['Records', 'Records', 'End'])
            self.assertEqual(receipt.get('closed_after_bytes'), 6 if partial else None)
            self.assertEqual(receipt['records_sha256'], checksum(b'first\n' if partial else b'first\nsecond\n'))

    def test_shared_scope_issues_one_session_for_all_peer_clients(self):
        flow = cycles.Flow(NODES, 'bucket', {}, calls=[])
        with patch.object(sessions, 'assume', return_value=('session', None)) as issue:
            with sessions.clients(flow, ('worker', []), shared=True):
                self.assertEqual(flow.sessions, {1: 'session', 2: 'session', 3: 'session'})
            self.assertEqual(flow.sessions, {})
            issue.assert_called_once_with(flow, 1, 'worker', [])
        with self.assertRaisesRegex(SmokeFailure, 'one scoped session'):
            with sessions.clients(flow, ('a', []), ('b', []), shared=True):
                self.fail('accepted distinct identities for a shared session')

    def test_duplicate_delete_must_report_both_entries(self):
        flow = Mock(indices=[0])
        flow.call.side_effect = [dict(VersionId='old'), dict(VersionId='target'),
                                 dict(Deleted=[dict(Key='batch', VersionId='old')])]
        flow.parallel.return_value = (dict(Deleted=[dict(Key='batch', VersionId='target')]), dict(VersionId='new'))
        with patch.object(cycles, 'check_versions'), self.assertRaisesRegex(SmokeFailure, 'duplicate results'):
            version_races.batch(flow)

    def test_current_marker_and_peer_histories_must_agree(self):
        def listing(latest):
            return dict(IsTruncated=False, DeleteMarkers=[dict(Key='concurrent', VersionId='marker', IsLatest=latest)],
                        Versions=[dict(Key='concurrent', VersionId='new', IsLatest=not latest),
                                  dict(Key='concurrent', VersionId='old', IsLatest=False)])

        flow = SimpleNamespace(bucket='bucket', indices=[0, 1], call=Mock(), read=Mock(), parallel=Mock())
        absent = dict(http=404, code='NoSuchKey')
        flow.parallel.return_value = (dict(VersionId='new'), absent, dict(DeleteMarker=True, VersionId='marker'), absent)
        flow.call.side_effect = [dict(VersionId='old'), listing(False), listing(True)]
        with patch.object(cycles, 'check_versions'), self.assertRaisesRegex(SmokeFailure, 'inconsistent history'):
            identity_races.concurrent(flow)


if __name__ == '__main__':
    unittest.main()
