"""Negative checks for interrupted and overlapping table bucket mutations."""

from copy import deepcopy
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock
from uuid import uuid4

from protocol.cross_node import OWNER, SmokeFailure
from protocol.tables import bucket_races as races


class BucketRacesTests(TestCase):
    def setUp(self):
        self.endpoint = 'http://127.0.0.1:9000'
        owner = uuid4().hex
        self.state = dict(endpoints=[self.endpoint], run_id=owner, region='us-east-1', namespace='s3chaos_' + owner,
                          requests=[], interrupted=[], processes=[dict(ready_ns=3, stopped_ns=30), dict(start_ns=50)])
        self.ops = races.Operations(self.state, SimpleNamespace(previous=5))
        self.target = races.Bucket(self.ops, 'race-' + owner)

    def exchange(self, call, **fields):
        record = races.descriptor(self.endpoint, call)
        record.update(operation_id=uuid4().hex, signed=True, sent_ns=9, dispatched_ns=11, finished_ns=39, **fields)
        return record

    def test_all_four_signed_mutations_lost_at_one_restart(self):
        calls = self.target.create, self.target.delete, self.target.enable, self.target.disable
        lost = [self.exchange(call, disconnected=True) for call in calls]
        self.state['interrupted'] = lost
        self.ops.exchange(*calls, interrupt=True)
        for change in (dict(method='GET'), dict(path='/buckets/other'), dict(signed=False), dict(service='s3'),
                       dict(disconnected=False), dict(status=204), dict(sent_ns=3), dict(dispatched_ns=31),
                       dict(finished_ns=29), dict(finished_ns=51), dict(request_sha256='0' * 64)):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                self.state['interrupted'] = [dict(lost[0], **change), *lost[1:]]
                self.ops.flow.previous = 5
                self.ops.exchange(*calls, interrupt=True)

    def test_delete_cannot_succeed_alongside_namespace_creation(self):
        ns = self.exchange(self.target.create_ns, request_id='namespace', status=200,
                           value=dict(namespace=[self.target.ns], owner=self.target.owner))
        deletion = self.exchange(self.target.delete, request_id='deletion', status=204)
        self.state['requests'].extend([ns, deletion])
        with self.assertRaisesRegex(SmokeFailure, 'namespace outcome'):
            races.namespace_race(self.target)

    def test_delete_wins_only_with_an_explicitly_rejected_namespace(self):
        rejected = self.exchange(self.target.create_ns, request_id='namespace', status=404,
                                 error_type='NoSuchResourceException')
        deletion = self.exchange(self.target.delete, request_id='delete', status=204)
        self.state['requests'].extend([rejected, deletion])
        self.target.check = Mock()
        self.target.register = Mock()
        self.ops.one = Mock(return_value=dict(namespace=[self.target.ns], owner=self.target.owner))
        races.namespace_race(self.target)
        self.target.register.assert_called_once()
        self.assertEqual(self.target.check.call_count, 3)
        for edit in (dict(status=400), dict(error_type='AccessDeniedException'), dict(status=401)):
            self.ops.flow.previous = 5
            self.ops.index = 0
            self.state['requests'][0] = dict(rejected, **edit)
            with self.subTest(edit=edit), self.assertRaisesRegex(SmokeFailure, 'namespace outcome'):
                races.namespace_race(self.target)

    def test_delete_must_conflict_and_acknowledged_table_must_be_readable(self):
        name = self.target.name
        created = dict(uuid=str(uuid4()), owner=self.target.owner, snapshots=0,
                       location='s3://' + name + '/tables/' + str(uuid4()),
                       pointer=f's3://{name}/.rustfs-table/{self.target.ns}/tables/events/metadata/owned.json')
        rows = [self.exchange(self.target.create_table, request_id='creation', status=200, value=created),
                self.exchange(self.target.delete, request_id='delete', status=409, error_type='ConflictException')]
        self.target.check = Mock()
        entries = dict(identifiers=[dict(namespace=[self.target.ns], name='events')])

        def replay(records, readback):
            self.state['requests'][:] = records
            self.ops.index = 0
            self.ops.flow.previous = 5
            self.ops.one = Mock(side_effect=[entries, readback])
            return self.target.publish(race=True)

        self.assertTrue(replay(rows, created).endswith('owned.json'))
        for change in (dict(status=204, error_type=None), dict(error_type='AccessDeniedException'),
                       dict(sent_ns=42, dispatched_ns=43, finished_ns=45)):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                replay([rows[0], dict(rows[1], **change)], created)
        for field in ('owner', 'pointer', 'uuid'):
            with self.subTest(field=field), self.assertRaisesRegex(SmokeFailure, 'published table'):
                replay(rows, dict(created, **{field: 'foreign'}))

    def test_catalog_and_native_bucket_ownership_agree(self):
        entry = dict(name=self.target.name, arn=self.target.arn, ownerAccountId=races.TABLE_BUCKET_ACCOUNT_ID,
                     createdAt='2026-12-24T00:00:00Z')
        switch = {'enabled': True, 'table-bucket': self.target.name, 'warehouse': self.target.name}
        values = [{'tableBuckets': [entry]}, entry, switch, {'namespaces': []}]
        self.ops.flow.call = Mock()
        self.ops.one = Mock(side_effect=values)
        self.assertTrue(self.target.check(enabled=True))
        for index, change in ((0, dict(continuationToken='stale')), (1, dict(ownerAccountId='other')),
                              (2, dict(enabled=False)), (3, dict(namespaces=[['old']]))):
            bad = deepcopy(values)
            bad[index] = dict(bad[index], **change)
            self.ops.one = Mock(side_effect=bad)
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                self.target.check(enabled=True)

    def test_failed_race_cannot_be_certified_by_cleanup(self):
        self.state.update(case='bucket-races', cleanup='passed', phase='finished', status='failed', s3_calls=[])
        self.assertFalse(races.complete(self.state, []))
