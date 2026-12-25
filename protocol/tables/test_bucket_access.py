"""Check named-user access, mutation during pagination and independent signatures."""

from unittest import TestCase
from unittest.mock import Mock
from uuid import uuid4

from protocol.cross_node import SmokeFailure
from protocol.s3.cycles import Flow
from protocol.tables import bucket_access as access


class BucketAccessTests(TestCase):
    def setUp(self):
        self.endpoint = 'http://127.0.0.1:9000'
        self.bucket = 'a-' + uuid4().hex
        self.value = dict(name=self.bucket, arn=access.arn(self.bucket), ownerAccountId='123456789012',
                          created='2026-01-01T00:00:00+00:00')

    def api(self, rows):
        flow = Flow([self.endpoint], self.bucket, dict(native=rows), calls=[])
        return access.Inventory(flow, 'user', {})

    def receipt(self, actor, action, params, result=None, status=200):
        return dict(actor=actor, operation=action, endpoint=self.endpoint, request_id=uuid4().hex, signed=True,
                    request_sha256=access.restart.checksum(params), error_type='AccessDeniedException' if status == 403 else None,
                    status=status, method='PUT' if action.startswith('create') else 'GET', retries=0, value=result,
                    sent_ns=5, finished_ns=10)

    def test_owner_and_reader_must_overlap_and_only_owner_can_create(self):
        args = dict(name=self.bucket)
        owner = self.receipt('owner', 'create_table_bucket', args, access.arn(self.bucket))
        reader = self.receipt('reader', 'create_table_bucket', args, status=403)
        calls = [('owner', 'create_table_bucket', args, 200), ('reader', 'create_table_bucket', args, 403)]
        self.assertEqual(self.api([owner, reader]).group(*calls), [access.arn(self.bucket), None])
        for edit in (dict(actor='owner'), dict(signed=False), dict(sent_ns=11, finished_ns=15),
                     dict(status=409, error_type='ConflictException'), dict(value=access.arn(self.bucket)),
                     dict(request_sha256='0' * 64), dict(retries=1)):
            with self.subTest(edit=edit), self.assertRaises(SmokeFailure):
                self.api([owner, dict(reader, **edit)]).group(*calls)

    def test_revocation_requires_a_clean_continuation_and_fresh_list(self):
        page = self.receipt('reader', 'list_table_buckets', {'maxBuckets': 1, 'continuationToken': 'before'},
                            dict(items=[self.value], cursor=None))
        self.assertIsNone(self.api([page]).page('reader', self.value, previous='before'))
        with self.assertRaises(SmokeFailure):
            self.api([page]).page('reader', self.value)
        for reply in (dict(items=[self.value, self.value], cursor=None), dict(items=[], cursor=None),
                      dict(items=[dict(self.value, name='hidden')], cursor=None),
                      dict(items=[self.value], cursor='hidden')):
            with self.subTest(reply=reply), self.assertRaises(SmokeFailure):
                self.api([dict(page, value=reply)]).page('reader', self.value, previous='before')

    def test_listing_must_agree_with_independent_lookups(self):
        inv = self.api([])
        inv.page = Mock(return_value=None)
        inv.get = Mock(return_value=dict(self.value, created='later'))
        with self.assertRaisesRegex(SmokeFailure, 'between listing and lookup'):
            inv.inventory('reader', [self.value])

    def test_denied_lookup_cannot_contain_metadata_or_mask_missing_bucket(self):
        query = dict(tableBucketARN=access.arn(self.bucket))
        record = self.receipt('reader', 'get_table_bucket', query, status=403)
        self.assertIsNone(self.api([record]).get('reader', self.bucket, 403))
        for change in (dict(value=self.value), dict(status=404), dict(error_type='NotFoundException')):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                self.api([dict(record, **change)]).get('reader', self.bucket, 403)

    def test_policy_keeps_the_list_grant_and_each_explicit_denial(self):
        rules = access.policy('protected', 'revoked')['Statement']
        self.assertTrue(all(r['Action'] == 'admin:GetTableBucket' for r in rules))
        self.assertEqual([r.get('Resource') for r in rules if r['Effect'] == 'Allow'], [None, 'arn:aws:s3:::*'])
        self.assertEqual([r['Resource'] for r in rules if r['Effect'] == 'Deny'],
                         ['arn:aws:s3:::protected', 'arn:aws:s3:::revoked'])

    def test_empty_report_cannot_pass(self):
        self.assertFalse(access.complete(dict(status='passed', cleanup='passed'), []))
