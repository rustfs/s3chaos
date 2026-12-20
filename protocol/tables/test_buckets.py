import unittest
from datetime import datetime, timezone
from unittest.mock import Mock, call, patch

from protocol.tables.buckets import run, SmokeFailure


class NotFoundException(Exception):
    def __init__(self, status=404, code='NotFoundException'):
        self.response = {'ResponseMetadata': {'HTTPStatusCode': status}, 'Error': {'Code': code}}


class TableBucketTest(unittest.TestCase):
    def setUp(self):
        uuid = self.enterContext(patch('protocol.tables.buckets.uuid4'))
        uuid.return_value.hex = '12345678123456781234567812345678'
        self.prefix = 'sdk-tables-' + uuid.return_value.hex
        self.names = [self.prefix + '-a', self.prefix + '-b']
        self.arns = ['arn:aws:s3tables:us-east-1:123456789012:bucket/' + name for name in self.names]
        self.client = Mock()
        self.client.meta.region_name = 'us-east-1'
        self.client.exceptions.NotFoundException = NotFoundException
        self.ok = {'ResponseMetadata': {'HTTPStatusCode': 200}}
        self.created = [{**self.ok, 'arn': arn} for arn in self.arns]
        self.summaries = [{'arn': arn, 'name': name, 'ownerAccountId': '123456789012',
                           'createdAt': datetime(2026, 1, 1, tzinfo=timezone.utc)}
                          for name, arn in zip(self.names, self.arns)]
        self.client.create_table_bucket.side_effect = self.created
        self.reads = [{**self.ok, **summary} for summary in self.summaries]
        self.client.get_table_bucket.side_effect = [*self.reads, NotFoundException(), NotFoundException()]
        self.pages = [{**self.ok, 'tableBuckets': [self.summaries[1]], 'continuationToken': 'opaque-cursor'},
                      {**self.ok, 'tableBuckets': [self.summaries[0]]}]
        self.client.list_table_buckets.side_effect = self.pages
        self.client.delete_table_bucket.return_value = {'ResponseMetadata': {'HTTPStatusCode': 204}}
        self.arn_calls = [call(tableBucketARN=arn) for arn in self.arns]

    def test_lifecycle_checks_two_pages_and_each_buckets_deletion(self):
        result = run(self.client)
        self.assertEqual(result, {'case': 'table-bucket-lifecycle', 'status': 'passed',
                                  'bucket': self.names[0], 'arn': self.arns[0], 'list_pages': 2,
                                  'listed_arns_by_page': [[self.arns[1]], [self.arns[0]]], 'cleanup': 'passed'})
        self.assertEqual(self.client.create_table_bucket.call_args_list, [call(name=name) for name in self.names])
        self.assertEqual(self.client.list_table_buckets.call_args_list, [
            call(prefix=self.prefix, maxBuckets=1),
            call(prefix=self.prefix, maxBuckets=1, continuationToken='opaque-cursor'),
        ])
        self.assertEqual(self.client.delete_table_bucket.call_args_list, self.arn_calls)
        self.assertEqual(self.client.get_table_bucket.call_args_list, self.arn_calls * 2)

    def test_never_deletes_an_arn_naming_another_bucket(self):
        self.created[0]['arn'] += '-other'
        with self.assertRaisesRegex(SmokeFailure, 'outside the generated bucket'):
            run(self.client)
        self.client.delete_table_bucket.assert_not_called()

    def test_consistent_wrong_account_is_not_an_independent_identity(self):
        for response in [*self.created, *self.summaries, *self.reads]:
            response['arn'] = response['arn'].replace('123456789012', '999999999999')
            if 'ownerAccountId' in response:
                response['ownerAccountId'] = '999999999999'
        with self.assertRaisesRegex(SmokeFailure, 'account'):
            run(self.client)
        self.client.delete_table_bucket.assert_not_called()

    def test_invalid_second_create_only_cleans_the_first_bucket(self):
        self.created[1]['arn'] += '-other'
        self.client.get_table_bucket.side_effect = [self.reads[0], NotFoundException()]
        with self.assertRaisesRegex(SmokeFailure, 'outside the generated bucket'):
            run(self.client)
        self.assertEqual(self.client.delete_table_bucket.call_args_list, self.arn_calls[:1])
        self.assertEqual(self.client.get_table_bucket.call_args_list, self.arn_calls[:1] * 2)

    def test_get_identity_failure_on_second_bucket_cleans_both(self):
        self.reads[1]['ownerAccountId'] = '000000000000'
        with self.assertRaisesRegex(SmokeFailure, 'different bucket identity'):
            run(self.client)
        self.assertEqual(self.client.delete_table_bucket.call_args_list, self.arn_calls)
        self.assertEqual(self.client.get_table_bucket.call_args_list, self.arn_calls * 2)

    def test_rejects_oversized_page_even_when_it_contains_both_buckets(self):
        self.pages[0]['tableBuckets'] = self.summaries
        with self.assertRaisesRegex(SmokeFailure, 'exceeded maxBuckets'):
            run(self.client)

    def test_rejects_premature_end_of_listing(self):
        self.pages[0].pop('continuationToken')
        with self.assertRaisesRegex(SmokeFailure, 'omitted a created bucket'):
            run(self.client)

    def test_rejects_repeated_token_when_contents_match(self):
        self.pages[1]['continuationToken'] = 'opaque-cursor'
        with self.assertRaisesRegex(SmokeFailure, 'repeated continuationToken'):
            run(self.client)

    def test_rejects_mismatched_fields_in_second_page(self):
        self.pages[1]['tableBuckets'] = [{**self.summaries[0], 'createdAt': None}]
        with self.assertRaisesRegex(SmokeFailure, 'fields that differ'):
            run(self.client)

    def test_duplicate_entries_and_post_delete_status_errors_both_fail(self):
        self.pages[1]['tableBuckets'] = self.pages[0]['tableBuckets']
        self.client.get_table_bucket.side_effect = [*self.reads, NotFoundException(503), NotFoundException()]
        with self.assertRaisesRegex(SmokeFailure, 'duplicate bucket.*HTTP 404'):
            run(self.client)
        self.assertEqual(self.client.delete_table_bucket.call_args_list, self.arn_calls)
        self.assertEqual(self.client.get_table_bucket.call_args_list, self.arn_calls * 2)

    def test_detects_remaining_bucket_and_wrong_modeled_error(self):
        self.client.get_table_bucket.side_effect = [*self.reads, self.reads[0], NotFoundException(code='Other')]
        with self.assertRaisesRegex(SmokeFailure, 'still found the deleted bucket.*unexpected error code'):
            run(self.client)
        self.assertEqual(self.client.delete_table_bucket.call_args_list, self.arn_calls)


if __name__ == '__main__':
    unittest.main()
