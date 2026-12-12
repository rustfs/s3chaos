import unittest
from datetime import datetime, timezone
from unittest.mock import Mock, patch

from protocol.tables.buckets import run, SmokeFailure


class NotFoundException(Exception):
    def __init__(self, status=404, code='NotFoundException'):
        self.response = {'ResponseMetadata': {'HTTPStatusCode': status}, 'Error': {'Code': code}}


class TableBucketTest(unittest.TestCase):
    def setUp(self):
        uuid = self.enterContext(patch('protocol.tables.buckets.uuid4'))
        uuid.return_value.hex = '12345678123456781234567812345678'
        self.name = 'sdk-tables-' + uuid.return_value.hex
        self.arn = 'arn:aws:s3tables:us-east-1:123456789012:bucket/' + self.name
        self.client = Mock()
        self.client.meta.region_name = 'us-east-1'
        self.client.exceptions.NotFoundException = NotFoundException
        self.ok = {'ResponseMetadata': {'HTTPStatusCode': 200}}
        self.client.create_table_bucket.return_value = {**self.ok, 'arn': self.arn}
        self.summary = {'arn': self.arn, 'name': self.name, 'ownerAccountId': '123456789012',
                        'createdAt': datetime(2026, 1, 1, tzinfo=timezone.utc)}
        self.client.get_table_bucket.side_effect = [{**self.ok, **self.summary}, NotFoundException()]
        self.pages = self.client.get_paginator.return_value.paginate
        self.pages.return_value = [{**self.ok, 'tableBuckets': []}, {**self.ok, 'tableBuckets': [self.summary]}]
        self.client.delete_table_bucket.return_value = {'ResponseMetadata': {'HTTPStatusCode': 204}}

    def test_lifecycle_checks_get_list_and_delete_after_create(self):
        result = run(self.client)
        self.assertEqual(result, {'case': 'table-bucket-lifecycle', 'status': 'passed', 'bucket': self.name, 'arn': self.arn})
        self.client.create_table_bucket.assert_called_once_with(name=self.name)
        self.pages.assert_called_once_with(prefix=self.name)
        self.client.delete_table_bucket.assert_called_once_with(tableBucketARN=self.arn)

    def test_never_deletes_an_arn_naming_another_bucket(self):
        self.client.create_table_bucket.return_value['arn'] = self.arn + '-other'
        with self.assertRaisesRegex(SmokeFailure, 'outside the generated bucket'):
            run(self.client)
        self.client.delete_table_bucket.assert_not_called()

    def test_duplicate_entries_and_post_delete_errors_both_fail(self):
        self.pages.return_value = [{**self.ok, 'tableBuckets': [self.summary, self.summary]}]
        self.client.get_table_bucket.side_effect = [{**self.ok, **self.summary}, NotFoundException(503)]
        with self.assertRaisesRegex(SmokeFailure, 'exactly once.*HTTP 404'):
            run(self.client)

    def test_detects_resource_remaining_after_a_successful_delete(self):
        self.client.get_table_bucket.side_effect = [{**self.ok, **self.summary}] * 2
        with self.assertRaisesRegex(SmokeFailure, 'still found the deleted bucket'):
            run(self.client)


if __name__ == '__main__':
    unittest.main()
