"""Keep the reviewed operation inventory and the pinned SDK models in sync."""

import csv
from pathlib import Path
from unittest import TestCase

from botocore.session import Session


class CoverageInventory(TestCase):
    def test_reviewed_rows(self):
        entries = {}
        with (Path(__file__).resolve().parents[1] / 'docs/coverage.csv').open(encoding='utf-8') as src:
            reader = csv.DictReader(src)
            self.assertEqual(reader.fieldnames, [
                'Domain', 'API', 'Reference', 'RustFS_support', 'RustFS_source', 'Existing_case',
                'Additional_checks', 'Normal', 'Errors', 'Bounds', 'Authorization', 'Concurrency',
                'Cross_node', 'Recovery', 'Side_effects'])
            for row in reader:
                self.assertNotIn(None, row)
                self.assertTrue(all(value and value.strip() for value in row.values()), row['API'])
                self.assertTrue(row['Reference'].startswith('https://'))
                self.assertTrue(row['RustFS_source'].startswith('https://github.com/rustfs/rustfs/blob/'))
                domain, name = row['Domain'], row['API']
                names = entries.setdefault(domain, set())
                self.assertNotIn(name, names, domain)
                names.add(name)
                self.assertNotEqual(row['Normal'], '—', name)
                self.assertTrue(any(row[k] != '—' for k in ('Existing_case', 'Additional_checks')), name)

        self.assertEqual(set(entries), {'s3', 'tables', 'iceberg', 'vectors', 'oidc'})
        # RustFS lists both logging operations as deferred in its compatibility fixtures.
        sdk = Session()
        self.assertEqual(entries['vectors'], set(sdk.get_service_model('s3vectors').operation_names)
                         - {'PutVectorBucketLogging', 'GetVectorBucketLogging'})
        self.assertEqual(entries['tables'] - {'PyIceberg', 'Spark', 'DuckDB 1.5.5', 'Trino'},
                         {'CreateTableBucket', 'ListTableBuckets', 'GetTableBucket', 'DeleteTableBucket'})
        s3 = set(sdk.get_service_model('s3').operation_names)
        extensions = {'DeleteBucketLogging', 'DeleteBucketNotificationConfiguration', 'ListObjectsV2WithMetadata',
                      'ListObjectVersionsWithMetadata', 'BucketEngineOperation'}
        self.assertEqual(entries['s3'] - s3, {'PostObject'} | extensions)
        for name in ('PutObject', 'ListObjectsV2', 'CompleteMultipartUpload', 'DeleteObjects', 'ListObjectVersions'):
            self.assertIn(name, entries['s3'])
        for name in ('oidc-services', 'oidc-policy', 'oidc-recovery', 'oidc-expiry'):
            self.assertIn(name, entries['oidc'])
        self.assertTrue(all('/iceberg/v1/' in name for name in entries['iceberg']))
