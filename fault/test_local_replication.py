import io
import unittest
from unittest.mock import Mock

from botocore.exceptions import ClientError

from fault.local_replication import AFTER, CONTROL, check_history
from fault.recovery_data import RecoveryFailure


class ReplicationReadbackTest(unittest.TestCase):
    def setUp(self):
        self.history = [{"key": AFTER, "version": str(i), "latest": i == 2, "body": f"body{i}", "marker": False}
                        for i in (1, 2)]
        self.s3 = Mock()
        self.s3.list_object_versions.return_value = {
            "IsTruncated": False, "Versions": [{"Key": AFTER, "VersionId": str(i), "IsLatest": i == 2} for i in (2, 1)]}
        self.s3.head_object.return_value = {"ReplicationStatus": "REPLICA"}

    def read(self, Bucket, Key, VersionId=None):
        if Key == CONTROL:
            raise ClientError({"ResponseMetadata": {"HTTPStatusCode": 404}, "Error": {"Code": "NoSuchKey"}}, "GetObject")
        version = VersionId or "2"
        return {"VersionId": version, "Body": io.BytesIO(f"body{version}".encode())}

    def test_reads_latest_and_excluded_key(self):
        self.s3.get_object.side_effect = self.read
        check_history(self.s3, "bucket", self.history, replica=True)
        self.s3.get_object.assert_any_call(Bucket="bucket", Key=AFTER)
        self.s3.get_object.assert_any_call(Bucket="bucket", Key=CONTROL)

    def test_rejects_reversed_history(self):
        self.s3.list_object_versions.return_value["Versions"].reverse()
        with self.assertRaisesRegex(RecoveryFailure, "version history differs"):
            check_history(self.s3, "bucket", self.history, replica=True)

    def test_rejects_stale_default_get(self):
        def stale(Bucket, Key, VersionId=None):
            return self.read(Bucket, Key, VersionId or "1")
        self.s3.get_object.side_effect = stale
        with self.assertRaisesRegex(RecoveryFailure, "current version differs"):
            check_history(self.s3, "bucket", self.history, replica=True)

    def test_rejects_unlisted_copy_of_excluded_key(self):
        def leaked(Bucket, Key, VersionId=None):
            return self.read(Bucket, AFTER if Key == CONTROL else Key, VersionId)
        self.s3.get_object.side_effect = leaked
        with self.assertRaisesRegex(RecoveryFailure, "unexpectedly succeeded"):
            check_history(self.s3, "bucket", self.history, replica=True)
