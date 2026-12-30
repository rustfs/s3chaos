"""The source and destination must both be checked even when an offline operation fails."""

import io
import json
import unittest
from contextlib import contextmanager
from copy import deepcopy
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, Mock, patch

from botocore.exceptions import ClientError

from fault import local_replication as rep
from fault.local_replication import AFTER, CONTROL, check_history
from fault.recovery_data import RecoveryFailure


class ReplicationTargetTest(unittest.TestCase):
    def test_create_target_uses_v5_and_rejects_a_legacy_response(self):
        with (patch.object(rep.http.client, "HTTPConnection") as http,
              patch.dict(rep.os.environ, AWS_ACCESS_KEY_ID="unit-access", AWS_SECRET_ACCESS_KEY="unit-secret")):
            response = http.return_value.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b'"arn:legacy"'
            with self.assertRaisesRegex(RecoveryFailure, "did not return an ARN"):
                rep.configure(Mock(), "localhost:9001", "src", "localhost:9100", "dst", "access", "secret")
            http.assert_called_once_with("localhost:9001", timeout=10)
            sent = http.return_value.request.call_args
            self.assertEqual(sent.args, ("POST", "/rustfs/admin/v5/buckets/src/replicationTargets"))
            self.assertIn("Authorization", sent.kwargs["headers"])
            self.assertEqual(json.loads(sent.kwargs["body"]), {
                "source": {"provider": "S3", "endpoint": "http://localhost:9100", "bucket": "dst"},
                "credentials": {"accessKey": "access", "secretKey": "secret"},
            })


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


def simulate(mutation):
    record, snapshots, servers, calls = {}, [], [], []
    ids = count(1)
    source, target = Mock(), Mock()

    def checkpoint():
        snapshots.append(deepcopy(record))

    @contextmanager
    def fake_server(*args, **kwargs):
        proc = Mock(pid=10 + len(servers))
        proc.poll.return_value = None
        proc.wait.return_value = -9
        servers.append(proc)
        yield proc

    def response(delete=False):
        i = next(ids)
        if i == 2 and mutation == "initial-timeout":
            raise TimeoutError("initial write")
        if i == 5 and mutation.startswith("rejected"):
            raise ClientError({"Error": {"Code": "AccessDenied"},
                               "ResponseMetadata": {"HTTPStatusCode": 403, "RequestId": "rej"}}, "DeleteObject")
        if i == 5 and mutation.startswith("delete-timeout"):
            raise TimeoutError("marker status uncertain")
        return {"VersionId": str(i), "DeleteMarker": delete, "ResponseMetadata": {
            "RequestId": f"receipt{i}", "HTTPStatusCode": 204 if delete else 200,
            "RetryAttempts": 0}}

    def history(s3, bucket, rows, **kwargs):
        calls.append((record["phase"], "source" if s3 is source else "destination", len(rows)))
        if mutation == "delete-timeout-source" and record["phase"] == "recovery" and s3 is source:
            raise OSError("source readback failed")
        if mutation == "offline-read" and record["phase"] == "destination-offline":
            raise TimeoutError("offline read")
        return [{"key": r["key"], "version": r["version"], "delete_marker": r["marker"], "latest": r["latest"]}
                for r in sorted(reversed(rows), key=lambda r: (r["marker"], r["key"]))]

    source.list_object_versions.return_value = {"IsTruncated": False}
    if mutation.endswith("-present"):
        source.list_object_versions.return_value["DeleteMarkers"] = [
            {"Key": rep.EVENT, "VersionId": "5", "IsLatest": True}]
    source.put_object.side_effect = lambda **kwargs: response()
    source.delete_object.side_effect = lambda **kwargs: response(True)
    source.head_object.return_value = {"ReplicationStatus": "COMPLETED" if mutation == "offline-status" else "PENDING"}
    reservations = [MagicMock() for _ in range(4)]
    for i, reservation in enumerate(reservations):
        reservation.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 9100 + i)
    with (TemporaryDirectory() as tmp, patch.object(rep.socket, "socket", side_effect=reservations),
          patch.object(rep, "server", fake_server), patch.object(rep, "client", return_value=source),
          patch.object(rep.boto3, "client", return_value=target), patch.object(rep, "configure", return_value="arn:test"),
          patch.object(rep, "check_history", side_effect=history)):
        try:
            rep.trial(None, Path(tmp), record, checkpoint)
        except Exception as exc:
            error = type(exc).__name__
        else:
            error = None
    return error, record, snapshots, servers, calls


class ReplicationTests(unittest.TestCase):
    def test_destination_restarts_and_confirmed_writes_are_checked(self):
        for case, expected, count in (("normal", None, 6),
                                      ("delete-timeout", "TimeoutError", 4),
                                      ("offline-read", "TimeoutError", 5),
                                      ("offline-status", "RecoveryFailure", 5)):
            with self.subTest(case=case):
                error, record, saved, processes, reads = simulate(case)
                self.assertEqual(error, expected)
                self.assertEqual(len(processes), 3)
                self.assertEqual(len(record["versions"]), count)
                self.assertEqual({len(s["versions"]) for s in saved}, set(range(count + 1)))
                self.assertEqual([(site, size) for _, site, size in reads[-2:]],
                                 [("source", count), ("destination", count - 1)])
                if expected:
                    self.assertEqual(record["failed_phase"], "destination-offline")
                if case == "delete-timeout":
                    self.assertEqual(record["pending"]["readback"], "not_observed")

    def test_unknown_delete_is_observed_without_counting_it_as_acknowledged(self):
        error, record, _, _, reads = simulate("delete-timeout-present")
        self.assertEqual(error, "TimeoutError")
        self.assertEqual(record["pending"]["outcome"], "unknown")
        self.assertEqual(record["pending"]["readback"], "observed")
        self.assertEqual(record["pending"]["version"], "5")
        self.assertEqual(len(record["versions"]), 4)
        self.assertEqual(reads[-2:], [("recovery", "source", 5), ("recovery", "destination", 4)])

    def test_initial_failure_keeps_control_readback_and_does_not_inject_fault(self):
        error, record, _, servers, reads = simulate("initial-timeout")
        self.assertEqual(error, "TimeoutError")
        self.assertEqual(len(servers), 2)
        self.assertEqual(record["failed_phase"], "healthy-replication")
        self.assertEqual(reads, [("healthy-replication", "source", 1), ("healthy-replication", "destination", 0)])

    def test_first_failure_survives_source_error_and_destination_is_still_verified(self):
        error, record, _, _, _ = simulate("delete-timeout-source")
        self.assertEqual(error, "TimeoutError")
        self.assertEqual(record["partial_readback"]["source"]["error"], "OSError")
        self.assertEqual(set(record["partial_readback"]["source"]["versions"]), {"1", "2", "4"})
        self.assertEqual(record["partial_readback"]["destination"]["status"], "passed")

    def test_rejection_is_distinct_from_timeout_and_checked_independently(self):
        for present in (True, False):
            error, record, _, _, _ = simulate("rejected-present" if present else "rejected")
            self.assertEqual(error, "ClientError")
            pending = record["pending"]
            self.assertEqual(pending["outcome"], "rejected")
            self.assertIn("request_id=rej", pending["http"])
            self.assertEqual(pending["readback"], "observed" if present else "not_observed")
            self.assertIs(pending.get("unexpected_effect", False), present)
            self.assertEqual(len(record["versions"]), 4)
