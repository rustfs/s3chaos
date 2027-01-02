"""Reject reports missing physical release, elapsed time, quota isolation or sibling data."""

from contextlib import closing, redirect_stderr
from copy import deepcopy
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import time
import unittest
from unittest.mock import patch

import boto3

from . import activity, expiration, index_release, quota
from .qualification import worker
from .test_quota_rankings import QuotaCatalog
from .test_recovery import RecoveryCatalog
from .test_storage import DATASET, OLD, NEW


def archive(failed_phase=None, *, collected=True):
    data = dict(case=index_release.CASE, status="failed", processes=[], binary_sha256="2"*64)
    host = RecoveryCatalog(None, data)
    host.start = lambda phase, **kwargs: RecoveryCatalog.start(host, phase)
    host.disks = [None]*4
    host.offset = 0
    quotas = QuotaCatalog(data)
    sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
    with redirect_stderr(io.StringIO()), closing(sdk.client("s3vectors", endpoint_url="http://127.0.0.1:9988")) as node:
        node.meta.events.register_last("before-call.s3vectors", host)

        def exercise(a):
            index_release.exercise(a, host)
            for event in data["processes"]:
                if event["phase"] == failed_phase:
                    event["returncode"] = 1
            data["private_disks_removed"] = True

        wall = time.time_ns

        def wait(a, server, label, seconds):
            if server:
                server.offset = seconds+1

        def signed(endpoint, region, method, path, payload):
            quotas.offset = host.offset if path.split("/")[-2] == NEW else 0
            return quotas.signed(endpoint, region, method, path, payload)

        files = [dict(slot=i, key=f"{NEW}/.rustfs-table/{DATASET}/dataset/data/abc.lance", size=512) for i in range(4)]
        removed = [dict(object_types={}, pending_records=0, present=False) for _ in range(4)]
        with (patch.object(quota, "volumes", side_effect=[[OLD], [OLD, NEW]]),
              patch("protocol.oidc.access.signed", signed),
              patch.object(expiration, "objects", return_value=files), patch.object(expiration, "wait", wait),
              patch.object(index_release, "dataset_remaining", side_effect=[[8]*4, [0 if collected else 1]*4]),
              patch.object(index_release, "bucket_remaining", return_value=removed),
              patch.object(time, "time_ns", lambda: wall()+host.offset*10**9)):
            with worker(data):
                activity.run([node], data, index_release.PREFIX, exercise,
                             lambda result: quota.inspect_run(result, index_release.complete), count=1)
    return json.loads(json.dumps(data))


class IndexReleaseTests(unittest.TestCase):
    def test_payload_without_metadata_prevents_early_release(self):
        with TemporaryDirectory() as root:
            host = SimpleNamespace(disks=[Path(root) / str(i) for i in range(4)])
            folder = host.disks[2] / OLD / ".rustfs-table" / DATASET / "data"
            folder.mkdir(parents=True)
            (folder / "part.1").write_bytes(b"pending")
            self.assertEqual(index_release.dataset_remaining(host, OLD, DATASET), [0, 0, 1, 0])
            (folder / "part.1").unlink()
            self.assertEqual(index_release.dataset_remaining(host, OLD, DATASET), [0]*4)

    def test_isolated_cleanup_and_metering(self):
        data = archive()
        self.assertEqual(data["status"], "passed", (data.get("failure"), list(data["checks"])[-5:]))
        self.assertTrue(index_release.complete(data))
        self.assertFalse(quota.complete(data))
        self.assertEqual([p["phase"] for p in data["processes"]], list(index_release.PHASES))
        changed = deepcopy(data)
        for key in ("stop_requested_ns", "stopped_ns"):
            changed["processes"][0][key] -= 120 * 10**9
        for key in ("start_ns", "ready_ns"):
            changed["processes"][1][key] -= 120 * 10**9
        self.assertTrue(index_release.recovery.windows(changed, index_release.PHASES))
        self.assertFalse(index_release.complete(changed))
        for pos in (0, 1):
            changed = deepcopy(data)
            changed["processes"][pos]["returncode"] = 1
            self.assertFalse(index_release.complete(changed))
        for key in ("index-collection-0-live-age-ns", "bulk-measured", "independent-after-0", "bulk-files"):
            changed = deepcopy(data)
            del changed["checks"][key]
            self.assertFalse(index_release.complete(changed))
        changed = deepcopy(data)
        changed["checks"]["bucket-collection-0"]["result"][2]["pending_records"] = 1
        self.assertFalse(index_release.complete(changed))
        changed = deepcopy(data)
        changed["checks"]["index-collection-0"]["result"][1] = 3
        self.assertFalse(index_release.complete(changed))
        changed = deepcopy(data)
        usage = changed["checks"]["independent-after-0"]["result"][0]["response"]
        usage.update(current_usage=180000, remaining_quota=quota.LIMIT-180000)
        self.assertFalse(index_release.complete(changed))
        for label in ("bulk-verified-1000", "sibling-after-0-list", "independent-final-300"):
            changed = deepcopy(data)
            changed["checks"][label]["result"][0]["response"]["vectors"].pop()
            self.assertFalse(index_release.complete(changed))

    @patch.object(index_release, "POLLS", 1)
    def test_retained_index_fails_even_when_the_bucket_is_reclaimed(self):
        report = archive(collected=False)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["checks"]["index-release"]["status"], "failed")
        self.assertFalse(report["checks"]["index-release"]["result"]["index_files_removed"])
        self.assertTrue(report["checks"]["index-release"]["result"]["bucket_removed"])
        self.assertEqual(report["cleanup"], "passed")

    def test_shutdown_failures_keep_the_collection_and_cleanup_evidence(self):
        for phase in index_release.PHASES:
            with self.subTest(phase=phase):
                data = archive(failed_phase=phase)
                self.assertEqual(data["status"], "failed")
                self.assertEqual(data["failure"]["phase"], "shutdown")
                self.assertEqual(data["failure"]["process"], phase)
                self.assertEqual(data["failure"]["returncode"], 1)
                record = next(p for p in data["processes"] if p["phase"] == phase)
                self.assertEqual(data["failure"]["pid"], record["pid"])
                self.assertTrue(data["checks"]["index-release"]["result"]["bucket_removed"])
                self.assertTrue(data["private_disks_removed"])
                self.assertEqual(data["cleanup"], "passed")
                self.assertFalse(index_release.complete(data))
