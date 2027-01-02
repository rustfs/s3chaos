"""Exercise quota and ranking checks through botocore serialization and altered archives."""

from contextlib import closing, redirect_stderr
from copy import deepcopy
import io
import json
import os
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import boto3

from . import activity, expiration, index_release, quota, rankings
from .test_activity import ConcurrentCatalog, archive
from .test_lifecycle import Catalog
from .test_storage import DATASET, OLD, NEW


class RankingCatalog(ConcurrentCatalog):
    def execute(self, op, body, url):
        rows = self.indexes.get(body.get("vectorBucketName"), {}).get("rows", {})
        if op == "QueryVectors" and "nextToken" not in body:
            # Keep all matches in the catalog's original snapshot before applying the requested top K.
            original = self.indexes[body["vectorBucketName"]]
            original["rows"] = dict(sorted(rows.items()))
            result = Catalog.execute(self, op, body, url)
            k = body["topK"]
            token = result.get("nextToken")
            if token and k > 100:
                generation, tail = self.queries[token]
                self.queries[token] = generation, tail[:k-100]
            elif token:
                del result["nextToken"]
            result["vectors"] = result["vectors"][:k]
            return result
        if op == "ListVectors":
            if "nextToken" in body:
                return dict(vectors=self.cursors[body["nextToken"]])
            if body["maxResults"] < len(rows):
                page = list(rows.values())
                self.cursors["listing"] = page[100:]
                return dict(vectors=page[:100], nextToken="listing")
        return super().execute(op, body, url)


class QuotaCatalog(ConcurrentCatalog):
    def __init__(self, report):
        super().__init__()
        self.report = report
        self.disks = [None]*4
        self.limits = {}
        self.offset = 0

    def start(self, phase, **kwargs):
        now = time.time_ns()
        self.report["processes"].append(dict(phase=phase, ready_ns=now, start_ns=now-1, request_start=0, pid=46))

    def stop(self):
        now = time.time_ns()
        self.report["processes"][0].update(returncode=0, signal="SIGTERM", stop_requested_ns=now-1, stopped_ns=now)

    def __call__(self, model, params, **kwargs):
        if model.name == "PutVectors" and self.limits.get(OLD) == 1:
            if json.loads(params["body"])["vectorBucketName"] == self.report["bucket"]:
                self.count += 1
                return SimpleNamespace(status_code=402), dict(
                    Error={"Code": "ServiceQuotaExceededException"}, ResponseMetadata=dict(
                        HTTPStatusCode=402, RequestId=f"request-{self.count}", RetryAttempts=0))
        return super().__call__(model=model, params=params, **kwargs)

    def signed(self, endpoint, region, method, path, payload):
        bucket = path.split("/")[-2]
        name = f"buckets/{bucket}/quota"
        revision = '"' + 'b' * 64 + '"'
        assert endpoint == self.report["quota_admin"] and endpoint not in self.report["endpoints"]
        assert path.startswith("/rustfs/admin/v5/" + name)
        if method == "PATCH":
            assert path.endswith("?updateMask=limitBytes%2CreservationProtocol")
            assert payload["reservationProtocol"] == 2 and payload["etag"] == revision and payload["name"] == name
            self.limits[bucket] = int(payload["limitBytes"])
        if method == "POST":
            assert path.endswith("/quota:clear")
            assert payload == {"etag": revision}
            self.limits[bucket] = None
        body = json.dumps(payload).encode() if payload else b""
        request = SimpleNamespace(url=endpoint+path, method=method, headers={"Authorization": "AWS4-HMAC-SHA256 signed"},
                                  body=body)
        value = dict(name=name, etag=revision, mode="UNLIMITED")
        if self.limits.get(bucket):
            value.update(mode="HARD", reservationProtocol=2, limitBytes=str(self.limits[bucket]))
        if path.endswith("/quotaStats"):
            amount = 32000 if self.offset else 580000
            value = dict(name=name+"Stats", limitBytes=str(quota.LIMIT), usedBytes=str(amount), usageState="MEASURED")
        return closing(SimpleNamespace(request=request, status_code=200, close=lambda: None, json=lambda: value))


def quota_archive(release=False):
    data = dict(case=quota.CASE, status="failed", processes=[], binary_sha256="2"*64)
    host = QuotaCatalog(data)
    sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
    with redirect_stderr(io.StringIO()), closing(sdk.client("s3vectors", endpoint_url="http://127.0.0.1:9988")) as node:
        node.meta.events.register_last("before-call.s3vectors", host)

        def exercise(a):
            quota.exercise(a, host)
            data["private_disks_removed"] = True

        wall = time.time_ns

        def wait(a, server, label, seconds):
            if server:
                server.offset = seconds+1

        def objects(server):
            key = "a" if server.offset else "b"
            return [dict(slot=i, key=f"{bucket}/.rustfs-table/{DATASET}/dataset/data/{key}.lance", size=512)
                    for bucket in (OLD, NEW) for i in range(4)]

        with (patch.object(quota, "volumes", side_effect=[[OLD], [OLD, NEW]]),
              patch("protocol.oidc.access.signed", host.signed), patch.dict(os.environ, {quota.OPTION: str(int(release))}),
              patch.object(expiration, "objects", objects), patch.object(expiration, "wait", wait),
              patch.object(time, "time_ns", lambda: wall()+host.offset*10**9)):
            activity.run([node], data, quota.PREFIX, exercise, quota.complete, count=1)
    return json.loads(json.dumps(data))


class QuotaRankingTests(unittest.TestCase):
    def test_quota_target_response_and_isolation(self):
        data = quota_archive()
        self.assertEqual(data["status"], "passed", (data.get("failure"), list(data["checks"])[-3:]))
        self.assertTrue(quota.complete(data))
        self.assertFalse(index_release.complete(data))
        self.assertNotIn("observe_index_release", data)
        for key, field, value in (("restrict-PATCH", "reservation_protocol", 1),
                                  ("restrict-GET", "bucket", NEW), ("control-unchanged", "quota", 1)):
            altered = deepcopy(data)
            altered["checks"][key]["result"][0]["response"][field] = value
            self.assertFalse(quota.complete(altered))
        for label in ("after-denial-0-get", "control-0-list", "restored-0-query"):
            altered = deepcopy(data)
            altered["checks"][label]["result"][0]["response"]["vectors"].pop()
            self.assertFalse(quota.complete(altered))
        for key in ("limit-unchanged", "lift-GET", "denied-0"):
            altered = deepcopy(data)
            del altered["checks"][key]
            self.assertFalse(quota.complete(altered))

    def test_release_requires_real_age_and_lower_usage(self):
        data = quota_archive(release=True)
        self.assertEqual(data["status"], "passed", (data.get("failure"), list(data["checks"])[-3:]))
        self.assertTrue(quota.complete(data))
        self.assertFalse(index_release.complete(data))
        for key in ("denied-0", "restored-0-list", "after-release-0", "current-0-age-ns",
                    "refilled-300", "release-files-0"):
            altered = deepcopy(data)
            del altered["checks"][key]
            self.assertFalse(quota.complete(altered))
        altered = deepcopy(data)
        altered["checks"]["after-release-0"]["result"][0]["response"].update(
            current_usage=600000, remaining_quota=quota.LIMIT-600000)
        self.assertFalse(quota.complete(altered))

    def test_rankings_and_retained_snapshots(self):
        data = archive(rankings, RankingCatalog())
        self.assertEqual(data["status"], "passed", (data.get("failure"), list(data["checks"])[-3:]))
        self.assertTrue(rankings.complete(data))
        rounded = deepcopy(data)
        remote = rounded["checks"]["original-0-neighbors-4"]["result"][0]["response"]["vectors"][1]
        remote["distance"] = 1144.8668
        self.assertTrue(rankings.complete(rounded))
        remote["distance"] = 1144.867
        self.assertFalse(rankings.complete(rounded))
        for key in ("original-0-neighbors-0", "ranked-last", "replayed-2-neighbors-1"):
            altered = deepcopy(data)
            rows = altered["checks"][key]["result"][0]["response"]["vectors"]
            rows[0], rows[1] = rows[1], rows[0]
            self.assertFalse(rankings.complete(altered))
        for key in ("snapshot-last", "removed-3-inventory", "promoted-2-batch-100"):
            altered = deepcopy(data)
            altered["checks"][key]["result"][0]["response"]["vectors"][0]["metadata"]["group"] = "stale"
            self.assertFalse(rankings.complete(altered))
