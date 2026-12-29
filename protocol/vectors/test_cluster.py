"""Adversarial replay of private erasure-set membership, IAM races, quorum and snapshot checks."""

from contextlib import ExitStack, closing, nullcontext, redirect_stderr
from copy import deepcopy
import io
import json
from pathlib import Path
import signal
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit
from uuid import uuid4

import boto3

from . import activity, cluster, interruptions
from .readback import digest
from .test_accounts import AccountCatalog
from .test_storage import DATASET, NEW, OLD


class ClusterCatalog(AccountCatalog):
    def __init__(self, report, endpoint, directory):
        super().__init__(report, endpoint)
        self.disks = [directory]
        (directory / OLD).mkdir()
        members = [str(uuid4()) for _ in range(4)]
        self.identity = dict(deployment=str(uuid4()), disks_in_node_order=members, erasure_set=members)
        self.pids = [10, 20, 30, 40]
        self.offline = False
        self.building = False

    def start(self, members, *, maintenance=True):
        for i in members:
            self.pids[i] += 1
        if self.offline:
            self.building = False
        self.offline = False
        now = time.time_ns()
        self.process.pid = self.pids[0]
        return dict(start_ns=now-1, ready_ns=now, members=list(members), pids=self.pids.copy(), identity=self.identity,
                    maintenance=maintenance)

    def stop(self, members, abrupt):
        self.offline = abrupt and len(members) > 1
        stopped = [dict(member=i, pid=self.pids[i], returncode=-9 if abrupt else 0) for i in members]
        now = time.time_ns()
        return dict(start_ns=now-1, stopped_ns=now, members=stopped)

    def __call__(self, **event):
        if self.offline and event["model"].name == "PutVectors":
            self.count += 1
            return SimpleNamespace(status_code=503), dict(Error={"Code": "ServiceUnavailableException"},
                ResponseMetadata=dict(HTTPStatusCode=503, RequestId=f"request-{self.count}", RetryAttempts=0))
        return super().__call__(**event)

    def execute(self, op, body, url):
        name, index = body.get("vectorBucketName"), body.get("indexName")
        if op == "ListIndexes":
            if name not in self.buckets:
                return 404
            return dict(indexes=[{k: table[name]["info"][k] for k in ("indexName", "indexArn", "creationTime")}
                                 for _, table in sorted(self.tables.items())])
        if op == "ListVectors":
            rows = (self.cursors[body["nextToken"]] if "nextToken" in body else
                    list(self.tables[index][name]["rows"].values()))
            page = dict(vectors=rows[:body["maxResults"]])
            if len(rows) > body["maxResults"]:
                page["nextToken"] = f"listing-{self.count}"
                self.cursors[page["nextToken"]] = rows[body["maxResults"]:]
            return page
        if op == "UpdateMetadataConfiguration":
            self.building = index == "text"
        if op == "QueryVectors" and "queryTexts" in body:
            if self.offline:
                return 400
            term = body["queryTexts"][0]["text"]
            return dict(vectors=[dict(key=row["key"], metadata=row["metadata"])
                                 for row in self.tables[index][name]["rows"].values() if row["metadata"]["body"] == term])
        result = super().execute(op, body, url)
        if op == "GetIndex" and self.building and index == "text":
            info = deepcopy(result["index"])
            info["metadataConfiguration"]["textSearchConfigurations"][0]["status"] = "BUILDING"
            return dict(index=info)
        return result

    def crash(self, a, host, process, operation, params, anchor):
        scope = "3"*64
        now = time.time_ns()
        host.report["processes"][-1].update(returncode=-signal.SIGKILL, stopped_ns=now+5)
        if operation == "DeleteVectorBucket":
            marker = f"{interruptions.PENDING}{scope}/{NEW}/{DATASET}.json/xl.meta"
            storage = dict(before=[anchor, NEW], marker=marker, physical=NEW)
        else:
            root = f"{anchor}/.rustfs-table/{DATASET}/dataset/"
            storage = dict(before=[anchor], physical=anchor, marker=root+"_deletions/0-2-13.bin/xl.meta",
                           seed=root+"data/abc.lance/xl.meta")
        self.execute(operation, params, urlsplit("/"+operation))
        return dict(start_ns=now, sent_ns=now+1, observed_ns=now+2, paused_ns=now+3, kill_ns=now+4,
                    disconnected_ns=now+6, disconnect="RemoteDisconnected", pid=process.pid, operation=operation,
                    binding_present=True, scope=scope, marker_sha256="1"*64, marker_size=10, method="POST",
                    path="/"+operation, node=host.endpoint, body_sha256=digest(**params), **storage)


def archive(backend_type=ClusterCatalog, scenario=cluster):
    data = dict(case=scenario.CASE, status="failed", binary_sha256="f"*64)
    sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
    with redirect_stderr(io.StringIO()), ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        endpoints = [f"http://127.0.0.1:998{i}" for i in range(4)]
        nodes = [stack.enter_context(closing(sdk.client("s3vectors", endpoint_url=url))) for url in endpoints]
        backend = backend_type(data, endpoints[0], directory)
        for node in nodes:
            node.meta.events.register_last("before-call.s3vectors", backend)
        request = SimpleNamespace(headers={"Authorization": "AWS4-HMAC-SHA256 fixture"})
        response = SimpleNamespace(status_code=200, request=request)

        def exercise(a):
            scenario.exercise(a, backend)
            data["private_disks_removed"] = True

        with patch("protocol.oidc.access.signed", return_value=nullcontext(response)), patch.object(
                boto3, "client", backend.client), patch.object(interruptions, "crash", backend.crash):
            activity.run(nodes, data, scenario.PREFIX, exercise, scenario.complete, observe_unavailable=True)
    return json.loads(json.dumps(data))


class ClusterTests(unittest.TestCase):
    def test_early_exit_and_timeout_do_not_hide_other_members(self):
        processes = [Mock(pid=i+1) for i in cluster.MEMBERS]
        for i, process in enumerate(processes):
            process.poll.return_value = 1 if i == 0 else None
            process.wait.return_value = 1 if i == 0 else 0
        processes[1].wait.side_effect = [subprocess.TimeoutExpired("test", 30), -signal.SIGKILL]
        host = SimpleNamespace(nodes=[SimpleNamespace(process=p, launched_ns=1) for p in processes])
        with patch.object(cluster.recovery, "shutdown_errors", return_value=[]):
            record = cluster.Cluster.stop(host, cluster.MEMBERS, False)
        self.assertEqual([r["returncode"] for r in record["members"]], [1, -9, 0, 0])
        self.assertTrue(record["members"][0]["early_exit"])
        self.assertTrue(record["members"][1]["timeout"])
        processes[0].terminate.assert_not_called()
        processes[1].kill.assert_called_once()
        processes[3].terminate.assert_called_once()

    @patch.object(cluster, "TEXT_SIZE", 17)
    @patch.object(cluster, "PAGE", 5)
    def test_initial_bucket_deletion_error_survives_peer_cleanup(self):
        class Unavailable(ClusterCatalog):
            failed = False

            def __call__(self, **event):
                if event["model"].name == "DeleteVectorBucket" and not self.failed:
                    query = json.loads(event["params"]["body"])
                    if query["vectorBucketName"] == self.data["bucket"]:
                        self.failed = True
                        self.count += 1
                        return SimpleNamespace(status_code=503), dict(
                            Error={"Code": "ServiceUnavailableException", "Message": "Vector Catalog operation failed"},
                            ResponseMetadata=dict(HTTPStatusCode=503, RequestId=f"request-{self.count}", RetryAttempts=0))
                return super().__call__(**event)

        result = archive(Unavailable)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["cleanup"], "passed")
        self.assertEqual(result["failure"]["http_status"], 503)
        event, = [r for r in result["requests"] if r["request_id"] == result["failure"]["request_id"]]
        self.assertEqual(event["error_category"], "catalog")
        self.assertNotIn("Vector Catalog operation failed", json.dumps(event))
        checks = result["checks"]
        self.assertEqual(checks["release-main-0"]["status"], "failed")
        self.assertEqual(checks["release-main-1"]["status"], "passed")
        self.assertEqual(checks["release-main-0"]["result"][0]["http_status"], 503)
        self.assertEqual(checks["release-main-1"]["result"][0]["http_status"], 200)
        self.assertIn("release-main-1-owner", checks)
        self.assertIn("shutdown", checks)
        result.update(status="passed")
        del result["failure"]
        self.assertFalse(cluster.complete(result))

    @patch.object(cluster, "TEXT_SIZE", 17)
    @patch.object(cluster, "PAGE", 5)
    def test_recovery_and_membership(self):
        data = archive()
        self.assertEqual(data["status"], "passed", (data.get("failure"), list(data["checks"])[-4:]))
        self.assertTrue(cluster.complete(data))
        for label in ("startup", "restart-DeleteVectors", "restore-quorum"):
            for key in ("members", "identity", "pids", "ready_ns", "maintenance"):
                altered = deepcopy(data)
                altered["checks"][label]["result"][key] = None
                self.assertFalse(cluster.complete(altered))
        for label in ("lost-quorum", "shutdown"):
            altered = deepcopy(data)
            altered["checks"][label]["result"]["members"][0]["returncode"] = 1
            self.assertFalse(cluster.complete(altered))
        for label in ("quorum-blocked", "text-tail-1", "text-recovered-3", "restored-3-indexes",
                      "same-name", "retry-rows", "peer-retry"):
            altered = deepcopy(data)
            rid = altered["checks"][label]["result"][-1]["request_id"]
            record = next(r for r in altered["requests"] if r["request_id"] == rid)
            record["node"] = next(n for n in data["endpoints"] if n != record["node"])
            self.assertFalse(cluster.complete(altered))
        altered = deepcopy(data)
        altered["checks"]["text-tail-1"]["result"][0]["response"]["vectors"].pop()
        self.assertFalse(cluster.complete(altered))


    @patch.object(cluster, "TEXT_SIZE", 17)
    @patch.object(cluster, "PAGE", 5)
    @patch.dict(cluster.os.environ, {cluster.EXTENDED: "0"})
    def test_backfill_timeout_remains_failed_after_cleanup(self):
        wait = cluster.wait_text
        with patch.object(cluster, "wait_text", side_effect=lambda a, label, *args, **kw:
                          False if label == "rebuilding" else wait(a, label, *args, **kw)):
            result = archive()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["cleanup"], "passed")
        self.assertEqual(result["checks"]["recovered-active"], {"status": "failed", "result": False})
        self.assertEqual(result["checks"]["release-main-0"]["status"], "passed")
        self.assertEqual(result["checks"]["shutdown"]["status"], "passed")
        self.assertFalse(cluster.complete(result))

    @patch.object(cluster, "TEXT_SIZE", 17)
    @patch.object(cluster, "PAGE", 5)
    @patch.dict(cluster.os.environ, {cluster.EXTENDED: "1"})
    def test_retained_snapshot_precedes_extended_lease_wait(self):
        class DelayedCluster(ClusterCatalog):
            remaining = 0

            def start(self, members, **kwargs):
                active = super().start(members, **kwargs)
                if members == cluster.OFFLINE:
                    self.remaining = 396
                return active

            def execute(self, op, body, url):
                if op == "GetIndex" and body.get("indexName") == "text" and self.remaining:
                    self.remaining -= 1
                    self.building = self.remaining > 0
                return super().execute(op, body, url)

        pause = time.sleep
        with patch.object(cluster.time, "sleep", side_effect=lambda n: None if n == 1 else pause(n)):
            report = archive(DelayedCluster)
        self.assertTrue(cluster.complete(report), report.get("failure"))
        checks = list(report["checks"])
        self.assertLess(checks.index("text-tail-1"), checks.index("rebuilding-state-391"))
        changed = deepcopy(report)
        changed["extended_lease"] = False
        self.assertFalse(cluster.complete(changed))
