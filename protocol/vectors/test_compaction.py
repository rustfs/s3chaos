"""Exercise compaction evidence with private fixture files and real SDK serialization."""

from contextlib import ExitStack, closing, redirect_stderr
from copy import deepcopy
import io
import json
from pathlib import Path
import signal
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

import boto3

from . import activity, compaction
from .test_activity import SessionsCatalog
from .test_cluster import ClusterCatalog
from .test_storage import OLD, DATASET


class RewriteCatalog(ClusterCatalog):
    marker = "merged.lance"
    issue = SessionsCatalog.issue
    client = SessionsCatalog.client

    def __init__(self, data, endpoint, directory):
        super().__init__(data, endpoint, directory)
        self.claims = {}
        self.disks = [directory / f"member-{i}" for i in range(4)]
        self.nodes = [SimpleNamespace(process=SimpleNamespace(pid=pid+1)) for pid in self.pids]
        self.commit = str(uuid4())
        for i in range(compaction.FRAGMENTS):
            self.write(f"data/file-{i}.lance", b"seed")
        self.versions(1, compaction.FRAGMENTS+1)

    def execute(self, op, body, url):
        reply = super().execute(op, body, url)
        if op == "QueryVectors" and "nextToken" in reply:
            if body["topK"] <= 100:
                del reply["nextToken"]
            else:
                token = reply["nextToken"]
                generation, tail = self.queries[token]
                self.queries[token] = generation, tail[:body["topK"]-100]
        return reply

    def write(self, key, content):
        for disk in self.disks:
            folder = disk / OLD / ".rustfs-table" / DATASET / "dataset" / key
            folder.mkdir(parents=True, exist_ok=True)
            (folder/"xl.meta").write_bytes(content)

    def versions(self, first, last):
        for i in range(first, last+1):
            self.write(f"_versions/{self.commit}/{i}.manifest", self.marker.encode())

    def launch(self, node, *, maintenance):
        self.offline = False
        self.pids[3] += 1
        self.write("data/"+self.marker, b"merge")
        node.process = SimpleNamespace(pid=self.pids[3], poll=lambda: None, send_signal=self.control)

    def control(self, action):
        if action == signal.SIGCONT:
            self.write("data/update.lance", b"put")
            self.versions(compaction.FRAGMENTS+2, compaction.FRAGMENTS+5)


def archive(backend_type=RewriteCatalog, case=compaction.CASE):
    data = dict(case=case, status="failed", binary_sha256="e"*64)
    sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
    with redirect_stderr(io.StringIO()), ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        endpoints = [f"http://127.0.0.1:993{i}" for i in range(4)]
        nodes = [stack.enter_context(closing(sdk.client("s3vectors", endpoint_url=url))) for url in endpoints]
        backend = backend_type(data, endpoints[0], directory)
        for node in nodes:
            node.meta.events.register_last("before-call.s3vectors", backend)

        def exercise(a):
            compaction.exercise(a, backend)
            data["private_disks_removed"] = True

        with patch.object(compaction.os, "waitpid", return_value=(42, signal.SIGSTOP << 8 | 127)), patch(
                "fault.local_cluster.wait_ready"), patch("fault.local_cluster.erasure_set", return_value=backend.identity):
            with patch.object(boto3, "client", backend.client):
                activity.run(nodes, data, compaction.PREFIX, exercise, compaction.complete, observe_unavailable=True)
    return json.loads(json.dumps(data))


class CompactionTests(unittest.TestCase):
    @patch.object(compaction, "BATCH", 18)
    def test_listing_error_preserves_ranked_continuation_and_current_reads(self):
        class FailedListing(RewriteCatalog):
            def __call__(self, **event):
                if event["model"].name == "ListVectors" and "nextToken" in json.loads(event["params"]["body"]):
                    return SimpleNamespace(status_code=500), dict(Error={"Code": "InternalServerException"},
                        ResponseMetadata=dict(HTTPStatusCode=500, RequestId="listing-error", RetryAttempts=0))
                return super().__call__(**event)

            def stop(self, members, abrupt):
                record = super().stop(members, abrupt)
                if not abrupt:
                    record["members"][1].update(returncode=1, shutdown_errors=["StorageUnavailable"])
                return record

        report = archive(FailedListing)
        self.assertEqual(report["status"], "failed")
        self.assertFalse(compaction.complete(report))
        self.assertEqual(report["failure"]["http_status"], 500)
        self.assertEqual(report["failure"]["request_id"], "listing-error")
        self.assertEqual(report["checks"]["list-continuation"]["status"], "failed")
        self.assertEqual(report["checks"]["committed"]["status"], "passed")
        self.assertEqual(report["checks"]["shutdown"]["status"], "failed")
        shutdown = report["checks"]["shutdown"]["result"]
        self.assertEqual(shutdown["members"][1]["shutdown_errors"], ["StorageUnavailable"])
        self.assertGreater(shutdown["start_ns"], report["requests"][-1]["end_ns"])
        self.assertEqual(report["cleanup"], "passed")
        for label in ("ranked-last", "ranked-current", "all-2", "nearest-3"):
            self.assertIn(label, report["checks"])

        with patch.object(compaction, "check_ranking", side_effect=ValueError("query cursor failed")):
            both = archive(FailedListing)
        self.assertEqual(both["failure"]["request_id"], "listing-error")
        self.assertEqual(both["checks"]["ranked-continuation"]["status"], "failed")
        self.assertEqual(both["checks"]["shutdown"]["status"], "failed")

        class CleanupError(FailedListing):
            def execute(self, op, body, url):
                return 409 if op == "DeleteVectorBucket" else super().execute(op, body, url)

        failed = archive(CleanupError)
        self.assertEqual(failed["cleanup"], "failed")
        self.assertEqual(failed["checks"]["list-continuation"]["result"]["request_id"], "listing-error")
        self.assertNotIn("shutdown", failed["checks"])
        self.assertEqual(failed["checks"]["committed"]["status"], "passed")
        committed = compaction.committed
        with patch.object(compaction, "committed", lambda *args: dict(committed(*args), references=[])):
            failed = archive(CleanupError)
        self.assertEqual(failed["cleanup"], "failed")
        self.assertEqual(failed["checks"]["committed"]["status"], "failed")
        self.assertEqual(failed["checks"]["list-continuation"]["result"]["request_id"], "listing-error")

    @patch.object(compaction, "BATCH", 18)
    def test_missing_reference_fails_publication_even_with_a_clean_stop(self):
        committed = compaction.committed

        def missing_reference(*args):
            return dict(committed(*args), references=[])

        with patch.object(compaction, "committed", missing_reference):
            report = archive()
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["checks"]["committed"]["status"], "failed")
        self.assertEqual(report["checks"]["shutdown"]["status"], "passed")
        self.assertEqual(report["failure"]["merged_references"], 0)

    @patch.object(compaction, "BATCH", 18)
    def test_merged_file_and_recovered_rows(self):
        report = archive()
        self.assertEqual(report["status"], "passed", (report.get("failure"), list(report["checks"])[-5:]))
        self.assertTrue(compaction.complete(report))
        for field in ("paused_ns", "marker_size", "pid", "maintenance", "marker"):
            changed = deepcopy(report)
            changed["checks"]["rewrite"]["result"][field] = None
            self.assertFalse(compaction.complete(changed))
        tail = report["checks"]["ranked-last"]["result"][0]["response"]["vectors"]
        self.assertTrue(set(compaction.REMOVED+["row-0000"]) <= {r["key"] for r in tail})
        for label in ("last", "all-2", "point-1-0", "nearest-3", "ranked-first", "ranked-last", "ranked-current",
                      "source-0", "source-100"):
            changed = deepcopy(report)
            changed["checks"][label]["result"][0]["response"]["vectors"].pop()
            self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        rid = changed["checks"]["ranked-last"]["result"][0]["request_id"]
        request = next(r for r in changed["requests"] if r["request_id"] == rid)
        request["session_id"] = "0"*64
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["ranked-first"]["result"][0]["next_request_sha256"] = "a"*64
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["resumed"]["result"] = report["checks"]["rewrite"]["result"]["paused_ns"]
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["committed"]["result"]["references"] = []
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["rewrite"]["result"]["pending"][1]["versions"].pop()
        self.assertFalse(compaction.complete(changed))

    @patch.object(compaction, "BATCH", 18)
    def test_replacement_after_a_conflict_needs_a_new_file_and_two_new_versions(self):
        class Conflict(RewriteCatalog):
            def control(self, action):
                if action == signal.SIGCONT:
                    self.write("data/update.lance", b"write")
                    self.marker = "update.lance"
                    self.versions(compaction.FRAGMENTS+2, compaction.FRAGMENTS+3)

        inventory = compaction.inventory

        def observe(host):
            items = inventory(host)
            if host.marker == "update.lance":
                host.marker = "retry.lance"
                host.write("data/retry.lance", b"second rewrite")
                host.versions(compaction.FRAGMENTS+4, compaction.FRAGMENTS+5)
            return items

        with patch.object(compaction, "inventory", observe):
            report = archive(Conflict)
        self.assertTrue(compaction.complete(report), report.get("failure"))
        result = report["checks"]["committed"]["result"]
        self.assertEqual({ref["marker"] for ref in result["references"]}, {"retry.lance"})
        for name in ("update.lance", "missing.lance"):
            changed = deepcopy(report)
            changed["checks"]["committed"]["result"]["references"][0]["marker"] = name
            self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["committed"]["result"]["settled"] = result["files"]
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["committed"]["result"]["observed_ns"] = result["finished_ns"]
        self.assertFalse(compaction.complete(changed))

    @patch.object(compaction, "BATCH", 18)
    def test_control_omits_mutations_and_requires_a_clean_stop(self):
        report = archive(case=compaction.CONTROL)
        self.assertTrue(compaction.complete(report), report.get("failure"))
        self.assertEqual(len(report["checks"]["concurrent"]["result"]), 3)
        changed = deepcopy(report)
        changed["case"] = compaction.CASE
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["control"] = False
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["shutdown"]["result"]["members"][3]["shutdown_errors"] = ["Conflict"]
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["shutdown"]["result"]["members"][3]["returncode"] = 1
        self.assertFalse(compaction.complete(changed))
