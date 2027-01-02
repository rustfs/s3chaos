"""Replay scored query snapshots, process changes and stale continuations through real SDK serializers."""

from copy import deepcopy
import json
import unittest

from protocol import qualification
from . import query_recovery as case
from .test_cluster import ClusterCatalog, archive


class QueryCatalog(ClusterCatalog):
    def execute(self, op, body, url):
        if op != "QueryVectors":
            return super().execute(op, body, url)
        bucket = body["vectorBucketName"]
        if "policy" in self.buckets[bucket]:
            return 403
        table = self.tables[body["indexName"]][bucket]
        if "nextToken" in body:
            generation, tail = self.queries[body["nextToken"]]
            if generation != table["generation"]:
                return 400
            return dict(distanceMetric="euclidean", vectors=tail)
        term = body["queryTexts"][0]["text"]
        hits = [row for row in table["rows"].values() if term in row["metadata"]["body"].split()]
        hits.sort(key=lambda row: len(row["metadata"]["body"]))
        matches = []
        for i, row in enumerate(hits[:body["topK"]]):
            match = dict(key=row["key"], metadata=row["metadata"])
            if body.get("returnScores"):
                score = {"metadataKey": "body", "score": 1.0 / (i+1)}
                match["scores"] = dict(bm25Scores=[score])
                if "queryVector" in body:
                    match["distance"] = row["data"]["float32"][0]
                    match["scores"].update(vectorDistance=match["distance"], fused=2.0/(i+61))
            matches.append(match)
        reply = dict(distanceMetric="euclidean", vectors=matches[:100])
        if len(matches) > 100:
            token = f"private-cursor-{self.count}"
            self.queries[token] = table["generation"], matches[100:]
            reply.update(nextToken=token)
        return reply


def receipt(data, label, index=0):
    item = data["checks"][label]["result"][index]
    return next(r for r in data["requests"] if r["request_id"] == item["request_id"])


class RecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = archive(QueryCatalog, case)
        if cls.report["status"] != "passed":
            raise AssertionError((cls.report.get("failure"), list(cls.report["checks"])[-6:]))

    def test_private_run_and_inspector(self):
        data = self.report
        worker = qualification.catalog()[case.CASE]
        self.assertTrue(worker["explicit"])
        self.assertTrue(qualification.complete(worker, data, data["requests"]))
        self.assertNotIn("private-cursor-", json.dumps(data))
        self.assertEqual(len(data["resources"]), 4)
        self.assertEqual(receipt(data, "revoked-text")["http_status"], 403)
        self.assertEqual(receipt(data, "retired-hybrid")["http_status"], 400)
        for label in ("open-text", "open-hybrid"):
            digest = data["checks"][label]["result"][0]["next_request_sha256"]
            self.assertEqual(sum(r.get("body_sha256") == digest for r in data["requests"]), 4)

    def test_incomplete_evidence_cannot_pass(self):
        for field in ("checks", "requests", "resources"):
            entries = self.report[field]
            for key in entries if isinstance(entries, dict) else range(len(entries)):
                with self.subTest(field=field, key=key):
                    partial = entries.copy()
                    partial.pop(key)
                    self.assertFalse(case.complete(self.report | {field: partial}))
        for field, value in (("status", "incomplete"), ("cleanup", "failed"), ("private_disks_removed", False),
                             ("failure", {}), ("emergency_shutdown", [])):
            self.assertFalse(case.complete(self.report | {field: value}))

    def test_pages_must_keep_keys_scores_projections_and_revisions(self):
        for phase, change in (
            ("open-hybrid", lambda row: row["scores"].update(fused=0.01)),
            ("resume-hybrid-3", lambda row: row["scores"].update(vectorDistance=-1)),
            ("resume-text-0", lambda row: row["scores"]["bm25Scores"][0].update(score=True)),
            ("resume-text-3", lambda row: row["metadata"].update(revision="updated")),
            ("fresh-text-tail", lambda row: row.update(key="doc-110")),
            ("replacement-hybrid", lambda row: row["metadata"].update(revision="original")),
            ("fresh-text", lambda row: row.update(distance=1)),
            ("control-text-tail", lambda row: row["scores"]["bm25Scores"][0].update(metadataKey="other")),
            ("offline-list", lambda row: row["data"].update(float32=[0.0, 0.0])),
            ("restored-0-get-100", lambda row: row["metadata"].update(revision="stale")),
            ("updated-term", lambda row: row.update(key="doc-115")),
        ):
            with self.subTest(phase=phase):
                data = deepcopy(self.report)
                change(data["checks"][phase]["result"][0]["response"]["vectors"][0])
                self.assertFalse(case.complete(data))
        data = deepcopy(self.report)
        tail = data["checks"]["resume-hybrid-0"]["result"][0]["response"]["vectors"]
        tail.reverse()
        self.assertFalse(case.complete(data))
        data = deepcopy(self.report)
        data["checks"]["updated-term"]["result"][0]["response"]["distanceMetric"] = "cosine"
        self.assertFalse(case.complete(data))

    def test_no_success_without_the_fault_mutations_and_identity_checks(self):
        for label, field, value in (
            ("receiver-offline", "members", [{"member": 1, "pid": 21, "returncode": -9}]),
            ("receiver-offline", "members", [{"member": False, "pid": 11, "returncode": -9}]),
            ("rejoin", "members", [False]),
            ("receiver-offline", "stopped_ns", receipt(self.report, "mutations")["end_ns"]),
            ("rejoin", "pids", self.report["checks"]["startup"]["result"]["pids"]),
            ("rejoin", "start_ns", receipt(self.report, "offline-list")["start_ns"]),
            ("shutdown", "members", []),
        ):
            with self.subTest(label=label, field=field):
                data = deepcopy(self.report)
                data["checks"][label]["result"][field] = value
                self.assertFalse(case.complete(data))
        for label in ("mutations", "restore", "revoked-text", "resume-hybrid-3", "retired-hybrid", "retired-text"):
            with self.subTest(label=label):
                data = deepcopy(self.report)
                receipt(data, label)["body_sha256"] = "0"*64
                self.assertFalse(case.complete(data))
        data = deepcopy(self.report)
        calls = sorted([receipt(data, "mutations", i) for i in (0, 1)], key=lambda r: r["start_ns"])
        calls[0]["end_ns"] = calls[1]["start_ns"]
        self.assertFalse(case.complete(data))
        data = deepcopy(self.report)
        receipt(data, "resume-hybrid-3")["node"] = data["endpoints"][case.RECEIVER]
        self.assertFalse(case.complete(data))
        data = deepcopy(self.report)
        data["checks"]["retired-text"]["result"][0].update(response={"vectors": []})
        self.assertFalse(case.complete(data))
        data = deepcopy(self.report)
        data["checks"]["shutdown"]["result"]["start_ns"] += 900*10**9
        data["checks"]["shutdown"]["result"]["stopped_ns"] += 900*10**9
        self.assertFalse(case.complete(data))


if __name__ == "__main__":
    unittest.main()
