"""Check bilingual rankings, score projections and replay of measured SDK requests."""

from contextlib import ExitStack, closing, redirect_stderr
from copy import deepcopy
from importlib.metadata import version
import io
import json
import math
import unittest
from unittest.mock import patch

import boto3

from protocol import qualification
from . import activity, hybrid_quality as quality
from .quality import latency_percentiles
from .smoke import VectorMismatch
from .test_activity import ConcurrentCatalog


class SearchCatalog(ConcurrentCatalog):
    def execute(self, op, body, url):
        if op == "QueryVectors":
            saved = self.indexes[body["vectorBucketName"]]["rows"]
            return dict(distanceMetric="euclidean", vectors=quality.reference(saved, body))
        result = super().execute(op, body, url)
        if op == "CreateIndex":
            fields = self.indexes[body["vectorBucketName"]]["info"]["metadataConfiguration"]["textSearchConfigurations"]
            for field in fields:
                field["status"] = "ACTIVE"
        return result


def archive(backend, *, nodes=1, concurrency=1):
    with ExitStack() as stack, redirect_stderr(io.StringIO()):
        sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
        clients = [stack.enter_context(closing(sdk.client("s3vectors", endpoint_url=f"http://node{i}:9000")))
                   for i in range(nodes)]
        for client in clients:
            client.meta.events.register_last("before-call.s3vectors", backend)
        report = dict(case=quality.CASE, status="failed", queries=max(nodes, concurrency), concurrency=concurrency,
                      boto3=version("boto3"), botocore=version("botocore"))
        activity.run(clients, report, quality.PREFIX, quality.exercise, quality.complete, count=nodes)
        return json.loads(json.dumps(report, allow_nan=False))


class HybridQualityTests(unittest.TestCase):
    def test_discounted_gain_uses_ideal_order_including_missing_matches(self):
        grades = {"guide": 3, "label": 1}
        self.assertEqual(quality.ndcg(["guide", "label"], grades, 2), 1)
        self.assertAlmostEqual(quality.ndcg(["label", "guide"], grades, 2),
                               (1 + 7/math.log2(3)) / (7 + 1/math.log2(3)))
        self.assertAlmostEqual(quality.ndcg(["label"], grades, 2), 1 / (7 + 1/math.log2(3)))
        self.assertEqual(quality.ndcg([], grades, 2), 0)
        self.assertIsNone(quality.ndcg(["guide"], {}, 2))

    def test_two_fields_recover_candidate_outside_both_top_twos(self):
        for lang, term in [("en", "AX17"), ("zh", "雨")]:
            title, body = [dict(metadataKey=lang+"_"+f, text=term) for f in ("title", "body")]
            rows = quality.corpus()
            for fields, keys in (([title], ["ad", "label"]), ([body], ["tags", "note"]),
                                 ([title, body], ["guide", "ad"])):
                text = quality.reference(rows, dict(queryTexts=fields, returnScores=True))
                self.assertEqual([v["key"] for v in text], keys)
            bm25 = text[0]["scores"]["bm25Scores"]
            self.assertEqual(len(bm25), 2)
            for item in bm25:
                self.assertAlmostEqual(item["score"], math.log(1 + 4.5/3.5))
            args = dict(queryVector={"float32": [0.0, 0.0]}, queryTexts=[title, body], returnScores=True)
            hybrid = quality.reference(rows, args)
            self.assertEqual([v["key"] for v in hybrid], ["guide", "near"])
            self.assertEqual(hybrid[0]["scores"]["fused"], 1/61 + 1/62)
            self.assertEqual(hybrid[1]["scores"], {"fused": 1/61, "vectorDistance": 0.0})
            only = quality.reference(rows, args | {"queryTexts": [title]})
            self.assertEqual([v["key"] for v in only], ["ad", "near"])
            self.assertNotIn("distance", only[0])
            self.assertNotIn("vectorDistance", only[0]["scores"])

    def test_sample_floor_and_limits(self):
        for key, floor, expected in [("p50", 30, 15), ("p95", 200, 190), ("p99", 1000, 990)]:
            self.assertIsNone(latency_percentiles(range(1, floor))[key])
            self.assertEqual(latency_percentiles(range(1, floor+1))[key], expected)
        for queries, concurrency in [(0, 1), (1, 0), (1, 2), (3, 2), (5, 5), (1001, 1), (True, 1), (1, False)]:
            with self.assertRaises(VectorMismatch):
                quality.plan(queries, concurrency)

    def test_receipts_recompute_projections_gains_and_durations(self):
        backend = SearchCatalog()
        report = archive(backend, nodes=4)
        self.assertEqual(report["status"], "passed", report.get("failure"))
        self.assertEqual((backend.buckets, backend.indexes, backend.tags), ({}, {}, {}))
        case = qualification.catalog()[quality.CASE]
        self.assertTrue(qualification.complete(case, report, report["requests"]))
        for name in ("boto3", "botocore"):
            changed = report.copy()
            del changed[name]
            self.assertFalse(qualification.complete(case, changed, changed["requests"]))
            for invalid in (None, "", " ", 1):
                self.assertFalse(quality.complete(report | {name: invalid}))
        self.assertIsNone(report["checks"]["zh-沙-text-1"]["result"]["ndcg_at_k"])
        self.assertTrue(report["checks"]["zh-沙-text-2"]["result"]["no_matches"])
        self.assertEqual(report["checks"]["en-battery reset-text-1"]["result"]["ndcg_at_k"], 0)
        self.assertEqual(report["checks"]["en-battery reset-text-2"]["result"]["keys"], ["near", "alarm"])
        summary = report["checks"]["quality"]["result"]
        self.assertEqual(len(summary), 10)
        zh_title, = (r for r in summary if (r["language"], r["mode"], r["fields"]) == ("zh", "text", 1))
        self.assertEqual((zh_title["probes"], zh_title["ungraded"], zh_title["no_matches"]), (3, 1, 1))
        self.assertAlmostEqual(zh_title["exact_hit_rate"], 2/3)
        self.assertAlmostEqual(zh_title["mean_ndcg_at_k"], report["checks"]["zh-雪-text-1"]["result"]["ndcg_at_k"]/2)
        label = "en-AX17-hybrid-2"
        result = report["checks"][label]["result"]
        by_id = {r["request_id"]: r for r in report["requests"]}
        self.assertEqual([(t["return_scores"], t["return_metadata"]) for t in result["timings"]],
                         [(False, False), (False, True), (True, False), (True, True)])
        for timing in result["timings"]:
            events = [by_id[rid] for rid in timing["request_ids"]]
            self.assertEqual([r["node"] for r in events], report["endpoints"])
            self.assertAlmostEqual(timing["duration_seconds"], (events[-1]["end_ns"]-events[0]["start_ns"])/1e9)
            self.assertEqual(timing["samples"], 4)
            self.assertIsNone(timing["latency_ms"]["p95"])
            self.assertIsNone(timing["latency_ms"]["p99"])
            self.assertAlmostEqual(timing["successful_queries_per_second"], 4 / timing["duration_seconds"])
        for defect in ("keys", "missing", "scores", "distance", "metadata", "off", "gain", "duration", "body",
                       "receipt", "projection", "tail", "cleanup", "judgment"):
            changed = deepcopy(report)
            checks = changed["checks"]
            rows = checks[label+"-11-0"]["result"][0]["response"]["vectors"]
            metrics = checks[label]["result"]
            if defect == "keys":
                rows.reverse()
            elif defect == "missing":
                del checks["zh-沙-text-1-00-0"]
            elif defect == "scores":
                rows[0]["scores"]["bm25Scores"][0]["score"] *= 2
            elif defect == "distance":
                rows[0]["scores"]["vectorDistance"] = True
            elif defect == "metadata":
                rows[0].pop("metadata")
            elif defect == "off":
                checks[label+"-00-0"]["result"][0]["response"]["vectors"][0]["scores"] = {}
            elif defect == "gain":
                metrics["ndcg_at_k"] = 0
            elif defect == "duration":
                metrics["timings"][0]["duration_seconds"] = 42
            elif defect == "projection":
                metrics["timings"][0]["request_ids"] = metrics["timings"][1]["request_ids"]
            elif defect == "tail":
                metrics["timings"][0]["latency_ms"]["p99"] = 1
            elif defect == "cleanup":
                changed["resources"][1]["cleanup"] = "failed"
            elif defect == "judgment":
                checks["plan"]["result"]["probes"][0]["grades"]["guide"] = 0
            else:
                receipt = next(r for r in changed["requests"] if r["operation"] == "QueryVectors")
                receipt["body_sha256" if defect == "body" else "request_id"] = "a"*64
            with self.subTest(defect=defect):
                self.assertFalse(quality.complete(changed))

    @patch.object(quality, "PROBES", quality.PROBES[:1])
    def test_concurrent_samples_require_overlap_and_match_their_observed_batch(self):
        report = archive(SearchCatalog(), nodes=2, concurrency=2)
        self.assertEqual(report["status"], "passed", report.get("failure"))
        self.assertTrue(quality.complete(report))
        first, second = [r for r in report["requests"] if r["operation"] == "QueryVectors"][1:3]
        self.assertEqual({first["node"], second["node"]}, set(report["endpoints"]))
        first["end_ns"] = second["start_ns"]
        self.assertFalse(quality.complete(report))

    def test_failure_during_projection_reclaims_both_owned_resources(self):
        class Broken(SearchCatalog):
            def execute(self, op, body, url):
                result = super().execute(op, body, url)
                if op == "QueryVectors" and body.get("returnScores") is False:
                    result["vectors"].reverse()
                return result

        backend = Broken()
        result = archive(backend)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["cleanup"], "passed")
        self.assertEqual((backend.buckets, backend.indexes, backend.tags), ({}, {}, {}))

    def test_rejection_on_one_node_fails_the_batch_and_reclaims_resources(self):
        class Rejected(SearchCatalog):
            def execute(self, op, body, url):
                if op == "QueryVectors" and body.get("returnScores") and url.hostname == "node1":
                    return 403
                return super().execute(op, body, url)

        backend = Rejected()
        report = archive(backend, nodes=2, concurrency=2)
        self.assertEqual(report["status"], "failed")
        batch = [r for r in report["requests"] if r["operation"] == "QueryVectors"][-2:]
        self.assertEqual({r["node"]: r["http_status"] for r in batch}, dict(zip(report["endpoints"], [200, 403])))
        self.assertFalse(quality.complete(report))
        self.assertEqual(report["cleanup"], "passed")
        self.assertEqual((backend.buckets, backend.indexes, backend.tags), ({}, {}, {}))
