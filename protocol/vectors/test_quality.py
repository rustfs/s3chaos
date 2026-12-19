import argparse
from contextlib import redirect_stderr
import io
import math
import random
import threading
import time
import unittest
from unittest.mock import Mock, patch

from .quality import DISTRIBUTIONS, MATRICES, Dataset, adaptive_plan, measure, plan, summarize, trial
from .recall import distances, point
from .smoke import VectorMismatch, check_contents
from .test_smoke import client_with_vectors, ok


def settings(**kwargs):
    return argparse.Namespace(**({"matrix": None, "rows": 1000, "dimension": 2, "queries": 1,
                                "min_recall": .95, "seed": [1729], "distribution": ["uniform"],
                                "concurrency": [1], "metric": ["euclidean"], "churn": False,
                                "maintenance_wait": 0, "restart_dir": None,
                                "get_workers": 1, "list_segments": 1, "list_page_size": 500} | kwargs))


class VectorQualityTests(unittest.TestCase):
    def test_plan_boundary_matrix(self):
        self.assertEqual([x["rows"] for x in plan(settings(matrix="thresholds"))],
                         [1023, 1024, 1025, 9999, 10000, 10001, 24999, 25000, 25001])
        self.assertEqual([x["dimension"] for x in plan(settings(matrix="dimensions"))],
                         [2, 16, 128, 384, 768, 1024, 1536, 3072, 4096])
        self.assertEqual(MATRICES["scale"], [(100000, 16), (1000000, 16)])
        self.assertEqual(len(plan(settings(seed=[1, 2], distribution=DISTRIBUTIONS))), 8)
        self.assertEqual(adaptive_plan(1023), {"vector": "none", "key_btree": False})
        self.assertEqual(adaptive_plan(1024), {"vector": "IvfFlat", "key_btree": False})
        self.assertEqual(adaptive_plan(9999)["key_btree"], False)
        self.assertEqual(adaptive_plan(10000)["key_btree"], True)
        self.assertEqual(adaptive_plan(24999)["vector"], "IvfFlat")
        self.assertEqual(adaptive_plan(25000)["vector"], "IvfSq")
        for invalid in ({"rows": 999}, {"dimension": 4097}, {"queries": 0}, {"concurrency": [0]},
                        {"min_recall": math.nan}, {"rows": 1000000, "dimension": 4096},
                        {"get_workers": 0}, {"get_workers": 9}, {"list_segments": 0}, {"list_segments": 17},
                        {"list_page_size": 0}, {"list_page_size": 1001}, {"maintenance_wait": -1}, {"maintenance_wait": 3601}, {"maintenance_wait": math.nan}):
            with self.assertRaises(VectorMismatch):
                plan(settings(**invalid))

    def test_seeded_datasets_include_ties_and_dense_neighbors(self):
        for distribution in DISTRIBUTIONS:
            a, b = [Dataset(1000, 16, 135, distribution) for _ in range(2)]
            self.assertEqual(a.values, b.values)
            self.assertNotEqual(a.values, Dataset(1000, 16, 136, distribution).values)
            if distribution == "duplicates":
                self.assertEqual(a["row-0000000"]["data"], a["row-0000003"]["data"])
            if distribution == "similar":
                self.assertLess(math.dist(a.values[:16], a.values[16:32]), .01)

    def test_no_tail_latency_claims_from_small_samples_or_failures(self):
        sample = {"latency_ms": 3, "recall_at_k": 1}
        short = summarize([sample] * 8, 2, 0.95)
        self.assertEqual(short["latency_ms"], {"p50": None, "p95": None, "p99": None})
        large = summarize([sample] * 1000 + [{"timeout": True}], 2, 0.95)
        self.assertEqual((large["latency_ms"]["p99"], large["successful_queries_per_second"]), (3, 500))
        self.assertEqual((large["errors"], large["timeouts"], large["passed"]), (1, 1, False))

    def test_query_errors_and_timeout_are_retained(self):
        client = Mock()
        client.meta.endpoint_url = "http://local"
        client.query_vectors.side_effect = [TimeoutError(), OSError(), ok(vectors=[], distanceMetric="cosine")]
        data = Dataset(1000, 2, 1, "uniform")
        summary = measure([client], {}, data, "cosine", [[1, 1]]*3, 10, "all", 2, .95)
        self.assertFalse(summary["passed"])
        self.assertEqual((summary["timeouts"], summary["errors"], summary["error_rate"]), (1, 3, 1))
        self.assertEqual(len(summary["samples"]), 3)

    def test_churn_queries_use_unchanged_reference_rows(self):
        data = Dataset(1000, 2, 2, "uniform")
        client = Mock()
        client.meta.endpoint_url = "http://direct"
        client.get_vectors.return_value = ok(vectors=[])

        def put(**params):
            time.sleep(.003)
            return ok()

        def query(queryVector, filter, topK, **params):
            self.assertEqual(filter, {"group": {"$eq": "base"}})
            time.sleep(.005)
            exact = distances((data[k] for k in data), queryVector["float32"], "cosine")
            keys = sorted(exact, key=exact.get)[:topK]
            return ok(distanceMetric="cosine", vectors=[{"key": k, "distance": exact[k]} for k in keys])

        client.put_vectors.side_effect = put
        client.delete_vectors.return_value = ok()
        client.query_vectors.side_effect = query
        rng = random.Random(8)
        probes = [point(rng, 2) for _ in range(4)]
        summary = measure([client], {}, data, "cosine", probes, 10, "stable", 2, 1, churn=True)
        self.assertTrue(summary["passed"])
        self.assertTrue(summary["overlap"])
        self.assertEqual(summary["minimum_recall"], 1)
        self.assertGreater(client.delete_vectors.call_count, 0)

    def test_parallel_get_and_independent_list_tokens_cover_every_key(self):
        data = Dataset(431, 2, 17, "uniform")
        keys = list(data)
        for defect in ("none", "get", "omitted", "duplicate", "token"):
            client, started = Mock(), threading.Barrier(4, timeout=5)

            def get(keys, returnData, returnMetadata):
                self.assertTrue(returnData and returnMetadata)
                self.assertLessEqual(len(keys), 100)
                if len(keys) == 100:
                    started.wait()
                if defect == "get" and len(keys) < 100:
                    keys = keys[:-1]
                return ok(vectors=[data[k] for k in keys])

            def listed(segmentIndex, segmentCount, maxResults, returnData, returnMetadata, nextToken=None):
                self.assertTrue(returnData and returnMetadata)
                self.assertEqual((segmentCount, maxResults), (3, 80))
                chunk = keys[segmentIndex::segmentCount]
                if segmentIndex == 2 and defect == "omitted":
                    chunk.pop()
                if segmentIndex == 2 and defect == "duplicate":
                    chunk[-1] = keys[0]
                start = 0 if nextToken is None else maxResults
                page = ok(vectors=[data[k] for k in chunk[start:start + maxResults]])
                if not start or defect == "token":
                    page["nextToken"] = "valid-in-each-segment"
                return page

            client.get_vectors.side_effect = get
            client.list_vectors.side_effect = listed
            with self.subTest(defect=defect):
                if defect == "none":
                    result = check_contents(client, {}, data, get_workers=4, list_segments=3, page_size=80)
                    self.assertEqual([s["rows"] for s in result["segments"]], [144, 144, 143])
                    self.assertEqual(result["list_pages"], 6)
                    self.assertEqual(result["get_count"], 431)
                    self.assertEqual(result["list_count"], 431)
                else:
                    with self.assertRaises(VectorMismatch):
                        check_contents(client, {}, data, get_workers=4, list_segments=3, page_size=80)
                    if defect == "get":
                        client.list_vectors.assert_not_called()

    def test_full_trial_rechecks_updates_and_deletes(self):
        client = client_with_vectors()
        client.meta.endpoint_url = "http://direct"
        original = client.query_vectors.side_effect

        def query(**params):
            params.setdefault("filter", {"group": {"$nin": []}})
            return original(returnMetadata=True, **params)

        client.query_vectors.side_effect = query
        args = settings()
        report = plan(args)[0]
        with redirect_stderr(io.StringIO()), patch("protocol.vectors.quality.time.sleep") as sleep:
            trial([client], "sandbox", report, args)
        sleep.assert_not_called()
        self.assertEqual(report["maintenance_wait"]["status"], "disabled")
        self.assertEqual(report["index"]["query_use"], "unverified")
        self.assertEqual(report["before"]["list_count"], 1000)
        self.assertEqual(report["nodes"][0]["integrity"]["list_count"], 999)
        self.assertEqual(report["nodes"][0]["deleted_absent"], 1)
        self.assertEqual(report["query_status"], "passed")
        self.assertEqual(len(report["queries"]), 9)
        self.assertEqual(report["resources"][0]["cleanup"], "passed")

    def test_maintenance_wait_follows_readback_and_precedes_queries_once(self):
        for interrupted in (True, False):
            args = settings(maintenance_wait=3600)
            report = plan(args)[0]
            client = client_with_vectors()
            client.meta.endpoint_url = "http://direct"
            original = client.query_vectors.side_effect
            def query(**params):
                params.setdefault("filter", {"group": {"$nin": []}})
                return original(returnMetadata=True, **params)
            client.query_vectors.side_effect = query

            def pause(seconds):
                self.assertEqual(report["before"]["get_count"], report["before"]["list_count"])
                self.assertEqual(report["before"]["list_count"], 1000)
                client.query_vectors.assert_not_called()
                if interrupted:
                    raise KeyboardInterrupt

            with self.subTest(interrupted=interrupted), redirect_stderr(io.StringIO()), \
                    patch("protocol.vectors.quality.time.sleep", side_effect=pause) as sleep:
                if interrupted:
                    with self.assertRaises(KeyboardInterrupt):
                        trial([client], "sandbox", report, args)
                    client.query_vectors.assert_not_called()
                else:
                    trial([client], "sandbox", report, args)
                    self.assertEqual(report["query_status"], "passed")
                sleep.assert_called_once_with(3600)
                wait = report["maintenance_wait"]
                self.assertEqual(wait["status"], "interrupted" if interrupted else "completed")
                self.assertGreaterEqual(wait["elapsed_seconds"], 0)
                self.assertGreaterEqual(wait["end_ns"], wait["start_ns"])
                self.assertEqual(report["resources"][0]["cleanup"], "passed")
                self.assertEqual(report["index"]["build"], "unverified")

    def test_bad_initial_listing_stops_before_wait_or_query(self):
        args = settings(maintenance_wait=5)
        report = plan(args)[0]
        client = client_with_vectors()
        client.meta.endpoint_url = "http://direct"
        with redirect_stderr(io.StringIO()), patch("protocol.vectors.quality.time.sleep") as sleep, \
                patch("protocol.vectors.quality.check_contents", return_value={"get_count": 1000, "list_count": 999}):
            with self.assertRaisesRegex(VectorMismatch, "initial row count"):
                trial([client], "sandbox", report, args)
            sleep.assert_not_called()
            client.query_vectors.assert_not_called()
        self.assertEqual(report["resources"][0]["cleanup"], "passed")
