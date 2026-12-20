import json
import math
import os
import signal
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from protocol.vectors.recall import distances, main, run, score, validate
from protocol.vectors.smoke import VectorMismatch, vector
from protocol.vectors.test_smoke import client_with_index, ok


def recall_client(skip_nearest=False):
    client = client_with_index()
    stored = {}

    def put(indexName, vectors, **params):
        stored.setdefault(indexName, []).extend(vectors)
        return ok()

    def query(indexName, queryVector, topK, filter=None, **params):
        metric = client.get_index(indexName=indexName)["index"]["distanceMetric"]
        query = queryVector["float32"]
        matches = []
        for row in stored[indexName]:
            if filter and row["metadata"]["group"] != filter["group"]["$eq"]:
                continue
            point = row["data"]["float32"]
            if metric == "cosine":
                product = sum(a * b for a, b in zip(query, point, strict=True))
                value = 1.0 - product / math.sqrt(sum(x*x for x in query) * sum(x*x for x in point))
            else:
                value = math.sqrt(sum((a - b) ** 2 for a, b in zip(query, point, strict=True)))
            matches.append((value, row["key"]))
        start = int(skip_nearest and filter is not None and metric == "euclidean")
        nearest = sorted(matches)[start:start + topK]
        return ok(distanceMetric=metric, vectors=[{"key": key, "distance": distance} for distance, key in nearest])

    def get(indexName, keys, **params):
        return ok(vectors=[row for row in stored[indexName] if row["key"] in keys])

    def listing(indexName, maxResults, nextToken="0", **params):
        start = int(nextToken)
        end = start + maxResults
        more = {"nextToken": str(end)} if end < len(stored[indexName]) else {}
        return ok(vectors=stored[indexName][start:end], **more)

    client.get_vectors.side_effect = get
    client.list_vectors.side_effect = listing
    client.put_vectors.side_effect = put
    client.query_vectors.side_effect = query
    return client


def interrupt_cli(signame, operation):
    client = recall_client()
    client.meta.endpoint_url = "http://localhost"
    method = getattr(client, "create_index" if operation == "lost_create_reply" else operation)
    original = method.side_effect

    def interrupt(**params):
        os.kill(os.getpid(), getattr(signal, signame))
        reply = original(**params)
        if operation == "lost_create_reply":
            raise TimeoutError()
        return reply

    method.side_effect = interrupt
    argv = ["recall", "--endpoint", "http://localhost", "--bucket", "dedicated", "--rows", "16", "--top-k", "1", "--queries", "1"]
    with patch.dict(sys.modules, {"boto3": Mock(client=Mock(return_value=client)), "botocore.config": Mock()}), \
            patch.object(sys, "argv", argv):
        return main()


class VectorRecallTests(unittest.TestCase):
    def test_both_metrics_and_scopes_use_exact_neighbors_and_sdk_latency(self):
        client = recall_client()
        # Four SDK requests per index, two probes in both scopes.
        ticks = [n / 1000 for n in (0, 2, 10, 13, 20, 27, 30, 41)] * 2
        with patch("protocol.vectors.recall.time.perf_counter", side_effect=ticks):
            report = run(client, "dedicated", rows=512, dimension=8, queries=2, top_k=4, min_recall=1)
        self.assertEqual(report["status"], "passed")
        self.assertFalse(report["index_build_verified"])
        self.assertEqual([len(call.kwargs["vectors"]) for call in client.put_vectors.call_args_list], [500, 12] * 2)
        self.assertEqual(len({index["index"] for index in report["indexes"].values()}), 2)
        self.assertEqual(client.delete_index.call_count, 2)
        for index in report["indexes"].values():
            self.assertEqual((index["cleanup"], index["deleted_index_status"]), ("passed", 404))
            for scope, low, high in (("unfiltered", 2, 7), ("filtered", 3, 11)):
                group = index["queries"][scope]
                self.assertEqual(group["recall_at_k"], 1)
                times = group["latency_ms_nearest_rank"]
                self.assertAlmostEqual(times["p50"], low)
                self.assertAlmostEqual(times["p95"], high)
                self.assertAlmostEqual(times["p99"], high)
            self.assertEqual([s["group"] for s in index["queries"]["filtered"]["samples"]], ["even", "odd"])

    def test_lost_final_batch_or_missing_last_key_fails_even_at_zero_minimum(self):
        for dropped in (1, 24):
            with self.subTest(dropped=dropped):
                client = recall_client()
                put = client.put_vectors.side_effect

                def lossy(vectors, **params):
                    return put(vectors=vectors[:-dropped] if len(vectors) == 24 else vectors, **params)

                client.put_vectors.side_effect = lossy
                report = run(client, "dedicated", min_recall=0)
                self.assertEqual(report["status"], "failed")
                for index in report["indexes"].values():
                    self.assertEqual(index["failure"]["phase"], "Verify full vector dataset")
                client.query_vectors.assert_not_called()

    def test_list_must_match_all_get_results_across_pages(self):
        for defect in ("missing", "duplicate", "metadata", "coordinates"):
            with self.subTest(defect=defect):
                client = recall_client()
                listing = client.list_vectors.side_effect

                def inconsistent(**params):
                    page = listing(**params)
                    if "nextToken" in params:
                        row = page["vectors"].pop()
                        if defect != "missing":
                            bad = {"duplicate": {"key": "row-00000"}, "metadata": {"metadata": {}},
                                   "coordinates": {"data": {"float32": [1.0]}}}[defect]
                            page["vectors"].append(row | bad)
                    return page

                client.list_vectors.side_effect = inconsistent
                report = run(client, "dedicated", rows=512)
                self.assertEqual(report["status"], "failed")
                self.assertEqual(report["indexes"]["cosine"]["failure"]["phase"], "Verify full vector dataset")
                client.query_vectors.assert_not_called()

    def test_lower_recall_is_measured_per_scope_and_threshold_is_inclusive(self):
        for minimum, expected_status in [(0.75, "passed"), (0.76, "failed")]:
            with self.subTest(minimum=minimum):
                client = recall_client(skip_nearest=True)
                report = run(client, "dedicated", 32, 8, 2, 4, minimum)
                self.assertEqual(report["status"], expected_status)
                self.assertEqual(report["indexes"]["cosine"]["status"], "passed")
                euclidean = report["indexes"]["euclidean"]
                self.assertEqual(euclidean["cleanup"], "passed")
                self.assertEqual(euclidean["queries"]["unfiltered"]["recall_at_k"], 1)
                filtered = euclidean["queries"]["filtered"]
                self.assertEqual(filtered["recall_at_k"], 0.75)
                for sample in filtered["samples"]:
                    self.assertEqual(sample["hits"], 3)
                    self.assertNotEqual(sample["exact_top_k"], sample["returned_keys"])

    def test_ties_at_cutoff_get_credit_without_displacing_closer_keys(self):
        candidates = {"a": 0, "b": 1, "c": 1, "d": 2}
        for pair, hits in [(("a", "c"), 2), (("b", "c"), 1), (("a", "d"), 1)]:
            reply = ok(distanceMetric="euclidean", vectors=[{"key": k, "distance": candidates[k]} for k in pair])
            self.assertEqual(score(reply, "euclidean", candidates, 2)["hits"], hits)

    def test_scaled_collinear_cosine_vectors_get_equal_credit(self):
        probe = [0.25, 0.25]
        stored = [vector("short", probe, "g"), vector("long", [0.75, 0.75], "g")]
        candidates = distances(stored, probe, "cosine")
        candidates["different"] = 1e-12
        for key, hits in (("short", 1), ("long", 1), ("different", 0)):
            reply = ok(distanceMetric="cosine", vectors=[{"key": key, "distance": candidates[key]}])
            self.assertEqual(score(reply, "cosine", candidates, 1)["hits"], hits)

    def test_cli_signals_preserve_cleanup_evidence_and_stop_the_next_index(self):
        for signame, operation in (("SIGTERM", "create_index"), ("SIGTERM", "lost_create_reply"),
                                   ("SIGINT", "query_vectors"), ("SIGTERM", "delete_index")):
            with self.subTest(signal=signame, operation=operation):
                script = ("from protocol.vectors.test_recall import interrupt_cli; import sys; "
                          "sys.exit(interrupt_cli(sys.argv[1], sys.argv[2]))")
                proc = subprocess.run([sys.executable, "-c", script, signame, operation],
                                      capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 128 + getattr(signal, signame), proc.stderr)
                report = json.loads(proc.stdout)
                self.assertEqual((report["status"], report["signal"]), ("interrupted", signame))
                self.assertEqual(set(report["indexes"]), {"cosine"})
                index = report["indexes"]["cosine"]
                self.assertEqual((index["status"], index["cleanup"], index["deleted_index_status"]),
                                 ("interrupted", "passed", 404))

    def test_corrupt_keys_distances_and_pagination_fail_even_at_zero_threshold(self):
        candidates = {"a": 0, "b": 1}
        for rows in ([("a", 0), ("a", 0)], [("x", 0), ("b", 1)], [("b", 1), ("a", 0)],
                     [("a", 0), ("b", 2)], [("a", math.nan), ("b", 1)], [("a", 0)]):
            reply = ok(distanceMetric="cosine", vectors=[{"key": key, "distance": d} for key, d in rows])
            with self.subTest(rows=rows), self.assertRaises(VectorMismatch):
                score(reply, "cosine", candidates, 2)
        reply = ok(distanceMetric="cosine", vectors=[{"key":"a", "distance":0}], nextToken="extra")
        with self.assertRaises(VectorMismatch):
            score(reply, "cosine", candidates, 1)

    def test_failed_create_recovers_only_owned_indexes(self):
        for owned in (True, False):
            with self.subTest(owned=owned):
                client = recall_client()
                create = client.create_index.side_effect

                def lost_reply(**params):
                    if not owned:
                        params["tags"] = {"s3chaos-owner": "unrelated"}
                    create(**params)
                    raise TimeoutError()

                client.create_index.side_effect = lost_reply
                result = run(client, "dedicated", 16, 2, 1, 1, 1)
                self.assertEqual(result["status"], "failed")
                self.assertEqual(client.delete_index.call_count, 2 if owned else 0)
                client.put_vectors.assert_not_called()
                for index in result["indexes"].values():
                    self.assertEqual(index["cleanup"], "passed" if owned else "not_owned")

    def test_limits_are_checked_before_sdk_writes(self):
        for params in [(15, 8, 1, 1, 1), (20, 129, 1, 1, 1), (20, 8, 65, 1, 1), (20, 8, 1, 11, 1),
                       (1000, 8, 1, 101, 1), (20, 8, 1, 1, math.nan), (32768, 128, 64, 1, 1)]:
            client = Mock()
            with self.subTest(params=params), self.assertRaises(VectorMismatch):
                run(client, "dedicated", *params)
            client.create_index.assert_not_called()
        validate(32768, 8, 4, 100, 0)


if __name__ == "__main__":
    unittest.main()
