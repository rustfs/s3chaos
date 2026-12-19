"""Recheck current and archived Vectors evidence without contacting any service."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import random
import unittest
from unittest.mock import patch
from urllib.parse import quote

from protocol import qualification as audit
from .evidence import quality_complete, readback_receipts, vector_search_complete
from .lance_evidence import InvalidEvidence, correlate
from .quality import Dataset
from .recall import point
from .smoke import vector


def race_report(legacy, count=4):
    nodes = [f"http://node{i}:9000" for i in range(count)]
    history = []
    target = dict(vectorBucketName="vectors", indexName="sample")
    arn = "arn:aws:s3vectors:us-east-1::bucket/vectors/index/sample"

    def record(op, node, code=200, **params):
        request_id = str(len(history))
        tag = op == "ListTagsForResource"
        body = b"" if tag else json.dumps(params).encode()
        start = len(history)*10 + 1
        history.append(dict(operation=op, node=node, method="GET" if tag else "POST",
                            path="/tags/"+quote(arn, safe="") if tag else "/" + op, http_status=code,
                            request_id=request_id, retries=0, start_ns=start, end_ns=start+5,
                            outcome="acknowledged" if code == 200 else "rejected",
                            body_sha256=hashlib.sha256(body).hexdigest()))
        if code == 404:
            history[-1]["error_code"] = "NotFoundException"
        return request_id

    def check_contents(node):
        record("GetVectors", node, **target, keys=["shared"], returnData=True, returnMetadata=True)
        record("ListVectors", node, **target, maxResults=500, returnData=True, returnMetadata=True)
        return dict(get_count=1, list_count=1, list_pages=1)

    owner = {"s3chaos-owner": "0123456789abcdef"*2}
    rid = record("CreateIndex", nodes[0], **target, dataType="float32", distanceMetric="euclidean", dimension=2, tags=owner)
    resource = dict(arn=arn, index="sample", ownership_tag=owner, create=dict(request_id=rid, http_status=200),
                    cleanup="passed", deleted_status=404)
    record("GetIndex", nodes[0], **target)
    record("ListTagsForResource", nodes[0])
    writes = []
    # Completion order differs from the order of the worker futures.
    for i in (1, 0):
        row = vector("shared", [float(i+1), 1.0], f"revision-{i}")
        receipt = record("PutVectors", nodes[i % count], **target, vectors=[row])
        write = dict(row=row, node=nodes[i % count], start=10+i, end=20+i, request_id=receipt, http_status=200)
        if not legacy:
            write["outcome"] = "acknowledged"
        writes.insert(0, write)
    history[-2]["end_ns"] = history[-1]["end_ns"]+1
    observations = []
    for i, node in enumerate(nodes):
        if i == 0 or not legacy:
            record("GetVectors", node, indexArn=arn, keys=["shared"], returnMetadata=True, returnData=True)
        counts = check_contents(node)
        if not legacy:
            counts.update(endpoint=node, observed=1)
        observations.append(counts)
    winner = deepcopy(writes[1]["row"])
    record("PutVectors", nodes[-1], **target, vectors=[winner])
    after = check_contents(nodes[0])
    record("GetIndex", nodes[0], **target)
    record("ListTagsForResource", nodes[0])
    record("DeleteIndex", nodes[0], **target)
    record("GetIndex", nodes[0], 404, **target)
    check = dict(status="passed", request_start=0, request_end=len(history), resources=[resource], writes=writes,
                 winner=winner, nodes=observations, after_replay=after)
    return dict(case="s3-vectors-qualification", bucket="vectors", status="passed", cross_node=count > 1,
                checks=dict(race=check), endpoints=nodes, requests=history)


def waited_quality(concurrency=1, churn=False):
    endpoint = "http://127.0.0.1:9000"

    def request(op, rid, second):
        return dict(operation=op, request_id=rid, node=endpoint, method="POST", path="/"+op,
                    http_status=200, outcome="acknowledged", retries=0,
                    start_ns=second*10**9, end_ns=second*10**9+100)

    history = [request("CreateIndex", "create", 1), request("ListVectors", "list", 3)]
    groups = []
    scopes = ["all", "half", "tenth"] + (["stable"] if churn else [])
    for scope in scopes + ["post"]:
        for k in ([10] if scope == "post" else [1, 10, 100]):
            group = dict(passed=True, count=2, success=2, mean_recall=1, samples=[])
            for i in (0, 1):
                rid = f"{scope}-{k}-{i}"
                group["samples"].append(dict(node=endpoint, query=i, request_id=rid, http_status=200, hits=k,
                                             recall_at_k=1, start_ns=2, end_ns=3))
                history.append(request("QueryVectors", rid, 363 + len(history)))
            if scope == "post":
                post = group
                continue
            group.update(top_k=k, scope=scope, concurrency=concurrency)
            if scope == "stable":
                group.update(overlap=True, mutations=[])
                for i, action in enumerate(("put", "put", "delete")):
                    rid = f"write-{k}-{i}"
                    group["mutations"].append(dict(action=action, request_id=rid, start_ns=1, end_ns=4, http_status=200))
                    history.append(request("PutVectors" if action == "put" else "DeleteVectors", rid, 363 + len(history)))
            groups.append(group)
    counts = dict(get_count=1025, list_count=1025, list_pages=3)
    wait = dict(requested_seconds=360, elapsed_seconds=360, start_ns=4*10**9, end_ns=364*10**9, status="completed")
    trial = dict(status="passed", data_status="passed", query_status="passed", rows=1025,
                 before=counts, after_queries=counts, maintenance_wait=wait,
                 queries=groups,
                 nodes=[dict(endpoint=endpoint, integrity=dict(get_count=1024, list_count=1024, list_pages=3),
                             post_mutation=post, deleted_absent=1)])
    return dict(case="s3-vectors-quality", status="passed", min_recall=.95, trials=[trial], queries_per_scope=2,
                command=["--maintenance-wait", "360"], requests=history)


class VectorEvidenceTests(unittest.TestCase):
    def test_readback_binds_segments_batches_and_deleted_key_to_request_bodies(self):
        endpoint = "http://direct"
        data = dict(bucket="v", trials=[], command=["--get-workers", "4", "--list-segments=2"])
        resource = dict(index="i", ownership_tag={"owner": "fixture"}, arn="arn:aws:s3vectors:us-east-1::bucket/v/index/i",
                        create=dict(request_id="0", http_status=200), cleanup="passed", deleted_status=404)
        trial = dict(rows=201, dimension=16, seed=17, distribution="uniform", resources=[resource], metric="euclidean",
                     nodes=[dict(endpoint=endpoint, post_mutation=dict(samples=[]))],
                     queries=[dict(scope="stable", samples=[dict(request_id="9")],
                                   mutations=[dict(key="churn-0", request_id=str(i), action=op)
                                              for i, op in enumerate(("put", "put", "delete"), 10)])],
                     readback=dict(get_workers=4, list_segments=2, page_size=101))
        data["trials"].append(trial)
        history = []

        def record(operation, **kwargs):
            body = dict(vectorBucketName="v", indexName="i", **kwargs)
            if operation in ("GetVectors", "ListVectors"):
                body.update(returnData=True, returnMetadata=True)
            start = len(history) * 2 + 1
            history.append(dict(operation=operation, node=endpoint, http_status=200, retries=0, request_id=str(len(history)),
                                start_ns=start, end_ns=start + 1, path="/" + operation, method="POST",
                                body_sha256=hashlib.sha256(json.dumps(body).encode()).hexdigest()))

        def ownership():
            record("GetIndex")
            record("ListTagsForResource")
            history[-1].update(method="GET", path="/tags/arn%3Aaws%3As3vectors%3Aus-east-1%3A%3Abucket%2Fv%2Findex%2Fi",
                               body_sha256=hashlib.sha256(b"").hexdigest())

        record("CreateIndex", dataType="float32", distanceMetric="euclidean", dimension=16, tags=resource["ownership_tag"])
        ownership()
        dataset = Dataset(201, 16, 17, "uniform")
        record("PutVectors", vectors=[dataset[key] for key in dataset])
        rng = random.Random(17 ^ 0x957D)
        for phase in ("before", "after_queries", "integrity"):
            if phase == "after_queries":
                record("QueryVectors", queryVector={"float32": point(rng, 16)}, topK=10, returnDistance=True,
                       filter={"group": {"$eq": "base"}})
                for value in (1.0, -1.0):
                    record("PutVectors", vectors=[vector("churn-0", [value] * 16, "churn")])
                record("DeleteVectors", keys=["churn-0"])
                record("GetVectors", keys=["churn-0"])
            if phase == "integrity":
                change = point(rng, 16)
                record("PutVectors", vectors=[vector("row-0000000", change, "updated")])
                record("DeleteVectors", keys=["row-0000001"])
                record("GetIndex")
            mutated = phase == "integrity"
            keys = [f"row-{i:07d}" for i in range(201) if not mutated or i != 1]
            for i in reversed(range(0, len(keys), 100)):
                record("GetVectors", keys=keys[i:i + 100])
            parts = []
            for i in range(2):
                parts.append(dict(index=i, pages=1, rows=len(keys[i::2])))
                record("ListVectors", segmentCount=2, segmentIndex=i, maxResults=101)
            target = trial["nodes"][0] if mutated else trial
            target[phase] = dict(segments=parts, list_pages=2, list_count=len(keys), get_count=len(keys))
        record("GetVectors", keys=["row-0000001"])
        for probe in (change, dataset["row-0000001"]["data"]["float32"]):
            trial["nodes"][0]["post_mutation"]["samples"].append(dict(request_id=str(len(history))))
            record("QueryVectors", queryVector={"float32": probe}, topK=10, returnDistance=True)
        ownership()
        record("DeleteIndex")
        record("GetIndex")
        history[-1].update(http_status=404, error_code="NotFoundException")
        self.assertFalse(readback_receipts(data, history))
        history[9]["end_ns"] = history[10]["end_ns"]
        self.assertTrue(readback_receipts(data, history))
        for edit in (dict(arn=resource["arn"] + "x"), dict(cleanup="failed"), dict(deleted_status=200),
                     dict(create=dict(request_id="0", http_status=400))):
            broken = deepcopy(data)
            broken["trials"][0]["resources"][0].update(edit)
            self.assertFalse(readback_receipts(broken, history))
        for field, value in (("metric", "cosine"), ("distribution", "unknown"), ("seed", 42)):
            broken = deepcopy(data)
            broken["trials"][0][field] = value
            self.assertFalse(readback_receipts(broken, history))
        overlap = deepcopy(history)
        overlap[-6]["end_ns"] = overlap[-5]["end_ns"]
        self.assertFalse(readback_receipts(data, overlap))
        for index in range(len(history)):
            broken = deepcopy(history)
            broken[index]["body_sha256"] = "a" * 64 if index else "fake"
            self.assertFalse(readback_receipts(data, broken))
        for change in (dict(method="GET"), dict(path="/QueryVectors"), dict(end_ns=17)):
            broken = deepcopy(history)
            broken[4].update(change)
            self.assertFalse(readback_receipts(data, broken))
        broken = history.copy()
        broken.insert(3, broken.pop(9))
        self.assertFalse(readback_receipts(data, broken))
        for command in (["--get-workers=1"], ["--list-segments", "1"], ["--list-page-size", "500"]):
            self.assertFalse(readback_receipts(data | dict(command=command), history))
        for op in ("PutVectors", "DeleteVectors"):
            self.assertFalse(readback_receipts(data, [r for r in history if r["operation"] != op]))
        for edit in (dict(rows=1), dict(index=True), dict(pages=2)):
            broken = deepcopy(data)
            broken["trials"][0]["after_queries"]["segments"][1].update(edit)
            self.assertFalse(readback_receipts(broken, history))
        self.assertFalse(readback_receipts(data, history[:-1]))
        self.assertFalse(readback_receipts(data, history + history[-1:]))

    def test_quality_and_lance_require_matching_maintenance_receipts(self):
        data = waited_quality()
        self.assertTrue(quality_complete(data, False))
        self.assertEqual(correlate(data, [])["query_windows"], 20)
        for change in ({"status": "interrupted"}, {"requested_seconds": True}, {"elapsed_seconds": 359.999},
                       {"elapsed_seconds": 400}, {"elapsed_seconds": float("nan")}, {"start_ns": "4"},
                       {"end_ns": 5*10**9}, {"start_ns": 2*10**9, "end_ns": 362*10**9},
                       {"start_ns": 6*10**9, "end_ns": 366*10**9}, {"requested_seconds": 5}):
            broken = deepcopy(data)
            broken["trials"][0]["maintenance_wait"].update(change)
            with self.subTest(change=change):
                self.assertFalse(quality_complete(broken, False))
                with self.assertRaises(InvalidEvidence):
                    correlate(broken, [])
        broken = deepcopy(data)
        broken["requests"].pop(1)
        self.assertFalse(quality_complete(broken, False))
        with self.assertRaises(InvalidEvidence):
            correlate(broken, [])
        del data["trials"][0]["maintenance_wait"]
        self.assertFalse(quality_complete(data, False))
        del data["command"]
        self.assertTrue(quality_complete(data, False))
        self.assertEqual(correlate(data, [])["query_windows"], 20)
        data["trials"][0]["maintenance_wait"] = dict(requested_seconds=0, elapsed_seconds=0, status="disabled")
        self.assertTrue(quality_complete(data, False))
        data["trials"][0]["maintenance_wait"]["status"] = "completed"
        self.assertFalse(quality_complete(data, False))

    def verdict(self, data, *, scheduled=False):
        return audit.review(audit.catalog()["vectors-race"], Path("result.json"),
                            0 if scheduled else None, document=data)["status"]

    def test_single_endpoint_only_for_standalone_and_bound_cleanup(self):
        self.assertEqual(self.verdict(race_report(False, 1)), "passed")
        self.assertEqual(self.verdict(race_report(False, 1), scheduled=True), "incomplete")
        for change in ("missing-absence", "other-target", "method", "path"):
            data = race_report(False)
            history = data["requests"]
            if change == "missing-absence":
                history.pop()
                data["checks"]["race"]["request_end"] -= 1
            elif change == "other-target":
                history[-2]["body_sha256"] = "a" * 64
            else:
                next(r for r in history if r["operation"] == "PutVectors")[change] = "GET" if change == "method" else "/GetIndex"
            with self.subTest(change=change):
                self.assertEqual(self.verdict(data), "incomplete")

    def test_receipts_bind_distinct_writers_to_readback_and_replay(self):
        self.assertEqual(self.verdict(race_report(False), scheduled=True), "passed")
        self.assertEqual(self.verdict(race_report(True), scheduled=True), "incomplete")
        for legacy in (True, False):
            original = race_report(legacy)
            self.assertEqual(self.verdict(original), "passed")
            for defect in ("no-readback", "cloned-writer", "unknown", "same-row", "same-origin", "wrong-receipt",
                           "missing-list", "read-failed", "replay-mismatch", "non-overlap", "serialized-http", "wrong-winner"):
                with self.subTest(legacy=legacy, defect=defect):
                    data = deepcopy(original)
                    check = data["checks"]["race"]
                    first, second = check["writes"]
                    history = data["requests"]
                    if defect == "no-readback":
                        del check["nodes"]
                    elif defect == "cloned-writer":
                        second.update(first)
                        check["winner"] = first["row"]
                    elif defect == "unknown":
                        first["outcome"] = "unknown"
                    elif defect == "same-row":
                        first["row"] = second["row"]
                    elif defect == "same-origin":
                        second["node"] = first["node"]
                    elif defect == "wrong-receipt":
                        first["request_id"] = second["request_id"]
                    elif defect == "missing-list":
                        check["nodes"][2]["list_count"] = 0
                    elif defect == "read-failed":
                        next(r for r in history if r["operation"] == "ListVectors").update(
                            http_status=400, outcome="rejected")
                    elif defect == "replay-mismatch":
                        check["after_replay"]["list_count"] = 2
                    elif defect == "serialized-http":
                        puts = [r for r in history if r["operation"] == "PutVectors"]
                        puts[0]["end_ns"] = puts[1]["start_ns"]
                    elif defect == "non-overlap":
                        second["start"] = first["end"]
                    elif defect == "wrong-winner":
                        check["winner"] = first["row"]
                    self.assertEqual(self.verdict(data), "incomplete")

    def test_race_requires_ownership_before_writes_and_immediately_before_cleanup(self):
        for legacy in (False, True):
            for op in ("GetIndex", "ListTagsForResource"):
                data = race_report(legacy)
                data["requests"] = [r for r in data["requests"] if (r["operation"], r["http_status"]) != (op, 200)]
                data["checks"]["race"]["request_end"] = len(data["requests"])
                self.assertEqual(self.verdict(data), "incomplete")
            for index in (0, 1, 2, -4, -3, -2, -1):
                data = race_report(legacy)
                data["requests"].pop(index)
                data["checks"]["race"]["request_end"] -= 1
                self.assertEqual(self.verdict(data), "incomplete")
            for change in (lambda h: h[2].update(method="POST"), lambda h: h[-3].update(path="/tags/other"),
                           lambda h: h[-3].update(node=h[3]["node"]), lambda h: h[0].update(body_sha256="0"*64),
                           lambda h: h[5].update(start_ns=h[4]["end_ns"]-1),
                           lambda h: h[4].update(start_ns=h[2]["end_ns"]-1),
                           lambda h: h[-4].update(body_sha256="0"*64)):
                data = race_report(legacy)
                change(data["requests"])
                self.assertEqual(self.verdict(data), "incomplete")

    def test_pagination_binds_short_pages_to_actual_receipts(self):
        from . import test_serial_evidence as sdk

        client = sdk.paging_backend()
        listing = client.list_vectors.side_effect

        def shorter(**params):
            # The SDK still requests 17 rows per snapshot page and 20 per segment.
            if params["maxResults"] in (17, 20):
                params["maxResults"] = 15
            return listing(**params)

        client.list_vectors.side_effect = shorter
        with patch.object(sdk, "paging_backend", return_value=client):
            data = sdk.archive("vectors-pages")

        def verdict():
            return audit.review(audit.catalog()["vectors-pages"], Path("result.json"), 0, document=data)["status"]

        check = data["checks"]["pages"]
        self.assertEqual(check["list_pages"], 14)
        self.assertEqual(verdict(), "passed")
        for count in (12, 13, 15, 207, 14.0):
            check["list_pages"] = count
            with self.subTest(count=count):
                self.assertEqual(verdict(), "incomplete")
        check["list_pages"] = 14
        first = next(i for i, r in enumerate(data["requests"]) if r["operation"] == "ListVectors")
        data["requests"].pop(first)
        check["request_end"] -= 1
        self.assertEqual(verdict(), "incomplete")

    def test_readback_must_come_from_each_node_and_name_the_same_winner(self):
        for defect in ("missing-outcome", "wrong-node", "different-winner", "wrong-read-route", "wrong-body"):
            with self.subTest(defect=defect):
                data = race_report(False)
                check = data["checks"]["race"]
                node = check["nodes"][2]
                read = next(r for r in data["requests"] if r["node"] == node["endpoint"])
                if defect == "missing-outcome":
                    del check["writes"][0]["outcome"]
                elif defect == "wrong-node":
                    node["endpoint"] = data["endpoints"][0]
                elif defect == "different-winner":
                    node["observed"] = 0
                elif defect == "wrong-read-route":
                    read["node"] = data["endpoints"][0]
                else:
                    read["body_sha256"] = "0" * 64
                self.assertEqual(self.verdict(data), "incomplete")

    def test_quality_requires_both_queries_after_mutation_and_independent_receipts(self):
        history = [dict(request_id=i, operation="QueryVectors", node="n1", http_status=200) for i in ("a", "b")]
        samples = [dict(request_id=i, query=n, node="n1", http_status=200, hits=10, recall_at_k=1)
                   for n, i in enumerate(("a", "b"))]
        post = dict(samples=samples, success=2, count=2, mean_recall=1)
        data = dict(min_recall=.95, trials=[dict(nodes=[dict(endpoint="n1", post_mutation=post)], queries=[])])
        self.assertTrue(audit.quality_receipts(data, history))
        for change in (dict(request_id="a"), dict(node="n2"), dict(hits=4), dict(http_status=500)):
            original = samples[1]
            samples[1] = original | change
            self.assertFalse(audit.quality_receipts(data, history))
            samples[1] = original
        post.update(samples=samples[:1], count=1, success=1)
        self.assertFalse(audit.quality_receipts(data, history[:1]))

    def test_query_groups_in_order_and_only_concurrent_group_members_may_reorder(self):
        for n in (1, 4):
            data = waited_quality(concurrency=n, churn=True)
            trace = data["requests"]
            self.assertTrue(audit.quality_receipts(data, trace))
            trace[2], trace[3] = trace[3], trace[2]
            self.assertEqual(audit.quality_receipts(data, trace), n == 4)
            trace[2], trace[4] = trace[4], trace[2]
            self.assertFalse(audit.quality_receipts(data, trace))
            trace[2], trace[4] = trace[4], trace[2]
            trace[2], trace[3] = trace[3], trace[2]
            trace[-2], trace[-1] = trace[-1], trace[-2]
            self.assertFalse(audit.quality_receipts(data, trace))
            trace[-2], trace[-1] = trace[-1], trace[-2]
            group = data["trials"][0]["queries"][-1]
            for mutation in group["mutations"]:
                mutation["end_ns"] = 2
            self.assertFalse(audit.quality_receipts(data, trace))
        for change in ({"scope": "tenth"}, {"top_k": 10}, {"top_k": True}):
            data = waited_quality()
            data["trials"][0]["queries"][0].update(change)
            self.assertFalse(audit.quality_receipts(data, data["requests"]))
            self.assertFalse(quality_complete(data, False))

    def test_missed_neighbors_need_two_distinct_rankings_and_allow_cutoff_ties(self):
        data = waited_quality()
        post = data["trials"][0]["nodes"][0]["post_mutation"]
        keys = [str(i) for i in range(10)]
        post["mean_recall"] = .95
        sample = post["samples"][0]
        sample.update(hits=9, recall_at_k=.9, exact_top_k=keys, returned_keys=keys[:8]+["x", "y"])
        self.assertTrue(audit.quality_receipts(data, data["requests"]))
        self.assertEqual(correlate(data, [])["query_windows"], 20)
        for field in ("returned_keys", "exact_top_k"):
            for wrong in (None, keys[:9], keys[:9]+["3"], keys[:9]+[42], keys[:9]+[""]):
                with self.subTest(field=field, wrong=wrong):
                    original = sample.pop(field)
                    if wrong is not None:
                        sample[field] = wrong
                    self.assertFalse(audit.quality_receipts(data, data["requests"]))
                    with self.assertRaises(InvalidEvidence):
                        correlate(data, [])
                    sample[field] = original
        sample["returned_keys"] = keys
        self.assertFalse(audit.quality_receipts(data, data["requests"]))

    def test_text_requires_nonempty_scores_and_reversed_hybrid_order(self):
        scores = dict(amber=[], ochre=[], cedar=[1], EMBER=[2, 1], hybrid=[1, 2])
        self.assertTrue(vector_search_complete(scores))
        for change in (dict(amber=[1]), dict(cedar=[]), dict(EMBER=[2, 2]), dict(hybrid=[2, 1])):
            self.assertFalse(vector_search_complete(scores | change))


if __name__ == "__main__":
    unittest.main()
