"""Verify signed full-text and hybrid query snapshots across an isolated RustFS member restart."""

import json
import math
import sys

from . import cluster
from .concurrency import READ
from .controls import check_tags
from .lifecycle import policy
from .qualification import require
from .smoke import check_vectors, same_value
from .text_search import ADD


CASE = "vectors-query-recovery"
PREFIX = "s3chaos-vqr-"
SIZE = 128
INDEX = "papers"
RECEIVER = 0


def document(key, rank, revision, term="cedar"):
    # Each matching document has one query term. Increasing field lengths and Euclidean
    # distances put both rankings in the same unambiguous order, independent of the RRF constant.
    return dict(key=key, data={"float32": [float(rank), 0.0]},
                metadata={"body": term + " moss" * rank, "revision": revision})


def readback(a, phase, target, node, expected, keys):
    for offset in range(0, len(keys), 100):
        batch = keys[offset:offset+100]
        reply = a.call(f"{phase}-get-{offset}", node, "GetVectors", dict(target, keys=batch, **READ))
        check_vectors("GetVectors", reply["vectors"], {k: expected[k] for k in batch if k in expected})
    listing = a.call(phase+"-list", node, "ListVectors", dict(target, maxResults=500, **READ))
    check_vectors("ListVectors", listing["vectors"], expected)


def page(a, phase, node, query, *, resume=None):
    reply = a.call(phase, node, "QueryVectors", query, issue=None if resume else phase, resume=resume)
    size = SIZE-100 if resume else 100
    require(reply["distanceMetric"] == "euclidean" and len(reply["vectors"]) == size,
            "Unexpected query page size or distance metric", phase=phase)
    return reply["vectors"]


def rankings(a, phase, node, queries, expected):
    matches = [row for row in expected.values() if row["metadata"]["body"].startswith("cedar ")]
    matches.sort(key=lambda row: row["data"]["float32"][0])
    require(len(matches) == SIZE, "Unexpected fixture size")
    results = {}
    for mode, query in queries.items():
        label = phase+"-"+mode
        first = page(a, label, node, query)
        tail = page(a, label+"-tail", (node+1) % 4, query, resume=label)
        results[mode] = first+tail
        previous = fusion = math.inf
        for rank, (actual, wanted) in enumerate(zip(results[mode], matches, strict=True)):
            scores = actual["scores"]
            bm25, = scores["bm25Scores"]
            score = bm25["score"]
            require(actual["key"] == wanted["key"] and same_value(actual["metadata"], wanted["metadata"])
                    and bm25["metadataKey"] == "body" and type(score) in (int, float) and 0 < score < previous,
                    "Incorrect rank, metadata or BM25 score", phase=label, key=wanted["key"])
            previous = score
            if mode == "text":
                require("distance" not in actual and "fused" not in scores and "vectorDistance" not in scores,
                        "A text-only result exposed a vector or fusion score", phase=label)
            else:
                distance = wanted["data"]["float32"][0]
                fused = scores["fused"]
                require(same_value(actual["distance"], distance) and same_value(scores["vectorDistance"], distance)
                        and same_value(scores["bm25Scores"], results["text"][rank]["scores"]["bm25Scores"])
                        and type(fused) in (int, float) and 0 < fused < fusion,
                        "Incorrect hybrid distance, BM25 or fused score", phase=label, key=wanted["key"])
                fusion = fused
    return results


def exercise(a, host=None):
    pids = cluster.start(a, host, "startup", cluster.MEMBERS)
    parent = dict(vectorBucketName=a.name)
    target = dict(parent, indexName=INDEX)
    text = dict(target, topK=SIZE, queryTexts=[dict(metadataKey="body", text="cedar")],
                returnScores=True, returnDistance=True, returnMetadata=True)
    queries = dict(text=text, hybrid=dict(text, queryVector={"float32": [0.0, 0.0]}))
    rows = [document(f"doc-{i:03}", i, "original") for i in range(1, SIZE+1)]
    original = {r["key"]: r for r in rows}
    # The changed and deleted rows occur on the second page of both queries.
    changes = [document("doc-110", 150, "updated", "birch"),
               document("added-110", 110, "inserted"), document("added-115", 115, "inserted")]
    current = original | {r["key"]: r for r in changes}
    del current["doc-115"]
    keys = sorted(original.keys() | current.keys())

    with a.fixture(1), a.fixture(2, INDEX, metadataConfiguration=ADD) as index:
        a.call("seed", 1, "PutVectors", dict(target, vectors=rows))
        readback(a, "before", target, 3, original, keys)
        baseline = rankings(a, "control", 2, queries, original)
        for mode, query in queries.items():
            first = page(a, "open-"+mode, RECEIVER, query)
            require(same_value(first, baseline[mode][:100]), "First page changed before interruption", mode=mode)

        cluster.stop(a, host, pids, abrupt=True, interrupted=(RECEIVER,), phase="receiver-offline")
        try:
            a.group("mutations", (1, "PutVectors", dict(target, vectors=changes)),
                    (2, "DeleteVectors", dict(target, keys=["doc-115"])))
            readback(a, "offline", target, 3, current, keys)
        finally:
            pids = cluster.start(a, host, "rejoin", (RECEIVER,), pids)

        deny = policy(index["arn"], ["QueryVectors"])
        a.call("deny", 1, "PutVectorBucketPolicy", dict(parent, policy=json.dumps(deny)))
        stored = a.call("policy", 2, "GetVectorBucketPolicy", parent)
        require(json.loads(stored["policy"]) == deny, "Peer did not observe the query denial")
        for mode, query in queries.items():
            a.call("revoked-"+mode, 3, "QueryVectors", query, 403, resume="open-"+mode)
        a.call("restore", 2, "DeleteVectorBucketPolicy", parent)
        for mode, query in queries.items():
            for node in (3, RECEIVER):
                tail = page(a, f"resume-{mode}-{node}", node, query, resume="open-"+mode)
                require(same_value(tail, baseline[mode][100:]), "Continuation changed after restart", mode=mode, node=node)
        for node in cluster.MEMBERS:
            readback(a, f"restored-{node}", target, node, current, keys)
        rankings(a, "fresh", RECEIVER, queries, current)
        updated = dict(target, topK=2, queryTexts=[dict(metadataKey="body", text="birch")], returnMetadata=True)
        result = a.call("updated-term", 2, "QueryVectors", updated)
        require(result["distanceMetric"] == "euclidean"
                and same_value(result["vectors"], [dict(key="doc-110", metadata=changes[0]["metadata"])]),
                "Incorrect distance metric or match for the updated text")

    with a.fixture(2) as bucket, a.fixture(1, INDEX, metadataConfiguration=ADD) as index:
        replacement = [document(r["key"], i, "replacement") for i, r in enumerate(rows, 1)]
        a.call("replace", 3, "PutVectors", dict(target, vectors=replacement))
        expected = {r["key"]: r for r in replacement}
        rankings(a, "replacement", 1, queries, expected)
        for mode, query in queries.items():
            a.call("retired-"+mode, 2, "QueryVectors", query, 400, resume="open-"+mode)
        check_tags(a, "bucket-owner", 3, bucket)
        check_tags(a, "index-owner", RECEIVER, index)
        readback(a, "replacement", target, RECEIVER, expected, keys)
    exits = cluster.stop(a, host, pids, abrupt=False)
    require(not exits, "Unexpected member exit", members=exits)
    elapsed = a.checks["shutdown"]["result"]["start_ns"] - a.checks["startup"]["result"]["ready_ns"]
    require(0 < elapsed < 900 * 10**9, "Query token expiry could explain the rejection after recreation")


def complete(data):
    return cluster.complete(data, CASE, PREFIX, exercise)


if __name__ == "__main__":
    sys.exit(cluster.main(CASE, PREFIX, __doc__, exercise, complete))
