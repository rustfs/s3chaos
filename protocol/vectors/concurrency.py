"""Check overlapping vector operations, replays and exact dynamic rankings on four nodes."""

import json
import math
import sys

from . import activity
from .lifecycle import policy
from .qualification import require
from .smoke import check_vectors, same_data, same_value, vector


CASE = "vectors-concurrency"
PREFIX = "s3chaos-vr-"
INDEX = "records"
PROBE = dict(topK=32, queryVector={"float32": [0.0, 0.0]}, returnDistance=True, returnMetadata=True)
READ = dict(returnData=True, returnMetadata=True)
BASE = [vector("shared", [9.0, 0.0], "before"), vector("stable", [3.0, 4.0], "stable"),
        vector("removed", [4.0, 0.0], "before"), vector("far", [90.0, 0.0], "isolated")]
LEFT = [vector("shared", [1.0, 0.0], "left"), vector("left", [2.0, 0.0], "left")]
RIGHT = [vector("shared", [7.0, 0.0], "right"), vector("right", [2.0, 0.0], "right")]
REPLACE = [vector("shared", [6.0, 0.0], "replacement"), vector("insert", [1.0, 0.0], "replacement")]
FRESH = [vector("shared", [0.5, 0.0], "fresh"), vector("new", [0.0, 0.5], "fresh")]
KEYS = sorted({r["key"] for r in BASE + LEFT + RIGHT + REPLACE + FRESH})


def ranked(reply, expected, probe=PROBE, *, wire_distance=False):
    """Compute independent Euclidean neighbors, including a deterministic cutoff for ties."""
    query = probe["queryVector"]["float32"]
    order = sorted((math.dist(query, row["data"]["float32"]), key) for key, row in expected.items())
    order = order[:probe["topK"]]
    require(reply["distanceMetric"] == "euclidean" and len(reply["vectors"]) == len(order), "Incorrect query size")
    for row, (distance, key) in zip(reply["vectors"], order, strict=True):
        actual = row["distance"]
        # RustFS serializes the final distance as float32, using the shortest decimal representation.
        matching = type(actual) in (int, float) and (
            same_data({"float32": [actual]}, {"float32": [distance]}) if wire_distance
            else math.isclose(actual, distance, abs_tol=1e-6))
        require(row["key"] == key and same_value(row["metadata"], expected[key]["metadata"]) and matching,
                "Incorrect neighbor, position, metadata or distance", expected_key=key)


def snapshot(a, phase, target, expected, keys, nodes=range(4)):
    for node in nodes:
        label = f"{phase}-{node}"
        got = a.call(label+"-get", node, "GetVectors", dict(target, keys=keys, **READ))
        listed = a.call(label+"-list", node, "ListVectors", dict(target, maxResults=32, **READ))
        check_vectors("GetVectors", got["vectors"], expected)
        check_vectors("ListVectors", listed["vectors"], expected)
        ranked(a.call(label+"-query", node, "QueryVectors", target | PROBE), expected)


def observed(rows, candidates):
    require(any(same_value(sorted(rows, key=lambda row: row["key"]),
                           sorted(candidate.values(), key=lambda row: row["key"])) for candidate in candidates),
            "Concurrent read mixed revisions or lost a stable row")


def check_interleaving(rows, final, before, after_put, after_delete, put_last, delete_last):
    # A read between commits must see the operation that committed first.
    observed(list(final.values()), [put_last, delete_last])
    observed(rows, [before, after_delete if final == put_last else after_put, final])


def current(a, label, target, candidates):
    reply = a.call(label, 2, "GetVectors", dict(target, keys=KEYS, **READ))
    observed(reply["vectors"], candidates)
    return {row["key"]: row for row in reply["vectors"]}


def exercise(a):
    parent = dict(vectorBucketName=a.name)
    target = dict(parent, indexName=INDEX)
    with a.fixture(0, peer=1) as bucket, a.fixture(2, INDEX, peer=3) as index:
        arn = index["arn"]
        baseline = {r["key"]: r for r in BASE}
        a.call("seed", 0, "PutVectors", dict(target, vectors=BASE))
        rule = json.dumps(policy(arn, ["QueryVectors"]))
        a.call("protect-index", 1, "PutVectorBucketPolicy", dict(parent, policy=rule))
        a.call("retry-create", 2, "CreateVectorBucket", dict(parent, tags=bucket["ownership_tag"]), 409)
        require(json.loads(a.call("retained-policy", 3, "GetVectorBucketPolicy", parent)["policy"]) == json.loads(rule),
                "A repeated bucket create replaced its policy")
        a.call("release-index", 0, "DeleteVectorBucketPolicy", parent)
        info = a.call("original-index", 1, "GetIndex", target)["index"]
        require(info["indexArn"] == arn and info["indexMode"] == "ENHANCED", "Invalid published index")
        snapshot(a, "original", target, baseline, KEYS, (2,))

        a.group("batch-writers", (0, "PutVectors", dict(target, vectors=LEFT)),
                (1, "PutVectors", dict(target, vectors=RIGHT)))
        winning = current(a, "batch-winner", target, [
            baseline | {"shared": row, "left": LEFT[1], "right": RIGHT[1]} for row in (LEFT[0], RIGHT[0])])
        snapshot(a, "both-batches", target, winning, KEYS)
        # Keep all unshared writes while replaying only the winning batch.
        replay = LEFT if winning["shared"] == LEFT[0] else RIGHT
        a.call("replay-batch", 3, "PutVectors", dict(target, vectors=replay))
        snapshot(a, "after-replay", target, winning, KEYS, (1,))
        after_put = winning | {r["key"]: r for r in REPLACE}
        after_delete = {k: v for k, v in winning.items() if k not in ("shared", "removed")}
        put_last = after_delete | {r["key"]: r for r in REPLACE}
        delete_last = after_delete | {"insert": REPLACE[1]}
        race = a.group("reader-writer-delete", (1, "PutVectors", dict(target, vectors=REPLACE)),
                       (2, "DeleteVectors", dict(target, keys=["shared", "removed"])),
                       (3, "GetVectors", dict(target, keys=KEYS, **READ)))
        final = current(a, "last-write", target, [put_last, delete_last])
        check_interleaving(race[2]["response"]["vectors"], final, winning, after_put, after_delete, put_last, delete_last)
        snapshot(a, "after-delete-race", target, final, KEYS)
        a.call("delete-mixed", 0, "DeleteVectors", dict(target, keys=["removed", "shared", "insert"]))
        snapshot(a, "mixed", target, after_delete, KEYS, (2,))
        updated = after_delete | {r["key"]: r for r in FRESH}
        # Filter to stable rows so the query has one exact result for both legal commit orders.
        probe = dict(PROBE, filter={"group": {"$eq": "stable"}})
        mode = a.group("mode-writer-reader", (1, "UpdateIndexMode", dict(target, indexMode="ENHANCED")),
                       (2, "PutVectors", dict(target, vectors=FRESH)), (0, "QueryVectors", target | probe))
        ranked(mode[2]["response"], {"stable": baseline["stable"]}, probe)
        a.call("mode-replay", 3, "UpdateIndexMode", dict(target, indexMode="ENHANCED"))
        a.call("bucket-mode", 0, "PutVectorBucketDefaultIndexMode", dict(parent, defaultIndexMode="ENHANCED"))
        a.call("bucket-mode-replay", 2, "PutVectorBucketDefaultIndexMode", dict(parent, defaultIndexMode="ENHANCED"))
        require(same_value(a.call("unchanged-index", 3, "GetIndex", target)["index"], info),
                "Reapplying ENHANCED changed the existing index")
        snapshot(a, "reinserted", target, updated, KEYS)
        nearest = dict(PROBE, topK=1)
        ranked(a.call("equal-distance-cutoff", 0, "QueryVectors", target | nearest), updated, nearest)
        old = dict(PROBE, filter={"group": {"$eq": "replacement"}})
        ranked(a.call("no-stale-matches", 1, "QueryVectors", target | old), {}, old)
        a.call("clear", 2, "DeleteVectors", dict(target, keys=KEYS))
        snapshot(a, "empty", target, {}, KEYS, (3,))
        a.call("refill", 1, "PutVectors", dict(target, vectors=FRESH))
        snapshot(a, "new-session", target, {r["key"]: r for r in FRESH}, KEYS)
    require(a.call("removed-bucket", 2, "ListVectorBuckets", dict(prefix=a.name))["vectorBuckets"] == [],
            "Deleted bucket still appears in the inventory")


def complete(data):
    return activity.validate(data, CASE, PREFIX, exercise)


if __name__ == "__main__":
    sys.exit(activity.main(CASE, __doc__, PREFIX, exercise, complete))
