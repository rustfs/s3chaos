"""Check exact ranked neighbors, ties and snapshot isolation across four RustFS endpoints."""

import random
import sys

from . import activity
from .concurrency import READ, ranked
from .qualification import require
from .smoke import check_vectors, vector


CASE = "vectors-rankings"
PREFIX = "s3chaos-vn-"
CLUSTERS = (("west", -128), ("center", 0), ("east", 128))
OUTLIERS = [vector("remote-west", [-512.0, 0.0], "remote"), vector("remote-east", [512.0, 0.0], "remote"),
            vector("remote-north", [0.0, 1024.0], "remote")]
CHANGES = [vector(f"west-{i:03d}", [float(i % 2), 0.0], "moved") for i in range(8)] + [
    vector("remote-north", [0.0, 1.0], "moved"), vector("new-near", [0.0, 0.5], "new"),
    vector("new-south", [0.0, -1024.0], "remote")]
REMOVED = [f"center-{i:03d}" for i in range(0, 64, 8)] + ["remote-west"]


def seed():
    rows = [vector(f"{name}-{i:03d}", [float(x+i%8), 0.0], name)
            for name, x in CLUSTERS for i in range(64)] + OUTLIERS
    # Insertion order deliberately differs from the lexicographic tie breaker.
    random.Random(717).shuffle(rows)
    return rows


def query(point, k, group=None):
    params = dict(queryVector={"float32": point}, topK=k, returnDistance=True, returnMetadata=True)
    if group:
        params["filter"] = {"group": {"$eq": group}}
    return params


def verify(a, stage, target, expected, keys):
    probes = [([0.0, 0.0], 11, None), ([0.0, 0.0], 16, "center"),
              ([127.5, 0.0], 37, None), ([-128.0, 0.0], 10, "west"),
              ([0.0, 1024.0], 3, "remote"), ([0.0, -1024.0], 2, None),
              ([0.0, 0.0], 10, "moved"), ([0.0, 0.0], 10, "missing")]
    for node in range(4):
        prefix = f"{stage}-{node}"
        for offset in range(0, len(keys), 100):
            sample = keys[offset:offset+100]
            values = a.call(f"{prefix}-batch-{offset}", node, "GetVectors", dict(target, keys=sample, **READ))
            check_vectors("GetVectors", values["vectors"], {k: expected[k] for k in sample if k in expected})
        listed = a.call(prefix+"-inventory", node, "ListVectors", dict(target, maxResults=500, **READ))
        check_vectors("ListVectors", listed["vectors"], expected)
        for i, (point, k, group) in enumerate(probes):
            subset = {key: row for key, row in expected.items() if not group or row["metadata"]["group"] == group}
            params = query(point, k, group)
            response = a.call(f"{prefix}-neighbors-{i}", node, "QueryVectors", target | params)
            ranked(response, subset, params, wire_distance=True)


def exercise(a):
    rows = seed()
    original = {r["key"]: r for r in rows}
    changed = original | {r["key"]: r for r in CHANGES}
    final = {k: row for k, row in changed.items() if k not in REMOVED}
    keys = sorted(changed)
    target = dict(vectorBucketName=a.name, indexName="records")
    with a.fixture(0), a.fixture(1, "records"):
        a.call("initial", 0, "PutVectors", dict(target, vectors=rows))
        verify(a, "original", target, original, keys)
        request = query([0.0, 0.0], 137)
        first = a.call("ranked-first", 1, "QueryVectors", target | request, issue="ranking")
        listing = dict(target, maxResults=100, **READ)
        start = a.call("snapshot-first", 2, "ListVectors", listing, issue="listing")
        require(len(first["vectors"]) == len(start["vectors"]) == 100, "Incomplete first page")
        a.call("promote", 3, "PutVectors", dict(target, vectors=CHANGES))
        verify(a, "promoted", target, changed, keys)
        a.call("remove", 0, "DeleteVectors", dict(target, keys=REMOVED))
        last = a.call("ranked-last", 2, "QueryVectors", target | request, resume="ranking")
        require(last["distanceMetric"] == first["distanceMetric"], "Metric changed across ranked pages")
        ranked(dict(first, vectors=first["vectors"]+last["vectors"]), original, request, wire_distance=True)
        end = a.call("snapshot-last", 3, "ListVectors", listing, resume="listing")
        check_vectors("Retained ListVectors", start["vectors"]+end["vectors"], original)
        verify(a, "removed", target, final, keys)
        a.call("replay", 1, "PutVectors", dict(target, vectors=CHANGES))
        a.call("repeat-deletion", 2, "DeleteVectors", dict(target, keys=REMOVED))
        verify(a, "replayed", target, final, keys)


def complete(data):
    return activity.validate(data, CASE, PREFIX, exercise)


if __name__ == "__main__":
    sys.exit(activity.main(CASE, __doc__, PREFIX, exercise, complete))
