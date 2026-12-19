"""Check Vector quality request bodies, full scans and mutation order against the seeded workload."""

from collections import deque
import hashlib
from itertools import islice
import json
import random
import re
from urllib.parse import quote

from protocol.evidence import positive_int


def digest(**params):
    # Reproduce the pinned SDK's JSON body, including parameter order.
    return hashlib.sha256(json.dumps(params).encode()).hexdigest()


def vector_counts(observed, rows):
    return (positive_int(rows) and observed.get("get_count") == observed.get("list_count") == rows
            and positive_int(observed.get("list_pages")))


def _within_concurrency(windows, limit):
    active = 0
    events = [(start, 1) for start, _ in windows] + [(end, -1) for _, end in windows]
    for _, delta in sorted(events):
        active += delta
        if active > limit:
            return False
    return True


def _queries(calls, group, probes, dimension, target, endpoint, start):
    """Queries may overlap one ordered writer. Bind both to the same measured window."""
    from .smoke import vector

    filters = {"all": {}, "half": {"even": {"$eq": True}}, "tenth": {"cohort": {"$eq": 0}},
               "stable": {"group": {"$eq": "base"}}}
    predicate = filters[group.get("scope", "all")]
    if not group["samples"]:
        return None
    pending = {}
    for sample, probe in zip(group["samples"], probes, strict=True):
        params = dict(target, queryVector={"float32": probe}, topK=group.get("top_k", 10), returnDistance=True)
        if predicate:
            params["filter"] = predicate
        pending[sample["request_id"]] = digest(**params)
    writes = deque()
    for index, change in enumerate(group.get("mutations", [])):
        key = f"churn-{index//3}"
        if change["key"] != key or change["action"] != ("delete" if index % 3 == 2 else "put"):
            return None
        if index % 3 == 2:
            writes.append(("DeleteVectors", change["request_id"], digest(**target, keys=[key])))
            absent = digest(**target, keys=[key], returnData=True, returnMetadata=True)
            writes.append(("GetVectors", None, absent))
        else:
            values = [1.0 if index % 3 == 0 else -1.0] * dimension
            writes.append(("PutVectors", change["request_id"], digest(**target, vectors=[vector(key, values, "churn")])))
    query_windows, write_windows = [], []
    end = writer_end = start
    for _ in range(len(pending) + len(writes)):
        r = next(calls, {})
        op = r.get("operation")
        if (not op or r["method"] != "POST" or r["path"] != "/" + op or r["http_status"] != 200
                or r["retries"] != 0 or not start <= r["start_ns"] <= r["end_ns"]):
            return None
        if op == "QueryVectors":
            query_windows.append((r["start_ns"], r["end_ns"]))
            if pending.pop(r["request_id"], None) != r["body_sha256"]:
                return None
        else:
            if not writes or r["node"] != endpoint or r["start_ns"] < writer_end:
                return None
            action, rid, body = writes.popleft()
            if op != action or rid is not None and rid != r["request_id"] or body != r["body_sha256"]:
                return None
            if op != "GetVectors":
                write_windows.append((r["start_ns"], r["end_ns"]))
            writer_end = r["end_ns"]
        end = max(end, r["end_ns"])
    if not _within_concurrency(query_windows, group.get("concurrency", 1)):
        return None
    if group.get("scope") == "stable" and not any(max(a, c) < min(b, d)
            for a, b in query_windows for c, d in write_windows):
        return None
    return end if not pending and not writes else None


def _listing_receipts(scan, total, size, count, target, endpoint, receipt, budget):
    if not vector_counts(scan, total) or scan["list_pages"] > budget:
        return False
    if count == 1:
        if "segments" in scan:
            return False
        parts = [dict(index=0, rows=total, pages=scan["list_pages"])]
    else:
        parts = scan.get("segments", [])
    if len(parts) != count:
        return False
    visited = set()
    for i, part in enumerate(parts):
        if (type(part.get("index")) is not int or part["index"] != i
                or type(part.get("rows")) is not int or part["rows"] < 0
                or not positive_int(part.get("pages")) or part["pages"] > budget
                or part["pages"] * size < part["rows"]):
            return False
        params = target if count == 1 else dict(target, segmentCount=count, segmentIndex=i)
        first = digest(**params, maxResults=size, returnData=True, returnMetadata=True)
        for page in range(part["pages"]):
            body = receipt("ListVectors", endpoint)
            if not body or body in visited or (page == 0 and body != first):
                return False
            visited.add(body)
    if sum(p["rows"] for p in parts) != total or sum(p["pages"] for p in parts) != scan["list_pages"]:
        return False
    return True


def readback_receipts(data, history):
    """Bind full scans to the writes, requested keys, segmented pages and final deletion."""
    trials = data["trials"]
    names = {"--get-workers": "get_workers", "--list-segments": "list_segments", "--list-page-size": "page_size"}
    explicit, command = {}, data.get("command", [])
    for i, arg in enumerate(command):
        opt, sep, value = arg.partition("=")
        if opt in names:
            try:
                explicit[names[opt]] = int(value if sep else command[i+1])
            except (ValueError, TypeError, IndexError):
                return False
    from .quality import DISTRIBUTIONS, Dataset
    from .recall import point
    from .smoke import vector

    calls = iter(history)
    previous_end = 0

    def receipt(op, endpoint, *, after=None, intervals=None, status=200, arn=None, request_id=None):
        nonlocal previous_end
        r = next(calls, {})
        body = r.get("body_sha256", "")
        boundary = previous_end if after is None else after
        route = ("GET", "/tags/" + quote(arn, safe="")) if arn else ("POST", "/" + op)
        if (r.get("operation") == op and r.get("node") == endpoint and r.get("http_status") == status
                and (r.get("method"), r.get("path")) == route
                and (request_id is None or r.get("request_id") == request_id)
                and r.get("error_code") == ("NotFoundException" if status == 404 else None)
                and r.get("retries") == 0 and isinstance(body, str) and re.fullmatch("[0-9a-f]{64}", body)
                and boundary <= r["start_ns"] <= r["end_ns"]):
            if intervals is not None:
                intervals.append((r["start_ns"], r["end_ns"]))
            previous_end = max(previous_end, r["end_ns"])
            return body
        return None

    for trial in trials:
        dimension = trial.get("dimension")
        if (not positive_int(dimension) or not 2 <= dimension <= 4096 or type(trial.get("seed")) is not int
                or trial.get("distribution") not in DISTRIBUTIONS or trial.get("metric") not in ("euclidean", "cosine")):
            return False
        # Original sequential archives always used the 500-row cap.
        spec = trial.get("readback", {} if explicit else dict(
            get_workers=1, list_segments=1, page_size=min(500, 100000 // dimension)))
        if any(not positive_int(spec.get(key)) or spec[key] > limit
               for key, limit in (("page_size", 1000), ("list_segments", 16), ("get_workers", 8))):
            return False
        if (not positive_int(trial.get("rows")) or trial["rows"] > 1_000_000
                or trial["rows"] * dimension > 32_000_000 or spec["page_size"] * dimension > 100000):
            return False
        for key, value in explicit.items():
            if spec[key] != (min(value, 100000 // trial["dimension"]) if key == "page_size" else value):
                return False
        size, count = spec["page_size"], spec["list_segments"]
        resource, = trial["resources"]
        target = dict(vectorBucketName=data["bucket"], indexName=resource["index"])
        suffix = f":bucket/{data['bucket']}/index/{resource['index']}"
        if (not resource["arn"].endswith(suffix) or resource["create"].get("http_status") != 200
                or not resource["create"].get("request_id") or resource.get("cleanup") != "passed"
                or resource.get("deleted_status") != 404):
            return False
        writer = trial["nodes"][0]["endpoint"]
        index_body = digest(**target)
        empty = hashlib.sha256(b"").hexdigest()
        creation = digest(**target, dataType="float32", distanceMetric=trial["metric"],
                          dimension=dimension, tags=resource["ownership_tag"])
        if (receipt("CreateIndex", writer, request_id=resource["create"]["request_id"]) != creation
                or receipt("GetIndex", writer) != index_body
                or receipt("ListTagsForResource", writer, arn=resource["arn"]) != empty):
            return False
        batch_size = min(500, 500000 // dimension)
        dataset = Dataset(trial["rows"], dimension, trial["seed"], trial["distribution"])
        initial = iter(dataset)
        while batch := list(islice(initial, batch_size)):
            if receipt("PutVectors", writer) != digest(**target, vectors=[dataset[key] for key in batch]):
                return False
        removed = dataset["row-0000001"]["data"]["float32"]
        del initial, dataset
        rng = random.Random(trial["seed"] ^ 0x957D)
        scans = [(writer, trial[phase], False) for phase in ("before", "after_queries")]
        scans.extend((n["endpoint"], n["integrity"], True) for n in trial["nodes"])
        for phase, (endpoint, scan, mutated) in enumerate(scans):
            if phase == 1:
                for group in trial["queries"]:
                    probes = (point(rng, dimension) for _ in group["samples"])
                    previous_end = _queries(calls, group, probes, dimension, target, trial["nodes"][-1]["endpoint"], previous_end)
                    if not previous_end:
                        return False
            if phase == 2:
                change = vector("row-0000000", point(rng, dimension), "updated")
                if (receipt("PutVectors", writer) != digest(**target, vectors=[change])
                        or receipt("DeleteVectors", writer) != digest(**target, keys=["row-0000001"])):
                    return False
            if mutated and receipt("GetIndex", endpoint) != index_body:
                return False
            total = trial["rows"] - int(mutated)
            keys = (f"row-{i:07d}" for i in range(trial["rows"]) if not mutated or i != 1)
            expected = set()
            while batch := list(islice(keys, 100)):
                expected.add(digest(**target, keys=batch, returnData=True, returnMetadata=True))
            begin = previous_end if spec["get_workers"] > 1 else None
            intervals = []
            for _ in range(len(expected)):
                body = receipt("GetVectors", endpoint, after=begin, intervals=intervals)
                if body not in expected:
                    return False
                expected.remove(body)
            if not _within_concurrency(intervals, spec["get_workers"]):
                return False
            if not _listing_receipts(scan, total, size, count, target, endpoint, receipt, len(history)):
                return False
            if mutated and receipt("GetVectors", endpoint) != digest(
                    **target, keys=["row-0000001"], returnData=True, returnMetadata=True):
                return False
            if mutated:
                group = trial["nodes"][phase-2]["post_mutation"]
                probes = [change["data"]["float32"], removed]
                previous_end = _queries(calls, group, probes, dimension, target, endpoint, previous_end)
                if not previous_end:
                    return False
        if (receipt("GetIndex", writer) != index_body
                or receipt("ListTagsForResource", writer, arn=resource["arn"]) != empty
                or receipt("DeleteIndex", writer) != index_body
                or receipt("GetIndex", writer, status=404) != index_body):
            return False
    return next(calls, None) is None
