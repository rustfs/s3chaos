"""Measure bilingual vector, full-text and hybrid rankings on a fixed, graded corpus."""

import argparse
from collections import defaultdict
from contextlib import ExitStack
from importlib.metadata import version
from itertools import product
import json
import math
import os
import sys

from . import activity
from .qualification import clients, finish, require, worker
from .quality import latency_percentiles
from .readback import digest
from .recall import distances
from .smoke import check_vectors, same_value
from .storage import save


CASE = "vectors-hybrid-quality"
PREFIX = "s3chaos-vq-"
TOP_K = 2
FIELDS = [{"metadataKey": lang + "_" + field, "language": lang}
          for lang in ("en", "zh") for field in ("title", "body")]

# Controlled vocabulary: every whitespace-delimited token survives its field analyzer.
# For AX17 and 雨, the guide ranks third in each field and first across both.
DOCUMENTS = [
    ("near", 0, "power pack repair", "battery reset guide", "风 水 湖", "风 水 山"),
    ("guide", 1, "Atlas AX17 repair", "AX17 E409 reset", "雨 云 山", "雨 雪 山"),
    ("alarm", 4, "Atlas E409 alarm", "E409 E409 reset", "雪 云 风", "雪 雪 风"),
    ("label", 6, "AX17 AX17 label", "Atlas product label", "雨 雨 水", "云 水 湖"),
    ("ad", 7, "AX17 AX17 AX17", "sale sale sale", "雨 雨 雨", "水 水 水"),
    ("note", 8, "support contact info", "AX17 AX17 repair", "山 水 风", "雨 雨 风"),
    ("tags", 9, "product tag list", "AX17 AX17 AX17", "山 水 湖", "雨 雨 雨"),
]
# Fixed relevance grades range from 3 (directly useful) through 2 (helpful) and 1 (related)
# to 0 (unlisted). An empty mapping denotes a probe with no relevant documents.
PROBES = [
    ("en", "AX17", 0, {"guide": 3, "note": 2, "label": 1, "near": 1}),
    ("en", "E409", 4, {"alarm": 3, "guide": 2}),
    ("en", "Atlas", 6, {"label": 3, "guide": 2, "alarm": 1}),
    ("en", "battery reset", 1, {"near": 3, "guide": 2, "alarm": 1}),
    ("zh", "雨", 0, {"guide": 3, "note": 2, "near": 1}),
    ("zh", "雪", 4, {"alarm": 3, "guide": 1}),
    ("zh", "沙", 8, {}),
]


def corpus():
    return {key: dict(key=key, data={"float32": [float(x), 0.0]},
                      metadata={f["metadataKey"]: text for f, text in zip(FIELDS, values, strict=True)})
            for key, x, *values in DOCUMENTS}


def ndcg(keys, grades, k):
    def dcg(values):
        return math.fsum((2**value - 1) / math.log2(rank + 2) for rank, value in enumerate(values[:k]))

    ideal = dcg(sorted(grades.values(), reverse=True))
    return dcg([grades.get(key, 0) for key in keys]) / ideal if ideal else None


def field_scores(rows, field, term):
    """BM25 on one controlled term, using the complete field statistics."""
    words = {k: row["metadata"][field].split() for k, row in rows.items()}
    counts = {k: text.count(term) for k, text in words.items() if term in text}
    avg = sum(map(len, words.values())) / len(words)
    idf = math.log1p((len(words) - len(counts) + 0.5) / (len(counts) + 0.5))
    return {k: idf * 2.2 * tf / (tf + 1.2 * (0.25 + 0.75 * len(words[k]) / avg))
            for k, tf in counts.items()}


def reference(rows, request):
    """Rank the two candidate sets separately, then fuse their one-based ranks."""
    fields = {}
    for q in request.get("queryTexts", []):
        name = q["metadataKey"]
        for term in q["text"].split():
            for key, value in field_scores(rows, name, term).items():
                scores = fields.setdefault(key, {})
                scores[name] = scores.get(name, 0) + value
    text = sorted(fields, key=lambda k: (-math.fsum(fields[k].values()), k))[:TOP_K]
    distance = {}
    if "queryVector" in request:
        distance = distances(rows.values(), request["queryVector"]["float32"], "euclidean")
    nearest = sorted(distance, key=lambda k: (distance[k], k))[:TOP_K]
    hybrid = "queryTexts" in request and "queryVector" in request
    keys = nearest or text
    if hybrid:
        fused = {}
        for ranking in (nearest, text):
            for rank, key in enumerate(ranking, 1):
                fused[key] = fused.get(key, 0) + 1 / (60 + rank)
        keys = sorted(fused, key=lambda k: (-fused[k], k))[:TOP_K]

    result = []
    for key in keys:
        item = {"key": key}
        if request.get("returnMetadata"):
            item["metadata"] = rows[key]["metadata"]
        if key in nearest:
            item["distance"] = distance[key]
        if request.get("returnScores") and "queryTexts" in request:
            scores = item["scores"] = {}
            if key in text:
                scores["bm25Scores"] = [dict(metadataKey=f, score=v) for f, v in sorted(fields[key].items())]
            if hybrid:
                scores["fused"] = fused[key]
                if key in nearest:
                    scores["vectorDistance"] = distance[key]
        result.append(item)
    return result


def check_reply(reply, expected, label, request_id=None):
    def matches(actual, wanted):
        if isinstance(wanted, float):
            return (type(actual) in (float, int) and math.isfinite(actual)
                    and math.isclose(actual, wanted, rel_tol=2e-6, abs_tol=1e-7))
        if isinstance(wanted, list):
            return (isinstance(actual, list) and len(actual) == len(wanted)
                    and all(matches(a, b) for a, b in zip(actual, wanted)))
        if isinstance(wanted, dict):
            return (isinstance(actual, dict) and actual.keys() == wanted.keys()
                    and all(matches(actual[k], v) for k, v in wanted.items()))
        return same_value(actual, wanted)

    require(matches(reply, dict(distanceMetric="euclidean", vectors=expected)),
            "Unexpected keys, order, metadata, distances or scores", workload=label,
            request_id=request_id, expected_keys=[r["key"] for r in expected])


def workloads():
    for lang, term, x, grades in PROBES:
        query = {"float32": [float(x), 0.0]}
        for mode, count in (("vector", 0), ("text", 1), ("text", 2), ("hybrid", 1), ("hybrid", 2)):
            request = dict(topK=TOP_K, returnDistance=True)
            if mode != "text":
                request["queryVector"] = query
            if count:
                request["queryTexts"] = [dict(metadataKey=lang + "_" + f, text=term)
                                         for f in ("title", "body")[:count]]
            yield lang, term, grades, mode, count, request


def plan(queries, concurrency):
    require(type(queries) is int and type(concurrency) is int and 1 <= concurrency <= 4
            and concurrency <= queries <= 1000 and queries % concurrency == 0,
            "Use 1..1000 queries in whole batches of 1..4 concurrent requests")
    return dict(queries=queries, concurrency=concurrency, top_k=TOP_K, corpus_sha256=digest(rows=corpus()),
                probes=[dict(language=lang, term=term, x=x, grades=grades) for lang, term, x, grades in PROBES],
                fields=FIELDS, execution_path="unverified",
                query_requests=sum(1 + 4 * queries for _ in workloads()))


def measure(a, label, params, expected, queries, concurrency):
    history = a.data["requests"]
    start = len(history) if a.nodes is not None else len(history) - len(a.trace.pending)
    replies = []
    for offset in range(0, queries, concurrency):
        calls = [(i % len(a.endpoints), "QueryVectors", params) for i in range(offset, offset + concurrency)]
        replies.extend(a.group(f"{label}-{offset}", *calls))
    for item in replies:
        check_reply(item["response"], expected, label, item["request_id"])
    requests = history[start:start+queries]
    elapsed = (max(r["end_ns"] for r in requests) - min(r["start_ns"] for r in requests)) / 1e9
    require(elapsed > 0, "Empty measurement window")
    latencies = [(r["end_ns"] - r["start_ns"]) / 1e6 for r in requests]
    return dict(samples=queries, duration_seconds=elapsed, successful_queries_per_second=queries/elapsed,
                latency_ms=latency_percentiles(latencies), request_ids=[r["request_id"] for r in requests])


def summarize(groups):
    result = []
    for (lang, mode, count), records in groups.items():
        gains = [r["ndcg_at_k"] for r in records if r["ndcg_at_k"] is not None]
        result.append(dict(language=lang, mode=mode, fields=count, probes=len(records),
                           ungraded=len(records) - len(gains), no_matches=sum(r["no_matches"] for r in records),
                           mean_ndcg_at_k=math.fsum(gains)/len(gains) if gains else None,
                           exact_hit_rate=sum(r["exact_hits"] > 0 for r in records)/len(records)))
    return result


def exercise(a):
    queries, concurrency = a.data["queries"], a.data["concurrency"]
    require(queries >= len(a.endpoints), "Every endpoint must receive a sample per projection")
    save(a, "plan", plan(queries, concurrency))
    rows = corpus()
    target = dict(vectorBucketName=a.name, indexName="articles")
    with a.fixture(0), a.fixture(0, "articles", metadataConfiguration={"textSearchConfigurations": FIELDS}) as index:
        info = a.call("configuration", 0, "GetIndex", target)["index"]
        active = sorted(info["metadataConfiguration"]["textSearchConfigurations"], key=lambda f: f["metadataKey"])
        require(info["indexArn"] == index["arn"] and info["indexMode"] == "ENHANCED"
                and active == sorted([dict(f, status="ACTIVE") for f in FIELDS], key=lambda f: f["metadataKey"]),
                "Unexpected index identity or text configuration")
        a.call("upload", 0, "PutVectors", dict(target, vectors=list(rows.values())))
        for i in a.endpoints:
            read = a.call(f"read-{i}", i, "GetVectors", dict(target, keys=list(rows), returnData=True, returnMetadata=True))
            check_vectors("GetVectors", read["vectors"], rows)

        groups = defaultdict(list)
        for lang, term, grades, mode, count, base in workloads():
            label = f"{lang}-{term}-{mode}-{count}"
            baseline = a.call(label+"-warmup", 0, "QueryVectors", target | base)
            check_reply(baseline, reference(rows, base), label+"-warmup")
            keys = [v["key"] for v in baseline["vectors"]]
            hits = sum(any(f" {term} " in " " + rows[k]["metadata"][lang+"_"+f] + " "
                           for f in ("title", "body")) for k in keys)
            timings = []
            for scores, metadata in product((False, True), repeat=2):
                params = dict(target, **base, returnScores=scores, returnMetadata=metadata)
                expected = reference(rows, params)
                timing = measure(a, f"{label}-{int(scores)}{int(metadata)}", params, expected, queries, concurrency)
                timings.append(dict(return_scores=scores, return_metadata=metadata, **timing))
            record = dict(language=lang, term=term, mode=mode, fields=count, keys=keys,
                          ndcg_at_k=ndcg(keys, grades, TOP_K), exact_hits=hits, no_matches=not keys, timings=timings)
            groups[lang, mode, count].append(record)
            save(a, label, record)
        save(a, "quality", summarize(groups))


def complete(data):
    nodes = data.get("endpoints")
    return (isinstance(nodes, list)
            and all(isinstance(data.get(name), str) and data[name].strip() for name in ("boto3", "botocore"))
            and activity.validate(data, CASE, PREFIX, exercise, count=len(nodes)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", action="append", help="direct node origin, repeat for multiple nodes")
    parser.add_argument("--region", default=os.getenv("AWS_DEFAULT_REGION") or "us-east-1")
    parser.add_argument("--queries", type=int, default=4, help="samples per query and projection")
    parser.add_argument("--concurrency", type=int, default=1, help="requests per synchronized batch")
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args()
    result = dict(case=CASE, status="failed", queries=args.queries, concurrency=args.concurrency)
    with worker(result) as interrupts, ExitStack() as stack:
        config = plan(args.queries, args.concurrency)
        if args.plan:
            print(json.dumps(config, ensure_ascii=False))
            return 0
        result.update(boto3=version("boto3"), botocore=version("botocore"))
        nodes = clients(args, stack, require_bucket=False)
        activity.run(nodes, result, PREFIX, exercise, complete, interrupts, count=len(nodes))
    return finish(result)


if __name__ == "__main__":
    sys.exit(main())
