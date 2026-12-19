"""Measure S3 Vectors recall@k and client query latency against an exact local search."""

import argparse
from contextlib import ExitStack
import heapq
import json
import math
import os
import random
import signal
import sys
import time
from uuid import uuid4

from .smoke import (VectorMismatch, check_arn, check_contents, check_status, expect_error, failure,
                    observe_requests, recover_ownership, vector, verify_history)


CASE = "s3-vectors-recall"
# Normalization can round mathematically equal cosine distances differently, including near zero.
COSINE_TIE_ABS_TOL = 8 * sys.float_info.epsilon


class Interrupts:
    def __init__(self):
        self.signum = None
        self.deferred = False

    def handle(self, signum, frame):
        if self.signum is None:
            self.signum = signum
            if not self.deferred:
                raise KeyboardInterrupt


def validate(rows, dimension, queries, top_k, min_recall):
    if not 16 <= rows <= 32768 or not 2 <= dimension <= 128 or not 1 <= queries <= 64:
        raise VectorMismatch("Use 16..32768 rows, 2..128 dimensions and 1..64 queries per scope")
    if not 1 <= top_k <= min(100, rows // 2):
        raise VectorMismatch("top-k must be 1..100 and fit each metadata group")
    if not 0 <= min_recall <= 1:
        raise VectorMismatch("min-recall must be finite and in [0, 1]")
    if rows * dimension * queries > 32_000_000:
        raise VectorMismatch("rows times dimension times queries must not exceed 32000000")


def point(rng, dimension):
    # Dyadic coordinates are represented exactly by the float32 request format.
    values = [rng.randrange(-8192, 8193) / 8192 for _ in range(dimension)]
    if not any(values):
        values[0] = 1.0
    return values


def distances(records, query, metric):
    query_norm = math.hypot(*query)
    result = {}
    for row in records:
        coords = row["data"]["float32"]
        if metric == "euclidean":
            value = math.dist(coords, query)
        else:
            dot = math.fsum(a * b for a, b in zip(coords, query, strict=True))
            value = 1.0 - dot / (math.hypot(*coords) * query_norm)
        result[row["key"]] = value
    return result


def score(reply, metric, candidates, top_k):
    rows = check_status(reply)["vectors"]
    if reply.get("distanceMetric") != metric or len(rows) != top_k or "nextToken" in reply:
        raise VectorMismatch("QueryVectors returned the wrong metric, count or pagination")
    keys = [row["key"] for row in rows]
    if len(set(keys)) != top_k or not set(keys) <= candidates.keys():
        raise VectorMismatch("QueryVectors returned duplicate, unknown or filtered-out keys")
    previous = -math.inf
    for row in rows:
        actual = row.get("distance")
        if (type(actual) not in (float, int) or not math.isfinite(actual) or actual < previous
                or not math.isclose(actual, candidates[row["key"]], abs_tol=2e-6, rel_tol=2e-6)):
            raise VectorMismatch("QueryVectors returned an incorrect or unordered distance", key=row["key"])
        previous = actual
    ranked = heapq.nsmallest(top_k, candidates, key=candidates.__getitem__)
    cutoff = candidates[ranked[top_k - 1]]
    tolerance = COSINE_TIE_ABS_TOL if metric == "cosine" else 0.0
    better = {key for key in ranked[:top_k] if cutoff - candidates[key] > tolerance}
    tied_hits = sum(abs(candidates[key] - cutoff) <= tolerance for key in keys)
    hits = len(better.intersection(keys)) + min(top_k - len(better), tied_hits)
    sample = {"hits": hits, "recall_at_k": hits / top_k}
    if hits < top_k:
        sample.update(exact_top_k=ranked[:top_k], returned_keys=keys)
    return sample


def measure(client, target, metric, records, probes, top_k, min_recall):
    samples = {"unfiltered": [], "filtered": []}
    groups = {row["key"]: row["metadata"]["group"] for row in records}
    for i, probe in enumerate(probes):
        exact = distances(records, probe, metric)
        group = "odd" if i % 2 else "even"
        for scope, values in samples.items():
            params = dict(target, topK=top_k, queryVector={"float32": probe}, returnDistance=True)
            candidates = exact
            if scope == "filtered":
                params["filter"] = {"group": {"$eq": group}}
                candidates = {key: value for key, value in exact.items() if groups[key] == group}
            start = time.perf_counter()
            reply = client.query_vectors(**params)
            elapsed_ms = (time.perf_counter() - start) * 1000
            sample = score(reply, metric, candidates, top_k)
            sample.update(query=i, latency_ms=elapsed_ms)
            if scope == "filtered":
                sample["group"] = group
            values.append(sample)
    result = {}
    for scope, values in samples.items():
        recall = sum(v["hits"] for v in values) / (len(values) * top_k)
        times = sorted(v["latency_ms"] for v in values)
        percentiles = {f"p{p}": times[math.ceil(p * len(times) / 100) - 1] for p in (50, 95, 99, 100)}
        result[scope] = {"recall_at_k": recall, "passed": recall >= min_recall,
                         "latency_ms_nearest_rank": percentiles, "samples": values}
    return result


def run_index(client, bucket, metric, records, probes, top_k, min_recall, result, interrupts):
    index = f"s3chaos-recall-{uuid4().hex}"
    target = {"vectorBucketName": bucket, "indexName": index}
    owner = {"s3chaos-owner": uuid4().hex}
    resource = f"bucket/{bucket}/index/{index}"
    print(f"S3 Vectors bucket={bucket} index={index} metric={metric} s3chaos-owner={owner['s3chaos-owner']}",
          file=sys.stderr, flush=True)
    result.update(index=index, ownership_tag=owner, cleanup="not_attempted", status="failed")
    phase = "CreateIndex"
    try:
        config = {"dimension": len(probes[0]), "dataType": "float32", "distanceMetric": metric}
        # Let an in-flight create return before ownership recovery can race the new index.
        interrupts.deferred = True
        try:
            created = check_status(client.create_index(**target, **config, tags=owner))
        finally:
            interrupts.deferred = False
        if interrupts.signum is not None:
            raise KeyboardInterrupt
        arn = check_arn(created.get("indexArn"), client.meta.region_name, resource)
        phase = "Verify index configuration and owner"
        actual = check_status(client.get_index(**target))["index"]
        if any(actual.get(key) != value for key, value in (config | target | {"indexArn": arn}).items()):
            raise VectorMismatch("GetIndex returned a different identity or configuration")
        if check_status(client.list_tags_for_resource(resourceArn=arn))["tags"].get("s3chaos-owner") != owner["s3chaos-owner"]:
            raise VectorMismatch("Index ownership tag differs from the submitted tag")
        phase = "PutVectors"
        for offset in range(0, len(records), 500):
            check_status(client.put_vectors(**target, vectors=records[offset:offset + 500]))
        phase = "Verify full vector dataset"
        expected = {row["key"]: row for row in records}
        if len(expected) != len(records):
            raise VectorMismatch("Generated duplicate vector keys")
        result["integrity"] = check_contents(client, target, expected)
        phase = "QueryVectors"
        result["queries"] = measure(client, target, metric, records, probes, top_k, min_recall)
        if not all(scope["passed"] for scope in result["queries"].values()):
            raise VectorMismatch("Mean recall@k is below the configured minimum")
    except KeyboardInterrupt as exc:
        result.update(status="interrupted", failure=failure(phase, exc))
        raise
    except Exception as exc:
        result["failure"] = failure(phase, exc)
        if phase == "CreateIndex" and result["failure"].get("http_status") == 409:
            result["cleanup"] = "creation_conflict"
    finally:
        interrupts.deferred = True
        if result["cleanup"] != "creation_conflict":
            phase = "Verify index ownership before cleanup"
            try:
                result["cleanup"] = recover_ownership(client, client.get_index, target, "index", "indexArn", resource, owner)
                if result["cleanup"] == "owned":
                    phase = "DeleteIndex"
                    check_status(client.delete_index(**target))
                    phase = "GetIndex after cleanup"
                    result["deleted_index_status"] = expect_error(client.get_index, client.exceptions.NotFoundException, 404, **target)
                    result["cleanup"] = "passed"
            except Exception as exc:
                result.update(cleanup="failed", cleanup_failure=failure(phase, exc))
        interrupts.deferred = False
        if interrupts.signum is not None and result["status"] != "interrupted":
            result["status"] = "interrupted"
            raise KeyboardInterrupt
    if "failure" not in result and result["cleanup"] == "passed":
        result["status"] = "passed"


def run(client, bucket, rows=1024, dimension=16, queries=8, top_k=10, min_recall=0.95, seed=1729, *, interrupts=None):
    validate(rows, dimension, queries, top_k, min_recall)
    rng = random.Random(seed)
    records = [vector(f"row-{i:05}", point(rng, dimension), "odd" if i % 2 else "even") for i in range(rows)]
    probes = [point(rng, dimension) for _ in range(queries)]
    interrupts = interrupts or Interrupts()
    indexes = {}
    report = {"case": CASE, "bucket": bucket, "rows": rows, "dimension": dimension, "queries_per_scope": queries,
              "top_k": top_k, "min_mean_recall_at_k_per_scope": min_recall, "seed": seed, "indexes": indexes,
              "index_build_verified": False}
    try:
        for metric in ("cosine", "euclidean"):
            indexes[metric] = {}
            run_index(client, bucket, metric, records, probes, top_k, min_recall, indexes[metric], interrupts)
    except KeyboardInterrupt:
        report["status"] = "interrupted"
        return report
    report["status"] = "passed" if all(i["status"] == "passed" for i in indexes.values()) else "failed"
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", default=os.getenv("S3CHAOS_ENDPOINT"))
    parser.add_argument("--bucket", default=os.getenv("S3CHAOS_VECTOR_BUCKET"))
    parser.add_argument("--region", default=os.getenv("AWS_DEFAULT_REGION") or "us-east-1")
    parser.add_argument("--rows", type=int, default=1024, help="vectors per index, 16..32768")
    parser.add_argument("--dimension", type=int, default=16, help="coordinates per vector, 2..128")
    parser.add_argument("--queries", type=int, default=8, help="queries per metric and filter scope, 1..64")
    parser.add_argument("--top-k", type=int, default=10, help="neighbors per query, 1..100 and at most half of rows")
    parser.add_argument("--min-recall", type=float, default=0.95, help="minimum mean recall@k for each metric and filter scope")
    parser.add_argument("--seed", type=int, default=1729)
    args = parser.parse_args()
    interrupts = Interrupts()
    with ExitStack() as handlers:
        for signum in (signal.SIGTERM, signal.SIGINT):
            previous = signal.signal(signum, interrupts.handle)
            handlers.callback(signal.signal, signum, previous)
        try:
            validate(args.rows, args.dimension, args.queries, args.top_k, args.min_recall)
            if not args.endpoint or not args.bucket:
                raise VectorMismatch("Provide --endpoint and --bucket or set S3CHAOS_ENDPOINT and S3CHAOS_VECTOR_BUCKET")
            import boto3
            from botocore.config import Config

            client = boto3.client("s3vectors", endpoint_url=args.endpoint, region_name=args.region,
                                  config=Config(connect_timeout=5, read_timeout=30, retries={"total_max_attempts": 1}))
            history = []
            observe_requests(client, history)
            result = run(client, args.bucket, args.rows, args.dimension, args.queries, args.top_k, args.min_recall, args.seed,
                         interrupts=interrupts)
            result["requests"] = history
            verify_history(result)
        except KeyboardInterrupt:
            result = {"case": CASE, "status": "interrupted"}
        except Exception as exc:
            result = {"case": CASE, "status": "failed", "failure": failure("setup", exc)}
    exit_code = 0 if result["status"] == "passed" else 1
    if result["status"] == "interrupted":
        signum = interrupts.signum or signal.SIGINT
        result["signal"] = signal.Signals(signum).name
        exit_code = 128 + signum
    print(json.dumps(result, allow_nan=False))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
