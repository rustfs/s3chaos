"""Measure independently scored vector queries, mutation visibility and complete readback."""

import argparse
from array import array
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from itertools import islice
import json
import math
import random
import resource
import sys
import threading
import time

from .qualification import (client_args, clients, finish, require, restart_checkpoint,
                            temporary_index, worker)
from .recall import distances, point, score
from .smoke import (VectorMismatch, check_absent, check_contents, check_status, failure, observe_requests,
                    response_evidence, vector, verify_history)


MATRICES = {
    "thresholds": [(n + delta, 16) for n in (1024, 10000, 25000) for delta in (-1, 0, 1)],
    "dimensions": [(1024, d) for d in (2, 16, 128, 384, 768, 1024, 1536, 3072, 4096)],
    "scale": [(100000, 16), (1000000, 16)],
}
DISTRIBUTIONS = ("uniform", "clustered", "similar", "duplicates")


def adaptive_plan(rows):
    return {"vector": "none" if rows < 1024 else "IvfFlat" if rows < 25000 else "IvfSq",
            "key_btree": rows >= 10000}


class Dataset:
    """Keep only packed coordinates and reconstruct SDK records in batches."""
    def __init__(self, rows, dimension, seed, distribution):
        self.rows = rows
        self.dimension = dimension
        self.values = array("f")
        self.changed = {}
        self.deleted = set()
        rng = random.Random(seed)
        centers = [point(rng, dimension) for _ in range(8)]
        for i in range(rows):
            values = point(rng, dimension)
            if distribution == "duplicates" and i % 4:
                values = self.values[-dimension:]
            elif distribution in ("clustered", "similar"):
                scale = 32 if distribution == "clustered" else 1024
                center = centers[i % len(centers)] if distribution == "clustered" else centers[0]
                values = [c + v / scale for c, v in zip(center, values)]
                if not any(values):
                    values[0] = 1.0
            self.values.extend(values)

    def __iter__(self):
        for i in range(self.rows):
            if i not in self.deleted:
                yield f"row-{i:07d}"

    def __getitem__(self, key):
        i = int(key[4:])
        if not 0 <= i < self.rows or i in self.deleted or key != f"row-{i:07d}":
            raise KeyError(key)
        if i in self.changed:
            return self.changed[i]
        start = i * self.dimension
        row = vector(key, self.values[start:start+self.dimension].tolist(), "base")
        row["metadata"].update(even=i % 2 == 0, cohort=i % 10)
        return row


def latency_percentiles(latencies):
    times = sorted(latencies)
    return {f"p{p}": times[math.ceil(p*len(times)/100)-1] if len(times) >= need else None
            for p, need in [(50, 30), (95, 200), (99, 1000)]}


def summarize(samples, seconds, minimum):
    good = [s for s in samples if "recall_at_k" in s]
    timeouts = sum(bool(s.get("timeout")) for s in samples)
    n = len(samples)
    result = {"count": n, "success": len(good), "errors": n - len(good), "timeouts": timeouts,
              "error_rate": (n-len(good))/n, "timeout_rate": timeouts/n,
              "successful_queries_per_second": len(good)/seconds, "duration_seconds": seconds,
              "samples": samples, "passed": False}
    if good:
        recalls = [s["recall_at_k"] for s in good]
        mean = math.fsum(recalls)/len(recalls)
        result.update(mean_recall=mean, minimum_recall=min(recalls),
                      passed=len(good) == n and mean >= minimum,
                      latency_ms=latency_percentiles(s["latency_ms"] for s in good))
    return result


def query_sample(client, target, probe, k, predicate):
    start = time.monotonic_ns()
    try:
        request = dict(target, queryVector={"float32": probe}, topK=k, returnDistance=True)
        if predicate:
            request["filter"] = predicate
        reply = client.query_vectors(**request)
        sample = response_evidence(reply)
    except Exception as exc:
        sample = {"failure": failure("QueryVectors", exc),
                  "timeout": isinstance(exc, TimeoutError) or "Timeout" in type(exc).__name__}
        reply = None
    end = time.monotonic_ns()
    sample.update(start_ns=start, end_ns=end, latency_ms=(end-start)/1e6, node=client.meta.endpoint_url)
    return sample, reply


def write_while_querying(client, target, dimension, stop, ready, history):
    """Mutate a disjoint metadata group so concurrent queries retain an exact reference set."""
    i = 0
    while not stop.is_set():
        key = f"churn-{i}"
        first = vector(key, [1.0] * dimension, "churn")
        changed = vector(key, [-1.0] * dimension, "churn")
        for method, options in [(client.put_vectors, {"vectors": [first]}),
                                (client.put_vectors, {"vectors": [changed]}),
                                (client.delete_vectors, {"keys": [key]})]:
            start = time.monotonic_ns()
            ready.set()
            response = check_status(method(**target, **options))
            history.append({"start_ns": start, "end_ns": time.monotonic_ns(), "key": key,
                            "action": "delete" if "keys" in options else "put", **response_evidence(response)})
        check_absent(client, target, [key])
        i += 1


def measure(nodes, target, data, metric, probes, k, scope, concurrency, minimum, *, churn=False):
    filters = {"all": {}, "half": {"even": {"$eq": True}}, "tenth": {"cohort": {"$eq": 0}},
               "stable": {"group": {"$eq": "base"}}}
    predicate = filters[scope]
    stop, ready = threading.Event(), threading.Event()
    history = []
    with ThreadPoolExecutor(max_workers=concurrency+int(churn)) as pool:
        writer = None
        try:
            if churn:
                writer = pool.submit(write_while_querying, nodes[-1], target, data.dimension, stop, ready, history)
                if not ready.wait(10):
                    raise TimeoutError("Writer did not start")
            start = time.monotonic()
            pending = [pool.submit(query_sample, nodes[i % len(nodes)], target, probe, k, predicate)
                       for i, probe in enumerate(probes)]
            answers = [f.result() for f in pending]
            seconds = time.monotonic() - start
        finally:
            stop.set()
            if writer is not None:
                writer.result()

    # Score after the timed window to keep local exhaustive scans out of throughput.
    samples = []
    for i, (sample, reply) in enumerate(answers):
        sample["query"] = i
        if reply is not None:
            subset = (row for row in (data[key] for key in data)
                      if all(row["metadata"].get(field) == value["$eq"] for field, value in predicate.items()))
            exact = distances(subset, probes[i], metric)
            try:
                sample.update(score(reply, metric, exact, k))
            except (KeyError, TypeError, VectorMismatch) as exc:
                sample["failure"] = failure("score", exc)
        samples.append(sample)
    result = summarize(samples, seconds, minimum)
    if churn:
        overlap = any(max(w["start_ns"], q["start_ns"]) < min(w["end_ns"], q["end_ns"])
                      for w in history for q in samples)
        result.update(mutations=history, overlap=overlap, passed=result["passed"] and overlap)
    return result


def wait_for_maintenance(report, seconds):
    wait = report["maintenance_wait"] = {"requested_seconds": seconds, "status": "disabled", "elapsed_seconds": 0}
    if not seconds:
        return
    wait.update(start_ns=time.time_ns(), status="failed")
    start = time.monotonic_ns()
    try:
        time.sleep(seconds)
        wait["status"] = "completed"
    except KeyboardInterrupt:
        wait["status"] = "interrupted"
        raise
    finally:
        wait.update(elapsed_seconds=(time.monotonic_ns() - start) / 1e9, end_ns=time.time_ns())


def trial(nodes, bucket, report, args, *, interrupts=None):
    rows, dim, distribution, seed, metric = (report[k] for k in ("rows", "dimension", "distribution", "seed", "metric"))
    data = Dataset(rows, dim, seed, distribution)
    rng = random.Random(seed ^ 0x957D)
    with temporary_index(nodes[0], bucket, report, dim, metric=metric, interrupts=interrupts) as (target, arn):
        writer = nodes[0]
        keys = iter(data)
        while batch := list(islice(keys, min(500, 500000//dim))):
            check_status(writer.put_vectors(**target, vectors=[data[k] for k in batch]))
        readback = dict(page_size=min(args.list_page_size, 100000//dim), get_workers=args.get_workers,
                        list_segments=args.list_segments)
        report["readback"] = readback
        report["before"] = check_contents(writer, target, data, **readback)
        require(report["before"]["get_count"] == report["before"]["list_count"] == rows,
                "Unexpected initial row count")
        report["index"] = {"planned_for_row_count": adaptive_plan(rows), "build": "unverified",
                           "query_use": "unverified", "persistence": "unverified", "compaction": "unverified",
                           "build_seconds": None}
        wait_for_maintenance(report, args.maintenance_wait)
        report["queries"] = []
        for concurrency in args.concurrency:
            for scope in ["all", "half", "tenth"] + (["stable"] if args.churn else []):
                for k in (1, 10, 100):
                    probes = [point(rng, dim) for _ in range(args.queries)]
                    stats = measure(nodes, target, data, metric, probes, k, scope, concurrency,
                                    args.min_recall, churn=scope == "stable")
                    report["queries"].append({"scope": scope, "top_k": k, "concurrency": concurrency, **stats})
        report["after_queries"] = check_contents(writer, target, data, **readback)
        # Replace and remove separate keys. Every new search must exclude the removed key.
        change = vector("row-0000000", point(rng, dim), "updated")
        check_status(writer.put_vectors(**target, vectors=[change]))
        data.changed[0] = change
        removed = data["row-0000001"]
        check_status(writer.delete_vectors(**target, keys=[removed["key"]]))
        data.deleted.add(1)
        restart_checkpoint(args.restart_dir, report, "quality", arn, writer.meta.endpoint_url)
        report["nodes"] = []
        for client in nodes:
            require(check_status(client.get_index(**target))["index"]["indexArn"] == arn, "Index identity changed")
            node = {"endpoint": client.meta.endpoint_url, "integrity": check_contents(client, target, data, **readback),
                    "deleted_absent": check_absent(client, target, [removed["key"]])}
            probes = [r["data"]["float32"] for r in (change, removed)]
            node["post_mutation"] = measure([client], target, data, metric, probes, 10, "all", 1, args.min_recall)
            report["nodes"].append(node)
        report["data_status"] = "passed"
        report["query_status"] = "passed" if (all(q["passed"] for q in report["queries"])
                                            and all(n["post_mutation"]["passed"] for n in report["nodes"])) else "failed"


def plan(args):
    require(1 <= args.get_workers <= 8 and 1 <= args.list_segments <= 16 and 1 <= args.list_page_size <= 1000,
            "Use 1..8 Get workers, 1..16 list segments and 1..1000 results per page")
    require(0 <= args.maintenance_wait <= 3600, "Use --maintenance-wait between 0 and 3600 seconds")
    sizes = MATRICES[args.matrix] if args.matrix else [(args.rows, args.dimension)]
    for rows, dim in sizes:
        require(1000 <= rows <= 1000000 and 2 <= dim <= 4096 and rows*dim <= 32_000_000,
                "Use 1000..1000000 rows, 2..4096 dimensions and at most 32 million coordinates")
    require(1 <= args.queries <= 10000 and all(1 <= n <= 64 for n in args.concurrency)
            and 0 <= args.min_recall <= 1, "Invalid query count, concurrency or recall minimum")
    return [{"rows": r, "dimension": d, "seed": seed, "distribution": kind, "metric": metric}
            for r, d in sizes for seed in args.seed for kind in args.distribution for metric in args.metric]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    client_args(parser)
    parser.add_argument("--get-workers", type=int, default=1, help="concurrent full-read GetVectors workers")
    parser.add_argument("--list-segments", type=int, default=1, help="independent sequential lists of stable data")
    parser.add_argument("--list-page-size", type=int, default=500, help="ListVectors page cap, subject to dimension")
    parser.add_argument("--rows", type=int, default=1024)
    parser.add_argument("--dimension", type=int, default=16)
    parser.add_argument("--matrix", choices=MATRICES)
    parser.add_argument("--queries", type=int, default=8, help="independent samples per k, filter and concurrency")
    parser.add_argument("--min-recall", type=float, default=0.95)
    parser.add_argument("--concurrency", type=int, nargs="+", default=[1])
    parser.add_argument("--seed", type=int, nargs="+", default=[1729])
    parser.add_argument("--distribution", choices=DISTRIBUTIONS, nargs="+", default=["uniform"])
    parser.add_argument("--metric", choices=["cosine", "euclidean"], nargs="+", default=["cosine", "euclidean"])
    parser.add_argument("--churn", action="store_true")
    parser.add_argument("--maintenance-wait", type=float, default=0, metavar="SECONDS",
                        help="wait once per trial after full readback and before queries (0-3600, default 0)")
    parser.add_argument("--plan", action="store_true")
    parser.add_argument("--require-index-evidence", action="store_true",
                        help="require server-side proof of physical index construction and use")
    args = parser.parse_args()
    result = {"case": "s3-vectors-quality", "scope": "SDK data integrity and query quality", "status": "failed", "bucket": args.bucket,
              "queries_per_scope": args.queries, "min_recall": args.min_recall, "trials": [], "requests": []}
    with worker(result) as interrupts:
        trials = plan(args)
        if args.plan:
            print(json.dumps({"trials": trials, "maintenance_wait_seconds_per_trial": args.maintenance_wait,
                              "queries_per_trial": (12 if args.churn else 9)
                              * args.queries * len(args.concurrency)}))
            return 0
        with ExitStack() as stack:
            nodes = clients(args, stack)
            for node in nodes:
                observe_requests(node, result["requests"])
            for report in trials:
                result["trials"].append(report)
                report.update(status="failed", data_status="not_run", query_status="not_run",
                              maintenance_wait={"requested_seconds": args.maintenance_wait, "status": "not_run"})
                try:
                    trial(nodes, args.bucket, report, args, interrupts=interrupts)
                    if report["data_status"] == report["query_status"] == "passed":
                        report["status"] = "passed"
                except (KeyboardInterrupt, Exception) as exc:
                    report["failure"] = failure("quality", exc)
                    if isinstance(exc, KeyboardInterrupt) or interrupts.signum:
                        report["status"] = result["status"] = "interrupted"
                        break
                if any(i["cleanup"] != "passed" for i in report.get("resources", [])):
                    report["status"] = "cleanup_failed"
        if result["requests"] and all(t["status"] == "passed" for t in trials):
            result["status"] = "passed"
            verify_history(result)
            if result["status"] == "passed" and args.require_index_evidence:
                result["status"] = "inconclusive"
    usage = resource.getrusage(resource.RUSAGE_SELF)
    result["client_usage"] = {"cpu_seconds": usage.ru_utime+usage.ru_stime,
                              "max_rss_bytes": usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024),
                              "block_reads": usage.ru_inblock, "block_writes": usage.ru_oublock}
    return finish(result)


if __name__ == "__main__":
    sys.exit(main())
