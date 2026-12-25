"""Check RustFS vector operations against one endpoint or a set of direct node origins."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
import json
import os
import signal
from pathlib import Path
import sys
import threading
import time
from urllib.parse import urlsplit
from uuid import uuid4

from .recall import Interrupts
from .smoke import (
    VectorMismatch, check_absent, check_arn, check_contents, check_query, check_status, check_vectors,
    expect_error, failure, listing_pages, observe_requests, recover_ownership, response_evidence, same_value, vector, verify_history,
)
from .text_search import text_lifecycle


@contextmanager
def worker(result):
    interrupts = Interrupts()
    with ExitStack() as handlers:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(signum, interrupts.handle)
            handlers.callback(signal.signal, signum, previous)
        try:
            yield interrupts
        except KeyboardInterrupt:
            result["status"] = "interrupted"
        except Exception as exc:
            result.update(status="failed", failure=failure("setup", exc))
    if interrupts.signum or result.get("status") == "interrupted":
        result.update(status="interrupted", signal=signal.Signals(interrupts.signum or signal.SIGINT).name)


@contextmanager
def defer_interrupt(interrupts):
    """Finish ownership-sensitive SDK operations before acting on a signal."""
    if interrupts is None:
        yield
        return
    unwinding = sys.exc_info()[1] is not None
    interrupts.deferred = True
    try:
        yield
    finally:
        interrupts.deferred = False
    if interrupts.signum and not unwinding:
        raise KeyboardInterrupt


def finish(result):
    print(json.dumps(result, allow_nan=False))
    return {"passed": 0, "interrupted": 130}.get(result["status"], 1)


def require(condition, message, **evidence):
    if not condition:
        raise VectorMismatch(message, **evidence)


def client_args(parser):
    parser.add_argument("--endpoint", action="append", help="direct node origin, repeat for cross-node checks")
    parser.add_argument("--region", default=os.getenv("AWS_DEFAULT_REGION") or "us-east-1")
    parser.add_argument("--bucket", default=os.getenv("S3CHAOS_VECTOR_BUCKET"))
    parser.add_argument("--restart-dir", type=Path, help="wait for the external restart driver at each checkpoint")


def clients(args, stack, *, require_bucket=True):
    import boto3
    from botocore.config import Config

    if require_bucket:
        require(args.bucket, "Supply --bucket or S3CHAOS_VECTOR_BUCKET")
    endpoints = args.endpoint or [os.getenv("S3CHAOS_ENDPOINT")]
    result = []
    origins = set()
    for endpoint in endpoints:
        address = urlsplit(endpoint or "")
        require(address.scheme in ("http", "https") and address.hostname and address.username is None
                and address.password is None and address.path in ("", "/") and not address.query and not address.fragment
                and not any(c.isspace() for c in endpoint), "Each endpoint must be an HTTP(S) origin")
        origin = (address.scheme, address.hostname, address.port or (443 if address.scheme == "https" else 80))
        require(origin not in origins, "Duplicate node origin")
        origins.add(origin)
        # Send out-of-range inputs to RustFS for the server-side boundary checks.
        config = Config(connect_timeout=5, read_timeout=60, retries={"total_max_attempts": 1}, parameter_validation=False)
        result.append(stack.enter_context(closing(boto3.client(
            "s3vectors", endpoint_url=endpoint, region_name=args.region, config=config))))
    return result


def restart_checkpoint(directory, report, name, arn, origin, timeout=600):
    """Only the fault driver changes the server. Require a matching process transition receipt."""
    if directory is None:
        report["restart"] = {"status": "not_run"}
        return
    directory.mkdir(exist_ok=True, parents=True)
    nonce = uuid4().hex
    request = {"id": nonce, "checkpoint": name, "index_arn": arn, "endpoint": origin}
    path = directory / f"{nonce}.ready"
    with path.with_suffix(".tmp").open("x") as handle:
        json.dump(request, handle)
    path.with_suffix(".tmp").replace(path)
    result = path.with_suffix(".restarted")
    deadline = time.monotonic() + timeout
    while not result.is_file():
        if time.monotonic() >= deadline:
            raise TimeoutError("Restart checkpoint expired")
        time.sleep(0.25)
    event = json.loads(result.read_text())
    require(all(event.get(k) == v for k, v in request.items())
            and all(type(event.get(k)) is int and event[k] > 0 for k in ("before_pid", "after_pid"))
            and event["before_pid"] != event["after_pid"], "Invalid restart receipt")
    report["restart"] = request | {"status": "driver_confirmed", "before_pid": event["before_pid"],
                                   "after_pid": event["after_pid"]}


def cleanup_index(client, target, entry, resource, retire=None):
    entry["cleanup"] = recover_ownership(client, client.get_index, target, "index", "indexArn", resource,
                                         entry["ownership_tag"])
    if entry["cleanup"] == "owned":
        if retire is None:
            check_status(client.delete_index(**target))
        else:
            try:
                retire(target)
            except (Exception, KeyboardInterrupt):
                # A failed precondition can leave the original index in place.
                # Recheck the identity and tags before attempting regular cleanup.
                cleanup_index(client, target, entry, resource)
                raise
        entry["deleted_status"] = expect_error(client.get_index, client.exceptions.NotFoundException, 404, **target)
        entry["cleanup"] = "passed"


@contextmanager
def temporary_index(client, bucket, report, dimension, *, name=None, metric="euclidean", interrupts=None, create=None, retire=None, **options):
    name = name or f"s3chaos-{uuid4().hex}"
    target = {"vectorBucketName": bucket, "indexName": name}
    owner = {"s3chaos-owner": uuid4().hex}
    config = {"dataType": "float32", "distanceMetric": metric, "dimension": dimension}
    resource = f"bucket/{bucket}/index/{name}"
    entry = {"index": name, "ownership_tag": owner, "cleanup": "not_attempted"}
    report.setdefault("resources", []).append(entry)
    print(f"S3 Vectors bucket={bucket} index={name} s3chaos-owner={owner['s3chaos-owner']}", file=sys.stderr, flush=True)
    try:
        try:
            with defer_interrupt(interrupts):
                reply = check_status((create or client.create_index)(**target, **config, **options, tags=owner))
        except Exception as exc:
            if failure("CreateIndex", exc).get("http_status") == 409:
                entry["cleanup"] = "creation_conflict"
            raise
        arn = check_arn(reply.get("indexArn"), client.meta.region_name, resource)
        entry.update(arn=arn, create=response_evidence(reply))
        actual = check_status(client.get_index(**target))["index"]
        require(all(actual.get(k) == v for k, v in (target | config | {"indexArn": arn}).items()),
                "GetIndex identity or configuration changed")
        require(check_status(client.list_tags_for_resource(resourceArn=arn))["tags"] == owner,
                "CreateIndex did not preserve tags")
        yield target, arn
    finally:
        unwinding = sys.exc_info()[1] is not None
        if entry["cleanup"] != "creation_conflict":
            try:
                with defer_interrupt(interrupts):
                    cleanup_index(client, target, entry, resource, None if unwinding else retire)
                    require(entry["cleanup"] == "passed", "Cannot confirm index ownership during cleanup")
            except Exception as exc:
                if entry.get("cleanup") != "passed":
                    entry.update(cleanup="failed", cleanup_failure=failure("DeleteIndex", exc))
                if not unwinding:
                    raise


def pages(call, args, field, first, limit, page_size):
    token_set = set()
    result = []
    page = first
    for n in range(1, limit + 1):
        rows = check_status(page)[field]
        require(len(rows) <= page_size, f"{field} page exceeds limit")
        result.extend(rows)
        if "topK" in args:
            require(bool(rows), "QueryVectors page made no progress")
            require(len(result) <= args["topK"], "QueryVectors exceeded topK")
            require(len(result) < args["topK"] or "nextToken" not in page, "QueryVectors continued after topK")
        if "nextToken" not in page:
            return result, n
        token = page["nextToken"]
        require(isinstance(token, str) and token and token not in token_set, "Repeated or invalid nextToken")
        token_set.add(token)
        page = call(**args, nextToken=token)
    raise VectorMismatch("Too many continuation pages")


def check_ranking(query, args, first, expected):
    def verified_query(**params):
        result = query(**params)
        require(result["distanceMetric"] == "euclidean", "QueryVectors page changed distance metric")
        return result

    require(first["distanceMetric"] == "euclidean", "Incorrect distance metric")
    rows, count = pages(verified_query, args, "vectors", first, len(expected), 100)
    ranked = sorted(expected.values(), key=lambda row: row["data"]["float32"][0])
    require(len(rows) == len(ranked), "QueryVectors returned the wrong result count")
    for actual, row in zip(rows, ranked, strict=True):
        if (actual["key"] != row["key"] or not same_value(actual.get("metadata"), row["metadata"])
                or not same_value(actual.get("distance"), row["data"]["float32"][0])):
            raise VectorMismatch("QueryVectors page changed row, rank or distance", expected_key=row["key"])
    return count


def pagination(nodes, bucket, report, restart_dir, interrupts=None):
    writer, reader = nodes[0], nodes[-1]
    prefix = f"s3chaos-{uuid4().hex}-"
    with temporary_index(writer, bucket, report, 2, name=prefix+"b", interrupts=interrupts) as (target, arn), \
            temporary_index(writer, bucket, report, 2, name=prefix+"c", interrupts=interrupts) as (_, other_arn):
        listing = {"vectorBucketName": bucket, "prefix": prefix, "maxResults": 1}
        # A prefix with no matches must exclude both known live indexes.
        empty = check_status(reader.list_indexes(**(listing | {"prefix": prefix + "absent"})))
        require(empty["indexes"] == [] and not empty.get("nextToken"), "ListIndexes ignored an unmatched prefix")
        report["unmatched_prefix_count"] = 0
        with temporary_index(writer, bucket, report, 2, name=prefix+"a", interrupts=interrupts) as (_, anchor):
            first = check_status(writer.list_indexes(**listing))
            require([i["indexArn"] for i in first["indexes"]] == [anchor] and first.get("nextToken"),
                    "Expected a matching first index and a continuation")
        # Resource listing resumes after the deleted anchor. Dataset listing retains its original snapshot.
        indexes, count = pages(reader.list_indexes, listing, "indexes", first, 4, 1)
        require([(i["vectorBucketName"], i["indexName"], i["indexArn"]) for i in indexes]
                == [(bucket, prefix+k, value) for k, value in zip("abc", [anchor, arn, other_arn])],
                "ListIndexes skipped or repeated a resource after deleting the anchor")
        report["prefix_pages"] = count

        original = [vector(f"row-{i:03}", [float(i), 0.0], "original") for i in range(205)]
        before = {r["key"]: r for r in original}
        check_status(writer.put_vectors(**target, vectors=original))
        q = dict(target, topK=205, queryVector={"float32": [0.0, 0.0]}, returnDistance=True, returnMetadata=True)
        ls = dict(target, maxResults=17, returnData=True, returnMetadata=True)
        first_query = check_status(writer.query_vectors(**q))
        first_list = check_status(writer.list_vectors(**ls))
        require(len(first_query["vectors"]) == 100 and first_query.get("nextToken") and first_list.get("nextToken"),
                "Missing QueryVectors or ListVectors continuation")
        change = [vector("row-200", [0.25, 0.0], "updated"), vector("row-250", [0.5, 0.0], "new")]
        check_status(reader.put_vectors(**target, vectors=change))
        check_status(reader.delete_vectors(**target, keys=["row-201"]))
        after = before | {r["key"]: r for r in change}
        del after["row-201"]
        restart_checkpoint(restart_dir, report, "pages", arn, writer.meta.endpoint_url)
        report["query_pages"] = check_ranking(reader.query_vectors, q, first_query, before)
        listed, report["list_pages"] = pages(reader.list_vectors, ls, "vectors", first_list, 206, 17)
        check_vectors("ListVectors snapshot", listed, before)
        report["wrong_top_k_status"] = expect_error(
            reader.query_vectors, reader.exceptions.ValidationException, 400,
            **(q | {"topK": 204, "nextToken": first_query["nextToken"]}))
        report["nodes"] = []
        for client in nodes:
            fresh = check_status(client.query_vectors(**q))
            report["nodes"].append({"endpoint": client.meta.endpoint_url,
                                    "query_pages": check_ranking(client.query_vectors, q, fresh, after),
                                    "integrity": check_contents(client, target, after),
                                    "deleted_absent": check_absent(client, target, ["row-201"])})
        rows = [row for segment in range(4)
                for page in listing_pages(reader, target | {"segmentIndex": segment, "segmentCount": 4},
                                          page_size=20, limit=206)
                for row in page]
        check_vectors("ListVectors segments", rows, after)
        report["segmented_count"] = len(rows)


def check_ties(client, target, query):
    # RustFS sorts equal distances by the UTF-8 bytes of each key before applying topK.
    tied = [vector(key, [1.0], "tied") for key in ("é", "z", "a")]
    check_status(client.put_vectors(**target, vectors=tied))
    return check_query(client.query_vectors(**query, topK=2, filter={"group": {"$eq": "tied"}}),
                       "euclidean", [("a", 0.0), ("z", 0.0)], {"group": "tied"})


def bounds(nodes, bucket, report, _restart_dir, interrupts=None):
    client = nodes[0]
    invalid = client.exceptions.ValidationException
    for dimension, kind in ((0, "float32"), (4097, "float32"), (1, "float64")):
        name = f"s3chaos-invalid-{uuid4().hex}"
        target = {"vectorBucketName": bucket, "indexName": name}
        tags = {"s3chaos-owner": uuid4().hex}
        with defer_interrupt(interrupts):
            label = str(dimension) if kind == "float32" else kind
            entry = report.setdefault("invalid_indexes", {})[label] = {"index": name, "ownership_tag": tags}
            try:
                report[label] = expect_error(client.create_index, invalid, 400, **target, tags=tags,
                                             dataType=kind, dimension=dimension, distanceMetric="euclidean")
            except Exception as exc:
                if failure("CreateIndex", exc).get("http_status") == 409:
                    raise
                try:
                    cleanup_index(client, target, entry, f"bucket/{bucket}/index/{name}")
                except Exception as cleanup:
                    entry.update(cleanup="failed", cleanup_failure=failure("DeleteIndex", cleanup))
                raise
        expect_error(client.get_index, client.exceptions.NotFoundException, 404, **target)
    for dimension in (1, 4096):
        with temporary_index(client, bucket, report, dimension, interrupts=interrupts) as (target, arn):
            row = vector("one", [1.0] * dimension, "sample")
            check_status(client.put_vectors(**target, vectors=[row]))
            args = dict(indexArn=arn, queryVector=row["data"], returnDistance=True, returnMetadata=True)
            for top_k in (1, 10000):
                check_query(client.query_vectors(**args, topK=top_k), "euclidean", [("one", 0.0)])
            for top_k in (0, 10001):
                expect_error(client.query_vectors, invalid, 400, **args, topK=top_k)
            expect_error(client.query_vectors, invalid, 400, **target, topK=1, queryVector={"float32": [1.0, 0.0]})
            if dimension == 1:
                rows = [vector(f"x-{i}", [1.0], "invalid") for i in range(501)]
                expect_error(client.put_vectors, invalid, 400, **target, vectors=rows)
                expect_error(client.get_vectors, invalid, 400, **target, keys=[r["key"] for r in rows[:101]])
                expect_error(client.delete_vectors, invalid, 400, **target, keys=["one"] + [r["key"] for r in rows[:500]])
            report[str(dimension)] = check_contents(client, target, {"one": row})
            report[str(dimension)]["top_k"] = {"1": 200, "10000": 200, "0": 400, "10001": 400}
            if dimension == 1:
                report["tied_top_k"] = check_ties(client, target, args)


def race(nodes, bucket, report, _restart_dir, interrupts=None):
    with temporary_index(nodes[0], bucket, report, 2, interrupts=interrupts) as (target, arn):
        contenders = [vector("shared", [float(i + 1), 1.0], f"revision-{i}") for i in range(2)]
        barrier = threading.Barrier(2)

        writes = report["writes"] = [{"node": nodes[i % len(nodes)].meta.endpoint_url, "row": row,
                                      "outcome": "unknown"} for i, row in enumerate(contenders)]

        def put(i):
            write = writes[i]
            try:
                barrier.wait(timeout=10)
                write["start"] = time.monotonic_ns()
                reply = check_status(nodes[i % len(nodes)].put_vectors(**target, vectors=[write["row"]]))
                write.update(outcome="acknowledged", **response_evidence(reply))
            except Exception as exc:
                detail = write["failure"] = failure("PutVectors", exc)
                if 400 <= (detail.get("http_status") or 0) < 500:
                    write["outcome"] = "rejected"
                raise
            finally:
                write["end"] = time.monotonic_ns()

        # Finish both in-flight writes and their receipts before deleting the index.
        with defer_interrupt(interrupts), ThreadPoolExecutor(max_workers=2) as workers:
            futures = [workers.submit(put, i) for i in range(2)]
        errors = [f.exception() for f in futures if f.exception() is not None]
        acknowledged = any(w["outcome"] == "acknowledged" for w in writes)
        # A lost response may still have committed. Inspect every node before any replay or cleanup.
        report["nodes"] = []
        for client in nodes:
            observation = {"endpoint": client.meta.endpoint_url}
            report["nodes"].append(observation)
            try:
                reply = check_status(client.get_vectors(indexArn=arn, keys=["shared"], returnMetadata=True,
                                                        returnData=True))
                rows = reply["vectors"]
                if not rows and not acknowledged:
                    observation.update(observed=None, **check_contents(client, target, {}))
                    continue
                require(len(rows) == 1, "Racing writes must leave one shared row")
                observed = rows[0]
                matches = [i for i, w in enumerate(writes) if w["outcome"] != "rejected" and same_value(observed, w["row"])]
                require(len(matches) == 1, "Concurrent write tore data or metadata")
                observation["observed"] = matches[0]
                observation.update(check_contents(client, target, {"shared": observed}))
                require(same_value(observed, report.setdefault("winner", observed)), "Racing writes differ across nodes")
            except Exception as exc:
                observation["failure"] = failure("readback", exc)
                errors.append(exc)
        if errors:
            raise errors[0]
        if max(w["start"] for w in writes) >= min(w["end"] for w in writes):
            report["inconclusive"] = "Concurrent writes did not overlap"
        winner = report["winner"]
        check_status(nodes[-1].put_vectors(**target, vectors=[winner]))
        report["after_replay"] = check_contents(nodes[0], target, {"shared": winner})


def text(nodes, bucket, report, restart_dir, interrupts=None):
    with temporary_index(nodes[0], bucket, report, 1, interrupts=interrupts,
                         metadataConfiguration={"nonFilterableMetadataKeys": ["body"]}) as (target, arn):
        text_lifecycle(nodes, target, arn, report,
                       lambda: restart_checkpoint(restart_dir, report, "text", arn, nodes[0].meta.endpoint_url))


CASES = {"pages": pagination, "text": text, "bounds": bounds, "race": race}


def run(nodes, bucket, cases, restart_dir=None, *, interrupts=None):
    interrupts = interrupts or Interrupts()
    result = {"case": "s3-vectors-qualification", "bucket": bucket, "checks": {},
              "endpoints": [c.meta.endpoint_url for c in nodes], "cross_node": len(nodes) > 1}
    require(nodes and cases, "At least one node and case are required")
    result["requests"] = []
    for node in nodes:
        observe_requests(node, result["requests"])
    require(len(cases) == len(set(cases)), "Duplicate case selection")
    for case in cases:
        report = result["checks"][case] = {"status": "failed", "request_start": len(result["requests"])}
        try:
            CASES[case](nodes, bucket, report, restart_dir, interrupts=interrupts)
            report["status"] = "inconclusive" if report.get("inconclusive") else "passed"
        except (KeyboardInterrupt, Exception) as exc:
            report["failure"] = failure(case, exc)
            if isinstance(exc, KeyboardInterrupt) or interrupts.signum:
                report.update(status="interrupted", request_end=len(result["requests"]))
                result["status"] = "interrupted"
                return result
            if isinstance(exc, TimeoutError):
                report["status"] = "timeout"
        report["request_end"] = len(result["requests"])
        if report["request_end"] == report["request_start"]:
            report["status"] = "failed"
        if any(item["cleanup"] != "passed" for item in report.get("resources", [])):
            report["status"] = "cleanup_failed"
    result["status"] = "passed" if result["requests"] and all(
        c["status"] == "passed" for c in result["checks"].values()) else "failed"
    verify_history(result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    client_args(parser)
    parser.add_argument("--case", action="append", choices=CASES)
    args = parser.parse_args()
    result = {"case": "s3-vectors-qualification", "status": "failed"}
    with worker(result) as interrupts, ExitStack() as stack:
        result.update(run(clients(args, stack), args.bucket, args.case or CASES, args.restart_dir, interrupts=interrupts))
    return finish(result)


if __name__ == "__main__":
    sys.exit(main())
