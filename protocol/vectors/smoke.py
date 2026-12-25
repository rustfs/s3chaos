"""Exercise cosine and Euclidean S3 Vectors indexes in a dedicated test bucket."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import os
import re
import struct
import sys
import time
import threading
from urllib.parse import urlsplit
from uuid import uuid4


CASE = "s3-vectors-readback"
QUERY_NEIGHBORS = {
    "cosine": (("near", 0.0), ("far", 1.0 - 1.0 / math.sqrt(2))),
    "euclidean": (("far", 1.0), ("near", 3.0)),
}


class VectorMismatch(ValueError):
    def __init__(self, message, **evidence):
        super().__init__(message)
        self.evidence = evidence


def response_evidence(response):
    metadata = response.get("ResponseMetadata", {})
    status = metadata.get("HTTPStatusCode")
    detail = {"http_status": status if type(status) is int and 100 <= status <= 599 else None}
    error_code = response.get("Error", {}).get("Code")
    request_id = metadata.get("RequestId") or metadata.get("HTTPHeaders", {}).get("x-amz-request-id")
    for field, value in (("error_code", error_code), ("request_id", request_id)):
        if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", value):
            detail[field] = value
    return detail


def observe_requests(client, history, *, session_id=None, observe_unavailable=False):
    url = urlsplit(client.meta.endpoint_url)
    if url.username is not None or url.password is not None or url.query or url.fragment:
        raise VectorMismatch("Expected an endpoint without credentials or query parameters")

    def starting(model, params, context, **kwargs):
        body = params.get("body") or b""
        record = {"node": client.meta.endpoint_url, "operation": model.name, "method": params["method"],
                  "path": urlsplit(params["url"]).path, "start_ns": time.time_ns(), "outcome": "unknown"}
        if session_id is not None:
            record["session_id"] = session_id
        if model.name == "UntagResource":
            record["query_sha256"] = hashlib.sha256(urlsplit(params["url"]).query.encode()).hexdigest()
        if isinstance(body, bytes):
            record["body_sha256"] = hashlib.sha256(body).hexdigest()
        context["s3chaos_start"] = record
        history.append(record)

    def completed(model, parsed, context, **kwargs):
        record = context["s3chaos_start"]
        record.update(end_ns=time.time_ns(), **response_evidence(parsed),
                      retries=parsed["ResponseMetadata"].get("RetryAttempts", 0))
        status = record["http_status"]
        if status is not None and 200 <= status < 300:
            record["outcome"] = "acknowledged"
        elif (status is not None and 400 <= status < 500) or (
                observe_unavailable and status == 503 and record.get("error_code") == "ServiceUnavailableException"):
            record["outcome"] = "rejected"
            if observe_unavailable and status == 503 and model.name == "DeleteVectorBucket":
                messages = {"Vector Catalog operation failed": "catalog", "Vector operation failed": "operation",
                            "Vector service is unavailable": "vector-service", "Service is unavailable": "gateway"}
                record["error_category"] = messages.get(parsed.get("Error", {}).get("Message"), "unclassified")

    def errored(exception, context, **kwargs):
        if "s3chaos_start" in context:
            context["s3chaos_start"].update(end_ns=time.time_ns(), error=type(exception).__name__)

    client.meta.events.register("after-call-error.s3vectors", errored)
    client.meta.events.register("before-call.s3vectors", starting)
    client.meta.events.register("after-call.s3vectors", completed)


def verify_history(report):
    if report.get("status") != "passed":
        return
    requests = report.get("requests")
    if not requests or any(not r.get("request_id") or r.get("outcome") not in ("acknowledged", "rejected")
                           or not r.get("http_status") or not r.get("end_ns") for r in requests):
        report.update(status="failed", failure={"phase": "evidence", "error": "Incomplete SDK request history"})


def failure(phase, exc):
    detail = {"phase": phase, "error": type(exc).__name__}
    if isinstance(exc, VectorMismatch):
        detail["message"] = str(exc)
        detail.update(exc.evidence)
    elif isinstance(response := getattr(exc, "response", None), dict):
        detail.update(response_evidence(response))
    return detail


def vector(key, coordinates, group):
    return {"key": key, "data": {"float32": coordinates}, "metadata": {"group": group}}


def check_status(reply, expected=200):
    evidence = response_evidence(reply)
    if evidence["http_status"] != expected:
        raise VectorMismatch(f"Expected HTTP {expected}", expected_http_status=expected, **evidence)
    return reply


def expect_error(call, exception, status, **parameters):
    try:
        response = call(**parameters)
    except Exception as exc:
        response = getattr(exc, "response", None)
        if not isinstance(response, dict):
            raise
        evidence = response_evidence(response)
        if isinstance(exc, exception) and evidence["http_status"] == status and evidence.get("error_code") == exception.__name__:
            return status
    else:
        evidence = response_evidence(response)
    raise VectorMismatch(f"Expected {exception.__name__} with HTTP {status}", expected_http_status=status,
                         expected_error_code=exception.__name__, **evidence)


def check_arn(arn, region, resource):
    pattern = rf"arn:aws(?:-[a-z0-9-]+)?:s3vectors:{re.escape(region)}:(?:[0-9]{{12}})?:{re.escape(resource)}"
    if not isinstance(arn, str) or not re.fullmatch(pattern, arn):
        raise VectorMismatch("Returned ARN does not match the generated resource and signing region")
    return arn


def recover_ownership(client, read, target, field, arn_field, resource, owner):
    # A timed-out Create can complete after the first 404.
    for attempt in range(3):
        if attempt:
            time.sleep(0.5)
        try:
            found = check_status(read(**target))[field]
        except client.exceptions.NotFoundException as exc:
            check_status(exc.response, 404)
            continue
        if any(found.get(key) != value for key, value in target.items()):
            raise VectorMismatch("Ownership lookup returned a different resource")
        arn = check_arn(found.get(arn_field), client.meta.region_name, resource)
        tags = check_status(client.list_tags_for_resource(resourceArn=arn))["tags"]
        return "owned" if tags.get("s3chaos-owner") == owner["s3chaos-owner"] else "not_owned"
    return "unconfirmed"


def check_inventory(list_page, collection, expected, **parameters):
    rows = []
    tokens = set()
    for page_number in range(1, 33):
        page = check_status(list_page(**parameters, maxResults=2))
        items = page[collection]
        if len(items) > 2:
            raise VectorMismatch("Inventory page exceeded maxResults")
        rows.extend({key: item.get(key) for key in expected} for item in items)
        token = page.get("nextToken")
        if token is None:
            if rows != [expected]:
                raise VectorMismatch("Filtered inventory does not match the generated resource")
            return page_number
        if not isinstance(token, str) or not token or token in tokens:
            raise VectorMismatch("Inventory returned an invalid or repeated nextToken")
        tokens.add(token)
        parameters["nextToken"] = token
    raise VectorMismatch("Inventory exceeded the smoke test's 32-page budget")


def same_value(actual, expected):
    """Compare JSON values without accepting true as 1 or false as 0."""
    if isinstance(expected, dict):
        return (isinstance(actual, dict) and actual.keys() == expected.keys()
                and all(same_value(actual[k], v) for k, v in expected.items()))
    if isinstance(expected, list):
        return (isinstance(actual, list) and len(actual) == len(expected)
                and all(same_value(a, b) for a, b in zip(actual, expected)))
    if type(expected) in (int, float):
        return type(actual) in (int, float) and actual == expected
    return type(actual) is type(expected) and actual == expected


def same_data(actual, expected):
    # JSON encoders may choose different decimal spellings for the same float32.
    if not isinstance(actual, dict) or actual.keys() != {"float32"}:
        return False
    values, wanted = actual["float32"], expected["float32"]
    if not isinstance(values, list) or len(values) != len(wanted):
        return False
    if not all(type(x) in (int, float) and math.isfinite(x) for x in values):
        return False
    try:
        encoding = f"<{len(wanted)}f"
        return struct.pack(encoding, *values) == struct.pack(encoding, *wanted)
    except (OverflowError, struct.error):
        return False


def check_vectors(operation, rows, expected, fields=("data", "metadata")):
    by_key = {row["key"]: row for row in rows}
    if len(by_key) != len(rows) or set(by_key) != set(expected):
        raise VectorMismatch(f"{operation} returned duplicate, missing, or unexpected vector keys")
    for key, wanted in expected.items():
        for field in ("data", "metadata"):
            if field not in fields:
                if field in by_key[key]:
                    raise VectorMismatch(f"{operation} returned unrequested {field} for {key}")
            else:
                compare = same_data if field == "data" else same_value
                if field not in by_key[key] or not compare(by_key[key][field], wanted[field]):
                    raise VectorMismatch(f"{operation} returned incorrect {field} for {key}")


def listing_pages(client, target, *, page_size=1, limit=32):
    tokens = set()
    page_args = {}
    for _ in range(limit):
        page = client.list_vectors(
            **target, maxResults=page_size, returnData=True, returnMetadata=True, **page_args
        )
        check_status(page)
        if len(page["vectors"]) > page_size:
            raise VectorMismatch("ListVectors exceeded maxResults")
        token = page.get("nextToken")
        if token is not None and (not isinstance(token, str) or not token or token in tokens):
            raise VectorMismatch("ListVectors returned an invalid or repeated nextToken")
        yield page["vectors"]
        if token is None:
            return
        tokens.add(token)
        page_args = {"nextToken": token}
    raise VectorMismatch("ListVectors exceeded the page budget", page_limit=limit)


def check_listing(pages, expected):
    pages = list(pages)
    check_vectors("ListVectors", [row for page in pages for row in page], expected)
    return len(pages)


def check_contents(client, target, expected, *, page_size=500, get_workers=1, list_segments=1):
    """Read a stable dataset. Each segment owns its continuation tokens."""
    if not 1 <= get_workers <= 8 or not 1 <= list_segments <= 16 or not 1 <= page_size <= 1000:
        raise VectorMismatch("Invalid readback concurrency or list configuration")
    keys = list(expected)
    if len(set(keys)) != len(keys):
        raise VectorMismatch("Expected dataset contains duplicate keys")
    stop = threading.Event()

    def read_batches(worker):
        try:
            for offset in range(100 * worker, len(keys), 100 * get_workers):
                if stop.is_set():
                    return
                batch = keys[offset:offset + 100]
                reply = client.get_vectors(**target, keys=batch, returnData=True, returnMetadata=True)
                check_vectors("GetVectors", check_status(reply)["vectors"], {key: expected[key] for key in batch})
        except BaseException:
            stop.set()
            raise

    if get_workers == 1:
        read_batches(0)
    else:
        with ThreadPoolExecutor(max_workers=get_workers) as pool:
            try:
                list(pool.map(read_batches, range(get_workers)))
            finally:
                stop.set()

    remaining = set(keys)
    segments = []
    for index in range(list_segments):
        params = target if list_segments == 1 else dict(target, segmentCount=list_segments, segmentIndex=index)
        pages = listing_pages(client, params, page_size=page_size, limit=len(keys) + 32)
        before = len(remaining)
        for count, rows in enumerate(pages, 1):
            listed = {row["key"] for row in rows}
            if not listed <= remaining:
                raise VectorMismatch("ListVectors returned duplicate or unexpected keys", segment=index, page=count)
            check_vectors("ListVectors", rows, {key: expected[key] for key in listed})
            remaining.difference_update(listed)
        segments.append({"index": index, "pages": count, "rows": before - len(remaining)})
    if remaining:
        raise VectorMismatch("ListVectors omitted expected keys", missing_count=len(remaining))
    result = {"get_count": len(keys), "list_count": len(keys), "list_pages": sum(s["pages"] for s in segments)}
    if list_segments > 1:
        result["segments"] = segments
    return result


def check_absent(client, target, keys):
    for offset in range(0, len(keys), 100):
        reply = client.get_vectors(**target, keys=keys[offset:offset + 100], returnData=True, returnMetadata=True)
        check_vectors("GetVectors after delete", check_status(reply)["vectors"], {})
    return len(keys)


def check_query(reply, metric, expected, metadata=None):
    if metadata is None:
        metadata = {"group": "sample"}
    check_status(reply)
    rows = reply["vectors"]
    if "nextToken" in reply:
        raise VectorMismatch("QueryVectors returned an unexpected nextToken")
    if reply.get("distanceMetric") != metric or [v["key"] for v in rows] != [key for key, _ in expected]:
        raise VectorMismatch("QueryVectors returned an incorrect metric, filter result, or ranking")
    for row, (key, distance) in zip(rows, expected, strict=True):
        if not same_value(row.get("metadata"), metadata):
            raise VectorMismatch(f"QueryVectors returned incorrect metadata for {row['key']}")
        value = row.get("distance")
        finite = type(value) in (float, int) and -sys.float_info.max <= value <= sys.float_info.max
        if not finite or not math.isclose(value, distance, abs_tol=1e-6):
            raise VectorMismatch(f"QueryVectors returned an incorrect distance for {key}",
                                 key=key, expected_distance=distance, actual_distance=value if finite else None)
    return [{"key": row["key"], "distance": row["distance"]} for row in rows]


def check_snapshot(client, target, metric, near, expected, query, report):
    checks = report["checks"]
    try:
        phase = "PutVectors before snapshot listing"
        check_status(client.put_vectors(**target, vectors=[near]))
        before = expected | {"near": near}
        phase = "ListVectors before snapshot mutations"
        pages = listing_pages(client, target)
        first_page = next(pages)
        # Choose unread keys independently of the service's listing order.
        unread = sorted(before.keys() - {row["key"] for row in first_page})
        updated_key, deleted_key = unread[:2]
        updated = vector(updated_key, [0.0, 1.0], "current")
        inserted = vector("inserted", [1.0, 0.0], "current")
        phase = "PutVectors during snapshot listing"
        check_status(client.put_vectors(**target, vectors=[updated, inserted]))
        phase = "DeleteVectors during snapshot listing"
        check_status(client.delete_vectors(**target, keys=[deleted_key]))
        checks["snapshot_mutations"] = {
            "updated_key": updated_key, "deleted_key": deleted_key, "inserted_key": inserted["key"],
        }
        phase = "ListVectors continuing the original snapshot"
        checks["snapshot_list_pages"] = check_listing([first_page, *pages], before)
        phase = "ListVectors on a fresh snapshot"
        after = before | {updated_key: updated, inserted["key"]: inserted}
        del after[deleted_key]
        checks["fresh_list_pages"] = check_listing(listing_pages(client, target), after)
        phase = "QueryVectors after snapshot mutations"
        current = query | {"topK": len(after), "filter": {"group": {"$nin": ["sample", "excluded"]}}}
        distance = 1.0 if metric == "cosine" else math.sqrt(2)
        checks["fresh_query"] = check_query(
            client.query_vectors(**current), metric, [(inserted["key"], 0.0), (updated_key, distance)], {"group": "current"},
        )
        phase = "QueryVectors topK=1 with two matches"
        checks["top_k_one"] = check_query(
            client.query_vectors(**(current | {"topK": 1})), metric, [(inserted["key"], 0.0)], {"group": "current"},
        )
        return after
    except Exception as exc:
        report["failure"] = failure(phase, exc)
        return None


def check_batches(client, target, metric, survivors, report):
    checks = report["checks"]
    records = [
        {"key": f"bulk-{n:03}", "data": {"float32": [float(n + 1), 1.0]},
         "metadata": {"group": "bulk", "number": n, "even": n % 2 == 0}}
        for n in range(500)
    ]
    keys = [row["key"] for row in records]
    phase = "PutVectors maximum batch"
    try:
        check_status(client.put_vectors(**target, vectors=records))
        checks["batch_put_count"] = len(records)
        phase = "PutVectors mixed batch with invalid dimension"
        invalid = [vector(keys[0], [1.0, 2.0], "replacement"), vector("new-prefix", [3.0, 4.0], "new"),
                   vector("wrong-dimension", [1.0], "invalid")]
        checks["invalid_dimension_status"] = expect_error(
            client.put_vectors, client.exceptions.ValidationException, 400, **target, vectors=invalid,
        )
        phase = "GetVectors after rejected batch"
        for start in range(0, len(records), 100):
            batch = records[start:start + 100]
            expected = {row["key"]: row for row in batch}
            reply = client.get_vectors(**target, keys=list(expected), returnData=True, returnMetadata=True)
            check_vectors(phase, check_status(reply)["vectors"], expected)
        pending = [row["key"] for row in invalid[1:]]
        reply = client.get_vectors(**target, keys=pending, returnData=True, returnMetadata=True)
        check_vectors(phase, check_status(reply)["vectors"], {})
        checks["batch_readback_count"] = len(records)

        phase = "GetVectors field projections"
        sample = {row["key"]: row for row in records[:2]}
        for fields, options in (((), {}), (("data",), {"returnData": True}), (("metadata",), {"returnMetadata": True})):
            reply = client.get_vectors(**target, keys=[*sample, "absent"], **options)
            check_vectors(phase, check_status(reply)["vectors"], sample, fields)
        checks["get_projections"] = ["keys", "data", "metadata"]

        phase = "QueryVectors compound metadata filter"
        winner = records[498]
        reply = client.query_vectors(
            **target, topK=2, queryVector=winner["data"], returnMetadata=True, returnDistance=True,
            filter={"$and": [{"number": {"$gte": 498}}, {"even": {"$eq": True}}]},
        )
        checks["compound_query"] = check_query(reply, metric, [(winner["key"], 0.0)], winner["metadata"])

        phase = "DeleteVectors maximum batch"
        check_status(client.delete_vectors(**target, keys=keys))
        phase = "ListVectors after maximum batch deletion"
        checks["batch_delete_pages"] = check_listing(listing_pages(client, target), survivors)
        checks["batch_delete_count"] = len(keys)
        phase = "GetVectors after maximum batch deletion"
        checks["batch_delete_get_absent"] = check_absent(client, target, keys)
        phase = "QueryVectors after maximum batch deletion"
        reply = client.query_vectors(**target, topK=1, queryVector=winner["data"], returnMetadata=True,
                                     returnDistance=True, filter={"group": {"$eq": "bulk"}})
        checks["batch_delete_query"] = check_query(reply, metric, ())
        phase = "DeleteVectors repeated and missing keys"
        check_status(client.delete_vectors(**target, keys=[keys[0], keys[-1], "absent"]))
        phase = "ListVectors after batch deletions"
        checks["post_batch_delete_pages"] = check_listing(listing_pages(client, target), survivors)
    except Exception as exc:
        report["failure"] = failure(phase, exc)


def run_index(client, bucket, metric):
    index = f"s3chaos-{uuid4().hex}"
    target = {"vectorBucketName": bucket, "indexName": index}
    owner = {"s3chaos-owner": uuid4().hex}
    print(f"S3 Vectors bucket={bucket} index={index} metric={metric} s3chaos-owner={owner['s3chaos-owner']}",
          file=sys.stderr, flush=True)
    resource = f"bucket/{bucket}/index/{index}"
    report = {"index": index, "ownership_tag": owner, "checks": {}, "cleanup": "not_attempted"}
    created = False
    phase = "CreateIndex"
    config = {"dataType": "float32", "dimension": 2, "distanceMetric": metric}
    try:
        reply = check_status(client.create_index(**target, **config, tags=owner))
        arn = check_arn(reply.get("indexArn"), client.meta.region_name, resource)
        phase = "Confirm create-time index ownership tag"
        if check_status(client.list_tags_for_resource(resourceArn=arn))["tags"] != owner:
            raise VectorMismatch("Index does not have the submitted ownership tag")
        report["checks"]["index_tags_verified"] = True
        created = True
        phase = "GetIndex"
        actual = check_status(client.get_index(**target))["index"]
        if any(actual.get(key) != value for key, value in (target | config).items()):
            raise VectorMismatch("GetIndex returned incorrect index configuration")

        if actual.get("indexArn") != arn:
            raise VectorMismatch("CreateIndex and GetIndex returned different ARNs")
        phase = "UpdateIndexMode"
        check_status(client.update_index_mode(**target, indexMode="ENHANCED"))
        phase = "GetIndex after UpdateIndexMode"
        updated = check_status(client.get_index(**target))["index"]
        if updated.get("indexArn") != arn or updated.get("indexMode") != "ENHANCED":
            raise VectorMismatch("Updated index identity or mode differs")
        report["checks"]["index_mode"] = "ENHANCED"
        phase = "UpdateIndexMode CLASSIC"
        report["checks"]["classic_index_status"] = expect_error(
            client.update_index_mode, client.exceptions.ValidationException, 400, **target, indexMode="CLASSIC",
        )
        phase = "GetIndex after rejected CLASSIC mode"
        restored = check_status(client.get_index(**target))["index"]
        if restored.get("indexArn") != arn or restored.get("indexMode") != "ENHANCED":
            raise VectorMismatch("Rejected CLASSIC mode changed the index identity or mode")
        report["checks"]["index_mode_after_rejection"] = "ENHANCED"
        phase = "ListIndexes"
        report["checks"]["index_list_pages"] = check_inventory(
            client.list_indexes, "indexes", {**target, "indexArn": arn}, vectorBucketName=bucket, prefix=index,
        )

        near = vector("near", [4.0, 0.0], "sample")
        far = vector("far", [1.0, 1.0], "sample")
        other = vector("other", [1.0, 0.25], "excluded")
        old = vector("near", [-1.0, 0.0], "old")
        initial = [far, old, other]
        expected = {row["key"]: row for row in initial}
        read_args = {"keys": list(expected), "returnData": True, "returnMetadata": True}
        phase = "PutVectors"
        check_status(client.put_vectors(**target, vectors=initial))
        phase = "GetVectors before upsert"
        check_vectors(phase, check_status(client.get_vectors(**target, **read_args))["vectors"], expected)
        report["checks"]["initial_readback_keys"] = len(expected)
        phase = "PutVectors upsert"
        check_status(client.put_vectors(**target, vectors=[near]))
        expected["near"] = near
        phase = "GetVectors after upsert"
        check_vectors(phase, check_status(client.get_vectors(**target, **read_args))["vectors"], expected)
        report["checks"]["upsert_readback_keys"] = len(expected)
        phase = "ListVectors after upsert"
        report["checks"]["upsert_list_pages"] = check_listing(listing_pages(client, target), expected)
        phase = "QueryVectors after upsert"
        query = {
            **target, "topK": 2, "queryVector": {"float32": [1.0, 0.0]},
            "filter": {"group": {"$eq": "sample"}}, "returnDistance": True, "returnMetadata": True,
        }
        neighbors = QUERY_NEIGHBORS[metric]
        report["checks"]["upsert_query"] = check_query(client.query_vectors(**query), metric, neighbors)
        phase = "QueryVectors for replaced metadata"
        old_group_query = query | {"filter": {"group": {"$eq": "old"}}}
        report["checks"]["old_group_query"] = check_query(client.query_vectors(**old_group_query), metric, ())
        phase = "DeleteVectors"
        check_status(client.delete_vectors(**target, keys=["near"]))
        del expected["near"]
        phase = "GetVectors after delete"
        check_vectors(phase, check_status(client.get_vectors(**target, **read_args))["vectors"], expected)
        report["checks"]["remaining_keys"] = len(expected)
        phase = "ListVectors after delete"
        report["checks"]["delete_list_pages"] = check_listing(listing_pages(client, target), expected)
        phase = "QueryVectors after delete"
        survivors = [(key, distance) for key, distance in neighbors if key != "near"]
        report["checks"]["delete_query"] = check_query(client.query_vectors(**query), metric, survivors)

        after = check_snapshot(client, target, metric, near, expected, query, report)
        if after is not None:
            check_batches(client, target, metric, after, report)
    except Exception as exc:
        report["failure"] = failure(phase, exc)
        if phase == "CreateIndex" and report["failure"].get("http_status") == 409:
            report["cleanup"] = "creation_conflict"
    finally:
        try:
            if not created and report["cleanup"] != "creation_conflict":
                phase = "Confirm index ownership after CreateIndex failure"
                report["cleanup"] = recover_ownership(client, client.get_index, target, "index", "indexArn", resource, owner)
                created = report["cleanup"] == "owned"
            elif created:
                phase = "Confirm index ownership before cleanup"
                if check_status(client.list_tags_for_resource(resourceArn=arn))["tags"].get("s3chaos-owner") != owner["s3chaos-owner"]:
                    raise VectorMismatch("Index ownership changed before cleanup")
            if created:
                phase = "DeleteIndex"
                check_status(client.delete_index(**target))
                phase = "GetIndex after cleanup"
                report["checks"]["deleted_index_status"] = expect_error(
                    client.get_index, client.exceptions.NotFoundException, 404, **target,
                )
                report["cleanup"] = "passed"
        except Exception as exc:
            report["cleanup"] = "failed"
            report["cleanup_failure"] = failure(phase, exc)
    report["status"] = "passed" if "failure" not in report and report["cleanup"] == "passed" else "failed"
    return report


def run_bucket(client):
    name = f"s3chaos-vb-{uuid4().hex}"
    owner = {"s3chaos-owner": uuid4().hex}
    target = {"vectorBucketName": name}
    region = client.meta.region_name
    report = {"bucket": name, "ownership_tag": owner, "checks": {}, "cleanup": "not_attempted"}
    print(f"S3 Vectors control bucket={name} s3chaos-owner={owner['s3chaos-owner']}", file=sys.stderr, flush=True)
    owned = False
    phase = "CreateVectorBucket"
    try:
        created = client.create_vector_bucket(**target, tags=owner)
        arn = check_arn(created.get("vectorBucketArn"), region, f"bucket/{name}")
        check_status(created)
        phase = "Confirm create-time ownership tag"
        if check_status(client.list_tags_for_resource(resourceArn=arn))["tags"] != owner:
            raise VectorMismatch("Bucket does not have the submitted ownership tag")
        owned = True
        identity = {**target, "vectorBucketArn": arn}
        phase = "GetVectorBucket"
        result = check_status(client.get_vector_bucket(**target))["vectorBucket"]
        if any(result.get(key) != value for key, value in identity.items()):
            raise VectorMismatch("GetVectorBucket returned a different resource")
        phase = "ListVectorBuckets"
        report["checks"]["bucket_list_pages"] = check_inventory(
            client.list_vector_buckets, "vectorBuckets", identity, prefix=name,
        )
        phase = "PutVectorBucketDefaultIndexMode"
        check_status(client.put_vector_bucket_default_index_mode(**target, defaultIndexMode="ENHANCED"))
        phase = "GetVectorBucket after setting default index mode"
        updated = check_status(client.get_vector_bucket(**target))["vectorBucket"]
        if updated.get("vectorBucketArn") != arn or updated.get("defaultIndexMode") != "ENHANCED":
            raise VectorMismatch("Updated bucket identity or default mode differs")
        report["checks"]["default_index_mode"] = "ENHANCED"
        phase = "PutVectorBucketDefaultIndexMode CLASSIC"
        report["checks"]["classic_default_status"] = expect_error(
            client.put_vector_bucket_default_index_mode, client.exceptions.ValidationException, 400,
            **target, defaultIndexMode="CLASSIC",
        )
        phase = "GetVectorBucket after rejected CLASSIC default"
        restored = check_status(client.get_vector_bucket(**target))["vectorBucket"]
        if restored.get("vectorBucketArn") != arn or restored.get("defaultIndexMode") != "ENHANCED":
            raise VectorMismatch("Rejected CLASSIC default changed the bucket identity or mode")
        report["checks"]["default_mode_after_rejection"] = "ENHANCED"

        phase = "TagResource"
        tag = {"s3chaos-probe": "temporary"}
        check_status(client.tag_resource(resourceArn=arn, tags=tag))
        phase = "ListTagsForResource after tagging"
        if check_status(client.list_tags_for_resource(resourceArn=arn))["tags"] != owner | tag:
            raise VectorMismatch("Incorrect tags after TagResource")
        phase = "UntagResource"
        check_status(client.untag_resource(resourceArn=arn, tagKeys=list(tag)))
        phase = "ListTagsForResource after untagging"
        if check_status(client.list_tags_for_resource(resourceArn=arn))["tags"] != owner:
            raise VectorMismatch("UntagResource did not preserve exactly the original tags")
        report["checks"]["original_tags_restored"] = True

        phase = "GetVectorBucketPolicy before put"
        report["checks"]["initial_policy_status"] = expect_error(
            client.get_vector_bucket_policy, client.exceptions.NotFoundException, 404, **target,
        )
        policy = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Deny", "Principal": "*", "Action": "s3vectors:GetVectorBucket", "Resource": arn}
        ]}
        phase = "PutVectorBucketPolicy"
        check_status(client.put_vector_bucket_policy(**target, policy=json.dumps(policy)))
        phase = "GetVectorBucketPolicy"
        document = check_status(client.get_vector_bucket_policy(**target))["policy"]
        if json.loads(document) != policy:
            raise VectorMismatch("Stored bucket policy differs from the submitted policy")
        phase = "GetVectorBucket with deny policy"
        report["checks"]["denied_bucket_status"] = expect_error(
            client.get_vector_bucket, client.exceptions.AccessDeniedException, 403, **target,
        )
        phase = "DeleteVectorBucketPolicy"
        check_status(client.delete_vector_bucket_policy(**target))
        phase = "GetVectorBucketPolicy after delete"
        report["checks"]["deleted_policy_status"] = expect_error(
            client.get_vector_bucket_policy, client.exceptions.NotFoundException, 404, **target,
        )
        phase = "GetVectorBucket after policy deletion"
        restored = check_status(client.get_vector_bucket(**target))["vectorBucket"]
        if restored.get("vectorBucketArn") != arn:
            raise VectorMismatch("GetVectorBucket returned a different resource after policy deletion")
        report["checks"]["bucket_access_restored"] = True
    except Exception as exc:
        report["failure"] = failure(phase, exc)
        if phase == "CreateVectorBucket" and report["failure"].get("http_status") == 409:
            report["cleanup"] = "creation_conflict"
    finally:
        try:
            if not owned and report["cleanup"] != "creation_conflict":
                phase = "Confirm bucket ownership after CreateVectorBucket failure"
                report["cleanup"] = recover_ownership(client, client.get_vector_bucket, target, "vectorBucket",
                                                       "vectorBucketArn", f"bucket/{name}", owner)
                owned = report["cleanup"] == "owned"
            if owned:
                phase = "DeleteVectorBucket"
                check_status(client.delete_vector_bucket(**target))
                phase = "GetVectorBucket after deletion"
                report["checks"]["deleted_bucket_status"] = expect_error(
                    client.get_vector_bucket, client.exceptions.NotFoundException, 404, **target,
                )
                report["cleanup"] = "passed"
        except Exception as exc:
            report["cleanup_failure"] = failure(phase, exc)
            report["cleanup"] = "failed"
    report["status"] = "passed" if "failure" not in report and report["cleanup"] == "passed" else "failed"
    return report


def run(client, bucket):
    indexes = {metric: run_index(client, bucket, metric) for metric in QUERY_NEIGHBORS}
    control = run_bucket(client)
    passed = control["status"] == "passed" and all(result["status"] == "passed" for result in indexes.values())
    return {"case": CASE, "bucket": bucket, "indexes": indexes, "control": control, "status": "passed" if passed else "failed"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", "--endpoint-url", default=os.getenv("S3CHAOS_ENDPOINT"))
    parser.add_argument("--region", default=os.getenv("AWS_DEFAULT_REGION") or "us-east-1")
    parser.add_argument("--bucket", default=os.getenv("S3CHAOS_VECTOR_BUCKET"))
    args = parser.parse_args()
    try:
        if not args.endpoint or not args.bucket:
            raise VectorMismatch("provide --endpoint and --bucket or set S3CHAOS_ENDPOINT and S3CHAOS_VECTOR_BUCKET")
        import boto3
        from botocore.config import Config

        client = boto3.client(
            "s3vectors", endpoint_url=args.endpoint, region_name=args.region,
            config=Config(connect_timeout=5, read_timeout=30, retries={"total_max_attempts": 1}),
        )
        history = []
        observe_requests(client, history)
        report = run(client, args.bucket)
        report["requests"] = history
        verify_history(report)
    except Exception as exc:
        report = {"case": CASE, "status": "failed", "failure": failure("setup", exc)}
    print(json.dumps(report))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
