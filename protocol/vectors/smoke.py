"""Exercise cosine and Euclidean S3 Vectors indexes in a dedicated test bucket."""

import argparse
import json
import math
import os
import sys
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


def failure(phase, exc):
    detail = {"phase": phase, "error": type(exc).__name__}
    if isinstance(exc, VectorMismatch):
        detail["message"] = str(exc)
        detail.update(exc.evidence)
    elif isinstance(response := getattr(exc, "response", None), dict):
        detail["http_status"] = response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return detail


def vector(key, coordinates, group):
    return {"key": key, "data": {"float32": coordinates}, "metadata": {"group": group}}


def check_status(reply):
    status = reply.get("ResponseMetadata", {}).get("HTTPStatusCode")
    if type(status) is not int or status != 200:
        raise VectorMismatch("Expected HTTP 200", expected_http_status=200,
                             http_status=status if type(status) is int and 100 <= status <= 599 else None)
    return reply


def check_vectors(operation, rows, expected):
    by_key = {row["key"]: row for row in rows}
    if len(by_key) != len(rows) or set(by_key) != set(expected):
        raise VectorMismatch(f"{operation} returned duplicate, missing, or unexpected vector keys")
    for key, wanted in expected.items():
        for field in ("data", "metadata"):
            if by_key[key].get(field) != wanted[field]:
                raise VectorMismatch(f"{operation} returned incorrect {field} for {key}")


def check_listing(client, target, expected):
    rows = []
    tokens = set()
    page_args = {}
    for page_number in range(1, 33):
        page = client.list_vectors(
            **target, maxResults=1, returnData=True, returnMetadata=True, **page_args
        )
        check_status(page)
        if len(page["vectors"]) > 1:
            raise VectorMismatch("ListVectors exceeded maxResults")
        rows.extend(page["vectors"])
        token = page.get("nextToken")
        if token is None:
            check_vectors("ListVectors", rows, expected)
            return page_number
        if not token or token in tokens:
            raise VectorMismatch("ListVectors returned an empty or repeated nextToken")
        tokens.add(token)
        page_args = {"nextToken": token}
    raise VectorMismatch("ListVectors exceeded the smoke test's 32-page budget")


def check_query(reply, metric, expected):
    check_status(reply)
    rows = reply["vectors"]
    if reply.get("distanceMetric") != metric or [v["key"] for v in rows] != [key for key, _ in expected]:
        raise VectorMismatch("QueryVectors returned an incorrect metric, filter result, or ranking")
    for row, (key, distance) in zip(rows, expected, strict=True):
        if row.get("metadata") != {"group": "sample"}:
            raise VectorMismatch(f"QueryVectors returned incorrect metadata for {row['key']}")
        value = row.get("distance")
        finite = type(value) in (float, int) and -sys.float_info.max <= value <= sys.float_info.max
        if not finite or not math.isclose(value, distance, abs_tol=1e-6):
            raise VectorMismatch(f"QueryVectors returned an incorrect distance for {key}",
                                 key=key, expected_distance=distance, actual_distance=value if finite else None)
    return [{"key": row["key"], "distance": row["distance"]} for row in rows]


def run_index(client, bucket, metric):
    index = f"s3chaos-{uuid4().hex}"
    target = {"vectorBucketName": bucket, "indexName": index}
    print(f"S3 Vectors bucket={bucket} index={index} metric={metric}", file=sys.stderr, flush=True)
    report = {"index": index, "checks": {}, "cleanup": "not_attempted"}
    created = False
    phase = "CreateIndex"
    config = {"dataType": "float32", "dimension": 2, "distanceMetric": metric}
    try:
        reply = client.create_index(**target, **config)
        created = True
        check_status(reply)
        phase = "GetIndex"
        actual = check_status(client.get_index(**target))["index"]
        if any(actual.get(key) != value for key, value in (target | config).items()):
            raise VectorMismatch("GetIndex returned incorrect index configuration")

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
        report["checks"]["upsert_list_pages"] = check_listing(client, target, expected)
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
        report["checks"]["delete_list_pages"] = check_listing(client, target, expected)
        phase = "QueryVectors after delete"
        survivors = [(key, distance) for key, distance in neighbors if key != "near"]
        report["checks"]["delete_query"] = check_query(client.query_vectors(**query), metric, survivors)
    except Exception as exc:
        report["failure"] = failure(phase, exc)
    finally:
        if created:
            try:
                phase = "DeleteIndex"
                check_status(client.delete_index(**target))
                phase = "GetIndex after cleanup"
                try:
                    client.get_index(**target)
                except client.exceptions.NotFoundException as exc:
                    if exc.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
                        raise
                else:
                    raise VectorMismatch("Index remains after DeleteIndex")
                report["cleanup"] = "passed"
            except Exception as exc:
                report["cleanup"] = "failed"
                report["cleanup_failure"] = failure(phase, exc)
    report["status"] = "passed" if "failure" not in report and report["cleanup"] == "passed" else "failed"
    return report


def run(client, bucket):
    indexes = {metric: run_index(client, bucket, metric) for metric in QUERY_NEIGHBORS}
    passed = all(result["status"] == "passed" for result in indexes.values())
    return {"case": CASE, "bucket": bucket, "indexes": indexes, "status": "passed" if passed else "failed"}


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
        report = run(client, args.bucket)
    except Exception as exc:
        report = {"case": CASE, "status": "failed", "failure": failure("setup", exc)}
    print(json.dumps(report))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
