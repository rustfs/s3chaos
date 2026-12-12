"""Exercise the S3 Vectors data plane in a new index in a dedicated test bucket."""

import argparse
import json
import math
import os
import sys
from uuid import uuid4


CASE = "s3-vectors-readback"


class VectorMismatch(ValueError):
    pass


def failure(phase, exc):
    detail = {"phase": phase, "error": type(exc).__name__}
    if isinstance(exc, VectorMismatch):
        detail["message"] = str(exc)
    elif isinstance(response := getattr(exc, "response", None), dict):
        detail["http_status"] = response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return detail


def vector(key, coordinates, group):
    return {"key": key, "data": {"float32": coordinates}, "metadata": {"group": group}}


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


def check_query(reply):
    rows = reply["vectors"]
    if reply.get("distanceMetric") != "cosine" or [v["key"] for v in rows] != ["near", "far"]:
        raise VectorMismatch("QueryVectors returned an incorrect metric, filter result, or ranking")
    for row, distance in zip(rows, [0.0, 1.0], strict=True):
        if row.get("metadata") != {"group": "sample"}:
            raise VectorMismatch(f"QueryVectors returned incorrect metadata for {row['key']}")
        value = row.get("distance")
        if type(value) not in (float, int) or not math.isclose(value, distance, abs_tol=1e-6):
            raise VectorMismatch(f"QueryVectors returned an incorrect distance for {row['key']}")


def run(client, bucket):
    index = f"s3chaos-{uuid4().hex}"
    target = {"vectorBucketName": bucket, "indexName": index}
    print(f"S3 Vectors bucket={bucket} index={index}", file=sys.stderr, flush=True)
    report = {"case": CASE, "bucket": bucket, "index": index, "checks": {}, "cleanup": "not_attempted"}
    created = False
    phase = "CreateIndex"
    config = {"dataType": "float32", "dimension": 2, "distanceMetric": "cosine"}
    try:
        client.create_index(**target, **config)
        created = True
        phase = "GetIndex"
        actual = client.get_index(**target)["index"]
        if any(actual.get(key) != value for key, value in (target | config).items()):
            raise VectorMismatch("GetIndex returned incorrect index configuration")

        near = vector("near", [1.0, 0.0], "sample")
        far = vector("far", [0.0, 1.0], "sample")
        other = vector("other", [1.0, 0.25], "excluded")
        old = vector("near", [-1.0, 0.0], "old")
        initial = [far, old, other]
        expected = {row["key"]: row for row in initial}
        read_args = {"keys": list(expected), "returnData": True, "returnMetadata": True}
        phase = "PutVectors"
        client.put_vectors(**target, vectors=initial)
        phase = "GetVectors before upsert"
        check_vectors(phase, client.get_vectors(**target, **read_args)["vectors"], expected)
        report["checks"]["initial_readback_keys"] = len(expected)
        phase = "PutVectors upsert"
        client.put_vectors(**target, vectors=[near])
        expected["near"] = near
        phase = "GetVectors after upsert"
        check_vectors("GetVectors", client.get_vectors(**target, **read_args)["vectors"], expected)
        report["checks"]["upsert_readback_keys"] = len(expected)
        phase = "ListVectors after upsert"
        report["checks"]["upsert_list_pages"] = check_listing(client, target, expected)
        phase = "QueryVectors"
        check_query(client.query_vectors(
            **target, topK=2, queryVector={"float32": [1.0, 0.0]},
            filter={"group": {"$eq": "sample"}}, returnDistance=True, returnMetadata=True,
        ))
        report["checks"]["filtered_neighbors"] = 2
        phase = "DeleteVectors"
        client.delete_vectors(**target, keys=["near"])
        del expected["near"]
        phase = "GetVectors after delete"
        check_vectors("GetVectors after delete", client.get_vectors(**target, **read_args)["vectors"], expected)
        report["checks"]["remaining_keys"] = len(expected)
        phase = "ListVectors after delete"
        report["checks"]["delete_list_pages"] = check_listing(client, target, expected)
    except Exception as exc:
        report["failure"] = failure(phase, exc)
    finally:
        if created:
            try:
                phase = "DeleteIndex"
                client.delete_index(**target)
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
