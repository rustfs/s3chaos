"""Write and independently read back S3, Iceberg and vector data for local recovery trials."""

from contextlib import closing, contextmanager

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
import pyarrow as arrow

from protocol.tables.smoke import SmokeFailure, check_table_target, http_observation, make_catalog, verify_rows


REGION = "us-east-1"
BUCKET = "s3chaos-recovery-objects"
WAREHOUSE = "s3chaos-recovery-tables"
VECTOR_INDEX = {"vectorBucketName": "s3chaos-recovery-vectors", "indexName": "events"}
TABLE = ("recovery", "events")
ROWS = [{"id": 1, "value": "before"}, {"id": 2, "value": "after"}]
BODIES = [b"first version", b"second version"]
VECTORS = [
    {"key": "filtered", "data": {"float32": [1.0, 0.0]}, "metadata": {"group": "exclude"}},
    {"key": "far", "data": {"float32": [0.0, 1.0]}, "metadata": {"group": "event"}},
    {"key": "near", "data": {"float32": [1.0, 0.25]}, "metadata": {"group": "event"}},
]


class RecoveryFailure(Exception):
    pass


def require(value, message):
    if not value:
        raise RecoveryFailure(message)


def client(service, endpoint, read_timeout=20):
    return boto3.client(service, endpoint_url=endpoint, region_name=REGION,
                        config=Config(connect_timeout=5, read_timeout=read_timeout, retries={"total_max_attempts": 1},
                                      s3={"addressing_style": "path"}))


class DiscardedReply(Exception):
    """A successful response withheld from the calling workload."""


@contextmanager
def drop_sdk_reply(writer, event, evidence):
    def discard(http_response, parsed, **kwargs):
        require(http_response.status_code == 200, f"cannot discard unsuccessful {event} response")
        evidence[event] = http_observation(parsed)
        raise DiscardedReply

    writer.meta.events.register(event, discard)
    try:
        yield
    except DiscardedReply:
        pass
    else:
        raise RecoveryFailure(f"{event} did not discard its successful response")
    finally:
        writer.meta.events.unregister(event, discard)


def append_without_reply(catalog, table, batch, evidence):
    transaction = table.transaction()
    transaction.append(batch)

    def discard(response, **kwargs):
        if response.request.method == "POST" and response.request.url.split("?")[0].endswith("/tables/events"):
            require(response.status_code == 200, "cannot discard an unsuccessful Iceberg commit")
            evidence["iceberg-commit"] = http_observation(response)
            response.close()
            raise DiscardedReply

    hooks = catalog._session.hooks["response"]
    hooks.append(discard)
    try:
        transaction.commit_transaction()
    except DiscardedReply:
        pass
    else:
        raise RecoveryFailure("Iceberg did not discard its successful commit response")
    finally:
        hooks.remove(discard)


def write_fixtures(endpoint, receipts, drop_replies=False):
    receipts.setdefault("discarded_replies", {})
    with closing(client("s3", endpoint)) as s3:
        s3.create_bucket(Bucket=BUCKET, ObjectLockEnabledForBucket=True)
        versions = []
        for index, body in enumerate(BODIES):
            result = s3.put_object(Bucket=BUCKET, Key="event", Body=body,
                                   Metadata={"revision": str(index)}, Tagging=f"revision={index}")
            versions.append(result["VersionId"])
        require(len(set(versions)) == 2 and all(v and v != "null" for v in versions), "missing distinct object versions")
        receipts["object_versions"] = versions
        source = {"Bucket": BUCKET, "Key": "event", "VersionId": versions[0]}
        for directive in ("COPY", "REPLACE"):
            extra = {"Metadata": {"revision": "replacement"}, "Tagging": "revision=replacement"} if directive == "REPLACE" else {}
            s3.copy_object(Bucket=BUCKET, Key=directive.lower(), CopySource=source,
                           MetadataDirective=directive, TaggingDirective=directive, **extra)
        deleted = s3.delete_object(Bucket=BUCKET, Key="event")
        require(deleted.get("DeleteMarker") is True and deleted.get("VersionId") not in (None, "null", *versions),
                "DeleteObject did not create a distinct delete marker")
        receipts["delete_marker"] = deleted["VersionId"]
        held = s3.put_object(Bucket=BUCKET, Key="held", Body=b"protected", ObjectLockLegalHoldStatus="ON")
        receipts["held_version"] = held["VersionId"]
        expect_error(s3.delete_object, "AccessDenied", 403, Bucket=BUCKET, Key="held", VersionId=held["VersionId"])
        receipts["conditional_version"] = conditional_put(s3, drop_replies, receipts["discarded_replies"])

    with closing(client("s3tables", endpoint)) as tables:
        tables.create_table_bucket(name=WAREHOUSE)
    catalog = make_catalog(endpoint, WAREHOUSE, REGION)
    catalog.create_namespace(TABLE[0])
    schema = arrow.schema([("id", arrow.int64()), ("value", arrow.string())])
    table = check_table_target(catalog.create_table(TABLE, schema), endpoint, WAREHOUSE)
    snapshots = []
    for index, row in enumerate(ROWS):
        batch = arrow.Table.from_pylist([row], schema=schema)
        if drop_replies and index == 1:
            append_without_reply(catalog, table, batch, receipts["discarded_replies"])
            with closing(make_catalog(endpoint, WAREHOUSE, REGION)) as independent:
                committed = check_table_target(independent.load_table(TABLE), endpoint, WAREHOUSE)
                verify_rows(committed, ROWS)
                require(committed.current_snapshot().parent_snapshot_id == snapshots[0],
                        "ambiguous append did not produce exactly one child of the last acknowledged snapshot")
        else:
            table.append(batch)
        table = check_table_target(catalog.load_table(TABLE), endpoint, WAREHOUSE)
        snapshots.append(table.current_snapshot().snapshot_id)
    require(len(set(snapshots)) == 2, "missing distinct Iceberg snapshots")
    receipts["snapshots"] = snapshots

    with closing(client("s3vectors", endpoint)) as vectors:
        vectors.create_vector_bucket(vectorBucketName=VECTOR_INDEX["vectorBucketName"])
        vectors.create_index(**VECTOR_INDEX, dataType="float32", dimension=2, distanceMetric="cosine")
        if drop_replies:
            with drop_sdk_reply(vectors, "after-call.s3vectors.PutVectors", receipts["discarded_replies"]):
                vectors.put_vectors(**VECTOR_INDEX, vectors=VECTORS)
        vectors.put_vectors(**VECTOR_INDEX, vectors=VECTORS)
        receipts["vector_keys"] = [v["key"] for v in VECTORS]


def expect_error(operation, code, status, **kwargs):
    try:
        response = operation(**kwargs)
    except ClientError as exc:
        actual = exc.response
        require(actual["ResponseMetadata"]["HTTPStatusCode"] == status and actual["Error"]["Code"] == code,
                f"expected {status} {code}, received {http_observation(actual)}")
        return actual
    if "Body" in response:
        response["Body"].close()
    raise RecoveryFailure(f"operation unexpectedly succeeded, expected {status} {code}")


def conditional_put(s3, drop_replies, evidence):
    args = {"Bucket": BUCKET, "Key": "ambiguous", "Body": b"unique intent", "IfNoneMatch": "*"}
    if drop_replies:
        with drop_sdk_reply(s3, "after-call.s3.PutObject", evidence):
            s3.put_object(**args)
    else:
        s3.put_object(**args)
    expect_error(s3.put_object, "PreconditionFailed", 412, **args)
    history = s3.list_object_versions(Bucket=BUCKET, Prefix="ambiguous")
    versions = history.get("Versions", [])
    require(not history.get("IsTruncated") and not history.get("DeleteMarkers") and len(versions) == 1
            and versions[0]["Key"] == "ambiguous" and versions[0]["IsLatest"], "conditional retry changed version count")
    return versions[0]["VersionId"]


def verify_objects(s3, receipts, release_hold):
    versions = receipts["object_versions"]
    listing = s3.list_object_versions(Bucket=BUCKET, Prefix="event")
    require(not listing.get("IsTruncated")
            and [(v["Key"], v["VersionId"], v["IsLatest"]) for v in listing.get("Versions", [])]
            == [("event", versions[1], False), ("event", versions[0], False)]
            and [(m["Key"], m["VersionId"], m["IsLatest"]) for m in listing.get("DeleteMarkers", [])]
            == [("event", receipts["delete_marker"], True)], "object version history or delete marker changed")
    expect_error(s3.get_object, "NoSuchKey", 404, Bucket=BUCKET, Key="event")
    for index, (version, body) in enumerate(zip(versions, BODIES, strict=True)):
        obj = {"Bucket": BUCKET, "Key": "event", "VersionId": version}
        response = s3.get_object(**obj)
        with response["Body"] as stream:
            require(stream.read() == body and response["Metadata"] == {"revision": str(index)},
                    f"bytes or metadata changed for version {version}")
        require(s3.get_object_tagging(**obj)["TagSet"] == [{"Key": "revision", "Value": str(index)}],
                f"tags changed for version {version}")
        partial = s3.get_object(**obj, Range="bytes=1-4")
        with partial["Body"] as stream:
            require(partial["ResponseMetadata"]["HTTPStatusCode"] == 206 and stream.read() == body[1:5]
                    and partial["ContentRange"] == f"bytes 1-4/{len(body)}", "invalid range read on historical version")
        expect_error(s3.get_object, "InvalidRange", 416, Range="bytes=999-", **obj)
    for key, value in (("copy", "0"), ("replace", "replacement")):
        obj = {"Bucket": BUCKET, "Key": key}
        copy = s3.get_object(**obj)
        with copy["Body"] as stream:
            require(stream.read() == BODIES[0] and copy["Metadata"] == {"revision": value}, f"{key} metadata changed")
        require(s3.get_object_tagging(**obj)["TagSet"] == [{"Key": "revision", "Value": value}], f"{key} tags changed")
    held = {"Bucket": BUCKET, "Key": "held", "VersionId": receipts["held_version"]}
    require(s3.get_object_legal_hold(**held)["LegalHold"]["Status"] == "ON", "legal hold was lost")
    expect_error(s3.delete_object, "AccessDenied", 403, **held)
    with s3.get_object(**held)["Body"] as stream:
        require(stream.read() == b"protected", "protected version changed")
    if release_hold:
        s3.put_object_legal_hold(**held, LegalHold={"Status": "OFF"})
        s3.delete_object(**held)
        expect_error(s3.get_object, "NoSuchVersion", 404, **held)
    recovered = s3.list_object_versions(Bucket=BUCKET, Prefix="ambiguous")
    require(not recovered.get("IsTruncated") and not recovered.get("DeleteMarkers")
            and [(v["Key"], v["VersionId"], v["IsLatest"]) for v in recovered.get("Versions", [])]
            == [("ambiguous", receipts["conditional_version"], True)], "reconciled write has unexpected versions")
    receipt = s3.get_object(Bucket=BUCKET, Key="ambiguous")
    with receipt["Body"] as stream:
        require(receipt["VersionId"] == receipts["conditional_version"] and stream.read() == b"unique intent",
                "reconciled write changed after recovery")


def check_fixtures(endpoint, receipts, release_hold=True):
    with closing(client("s3", endpoint)) as s3:
        verify_objects(s3, receipts, release_hold)

    catalog = make_catalog(endpoint, WAREHOUSE, REGION)
    table = check_table_target(catalog.load_table(TABLE), endpoint, WAREHOUSE)
    first, second = receipts["snapshots"]
    current = table.current_snapshot()
    require(current and current.snapshot_id == second and current.parent_snapshot_id == first,
            "Iceberg snapshot ancestry changed")
    verify_rows(table, ROWS[:1], first)
    verify_rows(table, ROWS, second)
    verify_rows(table, ROWS)

    with closing(client("s3vectors", endpoint)) as vectors:
        contents = vectors.list_vectors(**VECTOR_INDEX, maxResults=10)
        require(not contents.get("nextToken") and sorted(v["key"] for v in contents["vectors"])
                == sorted(receipts["vector_keys"]), "vector key inventory changed")
        found = vectors.get_vectors(**VECTOR_INDEX, keys=receipts["vector_keys"], returnData=True, returnMetadata=True)
        require(sorted(found["vectors"], key=lambda v: v["key"]) == sorted(VECTORS, key=lambda v: v["key"]),
                "vector values or metadata changed")
        result = vectors.query_vectors(**VECTOR_INDEX, topK=2, queryVector={"float32": [1.0, 0.0]},
                                       filter={"group": {"$eq": "event"}})
        require([v["key"] for v in result["vectors"]] == ["near", "far"], "filtered vector ranking changed")
