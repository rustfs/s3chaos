"""Write and verify one fixture through four direct RustFS endpoints across an outage."""

import argparse
from contextlib import closing, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from datetime import datetime, timezone
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.tables.smoke import SmokeFailure, check_table_target, make_catalog, step as sdk_step, verify_rows, verify_snapshots
from protocol.vectors.smoke import (
    VectorMismatch, check_arn, check_contents, check_query, check_status, check_vectors, vector,
)

OWNER = "s3chaos-owner"
ROWS = [{"id": 1, "value": "baseline"}, {"id": 2, "value": "during-outage"}]
KEY = "event"


@contextmanager
def step(name):
    with sdk_step(name):
        try:
            yield
        except VectorMismatch as exc:
            raise SmokeFailure(f"{name}: {exc}") from None


def require(condition, reason):
    if not condition:
        raise SmokeFailure(reason)


def origins(endpoints, count=4):
    require(len(endpoints) == count and count > 0, f"{count} direct node endpoints are required")
    result = []
    for endpoint in endpoints:
        address = urlsplit(endpoint)
        require(address.scheme in ("http", "https") and address.hostname and address.username is None
                and address.password is None and address.path in ("", "/") and not address.query and not address.fragment
                and not any(c.isspace() for c in endpoint), "each endpoint must be an HTTP(S) origin")
        port = address.port if address.port is not None else (80 if address.scheme == "http" else 443)
        host = address.hostname.lower()
        host = f"[{host}]" if ":" in host else host
        require(port > 0, "invalid endpoint port")
        result.append(f"{address.scheme}://{host}:{port}")
    require(len(set(result)) == count, f"{count} distinct node endpoints are required")
    return result


def save(path, state):
    with NamedTemporaryFile("w", dir=path.parent, delete=False) as temp:
        try:
            json.dump(state, temp, indent=2, allow_nan=False)
            temp.write("\n")
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def resource_status(path, state, name, status):
    state["resources"][name] = status
    save(path, state)


def confirmed_absence(state, name):
    require(state["resources"][name] == "deleting", f"{name} is absent without a confirmed deletion attempt")


def client(service, endpoint, state):
    import boto3
    from botocore.config import Config

    return boto3.client(service, endpoint_url=endpoint, region_name=state["region"],
                        config=Config(connect_timeout=5, read_timeout=20, retries={"total_max_attempts": 1},
                                      s3={"addressing_style": "path"}))


def fixtures(run_id, schema_version=2):
    require(re.fullmatch("[0-9a-f]{32}", run_id), "invalid fixture run ID")
    require(type(schema_version) is int and schema_version in (1, 2), "invalid fixture state version")
    bucket_prefix = "s3chaos-cross" if schema_version == 1 else "cross-node"
    return {"bucket": f"{bucket_prefix}-{run_id}", "namespace": f"s3chaos_{run_id}",
            "index": f"cross-{run_id}", "data_prefix": f"s3chaos-cross-{run_id}/"}


def vector_target(state):
    return {"vectorBucketName": state["vector_bucket"], "indexName": state["index"]}


def expected_vectors(stage):
    return [vector("left", [1.0 if stage == 0 else -1.0, 0.0], "sample"),
            vector("right", [0.0, 1.0], "sample"), vector("excluded", [1.0, 0.0], "other")]


def body(state, stage):
    return f'{state["run_id"]}/{ROWS[stage]["value"]}'.encode()


def catalog_for(endpoint, state):
    return make_catalog(endpoint, state["warehouse"], state["region"])


def table_for(catalog, endpoint, state):
    identifier = (state["namespace"], "events")
    table = check_table_target(catalog.load_table(identifier), endpoint, state["warehouse"])
    require(table.properties.get(OWNER) == state["run_id"]
            and str(table.metadata.table_uuid) == state["table_uuid"], "unexpected Iceberg table identity")
    return table


def create(path, state, endpoint):
    import pyarrow as arrow

    owner = {OWNER: state["run_id"]}
    with step("create versioned S3 bucket"), closing(client("s3", endpoint, state)) as s3:
        require(bucket_absent(s3, state["bucket"]), "S3 fixture bucket already exists")
        config = {} if state["region"] == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": state["region"]}}
        resource_status(path, state, "s3", "creating")
        s3.create_bucket(Bucket=state["bucket"], **config)
        resource_status(path, state, "s3", "created")
        s3.put_bucket_tagging(Bucket=state["bucket"], Tagging={"TagSet": [{"Key": OWNER, "Value": state["run_id"]}]})
        s3.put_bucket_versioning(Bucket=state["bucket"], VersioningConfiguration={"Status": "Enabled"})
    with step("create Iceberg namespace and table"), closing(catalog_for(endpoint, state)) as catalog:
        namespace = state["namespace"]
        resource_status(path, state, "namespace", "creating")
        catalog.create_namespace(namespace, owner)
        resource_status(path, state, "namespace", "created")
        location = f's3://{state["warehouse"]}/{state["data_prefix"].rstrip("/")}'
        schema = arrow.schema([("id", arrow.int64()), ("value", arrow.string())])
        resource_status(path, state, "table", "creating")
        table = catalog.create_table((namespace, "events"), schema, location=location, properties=owner)
        check_table_target(table, endpoint, state["warehouse"])
        require(table.location().rstrip("/") == location, "catalog changed the fixture data location")
        state["table_uuid"] = str(table.metadata.table_uuid)
        resource_status(path, state, "table", "created")
    with step("create tagged vector index"), closing(client("s3vectors", endpoint, state)) as vectors:
        resource_status(path, state, "vectors", "creating")
        result = check_status(vectors.create_index(**vector_target(state), dataType="float32", dimension=2,
                                                   distanceMetric="cosine", tags=owner))
        state["index_arn"] = check_arn(result.get("indexArn"), state["region"],
                                       f'bucket/{state["vector_bucket"]}/index/{state["index"]}')
        resource_status(path, state, "vectors", "created")


@contextmanager
def mutation(path, state, stage, service, payload):
    """Persist intent before sending and commit the receipt and outcome together."""
    receipt = state["writes"][stage]
    encoded = payload if isinstance(payload, bytes) else json.dumps(payload, sort_keys=True).encode()
    record = {"id": uuid4().hex, "stage": stage, "service": service, "node": receipt["writer_node"],
              "expected_sha256": hashlib.sha256(encoded).hexdigest(), "outcome": "unknown",
              "started": datetime.now(timezone.utc).isoformat()}
    state.setdefault("operations", []).append(record)
    save(path, state)
    start = time.monotonic_ns()
    try:
        yield record
        record["outcome"] = "acknowledged"
    except BaseException as exc:
        record["error"] = type(exc).__name__
        response = getattr(exc, "response", None)
        if response is None:
            response = getattr(exc.__cause__, "response", None)
        if isinstance(response, dict):
            observe(record, response)
        elif response is not None:
            record.update(status=response.status_code, request_id=response.headers.get("x-amz-request-id"))
        if record.get("status") in (400, 403, 404, 409, 412, 422):
            record["outcome"] = "rejected"
        raise
    finally:
        record.update(elapsed_ns=time.monotonic_ns() - start, finished=datetime.now(timezone.utc).isoformat())
        save(path, state)


def observe(record, response):
    metadata = response.get("ResponseMetadata", {})
    record.update(status=metadata.get("HTTPStatusCode"), request_id=metadata.get("RequestId"),
                  retries=metadata.get("RetryAttempts"), etag=response.get("ETag"))


def write(path, state, node, stage):
    import pyarrow as arrow

    endpoint = state["endpoints"][node - 1]
    receipt = {"writer_node": node}
    state["writes"].append(receipt)
    save(path, state)

    def put_object():
        data = body(state, stage)
        with closing(client("s3", endpoint, state)) as s3, mutation(path, state, stage, "s3", data) as op:
            response = s3.put_object(Bucket=state["bucket"], Key=KEY, Body=data)
            observe(op, response)
            version = response.get("VersionId")
            require(isinstance(version, str) and version not in ("", "null") and
                    all(v["version_id"] != version for v in state["writes"][:-1]), "missing distinct S3 VersionId")
            receipt["version_id"] = version

    def append():
        with closing(catalog_for(endpoint, state)) as catalog:
            table = table_for(catalog, endpoint, state)
            previous = state["writes"][stage - 1]["snapshot_id"] if stage else None
            snapshot = table.current_snapshot()
            require((snapshot.snapshot_id if snapshot else None) == previous, "writer observed a different base snapshot")
            batch = arrow.Table.from_pylist(ROWS[stage:stage + 1], schema=table.schema().as_arrow())
            with mutation(path, state, stage, "iceberg", ROWS[stage]):
                table.append(batch)
                current = table.current_snapshot()
                require(current and current.snapshot_id != previous and current.parent_snapshot_id == previous,
                        "append produced an incorrect snapshot or parent")
                receipt["snapshot_id"] = current.snapshot_id

    def put_vectors():
        rows = expected_vectors(stage) if stage == 0 else expected_vectors(stage)[:1]
        with closing(client("s3vectors", endpoint, state)) as vectors, mutation(path, state, stage, "vectors", rows) as op:
            response = vectors.put_vectors(**vector_target(state), vectors=rows)
            observe(op, response)
            check_status(response)
            receipt["vector_keys_written"] = [row["key"] for row in rows]

    errors = []
    for name, request in (("write S3 version", put_object), ("append Iceberg row", append), ("write vectors", put_vectors)):
        try:
            with step(f"{name} on node {node}"):
                request()
        except SmokeFailure as exc:
            errors.append(str(exc))
    require(not errors, " / ".join(errors))


def validate_writes(state):
    writes = state["writes"]
    require(len(writes) == {"prepared": 1, "advanced": 2}[state["phase"]], "journal has an incomplete write history")
    for stage, receipt in enumerate(writes):
        version = receipt.get("version_id")
        keys = ["left"] if stage else ["left", "right", "excluded"]
        require(type(receipt.get("writer_node")) is int and receipt["writer_node"] in range(1, 5)
                and (stage or receipt["writer_node"] == 1)
                and isinstance(version, str) and version not in ("", "null")
                and type(receipt.get("snapshot_id")) is int and receipt["snapshot_id"] > 0
                and receipt.get("vector_keys_written") == keys, "journal contains an invalid write receipt")
    for key in ("version_id", "snapshot_id"):
        require(len({r[key] for r in writes}) == len(writes), f"journal contains a duplicate {key}")


def verify_s3(s3, state):
    versions = [r["version_id"] for r in state["writes"]]
    listing = s3.list_object_versions(Bucket=state["bucket"], Prefix=KEY)
    entries = listing.get("Versions", [])
    expected = [(KEY, version, i == len(versions) - 1) for i, version in enumerate(versions)]
    require(not listing.get("IsTruncated") and not listing.get("DeleteMarkers")
            and [(e["Key"], e["VersionId"], e["IsLatest"]) for e in entries] == expected[::-1],
            "S3 version listing differs from acknowledged writes")
    reads = []
    for stage, version in [*enumerate(versions), (len(versions) - 1, None)]:
        obj = {"Bucket": state["bucket"], "Key": KEY}
        if version is not None:
            obj["VersionId"] = version
        response = s3.get_object(**obj)
        with closing(response["Body"]) as stream:
            data = stream.read(len(body(state, stage)) + 1)
        require(response.get("VersionId") == versions[stage] and data == body(state, stage),
                "S3 returned an incorrect version or payload")
        reads.append({"version_id": versions[stage], "current": version is None,
                      "sha256": hashlib.sha256(data).hexdigest()})
    return reads


def verify_iceberg(table, state):
    snapshots = [r["snapshot_id"] for r in state["writes"]]
    verify_snapshots(table, state["table_uuid"], dict(zip(snapshots, [None, *snapshots[:-1]], strict=True)), snapshots[-1])
    for i, snapshot in enumerate(snapshots):
        verify_rows(table, ROWS[:i + 1], snapshot)
    verify_rows(table, ROWS[:len(snapshots)])
    return {"table_uuid": str(table.metadata.table_uuid), "snapshot_ids": snapshots, "current_rows": ROWS[:len(snapshots)]}


def verify_vectors(vectors, state):
    stage = len(state["writes"]) - 1
    target = vector_target(state)
    require(check_status(vectors.get_index(**target))["index"]["indexArn"] == state["index_arn"],
            "unexpected vector index identity")
    expected = {row["key"]: row for row in expected_vectors(stage)}
    check_contents(vectors, target, expected)
    keys = list(expected)
    for fields in (("data",), ("metadata",), ("data", "metadata")):
        response = check_status(vectors.get_vectors(**target, keys=keys,
                                                     returnData="data" in fields, returnMetadata="metadata" in fields))
        check_vectors("GetVectors", response["vectors"], expected, fields)
    ranked = (("right", 1.0), ("left", 2.0)) if stage else (("left", 0.0), ("right", 1.0))
    result = vectors.query_vectors(**target, topK=2, queryVector={"float32": [1.0, 0.0]},
                                   filter={"group": {"$eq": "sample"}}, returnDistance=True, returnMetadata=True)
    return {"index_arn": state["index_arn"], "keys": keys, "ranking": check_query(result, "cosine", ranked)}


def inspect_service(state, node, service, *, partial=False):
    endpoint = state["endpoints"][node - 1]
    field = {"s3": "version_id", "iceberg": "snapshot_id", "vectors": "vector_keys_written"}[service]
    receipts = [entry for entry in state["writes"] if field in entry]
    pending = next((op for op in state.get("operations", []) if op["service"] == service
                    and op["stage"] == len(receipts) and op["outcome"] == "unknown"), None)
    # Only an unacknowledged final mutation may extend this service's exact history.
    recovered = {**state, "writes": receipts}
    observation = None
    if service == "s3":
        with closing(client("s3", endpoint, state)) as s3:
            if pending or not receipts:
                listed = s3.list_object_versions(Bucket=state["bucket"], Prefix=KEY)
                require(not listed.get("IsTruncated") and not listed.get("DeleteMarkers"), "incomplete S3 history")
                entries = listed.get("Versions", [])
                if pending and len(entries) > len(receipts):
                    version = entries[0]["VersionId"]
                    require(version and version != "null" and all(r[field] != version for r in receipts), "invalid recovered version")
                    receipts.append({field: version})
                require(len(entries) == len(receipts), "unexpected S3 version count")
            observation = verify_s3(s3, recovered) if receipts else []
    elif service == "iceberg":
        with closing(catalog_for(endpoint, state)) as catalog:
            table = table_for(catalog, endpoint, state)
            if pending and table.current_snapshot() and len(table.snapshots()) > len(receipts):
                receipts.append({field: table.current_snapshot().snapshot_id})
            if receipts:
                observation = verify_iceberg(table, recovered)
            else:
                require(not table.current_snapshot() and not table.snapshots(), "unexpected Iceberg snapshot")
                observation = {"snapshot_ids": []}
    else:
        with closing(client("s3vectors", endpoint, state)) as vectors:
            if pending or not receipts:
                items = check_status(vectors.get_vectors(**vector_target(state), keys=["left"], returnData=True))["vectors"]
                if pending and len(items) == 1 and items[0].get("data") == expected_vectors(len(receipts))[0]["data"]:
                    receipts.append({field: ["left"]})
            if receipts:
                observation = verify_vectors(vectors, recovered)
            else:
                page = check_status(vectors.list_vectors(**vector_target(state), maxResults=10))
                require(not items and page["vectors"] == [] and not page.get("nextToken"), "unexpected vector data")
                observation = []
    if not partial:
        return observation
    return {"verified_writes": len(receipts), "readback": observation,
            "unknown_observed": len(receipts) > pending["stage"] if pending else None}


def verify(state, node, *, partial=False):
    result = {"node": node, "endpoint": state["endpoints"][node - 1]}
    errors = {}
    for service in ("s3", "iceberg", "vectors"):
        try:
            with step(f"read {service} on node {node}"):
                result[service] = inspect_service(state, node, service, partial=partial)
        except SmokeFailure as exc:
            errors[service] = str(exc)
    if errors:
        result.update(status="failed", errors=errors)
    return result


def bucket_absent(s3, bucket):
    try:
        s3.head_bucket(Bucket=bucket)
    except Exception as exc:
        reply = getattr(exc, "response", {})
        if reply.get("ResponseMetadata", {}).get("HTTPStatusCode") == 404:
            return True
        raise
    return False


def empty_prefix(s3, bucket, prefix, exact_key=False):
    # A partial write can have a committed version whose reply never reached the journal.
    response = s3.list_object_versions(Bucket=bucket, Prefix=prefix)
    require(not response.get("IsTruncated"), "cleanup exceeded the fixture's single-page inventory")
    for item in response.get("Versions", []) + response.get("DeleteMarkers", []):
        key = item["Key"]
        require(key == prefix if exact_key else key.startswith(prefix), "cleanup encountered a foreign object key")
        s3.delete_object(Bucket=bucket, Key=key, VersionId=item["VersionId"])
    after = s3.list_object_versions(Bucket=bucket, Prefix=prefix)
    require(not after.get("IsTruncated") and not after.get("Versions") and not after.get("DeleteMarkers"),
            "fixture object versions remain after cleanup")


def cleanup_vectors(path, state, endpoint):
    if "vectors" not in state["resources"]:
        return
    with closing(client("s3vectors", endpoint, state)) as vectors:
        target = vector_target(state)
        try:
            found = check_status(vectors.get_index(**target))["index"]
        except vectors.exceptions.NotFoundException as exc:
            check_status(exc.response, 404)
            confirmed_absence(state, "vectors")
            return
        arn = check_arn(found.get("indexArn"), state["region"], f'bucket/{state["vector_bucket"]}/index/{state["index"]}')
        tags = check_status(vectors.list_tags_for_resource(resourceArn=arn))["tags"]
        require(tags.get(OWNER) == state["run_id"] and arn == state.get("index_arn", arn), "vector index ownership mismatch")
        state["index_arn"] = arn
        resource_status(path, state, "vectors", "deleting")
        check_status(vectors.delete_index(**target))
        try:
            vectors.get_index(**target)
        except vectors.exceptions.NotFoundException as exc:
            check_status(exc.response, 404)
            return
        raise SmokeFailure("vector index remains after cleanup")


def cleanup_table(path, state, endpoint):
    if "namespace" not in state["resources"]:
        return
    with closing(catalog_for(endpoint, state)) as catalog:
        namespace = state["namespace"]
        if not catalog.namespace_exists(namespace):
            confirmed_absence(state, "namespace")
            return
        require(catalog.load_namespace_properties(namespace).get(OWNER) == state["run_id"], "namespace ownership mismatch")
        target = (namespace, "events")
        if "table" in state["resources"] and not catalog.table_exists(target):
            confirmed_absence(state, "table")
        elif "table" in state["resources"]:
            table = check_table_target(catalog.load_table(target), endpoint, state["warehouse"])
            table_uuid = str(table.metadata.table_uuid)
            require(table.properties.get(OWNER) == state["run_id"] and table_uuid == state.get("table_uuid", table_uuid) and
                    table.location().rstrip("/") == f's3://{state["warehouse"]}/{state["data_prefix"].rstrip("/")}',
                    "Iceberg table ownership mismatch")
            state["table_uuid"] = table_uuid
            resource_status(path, state, "table", "deleting")
            catalog.drop_table(target)
            require(not catalog.table_exists(target), "Iceberg table remains after cleanup")
        if "table" in state["resources"]:
            with closing(client("s3", endpoint, state)) as s3:
                empty_prefix(s3, state["warehouse"], state["data_prefix"])
        resource_status(path, state, "namespace", "deleting")
        catalog.drop_namespace(namespace)
        require(not catalog.namespace_exists(namespace), "Iceberg namespace remains after cleanup")


def cleanup_bucket(path, state, endpoint):
    if "s3" not in state["resources"]:
        return
    with closing(client("s3", endpoint, state)) as s3:
        bucket = state["bucket"]
        if bucket_absent(s3, bucket):
            confirmed_absence(state, "s3")
            return
        try:
            tags = s3.get_bucket_tagging(Bucket=bucket)["TagSet"]
        except Exception as exc:
            if getattr(exc, "response", {}).get("Error", {}).get("Code") != "NoSuchTagSet":
                raise
            tags = []
        require(any(t == {"Key": OWNER, "Value": state["run_id"]} for t in tags),
                "S3 bucket ownership mismatch")
        resource_status(path, state, "s3", "deleting")
        empty_prefix(s3, bucket, KEY, exact_key=True)
        s3.delete_bucket(Bucket=bucket)
        require(bucket_absent(s3, bucket), "S3 bucket remains after cleanup")


def run(action, path, endpoints=(), nodes=()):
    path = Path(path)
    require(all(type(n) is int and 1 <= n <= 4 for n in nodes) and len(nodes) == len(set(nodes)), "invalid node selection")
    with path.with_name(path.name + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action == "prepare":
            require(not path.exists(), "fixture state file already exists")
            require(not nodes, "prepare writes through node 1")
            urls = origins(endpoints)
            for name in ("S3CHAOS_TABLE_WAREHOUSE", "S3CHAOS_VECTOR_BUCKET", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
                require(os.environ.get(name), f"{name} is required")
            run_id = uuid4().hex
            state = {"schema_version": 2, "run_id": run_id, **fixtures(run_id), "endpoints": urls, "writes": [], "resources": {},
                     "region": os.environ.get("AWS_DEFAULT_REGION") or "us-east-1",
                     "warehouse": os.environ["S3CHAOS_TABLE_WAREHOUSE"], "vector_bucket": os.environ["S3CHAOS_VECTOR_BUCKET"],
                     "phase": "preparing"}
            save(path, state)
            create(path, state, urls[0])
            write(path, state, 1, 0)
            state["phase"] = "prepared"
        else:
            state = json.loads(path.read_text())
            expected = fixtures(state["run_id"], state["schema_version"])
            require(all(state[k] == v for k, v in expected.items())
                    and origins(state["endpoints"]) == state["endpoints"], "invalid fixture state")
            require(not endpoints, "endpoints are recorded at prepare time")
            if action == "advance":
                require(state["phase"] == "prepared" and len(nodes) == 1, "advance requires prepared state and one writer node")
                validate_writes(state)
                state["phase"] = "advancing"
                save(path, state)
                write(path, state, nodes[0], 1)
                state["phase"] = "advanced"
            elif action in ("verify", "reconcile"):
                partial = action == "reconcile"
                if partial:
                    require(state["phase"] in ("preparing", "prepared", "advancing", "advanced") and state["writes"],
                            "no writes available for recovery")
                else:
                    require(state["phase"] in ("prepared", "advanced"), "verify requires a complete acknowledged write")
                    validate_writes(state)
                reports = []
                for n in (nodes or range(1, 5)):
                    try:
                        observation = verify(state, n, partial=True) if partial else verify(state, n)
                        reports.append({"status": "passed", **observation})
                    except SmokeFailure as exc:
                        reports.append({"node": n, "endpoint": state["endpoints"][n - 1], "status": "failed", "message": str(exc)})
                consistent = all(all(r.get(k) == reports[0].get(k) for k in ("s3", "iceberg", "vectors")) for r in reports)
                valid = consistent and all(r["status"] == "passed" for r in reports)
                return {"action": action, "status": "passed" if valid else "failed", "consistent": consistent,
                        "run_id": state["run_id"], "phase": state["phase"], "nodes": reports}
            elif action == "cleanup":
                require(len(nodes) <= 1, "cleanup uses one node")
                endpoint = state["endpoints"][(nodes or [1])[0] - 1]
                state["phase"] = "cleaning"
                save(path, state)
                errors = []
                for name, operation in (("vectors", cleanup_vectors), ("iceberg", cleanup_table), ("s3", cleanup_bucket)):
                    try:
                        with step(f"clean up {name}"):
                            operation(path, state, endpoint)
                    except SmokeFailure as exc:
                        errors.append(str(exc))
                require(not errors, " / ".join(errors))
                state["phase"] = "cleaned"
            else:
                raise SmokeFailure("unknown action")
        save(path, state)
        return {"action": action, "status": "passed", "run_id": state["run_id"], "phase": state["phase"],
                "writes": state["writes"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "advance", "verify", "reconcile", "cleanup"))
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--endpoint", action="append", default=[], help="direct node origin, in order, for prepare")
    parser.add_argument("--node", action="append", type=int, default=[], help="node number, from 1 to 4")
    args = parser.parse_args()
    try:
        with step(args.action):
            result = run(args.action, args.state, args.endpoint, args.node)
    except (SmokeFailure, VectorMismatch) as exc:
        print(json.dumps({"action": args.action, "status": "failed", "message": str(exc)}))
        return 1
    print(json.dumps(result))
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
