"""Restart a private RustFS process and verify vector, S3 and Iceberg data on the same four disks."""

import argparse
import base64
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from protocol.tables.smoke import check_table_target, make_catalog
from . import activity
from .concurrency import PROBE, READ, snapshot
from .controls import ENCRYPTION, check_tags
from .lifecycle import policy
from .qualification import clients, defer_interrupt, finish, require, worker
from .serial_evidence import require as verify
from .smoke import check_vectors, response_evidence, same_value, vector
from .text_search import ADD, FIELD


CASE = "vectors-recovery"
PREFIX = "s3chaos-vp-"
PHASES = ("initial", "vectors-disabled", "kms-offline", "recovered")
REGION = "us-east-1"
TABLE = ("recovery", "events")
TABLE_ROWS = [{"id": 1, "value": "before restart"}]
SECURE = vector("private", [1.0, 0.0], "protected")
MUTATION = [vector("private", [8.0, 0.0], "failed"), vector("extra", [4.0, 0.0], "failed")]
OLD = [dict(key="before", data={"float32": [2.0, 1.0]}, metadata={"body": "cedar"}),
       dict(key="removed", data={"float32": [3.0, 1.0]}, metadata={"body": "oak"})]
NEW = dict(key="after", data={"float32": [5.0, 1.0]}, metadata={"body": "spruce"})
KEYS = ["before", "removed", "after"]
PATTERN = r"rustfs-v-(?:[0-9a-f]{32}|[0-9a-f]{48})"


def shutdown_errors(host, since):
    """Retain only recognized RustFS shutdown reasons from this process interval."""
    from . import storage
    from .lance_evidence import timestamp_ns

    reasons = ("http12_deadline_missed", "http12_child_join_failed", "front task shutdown failed",
               "catalog background shutdown exceeded", "catalog background shutdown failed",
               "capacity shutdown exceeded", "capacity shutdown failed", "peer transport",
               "configured front child retirement unconfirmed", "shutdown_global_guard", "owned worker returned an error",
               "owned task joined", "owned tasks joined", "actual join unconfirmed", "join_panicked", "join_cancelled")
    errors = set()
    # StartupShutdownFailure can reach stderr after the structured logger has been closed.
    path = host.root / "rustfs.stderr"
    if path.is_file() and not path.is_symlink():
        with path.open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if line.startswith("[FATAL] Server runtime failed:"):
                    errors.update(reason for reason in reasons if reason in line)
    for event in storage.records(host, "shutdown"):
        try:
            if timestamp_ns(event["timestamp"]) < since:
                continue
        except (KeyError, ValueError, TypeError):
            continue
        if event.get("target") == "rustfs::main":
            errors.update(reason for reason in reasons if reason in str(event.get("error", "")))
        if event.get("event") == "background_service_shutdown" and event.get("state") == "stop_failed":
            errors.add("background service shutdown failed")
    # A worker can retain a failure from an earlier scheduler pass until it joins.
    for event in storage.records(host, "vector_maintenance"):
        try:
            if timestamp_ns(event["timestamp"]) < getattr(host, "launched_ns", since):
                continue
        except (KeyError, ValueError, TypeError):
            continue
        if event.get("event") == "vector_maintenance_admission":
            if "vector maintenance retained a worker failure" in str(event.get("error", "")):
                errors.add("vector maintenance retained a worker failure")
        code = storage.failure_code(event)
        if code:
            errors.add(code)
    return sorted(errors)


class PrivateServer:
    def __init__(self, binary, directory, endpoint, report):
        self.root = Path(directory)
        self.disks = [self.root / f"disk{i}" for i in range(4)]
        for disk in self.disks:
            disk.mkdir()
        self.binary, self.endpoint, self.report = binary, endpoint, report
        self.stack = ExitStack()
        self.key = base64.b64encode(secrets.token_bytes(32)).decode()

    def stop(self):
        if not self.report["processes"]:
            return
        last = self.report["processes"][-1]
        require(self.process.poll() is None, "Private RustFS exited before the requested stop")
        since = time.time_ns()
        if last["phase"] == "initial":
            self.process.kill()
        else:
            self.process.terminate()
        code = self.process.wait(timeout=30)
        last.update(returncode=code, stopped_ns=time.time_ns(), stop_requested_ns=since,
                    signal="SIGKILL" if last["phase"] == "initial" else "SIGTERM")
        self.stack.close()
        if code != 0 and last["phase"] != "initial":
            last["shutdown_errors"] = shutdown_errors(self, since)

    def close(self):
        """Record a context-manager stop when a scenario failed before its normal stop."""
        if not hasattr(self, "process") or not self.report["processes"]:
            return
        last = self.report["processes"][-1]
        if "returncode" in last or self.process.pid != last["pid"]:
            return
        since = time.time_ns()
        early = self.process.poll() is not None
        self.stack.close()
        code = self.process.returncode
        last.update(returncode=code, stopped_ns=time.time_ns(), stop_requested_ns=since, fallback=True,
                    signal=None if early else "SIGKILL" if code == -signal.SIGKILL else "SIGTERM")
        if code:
            last["shutdown_errors"] = shutdown_errors(self, since)

    def start(self, label, *, settings_override=None):
        from fault.local_process_recovery import server

        self.stop()
        settings = {"RUSTFS_S3VECTORS_ENABLE": "false" if label == "vectors-disabled" else "true"}
        if label != "kms-offline":
            settings.update(RUSTFS_KMS_ENABLE="true", RUSTFS_KMS_BACKEND="static",
                            RUSTFS_KMS_STATIC_SECRET_KEY="default:" + self.key)
        if self.report["case"] == "vectors-accounts":
            from protocol.s3.restart import management_settings
            self.iam_settings = management_settings([self.endpoint.removeprefix("http://")])
            settings.update(self.iam_settings)
        settings.update(settings_override or {})
        self.launched_ns = time.time_ns()
        entry = dict(phase=label, request_start=len(self.report["requests"]), start_ns=self.launched_ns)
        stderr = subprocess.DEVNULL
        if self.report["case"] in ("vectors-index-release", "vectors-storage", "vectors-expiration", "vectors-session-retention"):
            stderr = self.stack.enter_context((self.root / "rustfs.stderr").open("wb"))
        self.process = self.stack.enter_context(server(self.binary, self.root, self.endpoint.removeprefix("http://"),
                                                       self.disks, settings, stderr=stderr))
        entry.update(pid=self.process.pid, ready_ns=time.time_ns())
        self.report["processes"].append(entry)


def transition(a, host, phase):
    if host:
        host.start(phase)
    else:
        record = a.data["processes"][PHASES.index(phase)]
        verify(record["phase"] == phase and record["request_start"] == len(a.data["requests"]) - len(a.trace.pending))


def control_data(host, name, initialize):
    import pyarrow
    from protocol.tables.catalog import response_receipt
    from fault.recovery_data import client

    endpoint = host.endpoint
    warehouse, bucket = name + "-tables", name + "-objects"
    receipts = {}
    with closing(client("s3", endpoint)) as s3, closing(client("s3tables", endpoint)) as tables:
        if initialize:
            receipts["create-object-bucket"] = response_evidence(s3.create_bucket(Bucket=bucket))
            receipts["put"] = response_evidence(s3.put_object(Bucket=bucket, Key="message", Body=name.encode()))
            receipts["create-warehouse"] = response_evidence(tables.create_table_bucket(name=warehouse))
        result = s3.get_object(Bucket=bucket, Key="message")
        receipts["get"] = response_evidence(result)
        with result["Body"] as stream:
            message = stream.read().decode()
        result = tables.list_table_buckets(prefix=warehouse)
        receipts["tables"] = response_evidence(result)
        require("continuationToken" not in result, "Unexpected table bucket continuation")
        names = [item["name"] for item in result["tableBuckets"]]
        result = s3.list_buckets()
        receipts["inventory"] = response_evidence(result)
        ordinary = [row["Name"] for row in result["Buckets"]]
        require("ContinuationToken" not in result and bucket in ordinary and name not in ordinary
                and name + "-sealed" not in ordinary and not any(re.fullmatch(PATTERN, b) for b in ordinary),
                "Vector storage leaked into ordinary ListBuckets")
    with closing(make_catalog(endpoint, warehouse, REGION)) as catalog:
        if initialize:
            catalog.create_namespace(TABLE[0])
            schema = pyarrow.schema([("id", pyarrow.int64()), ("value", pyarrow.string())])
            table = check_table_target(catalog.create_table(TABLE, schema), endpoint, warehouse)
            table.append(pyarrow.Table.from_pylist(TABLE_ROWS, schema=schema))

        def observe(response, **kwargs):
            if response.request.method == "GET" and "/tables/events" in response.request.url:
                receipts["load"] = dict(http_status=response.status_code,
                                        request_id=response_receipt(response)["request_id"])

        catalog._session.hooks["response"].append(observe)
        table = check_table_target(catalog.load_table(TABLE), endpoint, warehouse)
        rows = table.scan().to_arrow().to_pylist()
        task, = table.scan().plan_files()
    return dict(receipts=receipts, message=message, names=names, ordinary=ordinary, rows=rows,
                file=task.file.file_path, metadata=table.metadata_location,
                table_uuid=str(table.metadata.table_uuid), snapshot=table.current_snapshot().snapshot_id)


def control(a, host, phase):
    label = "controls-" + phase
    initial = phase == "initial"
    result = control_data(host, a.name, initial) if host else a.data["checks"][label]["result"]
    codes = dict(get=200, tables=200, inventory=200, load=200)
    if initial:
        codes.update({"create-object-bucket": 200, "put": 200, "create-warehouse": 200})
    if host:
        a.data["checks"][label] = dict(status="failed", result=result)
    require(set(result["receipts"]) == set(codes), "Missing S3 or Iceberg control receipt", phase=phase)
    for op, status in codes.items():
        receipt = result["receipts"][op]
        require(receipt["http_status"] == status and isinstance(receipt.get("request_id"), str)
                and re.fullmatch(r"[A-Za-z0-9._:/+=-]{1,128}", receipt["request_id"]),
                "Missing S3 or Iceberg request ID or unexpected status", phase=phase, operation=op)
    require(result["message"] == a.name and same_value(result["rows"], TABLE_ROWS)
            and result["names"] == [a.name+"-tables"] and a.name+"-objects" in result["ordinary"]
            and all(b not in (a.name, a.name+"-sealed") and not re.fullmatch(PATTERN, b) for b in result["ordinary"])
            and re.fullmatch(r"[a-f0-9-]{36}", result["table_uuid"]) and type(result["snapshot"]) is int
            and result["snapshot"] > 0, "S3 or Iceberg control read failed", phase=phase)
    if not initial:
        baseline = a.checks["controls-initial"]["result"]
        verify(all(result[k] == baseline[k] for k in ("snapshot", "table_uuid", "file", "metadata")))
    a.checks[label] = dict(status="passed", result=result)
    if host:
        a.data["checks"][label] = a.checks[label]


def storage_isolation(a, host):
    """Resolve a real data object only inside this worker's private disks."""
    if host:
        from botocore.exceptions import ClientError
        from fault.recovery_data import client

        matches = [p for p in host.disks[0].glob("rustfs-v-*/**/*.lance/xl.meta")
                   if re.fullmatch(PATTERN, p.relative_to(host.disks[0]).parts[0])]
        require(matches, "No private Lance data object was found")
        path = matches[0].relative_to(host.disks[0])
        physical, key = path.parts[0], Path(*path.parts[1:-1]).as_posix()
        observations = {}
        with closing(client("s3", host.endpoint)) as s3:
            for op in ("list_objects_v2", "get_object"):
                args = {"Bucket": physical}
                if op == "get_object":
                    args["Key"] = key
                try:
                    value = getattr(s3, op)(**args)
                except ClientError as exc:
                    observations[op] = response_evidence(exc.response)
                else:
                    if "Body" in value:
                        value["Body"].close()
                    require(False, "Ordinary S3 exposed vector resources", operation=op)
        result = dict(physical=physical, key=key, probes=observations)
    else:
        result = a.data["checks"]["storage-isolation"]["result"]
    require(re.fullmatch(PATTERN, result["physical"]) and result["key"].endswith(".lance")
            and set(result["probes"]) == {"list_objects_v2", "get_object"}
            and all(v["http_status"] == 403 and v["error_code"] == "AccessDenied" and v["request_id"]
                    for v in result["probes"].values()), "Ordinary S3 did not reject the managed vector bucket")
    a.checks["storage-isolation"] = dict(status="passed", result=result)
    if host:
        a.data["checks"]["storage-isolation"] = a.checks["storage-isolation"]


def check_boundaries(a, host):
    """Use the same limited STS signer for ordinary, managed and catalog objects."""
    from urllib.parse import urlsplit
    from protocol.s3 import sessions
    from protocol.s3.cycles import Flow
    from protocol.s3.fixture import Node

    protected = a.checks["storage-isolation"]["result"]
    baseline = a.checks["controls-initial"]["result"]
    ordinary, warehouse = a.name + "-objects", a.name + "-tables"
    label = "restricted-access"
    if host:
        receipt = {"requests": []}
        a.data["checks"][label] = dict(status="failed", result=receipt)
    else:
        receipt = a.data["checks"][label]["result"]
    raw = receipt["requests"]

    def completed(record):
        if "event" not in record:
            raw.append(record)

    with ExitStack() as stack:
        nodes = calls = None
        if host:
            admin = Node(host.endpoint, ordinary, REGION, completed)
            stack.enter_context(closing(admin.client))
            nodes = [admin]
        else:
            calls = raw
        flow = Flow(a.data["endpoints"], ordinary, receipt, nodes=nodes, calls=calls)
        rights = [sessions.grant(ordinary, ["GetObject"], "/message"),
                  sessions.grant(warehouse, ["ListBucket"])]
        signer, credentials = sessions.assume(flow, 0, "boundaries", rights)
        flow.sessions[0] = signer
        if host:
            restricted = Node(host.endpoint, ordinary, REGION, completed, credentials=credentials)
            stack.enter_context(closing(restricted.client))
            flow.nodes = [restricted]
        flow.read(0, "message", a.name.encode())
        for uri, suffix in ((baseline["metadata"], ".metadata.json"), (baseline["file"], ".parquet")):
            path = urlsplit(uri)
            require(path.scheme == "s3" and path.netloc == warehouse and path.path.endswith(suffix),
                    "Unexpected managed location")
            key = path.path[1:]
            page = flow.call(0, "list_objects_v2", Bucket=warehouse, Prefix=key.rpartition("/")[0] + "/")
            require(page["IsTruncated"] is False and not page.get("Contents"), "Leaked catalog object")
            flow.call(0, "get_object", Bucket=warehouse, Key=key, error=sessions.DENIED)
            flow.call(0, "put_object", Bucket=warehouse, Key=key, Body=b"blocked",
                      IfNoneMatch="*", error=sessions.DENIED)
        physical = protected["physical"]
        flow.call(0, "list_objects_v2", Bucket=physical, error=sessions.DENIED)
        flow.call(0, "get_object", Bucket=physical, Key=protected["key"], error=sessions.DENIED)
        flow.call(0, "put_object", Bucket=physical, Key=protected["key"], Body=b"blocked",
                  IfNoneMatch="*", error=sessions.DENIED)
        flow.read(0, "message", a.name.encode())
        require(len(receipt["probes"]) == 1 and len(raw) == flow.count
                and all(record["request_id"] and record["session_id"] == signer for record in raw)
                and len({record["operation_id"] for record in raw}) == len(raw), "Incomplete signer evidence")
    a.checks[label] = dict(status="passed", result=receipt)
    if host:
        a.data["checks"][label] = a.checks[label]


def cached_config(a, label, entries):
    for n, entry in enumerate(entries):
        parent = dict(vectorBucketName=entry["bucket"])
        info = a.call(f"{label}-bucket-{n}", 0, "GetVectorBucket", parent)["vectorBucket"]
        require(info["vectorBucketArn"] == entry["arn"] and info["vectorBucketName"] == entry["bucket"]
                and info["defaultIndexMode"] == "ENHANCED"
                and info.get("encryptionConfiguration") == (ENCRYPTION if n else None),
                "Recovered wrong bucket settings")
        if label == "after":
            require(same_value(info, a.checks[f"before-bucket-{n}"]["result"][0]["response"]["vectorBucket"]),
                    "Bucket identity changed across restart")
        document = policy(entry["arn"] + "/index/records", ["UpdateIndexMode" if n else "UntagResource"])
        if label == "before":
            a.call(f"put-{n}", 0, "PutVectorBucketPolicy", dict(parent, policy=json.dumps(document)))
        stored = a.call(f"{label}-policy-{n}", 0, "GetVectorBucketPolicy", parent)
        require(json.loads(stored["policy"]) == document, "Recovered wrong bucket policy")
        inventory = a.call(f"{label}-inventory-{n}", 0, "ListIndexes", parent)["indexes"]
        require(len(inventory) == 1 and inventory[0]["indexName"] == "records"
                and inventory[0]["indexArn"] == entry["arn"] + "/index/records", "Recovered wrong index list")
        info = a.call(f"{label}-identity-{n}", 0, "GetIndex", dict(parent, indexName="records"))["index"]
        require(info["indexArn"] == inventory[0]["indexArn"] and info["indexMode"] == "ENHANCED"
                and info["dimension"] == 2 and info["distanceMetric"] == "euclidean"
                and info["creationTime"] == inventory[0]["creationTime"]
                and info.get("encryptionConfiguration") == (ENCRYPTION if n else None), "Index configuration changed")
        if label == "after":
            previous = a.checks[f"before-identity-{n}"]["result"][0]["response"]["index"]
            verify(all(info[k] == previous[k] for k in ("indexArn", "creationTime", "indexMode", "distanceMetric")))


def build(a, target, arn):
    for offset in range(0, 8193, 500):
        rows = [dict(key=f"doc-{i}", data={"float32": [float(i+8), 1.0]}, metadata={"body": "stone"})
                for i in range(offset, min(8193, offset+500))]
        a.call(f"seed-{offset}", 0, "PutVectors", dict(target, vectors=rows))
    a.call("before-records", 0, "PutVectors", dict(target, vectors=OLD))
    a.call("before-deletion", 0, "DeleteVectors", dict(target, keys=["removed"]))
    response = a.call("start-build", 0, "UpdateMetadataConfiguration", dict(target, add=ADD))
    require(response["indexArn"] == arn, "Unexpected build target")
    info = a.call("in-progress", 0, "GetIndex", target)["index"]
    require(info["metadataConfiguration"]["textSearchConfigurations"] == [dict(FIELD, status="BUILDING")],
            "Restart did not encounter BUILDING")


def recovered_text(a, target, arn):
    a.call("insert-after-restart", 0, "PutVectors", dict(target, vectors=[NEW]))
    a.call("repeat-deletion", 0, "DeleteVectors", dict(target, keys=["removed"]))
    for i in range(241):
        info = a.call(f"poll-{i}", 0, "GetIndex", target)["index"]
        fields = info["metadataConfiguration"]["textSearchConfigurations"]
        require(info["indexArn"] == arn, "Build target changed after restart")
        if fields == [dict(FIELD, status="ACTIVE")]:
            break
        require(fields == [dict(FIELD, status="BUILDING")], "Text field disappeared")
        if a.nodes is not None:
            time.sleep(.5)
    else:
        require(False, "Recovered text build did not reach ACTIVE")
    expected = {"before": OLD[0], "after": NEW}
    data = a.call("verified-records", 0, "GetVectors", dict(target, keys=KEYS, **READ))
    check_vectors("Recovered GetVectors", data["vectors"], expected)
    for term, wanted in (("cedar", [OLD[0]]), ("spruce", [NEW]), ("oak", [])):
        params = dict(target, topK=2, queryTexts=[dict(metadataKey="body", text=term)], returnMetadata=True)
        result = a.call("term-" + term, 0, "QueryVectors", params)
        require(same_value(result["vectors"], [dict(key=r["key"], metadata=r["metadata"]) for r in wanted]),
                "Recovered text query returned stale or missing content", term=term)


def exercise(a, host=None):
    transition(a, host, "initial")
    primary = dict(vectorBucketName=a.name)
    parent = dict(vectorBucketName=a.name+"-sealed")
    target, secure = dict(primary, indexName="records"), dict(parent, indexName="records")
    with a.fixture(0) as first, a.fixture(0, suffix="-sealed", encryptionConfiguration=ENCRYPTION) as sealed, \
            a.fixture(0, "records") as records, a.fixture(0, "records", suffix="-sealed") as private:
        a.call("set-mode", 0, "PutVectorBucketDefaultIndexMode", dict(primary, defaultIndexMode="ENHANCED"))
        a.call("write-protected", 0, "PutVectors", dict(secure, vectors=[SECURE]))
        snapshot(a, "protected", secure, {"private": SECURE}, ["private", "extra"], (0,))
        control(a, host, "initial")
        storage_isolation(a, host)
        check_boundaries(a, host)
        # Stage independent policies before the interrupted build. Neither restricts the build operation.
        cached_config(a, "before", [first, sealed])
        build(a, target, records["arn"])
        transition(a, host, "vectors-disabled")
        a.call("disabled-list", 0, "ListVectorBuckets", dict(prefix=a.name), 503)
        a.call("disabled-get", 0, "GetVectorBucket", primary, 503)
        control(a, host, "vectors-disabled")
        transition(a, host, "kms-offline")
        a.call("kms-read", 0, "GetVectors", dict(secure, keys=["private"], **READ), 503)
        a.call("kms-query", 0, "QueryVectors", secure | PROBE, 503)
        a.call("kms-write", 0, "PutVectors", dict(secure, vectors=MUTATION), 503)
        alternate = dict(parent, indexName="alternate")
        create = dict(alternate, dataType="float32", dimension=2, distanceMetric="euclidean",
                      tags={"s3chaos-owner": a.name[-32:]})
        a.call("kms-create", 0, "CreateIndex", create, 503)
        a.call("unpublished", 0, "GetIndex", alternate, 404)
        transition(a, host, "recovered")
        control(a, host, "recovered")
        cached_config(a, "after", [first, sealed])
        check_tags(a, "protected-owner", 0, private)
        snapshot(a, "recovered", secure, {"private": SECURE}, ["private", "extra"], (0,))
        recovered_text(a, target, records["arn"])
        with a.fixture(0, "alternate", suffix="-sealed") as alternate_index:
            result = a.call("retry-encrypted", 0, "GetIndex", alternate)["index"]
            require(result["indexArn"] == alternate_index["arn"] and result["encryptionConfiguration"] == ENCRYPTION
                    and result["indexMode"] == "ENHANCED", "KMS recovery did not restore index inheritance")
        with a.fixture(0, "inherited") as new:
            result = a.call("inherited", 0, "GetIndex", dict(primary, indexName="inherited"))["index"]
            require(result["indexArn"] == new["arn"] and result["indexMode"] == "ENHANCED",
                    "New index lost the configured mode after restart")
    if host:
        host.stop()


def windows(data, phases):
    try:
        verify(re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", data["endpoints"][0])
               and re.fullmatch(r"[0-9a-f]{64}", data["binary_sha256"]) and data["private_disks_removed"] is True)
        records = data["processes"]
        verify(len(records) == len(phases) == len({r["pid"] for r in records}))
        previous = 0
        for i, record in enumerate(records):
            phase = phases[i]
            stop = records[i+1]["request_start"] if i+1 < len(records) else len(data["requests"])
            start = record["request_start"]
            verify(type(start) is int and type(stop) is int and 0 <= start < stop <= len(data["requests"])
                   and (i != 0 or start == 0))
            calls = data["requests"][start:stop]
            verify(record["phase"] == phase and type(record["pid"]) is int and record["pid"] > 0
                   and type(record["returncode"]) is int and record["returncode"] == (-signal.SIGKILL if phase == "initial" else 0)
                   and record["signal"] == ("SIGKILL" if phase == "initial" else "SIGTERM"))
            verify(all(type(record[key]) is int for key in ("start_ns", "ready_ns", "stop_requested_ns", "stopped_ns"))
                   and previous < record["start_ns"] < record["ready_ns"]
                   and record["stop_requested_ns"] < record["stopped_ns"]
                   and all(record["ready_ns"] <= call["start_ns"] < call["end_ns"] <= record["stop_requested_ns"]
                           for call in calls))
            verify("shutdown_errors" not in record and "fallback" not in record)
            previous = record["stopped_ns"]
    except (ValueError, TypeError, KeyError, IndexError):
        return False
    return True


def complete(data):
    return windows(data, PHASES) and activity.validate(data, CASE, PREFIX, exercise, count=1)


def private_main(case, prefix, description, scenario, inspector, *, scratch=None):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--binary", type=Path, default=os.getenv("RUSTFS_BINARY"))
    args = parser.parse_args()
    if not args.binary:
        parser.error("Supply --binary or RUSTFS_BINARY")
    temp_parent = scratch() if scratch else None
    binary = args.binary.resolve(strict=True)
    with binary.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    report = dict(case=case, status="failed", binary_sha256=digest, processes=[])
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        endpoint = f"http://127.0.0.1:{reservation.getsockname()[1]}"
    with worker(report) as interrupts, ExitStack() as stack:
        # This command never accepts an external origin. Use fresh, process-local credentials on loopback.
        os.environ.update(AWS_ACCESS_KEY_ID=secrets.token_hex(10), AWS_SECRET_ACCESS_KEY=secrets.token_hex(24),
                          AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
                          AWS_EC2_METADATA_DISABLED="true", AWS_DEFAULT_REGION=REGION, NO_PROXY="*", no_proxy="*")
        for variable in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN", "AWS_DEFAULT_PROFILE"):
            os.environ.pop(variable, None)
        args.endpoint, args.region = [endpoint], REGION

        def private(a):
            with ExitStack() as resources:
                directory = resources.enter_context(TemporaryDirectory(prefix=prefix, dir=temp_parent))
                host = PrivateServer(binary, directory, endpoint, report)
                resources.enter_context(host.stack)
                resources.callback(host.close)
                try:
                    scenario(a, host)
                finally:
                    with defer_interrupt(interrupts):
                        resources.close()
                        report["private_disks_removed"] = not Path(directory).exists()

        activity.run(clients(args, stack, require_bucket=False), report, prefix, private, inspector, interrupts, count=1)
    return finish(report)


if __name__ == "__main__":
    sys.exit(private_main(CASE, PREFIX, __doc__, exercise, complete))
