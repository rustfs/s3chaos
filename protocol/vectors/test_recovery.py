"""Check restart evidence and data assertions through the SDK serializers."""

from contextlib import closing, redirect_stderr
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import io
from urllib.parse import urlsplit
from uuid import uuid4
import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import boto3
from botocore.awsrequest import AWSResponse
from botocore.exceptions import ClientError
from protocol.s3.test_cycles import Raw

from . import activity, recovery
from .test_lifecycle import Catalog


class RecoveryCatalog(Catalog):
    def __init__(self, disk, report):
        super().__init__()
        self.disks = [disk]
        self.report = report
        self.tables = {}

    def start(self, phase):
        if self.report["processes"]:
            self.stop()
        self.phase = phase
        time.sleep(.001)
        now = time.time_ns()
        self.report["processes"].append(dict(phase=phase, pid=1000+len(self.report["processes"]), start_ns=now-1,
                                             ready_ns=now, request_start=len(self.report["requests"])))

    def stop(self):
        now = time.time_ns()
        initial = self.phase == "initial"
        self.report["processes"][-1].update(stop_requested_ns=now-1, stopped_ns=now,
                                            signal="SIGKILL" if initial else "SIGTERM", returncode=-9 if initial else 0)

    def __call__(self, model, params, **kwargs):
        body = json.loads(params["body"] or b"{}")
        if self.phase == "vectors-disabled" or (
            self.phase == "kms-offline" and model.name != "GetIndex"
            and body.get("vectorBucketName", "").endswith("-sealed")
        ):
            self.count += 1
            return SimpleNamespace(status_code=503), dict(Error={"Code": "ServiceUnavailableException"},
                ResponseMetadata=dict(HTTPStatusCode=503, RequestId=f"request-{self.count}", RetryAttempts=0))
        return super().__call__(model, params, **kwargs)

    def execute(self, op, body, url):
        name, index = body.get("vectorBucketName"), body.get("indexName")
        if op == "CreateVectorBucket":
            result = super().execute(op, body, url)
            if "encryptionConfiguration" in body:
                self.buckets[name]["encryptionConfiguration"] = body["encryptionConfiguration"]
            return result
        if op == "GetVectorBucket" and name in self.buckets:
            return dict(vectorBucket={k: v for k, v in self.buckets[name].items() if k != "policy"})
        if op == "ListIndexes":
            return dict(indexes=[entry["info"] for (bucket, _), entry in self.tables.items() if name == bucket])
        if not index:
            return super().execute(op, body, url)
        key = name, index
        self.indexes = {name: self.tables[key]} if key in self.tables else {}
        if op == "QueryVectors" and "queryTexts" in body:
            term = body["queryTexts"][0]["text"]
            return dict(distanceMetric="euclidean",
                        vectors=[dict(key=r["key"], metadata=r["metadata"]) for r in self.tables[key]["rows"].values()
                                 if r["metadata"]["body"] == term])
        if op == "GetIndex" and key in self.tables and self.phase == "recovered":
            metadata = self.tables[key]["info"].get("metadataConfiguration", {})
            for config in metadata.get("textSearchConfigurations", []):
                config["status"] = "ACTIVE"
        result = super().execute(op, body, url)
        if op == "CreateIndex":
            entry = self.tables[key] = self.indexes[name]
            entry["info"]["creationTime"] = "2026-01-01T00:00:00Z"
            if name.endswith("-sealed"):
                entry["info"]["encryptionConfiguration"] = recovery.ENCRYPTION
        if op == "UpdateMetadataConfiguration":
            self.tables[key]["info"]["metadataConfiguration"]["textSearchConfigurations"][0]["status"] = "BUILDING"
        if op == "DeleteIndex":
            del self.tables[key]
        return result


def controls(host, name, initialize):
    ops = ["get", "tables", "load", "inventory"]
    if initialize:
        ops.extend(["create-object-bucket", "put", "create-warehouse"])
    return dict(receipts={op: dict(http_status=200, request_id=host.phase+"-"+op) for op in ops}, message=name,
                table_uuid="ba300a1b-5432-4fd2-80bf-f10701bb172c", names=[name+"-tables"], ordinary=[name+"-objects"],
                file="s3://" + name + "-tables/data/one.parquet", metadata="s3://" + name + "-tables/0.metadata.json",
                rows=recovery.TABLE_ROWS, snapshot=8)


def send(request):
    url = urlsplit(request.url)
    status = 200
    if url.path == "/":
        expires = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
        content = ("<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>scope</AccessKeyId>"
                   "<SecretAccessKey>secret</SecretAccessKey><SessionToken>session</SessionToken>"
                   f"<Expiration>{expires}</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>").encode()
    elif url.path.endswith("-objects/message"):
        content = url.path[1:].split("-objects/")[0].encode()
    elif url.path.endswith("-tables") and "list-type=2" in url.query:
        content = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
    else:
        status = 403
        content = b"<Error><Code>AccessDenied</Code></Error>"
    headers = {"x-amz-request-id": uuid4().hex, "content-length": str(len(content))}
    return AWSResponse(request.url, status, headers, Raw(content))


def archive():
    data = dict(case=recovery.CASE, status="failed", processes=[], binary_sha256="a"*64)
    sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
    with tempfile.TemporaryDirectory() as directory, redirect_stderr(io.StringIO()), \
            closing(sdk.client("s3vectors", endpoint_url="http://127.0.0.1:9988")) as node:
        disk = Path(directory)
        obj = disk / ("rustfs-v-" + "3"*32) / "data.lance" / "xl.meta"
        obj.parent.mkdir(parents=True)
        obj.touch()
        host = RecoveryCatalog(disk, data)
        host.endpoint = node.meta.endpoint_url
        node.meta.events.register_last("before-call.s3vectors", host)
        s3 = MagicMock()
        for operation in ("list_objects_v2", "get_object"):
            reply = dict(ResponseMetadata=dict(HTTPStatusCode=403, RequestId=operation), Error={"Code": "AccessDenied"})
            getattr(s3, operation).side_effect = ClientError(reply, operation)

        def exercise(a):
            recovery.exercise(a, host)
            data["private_disks_removed"] = True

        with patch.object(recovery, "control_data", controls), patch("fault.recovery_data.client", return_value=s3), \
                patch("boto3.client", side_effect=sdk.client), \
                patch("botocore.httpsession.URLLib3Session.send", side_effect=send):
            activity.run([node], data, recovery.PREFIX, exercise, recovery.complete, count=1)
        return json.loads(json.dumps(data))


class RecoveryTests(unittest.TestCase):
    def test_shutdown_reasons_exclude_log_payloads_and_prior_processes(self):
        with tempfile.TemporaryDirectory() as root:
            host = SimpleNamespace(root=Path(root))
            (host.root / "rustfs.stderr").write_text(
                "arbitrary error: capacity shutdown failed\n"
                "[FATAL] Server runtime failed: front task shutdown failed; s3: server task shutdown "
                "http12_deadline_missed user-supplied text\n")
            logs = host.root / "logs"
            logs.mkdir()
            old = dict(timestamp="2026-01-01T01:02:03Z", target="rustfs::main", error="catalog background shutdown failed")
            current = dict(timestamp="2026-01-01T01:03:00Z", event="background_service_shutdown", state="stop_failed")
            failed = dict(timestamp=current["timestamp"], event="vector_maintenance_runtime", result="failed",
                          first_error="Some(StorageUnavailable)")
            unknown = dict(failed, first_error="Some(untrusted text)")
            stale = dict(failed, first_error="Some(Conflict)", timestamp=old["timestamp"])
            (logs / "server.log").write_text("\n".join(map(json.dumps, [old, current, failed, unknown, stale])))
            start = int(datetime(2026, 1, 1, 1, 2, 45, tzinfo=timezone.utc).timestamp())*10**9
            self.assertEqual(recovery.shutdown_errors(host, start), [
                "StorageUnavailable", "background service shutdown failed", "front task shutdown failed",
                "http12_deadline_missed"])

    def test_failed_scenario_retains_the_final_process_exit(self):
        with tempfile.TemporaryDirectory() as root:
            report = dict(processes=[dict(pid=42)])
            host = recovery.PrivateServer(None, root, None, report)
            host.process = SimpleNamespace(pid=42, poll=lambda: None)
            host.stack.callback(setattr, host.process, "returncode", 1)
            host.close()
            row = report["processes"][0]
            self.assertEqual((row["signal"], row["returncode"], row["shutdown_errors"]), ("SIGTERM", 1, []))
            self.assertTrue(row["fallback"])

    def test_every_process_requires_a_stop_request_after_its_last_response(self):
        report = archive()
        self.assertTrue(recovery.complete(report))
        for i, record in enumerate(report["processes"]):
            for fields in (("signal",), ("stop_requested_ns",), ("signal", "stop_requested_ns")):
                with self.subTest(phase=record["phase"], missing=fields), patch.dict(record):
                    for field in fields:
                        del record[field]
                    self.assertFalse(recovery.complete(report))
            wrong = "SIGTERM" if i == 0 else "SIGKILL"
            for change in (dict(signal=wrong), dict(stop_requested_ns=record["ready_ns"]),
                           dict(stop_requested_ns=record["stopped_ns"]), dict(stop_requested_ns=0.5),
                           dict(stopped_ns=float("inf"))):
                with self.subTest(phase=record["phase"], change=change), patch.dict(record, change):
                    self.assertFalse(recovery.complete(report))
        # An earlier request in a parallel group can finish after the last entry.
        stop = report["processes"][-1]["stop_requested_ns"]
        with patch.dict(report["requests"][-2], end_ns=stop+1):
            self.assertFalse(recovery.windows(report, recovery.PHASES))

    def test_restart_control_data_and_failure_windows(self):
        report = archive()
        self.assertEqual(report["status"], "passed", (report.get("failure"), list(report["checks"])[-4:]))
        self.assertTrue(recovery.complete(report))
        for field, value in (("returncode", False), ("returncode", 0.0), ("pid", 1000), ("phase", "recovered"), ("request_start", 0),
                             ("ready_ns", 1), ("stopped_ns", 1), ("returncode", -9)):
            changed = deepcopy(report)
            changed["processes"][1][field] = value
            self.assertFalse(recovery.complete(changed))
        for first in (1, -len(report["requests"]), False):
            with patch.dict(report["processes"][0], request_start=first):
                self.assertFalse(recovery.windows(report, recovery.PHASES))
        for key, field, value in (("controls-initial", "ordinary", ["rustfs-v-" + "4"*32]),
                                  ("controls-vectors-disabled", "rows", []),
                                  ("controls-recovered", "snapshot", 9),
                                  ("storage-isolation", "probes", {})):
            changed = deepcopy(report)
            changed["checks"][key]["result"][field] = value
            self.assertFalse(recovery.complete(changed))
        for field, value in (("session_id", "other"), ("http_status", 200), ("request_id", ""), ("signed", False)):
            changed = deepcopy(report)
            changed["checks"]["restricted-access"]["result"]["requests"][-2][field] = value
            self.assertFalse(recovery.complete(changed))
        for key in ("kms-write", "disabled-list", "term-cedar", "in-progress", "retry-encrypted", "after-identity-1"):
            changed = deepcopy(report)
            del changed["checks"][key]
            self.assertFalse(recovery.complete(changed))
        self.assertFalse(recovery.complete(dict(report, private_disks_removed=False)))
