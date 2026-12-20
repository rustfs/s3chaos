"""Offline controls for the two-snapshot expiration and committed compaction case."""

import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import uuid4

from protocol import qualification
from .evidence import maintenance_complete


def report():
    run = uuid4().hex
    ns = "s3chaos_" + run
    location = f"s3://warehouse/test-{run}/events"
    first, second, merged = (location + "/data/" + name + ".parquet" for name in ("a", "b", "merged"))
    rows = [{"id": 1, "value": "event_1"}, {"id": 2, "value": "event_2"}]
    requests = []
    root = "/iceberg/v1/warehouse/namespaces"
    namespace = root + "/" + ns
    tables = namespace + "/tables"
    table = tables + "/events"

    def call(method, path, status=200, digest=None):
        payload = str(len(requests)).encode() if method == "POST" else b""
        requests.append(dict(method=method, path=path, node="n1:9000", status=status,
                             operation_id=uuid4().hex, request_id=str(uuid4()),
                             request_sha256=digest or hashlib.sha256(payload).hexdigest()))

    call("POST", root)
    call("GET", namespace)
    call("POST", tables)
    for method in ("GET", "POST", "POST", "GET"):
        call(method, table)
    # Wire digests from the expiration and compaction requests in a real maintenance run.
    for digest in ("b213a2693d9ddf9e9c11e1e6709ba9db1974fee0274f3097f37bed3461242f24",
                   "e78a88621e97d0d2ab21cf4eb05332b3b26b14860edd229de5d16eb1df31f1cc"):
        call("POST", table + "/maintenance/metadata", digest=digest)
        call("GET", table)
    for path in (namespace, tables, table):
        call("GET", path)
    for path in (table, namespace):
        call("DELETE", path, 204)
        call("HEAD", path, 404)
    return dict(case="maintenance", status="passed", phase="finished", cleanup="passed",
                run_id=run, namespace=ns, warehouse="warehouse", endpoints=["http://n1:9000"],
                table_uuid=str(uuid4()), prefix=f"test-{run}/", location=location, requests=requests,
                expired_snapshot=dict(id=10, parent=None, rows=rows[:1], files={first: 1}),
                shared_files_retained=[first], compaction_manifest_scheme="s3",
                compaction_manifest_list=location + "/metadata/snap-30.avro",
                history=[dict(id=20, parent=10, rows=rows, files={first: 1, second: 1}),
                         dict(id=30, parent=20, rows=rows, files={merged: 2})],
                compaction=dict(files_before=2, files_after=1))


class MaintenanceEvidence(unittest.TestCase):
    def review(self, data):
        case = qualification.catalog()["tables-maintenance"]
        return qualification.review(case, Path("result.json"), 0, document=data)["status"]

    def test_maintenance_requires_a_complete_lifecycle(self):
        data = report()
        self.assertEqual(self.review(data), "passed")
        data["compaction_manifest_list"] = ("s3://warehouse/.rustfs-table/warehouses/default/namespaces/"
                                            + data["namespace"] + "/tables/events/metadata/snap-30-compaction.avro")
        self.assertEqual(self.review(data), "passed")
        forged = dict(case="maintenance", status="passed", phase="finished", cleanup="passed", table_uuid="table",
                      expired_snapshot=1, shared_files_retained=["x"], compaction=dict(files_before=2, files_after=3),
                      requests=[dict(operation_id="x", status=500)])
        self.assertEqual(self.review(forged), "incomplete")

    def test_missing_or_unrelated_receipts(self):
        data = report()
        calls = data["requests"]
        for i, receipt in enumerate(calls):
            with self.subTest(i=i):
                self.assertFalse(maintenance_complete(data, calls[:i] + calls[i+1:]))
                with patch.dict(receipt, status=500):
                    self.assertFalse(maintenance_complete(data, calls))
        for edit in [dict(node="other"), dict(request_id=None), dict(request_id=True), dict(request_id=calls[0]["request_id"]),
                     dict(operation_id=calls[0]["operation_id"]), dict(path=calls[6]["path"]),
                     dict(request_sha256=calls[9]["request_sha256"])]:
            with self.subTest(edit=edit), patch.dict(calls[7], edit):
                self.assertFalse(maintenance_complete(data, calls))
        with patch.dict(calls[9], request_sha256=calls[7]["request_sha256"]):
            self.assertFalse(maintenance_complete(data, calls))
        calls[7], calls[8] = calls[8], calls[7]
        self.assertFalse(maintenance_complete(data, calls))

    def test_compaction_must_preserve_rows_and_rewrite_the_two_files(self):
        data = report()
        retained, compacted = data["history"]
        first = data["shared_files_retained"][0]
        merged, = compacted["files"]
        for target, edit in [
            (data, dict(primary_failure="unreadable snapshot")), (data, dict(cleanup="failed")),
            (data, dict(prefix="other/")), (data, dict(actual_scan_exception="FileNotFoundError")),
            (data, dict(phase="creating")), (data, dict(shared_files_retained=[])),
            (data, dict(shared_files_retained=[merged])), (data["expired_snapshot"], dict(parent=30)),
            (retained, dict(parent=None)), (compacted, dict(id=10)), (compacted, dict(parent=10)),
            (compacted, dict(rows=retained["rows"][:1])), (retained, dict(files={merged: 2})),
            (compacted, dict(files={first: 2})), (compacted, dict(files={merged: 1})),
            (compacted, dict(files={"s3://foreign/data/a.parquet": 2})),
            (data["compaction"], dict(files_before=3)), (data["compaction"], dict(files_after=3)),
            (data["compaction"], dict(files_after=True)), (data, dict(compaction_manifest_scheme="relative")),
            (data, dict(compaction_manifest_list=".rustfs-table/warehouses/default/metadata/snap-30.avro")),
            (data, dict(compaction_manifest_list="s3://foreign/metadata/snap-30.avro")),
        ]:
            with self.subTest(edit=edit), patch.dict(target, edit):
                self.assertFalse(maintenance_complete(data, data["requests"]))
