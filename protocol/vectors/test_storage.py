"""Validate storage evidence against SDK requests, disk files and process boundaries."""

from contextlib import closing, redirect_stderr
from copy import deepcopy
from datetime import datetime, timezone
import io
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import boto3

from . import activity, storage
from .test_recovery import RecoveryCatalog


OLD = "rustfs-v-" + "a"*32
NEW = "rustfs-v-" + "b"*32
DATASET = "5ed31178-9ca4-4a1e-8d07-7bdc65cba449"
FLAT = "0ed31178-9ca4-4a1e-8d07-7bdc65cba449"
SQ = "1ed31178-9ca4-4a1e-8d07-7bdc65cba449"
SCALAR = "2ed31178-9ca4-4a1e-8d07-7bdc65cba449"


class StorageCatalog(RecoveryCatalog):
    def __init__(self, directory, report):
        super().__init__(directory, report)
        self.root = directory
        self.disks = [directory / f"disk{i}" for i in range(4)]
        for disk in self.disks:
            (disk / OLD).mkdir(parents=True)
            (disk / OLD / "data").write_bytes(b"fixture")

    def start(self, phase, *, settings_override):
        super().start(phase)
        self.report["processes"][-1]["maintenance"] = settings_override["RUSTFS_S3VECTORS_MAINTENANCE_ENABLE"]
        if phase.startswith("optimize-"):
            ids = {FLAT: storage.ANN_OBJECTS} if phase.endswith("-flat") else {
                SQ: storage.ANN_OBJECTS, SCALAR: ("part_0_page_data.lance", "page_lookup.lance")}
            for disk in self.disks:
                for uid, names in ids.items():
                    for name in names:
                        folder = disk / OLD / ".rustfs-table" / DATASET / "dataset" / "_indices" / uid / name
                        folder.mkdir(parents=True)
                        (folder / "xl.meta").write_bytes(uid.encode())

    def execute(self, op, body, url):
        if op == "ListVectors":
            rows = self.cursors[body["nextToken"]] if "nextToken" in body else list(
                self.tables[body["vectorBucketName"], body["indexName"]]["rows"].values())
            if "returnData" not in body:
                rows = [dict(key=r["key"]) for r in rows]
            size = body["maxResults"]
            result = dict(vectors=rows[:size])
            if len(rows) > size:
                key = f"cursor-{self.count}"
                self.cursors[key] = rows[size:]
                result.update(nextToken=key)
            return result
        result = super().execute(op, body, url)
        if op == "QueryVectors":
            result["vectors"] = result["vectors"][:body["topK"]]
        if op == "DeleteVectorBucket" and self.disks[0].joinpath(OLD).exists():
            for disk in self.disks:
                (disk / OLD).rename(disk / NEW)
        return result


def cold_events(host):
    def stamp(ns):
        seconds, frac = divmod(ns, 10**9)
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{frac:09d}Z"

    data = host.report
    for label, uid, kind in (("flat-cold-nearest", FLAT, "IVF_FLAT"), ("sq-cold-read", SCALAR, "BTree"),
                             ("sq-cold-nearest", SQ, "IVF_SQ")):
        rid = data["checks"][label]["result"][0]["request_id"]
        req = next(r for r in data["requests"] if r["request_id"] == rid)
        event_type = "open_scalar_index" if uid == SCALAR else "open_vector_index"
        yield dict(timestamp=stamp(req["start_ns"]+1), type=event_type, index_uuid=uid, index_type=kind)
        yield dict(timestamp=stamp(req["end_ns"]-1), type="plan_run", output_rows=1, indices_loaded=1,
                   parts_loaded=1, index_comparisons=4, plan_summary="ScalarIndex" if uid == SCALAR else "ANNSubIndex")


    for stage in ("flat-warm", "flat-cold", "sq-warm", "sq-cold"):
        for sample in data["checks"][stage+"-recall"]["result"]["samples"]:
            req = next(r for r in data["requests"] if r["request_id"] == sample["request_id"])
            yield dict(timestamp=stamp(req["end_ns"]-1), type="plan_run", output_rows=10, indices_loaded=0,
                       parts_loaded=0, index_comparisons=40, plan_summary="ANNSubIndex")


def archive(*, logs=cold_events):
    data = dict(case=storage.CASE, status="failed", processes=[], binary_sha256="b"*64)
    sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
    with tempfile.TemporaryDirectory() as directory, redirect_stderr(io.StringIO()), closing(
            sdk.client("s3vectors", endpoint_url="http://127.0.0.1:9988")) as node:
        host = StorageCatalog(Path(directory), data)
        node.meta.events.register_last("before-call.s3vectors", host)

        def exercise(a):
            with patch.object(storage.time, "sleep"), patch.object(storage, "log_events", logs):
                storage.exercise(a, host)
            data["private_disks_removed"] = True

        activity.run([node], data, storage.PREFIX, exercise, storage.complete, count=1)
        return json.loads(json.dumps(data))


class StorageTests(unittest.TestCase):
    def test_openings_must_precede_a_matching_plan_inside_the_request(self):
        from .test_lance_evidence import EPOCH_NS, event

        request = dict(request_id="q", operation="QueryVectors", start_ns=EPOCH_NS+10, end_ns=EPOCH_NS+20)
        checks = {}
        for stage in ("flat", "sq"):
            checks[stage+"-after-restart"] = dict(result=[
                dict(disk=i, bucket=OLD, dataset=DATASET, uuid=FLAT, name=name, size=1, sha256="e"*64)
                for i in range(4) for name in storage.ANN_OBJECTS])
            for name in ("nearest", "read"):
                rid = "q" if (stage, name) == ("flat", "nearest") else name
                checks[stage+"-cold-"+name] = dict(result=[dict(request_id=rid)])
        record = SimpleNamespace(data=dict(requests=[request], checks={}), nodes={}, checks=checks)
        plan = event(17, "ANNSubIndex(ANNIVFPartition)") | dict(indices_loaded=1, parts_loaded=4)
        for stamp, expected in ((10, 0), (12, 1), (18, 0), (20, 0)):
            opening = dict(timestamp=event(stamp)["timestamp"], type="open_vector_index", index_type="IVF_FLAT",
                           index_uuid=FLAT)
            with patch.object(storage, "log_events", return_value=[opening, plan]):
                storage.correlate(record, object())
            matches = record.checks["trace"]["result"]["matched_cold_openings"]
            self.assertEqual(len(matches["flat"]), expected)
            self.assertEqual(matches["sq"], [])


    @patch.object(storage, "PAGE", 5)
    @patch.object(storage, "ROWS", (8, 22))
    @patch.object(storage, "adaptive_plan", lambda n: {"key_btree": n == 22})
    def test_cold_reads_file_identity_and_retirement(self):
        report = archive()
        self.assertEqual(report["status"], "passed", (report.get("failure"), list(report["checks"])[-4:]))
        self.assertTrue(storage.complete(report))

        def stale(host):
            for event in cold_events(host):
                if event.get("index_type") == "IVF_SQ":
                    event.update(index_type="IVF_FLAT", index_uuid=FLAT)
                yield event

        def lost_plan(host):
            events = list(cold_events(host))
            yield from events[:-1]

        def swapped_openings(host):
            for event in cold_events(host):
                if event.get("index_type") in ("IVF_SQ", "BTree"):
                    event["index_type"] = "IVF_SQ" if event["index_type"] == "BTree" else "BTree"
                yield event

        failed = archive(logs=swapped_openings)
        self.assertEqual(failed["failure"]["observations"],
                         ["missing cold IVF_SQ observation", "missing cold BTree observation"])
        self.assertEqual(failed["checks"]["trace"]["status"], "failed")
        self.assertFalse(storage.complete(failed))

        def missing_scalar_parts(host):
            for event in cold_events(host):
                if event.get("plan_summary") == "ScalarIndex":
                    event["parts_loaded"] = 0
                yield event

        failed = archive(logs=missing_scalar_parts)
        self.assertEqual(failed["failure"]["observations"], ["missing cold BTree observation"])
        failed = archive(logs=lost_plan)
        self.assertEqual(failed["failure"]["observations"], ["missing or ambiguous ANN plan for sq-cold recall samples"])
        self.assertEqual(failed["checks"]["trace"]["status"], "failed")
        failed = archive(logs=stale)
        self.assertEqual(failed["failure"]["observations"], ["missing cold IVF_SQ observation"])
        self.assertEqual(failed["checks"]["physical-reclamation"]["result"], True)
        self.assertEqual(failed["checks"]["after-retirement-0-query"]["status"], "passed")
        inventory = storage.inventory

        def changed_files(host):
            files = inventory(host)
            if host.phase == "read-sq":
                files[0]["sha256"] = "e"*64
            return files

        with patch.object(storage, "inventory", changed_files):
            failed = archive()
        self.assertEqual(failed["failure"]["observations"], ["sq four-disk metadata"])
        self.assertEqual(failed["checks"]["sq-persistent-files"], dict(status="failed", result=False))
        self.assertEqual(failed["checks"]["trace"]["status"], "passed")
        real_score = storage.score

        def low_recall(*args):
            return dict(real_score(*args), hits=5, recall_at_k=0.5)

        with patch.object(storage, "score", low_recall):
            failed = archive()
        self.assertEqual(failed["status"], "failed")
        self.assertIn("sq-warm-recall 0.500 below 0.95", failed["failure"]["observations"])
        for stage in ("sq-reused", "sq-startup", "sq-warm", "sq-cold"):
            self.assertFalse(failed["checks"][stage+"-recall"]["result"]["meets_minimum"])
            self.assertEqual(failed["checks"][stage+"-recall"]["status"], "failed")
        self.assertTrue(failed["checks"]["physical-reclamation"]["result"])
        self.assertIn("trace", failed["checks"])
        changed = deepcopy(report)
        changed["checks"]["flat-cold-recall"]["result"]["mean_recall"] = 0.0
        self.assertFalse(storage.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["sq-cold-neighbors-0"]["result"][0]["response"]["vectors"][1]["distance"] = 80
        self.assertFalse(storage.complete(changed))
        for label in ("flat-poll-0", "sq-poll-0", "flat-after-restart", "sq-after-restart",
                      "sq-page-2", "resume-snapshot", "sq-cold-nearest", "latest", "retirement-0"):
            with self.subTest(label=label):
                changed = deepcopy(report)
                changed["checks"][label]["result"].pop()
                self.assertFalse(storage.complete(changed))
        for key in ("size", "sha256", "dataset", "disk", "name"):
            changed = deepcopy(report)
            changed["checks"]["sq-after-restart"]["result"][0][key] = None
            self.assertFalse(storage.complete(changed))
        for field, value in (("maintenance", "off"), ("request_start", 0), ("returncode", 9)):
            changed = deepcopy(report)
            changed["processes"][1][field] = value
            self.assertFalse(storage.complete(changed))
        for label, result in (("before-delete-allocated", storage.MAX_BYTES), ("retirement-0", [[OLD]]*4)):
            changed = deepcopy(report)
            changed["checks"][label]["result"] = result
            self.assertFalse(storage.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["resume-snapshot"]["result"][0]["response"]["vectors"][0]["metadata"]["cohort"] = -1
        self.assertFalse(storage.complete(changed))
        changed = deepcopy(report)
        for label in ("sq-poll-0", "sq-after-restart"):
            changed["checks"][label]["result"] = [f for f in changed["checks"][label]["result"] if f["uuid"] != SCALAR]
        self.assertFalse(storage.complete(changed))

    @patch.object(storage, "PAGE", 5)
    @patch.object(storage, "ROWS", (8, 22))
    @patch.object(storage, "adaptive_plan", lambda n: {"key_btree": n == 22})
    @patch.object(storage, "RETIREMENT_LIMIT", 2)
    @patch.object(storage, "EXTENDED_LIMIT", 5)
    @patch.dict(storage.os.environ, {storage.EXTENDED: "1"})
    def test_pending_record_outlives_the_original_directory(self):
        samples = iter([dict(object_types={".lance": 3}, pending_records=1)]*4
                       + [dict(object_types={}, pending_records=1)]*4
                       + [dict(object_types={}, pending_records=0)]*4)
        with patch.object(storage, "remaining", side_effect=lambda disk, old: next(samples)):
            data = archive()
        self.assertTrue(storage.complete(data), data.get("failure"))
        result = data["checks"]["retirement-progress"]["result"]
        self.assertFalse(result["original_window_complete"])
        self.assertTrue(result["fewer_objects_on_all_disks"])
        self.assertEqual(len(result["samples"]), 3)
        self.assertTrue(result["complete"])
        self.assertEqual(data["checks"]["retirement-progress"]["status"], "passed")
        with patch.object(storage, "remaining", return_value=dict(object_types={}, pending_records=1)):
            failed = archive()
        self.assertEqual(failed["failure"]["observations"], ["old bucket retirement records still pending"])
        self.assertEqual(failed["checks"]["physical-reclamation"], dict(status="failed", result=False))
        self.assertEqual(failed["checks"]["retirement-progress"]["status"], "failed")
        self.assertFalse(failed["checks"]["retirement-progress"]["result"]["complete"])
        self.assertEqual(failed["checks"]["trace"]["status"], "passed")
        changed = deepcopy(data)
        changed["checks"]["retirement-2-objects"]["result"][0]["pending_records"] = 1
        self.assertFalse(storage.complete(changed))
        changed = deepcopy(data)
        changed["extended_retirement"] = False
        self.assertFalse(storage.complete(changed))
