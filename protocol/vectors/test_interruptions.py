"""Adversarial replay for interrupted HTTP exchanges, session age and physical collection."""

from contextlib import closing, redirect_stderr
from copy import deepcopy
import io
import json
from pathlib import Path
import signal
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import boto3

from . import activity, compaction, expiration, interruptions, session_retention
from .readback import digest
from .test_activity import ConcurrentCatalog
from .test_storage import DATASET, NEW, OLD, StorageCatalog


class CrashCatalog(ConcurrentCatalog):
    def __init__(self, disk, report, committed):
        super().__init__()
        self.disks = [disk]
        (disk / OLD).mkdir()
        self.report = report
        self.committed = committed

    def execute(self, op, body, url):
        name = body.get("vectorBucketName")
        if op == "GetVectorBucket" and name in self.buckets:
            return dict(vectorBucket={k: v for k, v in self.buckets[name].items() if k != "policy"})
        result = super().execute(op, body, url)
        if op == "CreateVectorBucket" and result != 409:
            self.buckets[name]["creationTime"] = f"2026-12-20T00:00:00.{self.count:06}Z"
        return result


_BEGIN = interruptions.start


def begin(a, host, phase):
    if host is None:
        return _BEGIN(a, host, phase)
    now = time.time_ns()
    entry = dict(phase=phase, pid=len(host.report["processes"])+1, request_start=len(host.report["requests"]),
                 start_ns=now-1, ready_ns=now)
    host.report["processes"].append(entry)
    return SimpleNamespace(terminate=lambda: None, wait=lambda timeout: 0)


def interrupt(a, host, process, operation, params, anchor):
    phase = a.data["processes"][-1]
    scope = "1"*64
    physical = NEW
    extra = {}
    if operation == "CreateVectorBucket":
        marker = f"{interruptions.DIRECTORY}{scope}/{params['vectorBucketName']}/xl.meta"
        before = [anchor]
    elif operation == "DeleteVectorBucket":
        marker = f"{interruptions.PENDING}{scope}/{NEW}/{DATASET}.json/xl.meta"
        before = [anchor, NEW]
    else:
        physical = anchor
        before = [anchor]
        base = f"{anchor}/.rustfs-table/{DATASET}/dataset/"
        if operation == "CreateIndex":
            marker = base+f"_versions/{DATASET}/1.manifest/xl.meta"
        else:
            marker = base+"_deletions/0-3-64.arrow/xl.meta"
            extra["seed"] = base+"data/abc.lance/xl.meta"
    if host.committed:
        host.execute(operation, params, urlsplit("/"+operation))
    now = time.time_ns()
    phase.update(returncode=-signal.SIGKILL, stopped_ns=now+5)
    return dict(pid=phase["pid"], operation=operation, method="POST", path="/"+operation, node=a.endpoints[0],
                body_sha256=digest(**params), scope=scope, physical=physical, marker=marker, before=before, binding_present=True,
                marker_size=256, marker_sha256="9"*64, disconnect="RemoteDisconnected", start_ns=now, sent_ns=now+1,
                observed_ns=now+2, paused_ns=now+3, kill_ns=now+4, disconnected_ns=now+6, **extra)


def discarded(host, params):
    host.execute("CreateVectorBucket", params, urlsplit("/CreateVectorBucket"))
    now = time.time_ns()
    return dict(operation="CreateVectorBucket", method="POST", path="/CreateVectorBucket", node=host.report["endpoints"][0],
                body_sha256=digest(**params), discarded_http_status=200, start_ns=now, sent_ns=now+1,
                readable_ns=now+2, closed_ns=now+3)


class SessionCatalog(StorageCatalog):
    offset = 0

    def execute(self, op, body, url):
        if op == "ListVectors" and "nextToken" in body and body["maxResults"] == expiration.PAGE and self.offset >= expiration.SESSION_AGE:
            return 400
        return super().execute(op, body, url)


def objects(host):
    prefix = f"{OLD}/.rustfs-table/{DATASET}"
    keys = []
    if host.offset < expiration.RETENTION_AGE:
        keys.extend(["dataset/data/aaa.lance", "query-results/"+"e"*64+".session"])
    if host.offset:
        keys.append("dataset/data/bbb.lance")
    return [dict(slot=i, key=f"{prefix}/{key}", size=500) for key in keys for i in range(4)]


def manifests(host, root):
    collecting = host.phase == "collect"
    files = [f"b{i}.lance" for i in range(expiration.SURVIVORS)] + (["ccc.lance"] if collecting else ["aaa.lance"])
    versions = [f"{DATASET}/{i}.manifest" for i in (range(3, 26) if collecting else range(1, 24))]
    return [dict(bucket=OLD, dataset=DATASET, files=sorted(files), versions=versions) for _ in host.disks]


def archive(case, committed=False, *, inventory=manifests):
    data = dict(case=case.CASE, status="failed", processes=[], binary_sha256="d"*64)
    sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
    with tempfile.TemporaryDirectory() as directory, redirect_stderr(io.StringIO()), closing(
            sdk.client("s3vectors", endpoint_url="http://127.0.0.1:9988")) as node:
        backend = (CrashCatalog(Path(directory), data, committed) if case is interruptions else
                   SessionCatalog(Path(directory), data))
        node.meta.events.register_last("before-call.s3vectors", backend)
        wall = time.time_ns

        def wait(a, host, label, seconds):
            if host:
                host.offset = seconds+1

        def exercise(a):
            reference = dict(disk=1, manifest=f"{DATASET}/25.manifest", marker="ccc.lance", sha256="1"*64)
            with (patch.object(expiration, "objects", objects), patch.object(interruptions, "send_and_discard", discarded),
                  patch.object(compaction, "inventory", inventory), patch.object(compaction, "references", return_value=[reference])):
                case.exercise(a, backend)
            data["private_disks_removed"] = True

        with patch.object(interruptions, "start", begin), patch.object(interruptions, "crash", interrupt), patch.object(
                time, "time_ns", lambda: wall()+int(getattr(backend, "offset", 0)*1e9)), patch.object(expiration, "wait", wait):
            activity.run([node], data, case.PREFIX, exercise, case.complete, count=1)
        return json.loads(json.dumps(data))


class InterruptionTests(unittest.TestCase):
    def test_both_recovery_states_and_transition_boundaries(self):
        for committed in (False, True):
            report = archive(interruptions, committed)
            self.assertEqual(report["status"], "passed", (report.get("failure"), list(report["checks"])[-3:]))
            self.assertTrue(interruptions.complete(report))
            for operation in interruptions.PHASES[:-1]:
                for field, value in (("body_sha256", "0"*64), ("pid", 100), ("marker", "xl.meta"),
                                     ("observed_ns", 1), ("paused_ns", 9), ("kill_ns", 0),
                                     ("disconnect", "ReadTimeoutError"), ("marker_size", 0),
                                     ("physical", OLD if operation in interruptions.PHASES[:2] else NEW)):
                    with self.subTest(operation=operation, field=field):
                        change = deepcopy(report)
                        change["checks"][operation]["result"][field] = value
                        self.assertFalse(interruptions.complete(change))
            for check, field, wrong in (("lost-reply", "discarded_http_status", 409), ("lost-reply", "closed_ns", 0),
                                        ("DeleteVectors", "seed", "foreign/data/abc.lance/xl.meta")):
                change = deepcopy(report)
                change["checks"][check]["result"][field] = wrong
                self.assertFalse(interruptions.complete(change))
            change = deepcopy(report)
            change["checks"]["delete-recovered"]["result"][0]["response"]["vectors"].pop()
            self.assertFalse(interruptions.complete(change))
            for stage in range(len(interruptions.PHASES)-1):
                change = deepcopy(report)
                change["processes"][stage]["returncode"] = 0
                self.assertFalse(interruptions.complete(change))

    @patch.object(expiration, "SIZE", 16)
    @patch.object(expiration, "PAGE", 4)
    def test_active_maintenance_preserves_files_after_cursor_expiry(self):
        report = archive(session_retention)
        self.assertEqual(report["status"], "passed", report.get("failure"))
        self.assertTrue(session_retention.complete(report))
        self.assertFalse(expiration.complete(report))
        changed = deepcopy(report)
        changed["processes"][0]["maintenance"] = "off"
        self.assertFalse(session_retention.complete(changed))
        for i in (0, 4, 8):
            changed = deepcopy(report)
            changed["checks"]["still-protected"]["result"].pop(i)
            self.assertFalse(session_retention.complete(changed))

    @patch.object(expiration, "SIZE", 16)
    @patch.object(expiration, "PAGE", 4)
    def test_unreclaimed_history_fails_the_retirement_check(self):
        def retained_history(host, root):
            disks = manifests(host, root)
            if host.phase == "collect":
                for disk in disks:
                    disk["versions"] = [f"{DATASET}/{i}.manifest" for i in range(1, 26)]
            return disks

        report = archive(expiration, inventory=retained_history)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["checks"]["retirement"]["status"], "failed")
        self.assertEqual(report["failure"]["history_removed"], 0)
        self.assertTrue(report["failure"]["merged"])
        self.assertTrue(report["failure"]["released"])
        self.assertEqual(report["checks"]["after-retirement-0-query"]["status"], "passed")

    @patch.object(expiration, "SIZE", 16)
    @patch.object(expiration, "PAGE", 4)
    def test_expiry_and_file_reclamation(self):
        report = archive(expiration)
        self.assertEqual(report["status"], "passed", (report.get("failure"), list(report["checks"])[-3:]))
        self.assertTrue(expiration.complete(report))
        change = deepcopy(report)
        rid = change["checks"]["active"]["result"][0]["request_id"]
        active = next(r for r in change["requests"] if r["request_id"] == rid)
        active["start_ns"] -= 120 * 10**9
        self.assertFalse(expiration.complete(change))
        change = deepcopy(report)
        for disk in change["checks"]["after-maintenance"]["result"]["disks"]:
            disk["files"].insert(0, "aaa.lance")
        self.assertFalse(expiration.complete(change))
        for key in ("expired", "collected", "alive-2", "collect-0", "after-retirement-0-query"):
            change = deepcopy(report)
            change["checks"][key]["result"][0]["http_status"] = 403
            self.assertFalse(expiration.complete(change))
        for key, copy in (("collect-0-files", "still-protected"), ("pinned", "collect-0-files"),
                          ("still-protected", "pinned")):
            change = deepcopy(report)
            change["checks"][key] = change["checks"][copy]
            self.assertFalse(expiration.complete(change))
        for key in ("collect-0-tail", "collect-0-write", "collect-0-read", "change-current", "before-maintenance"):
            change = deepcopy(report)
            del change["checks"][key]
            self.assertFalse(expiration.complete(change))
        for field, value in (("marker", "aaa.lance"), ("disk", -1), ("manifest", f"{DATASET}/22.manifest")):
            change = deepcopy(report)
            change["checks"]["after-maintenance"]["result"]["references"][0][field] = value
            self.assertFalse(expiration.complete(change))
        change = deepcopy(report)
        change["checks"]["collect-0-residual"]["result"][2] = 1
        self.assertFalse(expiration.complete(change))
        change = deepcopy(report)
        change["checks"]["collect-0-tail"]["result"][0]["response"]["vectors"][0]["metadata"] = {}
        self.assertFalse(expiration.complete(change))
        for key in ("expired-age-ns", "collect-0-age-ns"):
            change = deepcopy(report)
            change["checks"][key]["result"] = 50
            self.assertFalse(expiration.complete(change))
