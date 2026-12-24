"""Exercise compaction evidence with private fixture files and real SDK serialization."""

from contextlib import ExitStack, closing, redirect_stderr
from copy import deepcopy
import io
import json
from pathlib import Path
import signal
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

import boto3

from . import activity, compaction
from .test_cluster import ClusterCatalog
from .test_storage import OLD, DATASET


class RewriteCatalog(ClusterCatalog):
    marker = "merged.lance"

    def __init__(self, data, endpoint, directory):
        super().__init__(data, endpoint, directory)
        self.disks = [directory / f"member-{i}" for i in range(4)]
        self.nodes = [SimpleNamespace(process=SimpleNamespace(pid=pid+1)) for pid in self.pids]
        self.commit = str(uuid4())
        for i in range(compaction.FRAGMENTS):
            self.write(f"data/file-{i}.lance", b"seed")
        self.versions(1, compaction.FRAGMENTS+1)

    def write(self, key, content):
        for disk in self.disks:
            folder = disk / OLD / ".rustfs-table" / DATASET / "dataset" / key
            folder.mkdir(parents=True, exist_ok=True)
            (folder/"xl.meta").write_bytes(content)

    def versions(self, first, last):
        for i in range(first, last+1):
            self.write(f"_versions/{self.commit}/{i}.manifest", self.marker.encode())

    def launch(self, node, *, maintenance):
        self.offline = False
        self.pids[3] += 1
        self.write("data/"+self.marker, b"merge")
        node.process = SimpleNamespace(pid=self.pids[3], poll=lambda: None, send_signal=self.control)

    def control(self, action):
        if action == signal.SIGCONT:
            self.write("data/update.lance", b"put")
            self.versions(compaction.FRAGMENTS+2, compaction.FRAGMENTS+5)


def archive(backend_type=RewriteCatalog, case=compaction.CASE):
    data = dict(case=case, status="failed", binary_sha256="e"*64)
    sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
    with redirect_stderr(io.StringIO()), ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        endpoints = [f"http://127.0.0.1:993{i}" for i in range(4)]
        nodes = [stack.enter_context(closing(sdk.client("s3vectors", endpoint_url=url))) for url in endpoints]
        backend = backend_type(data, endpoints[0], directory)
        for node in nodes:
            node.meta.events.register_last("before-call.s3vectors", backend)

        def exercise(a):
            compaction.exercise(a, backend)
            data["private_disks_removed"] = True

        with patch.object(compaction.os, "waitpid", return_value=(42, signal.SIGSTOP << 8 | 127)), patch(
                "fault.local_cluster.wait_ready"), patch("fault.local_cluster.erasure_set", return_value=backend.identity):
            activity.run(nodes, data, compaction.PREFIX, exercise, compaction.complete, observe_unavailable=True)
    return json.loads(json.dumps(data))


class CompactionTests(unittest.TestCase):
    @patch.object(compaction, "BATCH", 5)
    def test_merged_file_and_recovered_rows(self):
        report = archive()
        self.assertEqual(report["status"], "passed", (report.get("failure"), list(report["checks"])[-5:]))
        self.assertTrue(compaction.complete(report))
        for field in ("paused_ns", "marker_size", "pid", "maintenance", "marker"):
            changed = deepcopy(report)
            changed["checks"]["rewrite"]["result"][field] = None
            self.assertFalse(compaction.complete(changed))
        for label in ("last", "all-2", "point-1-0", "nearest-3"):
            changed = deepcopy(report)
            changed["checks"][label]["result"][0]["response"]["vectors"].pop()
            self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["resumed"]["result"] = report["checks"]["rewrite"]["result"]["paused_ns"]
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["committed"]["result"]["references"] = []
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["rewrite"]["result"]["pending"][1]["versions"].pop()
        self.assertFalse(compaction.complete(changed))

    @patch.object(compaction, "BATCH", 5)
    def test_control_omits_mutations_and_requires_a_clean_stop(self):
        report = archive(case=compaction.CONTROL)
        self.assertTrue(compaction.complete(report), report.get("failure"))
        self.assertEqual(len(report["checks"]["concurrent"]["result"]), 3)
        changed = deepcopy(report)
        changed["case"] = compaction.CASE
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["control"] = False
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["shutdown"]["result"]["members"][3]["returncode"] = 1
        self.assertFalse(compaction.complete(changed))
