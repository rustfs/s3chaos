"""Exercise two physical build windows and reject inconsistent request and storage evidence."""

from copy import deepcopy
from datetime import datetime, timezone
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from . import compaction, rebuild, storage
from .test_cluster import ClusterCatalog
from .test_compaction import archive
from .test_storage import OLD, DATASET, FLAT, SQ


class BuildCatalog(ClusterCatalog):
    def __init__(self, data, endpoint, directory):
        super().__init__(data, endpoint, directory)
        self.generation = 0
        self.nodes = [SimpleNamespace(process=SimpleNamespace(pid=p+1, send_signal=lambda _: None)) for p in self.pids]
        self.nodes[3].host = self

    def launch(self, node, *, maintenance):
        self.pids[3] += 1
        node.process.pid = self.pids[3]
        self.generation += int(maintenance)

    def execute(self, op, body, url):
        response = super().execute(op, body, url)
        if op == "ListVectors":
            response["vectors"] = [dict(key=r["key"]) for r in response["vectors"]]
        if op == "QueryVectors":
            response["vectors"] = response["vectors"][:body["topK"]]
        return response


def inventory(host, offset=0):
    versions = [f"{DATASET}/{i+1}.manifest" for i in range(host.generation+1+offset)]
    return [dict(bucket=OLD, dataset=DATASET, files=["abc.lance"], versions=versions) for _ in range(4)]


def files(host):
    return [dict(disk=disk, bucket=OLD, dataset=DATASET, uuid=uid, name=name, size=10, sha256="a"*64)
            for disk in range(4) for uid in (FLAT, SQ)[:host.generation] for name in storage.ANN_OBJECTS]


def detect(host, cancelled, old):
    now = time.time_ns()
    return dict(pid=host.pids[3], observed_ns=now-1, paused_ns=now, uuid=(FLAT, SQ)[host.generation-1],
                files=files(host), pending=inventory(host, -1))


def events(node):
    def stamp(ns):
        sec, ns = divmod(ns, 10**9)
        return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{ns:09d}Z"

    data = node.host.data
    for label, uid in zip(rebuild.PHASES, (FLAT, SQ)):
        rid = data["checks"][label+"-after-3"]["result"][0]["request_id"]
        req = next(r for r in data["requests"] if r["request_id"] == rid)
        yield dict(timestamp=stamp(req["start_ns"]+1), type="open_vector_index", index_uuid=uid, index_type="IVF_FLAT")
        yield dict(timestamp=stamp(req["end_ns"]-1), type="plan_run", output_rows=10, indices_loaded=1,
                   parts_loaded=4, index_comparisons=32, plan_summary="ANNSubIndex")


class RebuildTests(unittest.TestCase):
    @patch.object(rebuild, "SIZES", (16, 32))
    @patch.object(rebuild, "detect", detect)
    @patch.object(storage, "inventory", files)
    @patch.object(storage, "log_events", events)
    @patch.object(compaction, "inventory", inventory)
    def test_second_build_needs_independent_physical_evidence(self):
        with patch.object(rebuild.time, "sleep"):
            report = archive(BuildCatalog, case=compaction.BUILD)
        self.assertTrue(compaction.complete(report), (report.get("failure"), list(report["checks"])[-5:]))
        for field in ("pid", "uuid", "paused_ns"):
            changed = deepcopy(report)
            changed["checks"]["refresh-in-progress"]["result"][field] = None
            self.assertFalse(compaction.complete(changed))
        for label in ("refresh-watch-0", "refresh-held-2", "refresh-quality", "initial-trace"):
            changed = deepcopy(report)
            del changed["checks"][label]
            self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["refresh-trace"]["result"][0]["index_uuid"] = FLAT
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["refresh-in-progress"]["result"]["pending"][2]["versions"].pop()
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        for item in changed["checks"]["refresh-in-progress"]["result"]["files"]:
            item["dataset"] = FLAT
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["shutdown"]["result"]["members"][0]["returncode"] = 1
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["observe_build"] = False
        self.assertFalse(compaction.complete(changed))
