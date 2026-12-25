"""Reject mismatched vector and scalar builds, SDK responses and cold execution plans."""

from copy import deepcopy
from datetime import datetime, timezone
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from . import compaction, rebuild, storage
from .qualification import VectorMismatch
from .test_cluster import ClusterCatalog
from .test_compaction import archive
from .test_storage import OLD, DATASET, FLAT, SQ, SCALAR


VECTORS = (FLAT, SQ, "3"+FLAT[1:], "4"+FLAT[1:])
KEYS = (None, None, SCALAR, "5"+FLAT[1:])


class BuildCatalog(ClusterCatalog):
    def __init__(self, data, endpoint, directory):
        super().__init__(data, endpoint, directory)
        self.generation = 0
        self.nodes = [SimpleNamespace(process=SimpleNamespace(pid=p+1, send_signal=lambda _: None)) for p in self.pids]
        self.nodes[3].host = self

    def launch(self, node, *, maintenance):
        time.sleep(.001)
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
    indexes = {key: storage.ANN_OBJECTS for key in VECTORS[:host.generation]}
    indexes.update({key: ("page_data.lance", "page_lookup.lance") for key in KEYS[:host.generation] if key})
    return [dict(disk=disk, bucket=OLD, dataset=DATASET, uuid=uid, name=name, size=10, sha256="a"*64)
            for disk in range(4) for uid, names in indexes.items() for name in names]


def detect(host, cancelled, old, scalar):
    now = time.time_ns()
    return dict(pid=host.pids[3], observed_ns=now-1, paused_ns=now, uuid=(KEYS if scalar else VECTORS)[host.generation-1],
                files=files(host), pending=inventory(host, -1))


def events(node):
    def stamp(ns):
        sec, ns = divmod(ns, 10**9)
        return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{ns:09d}Z"

    data = node.host.data
    for label, vector, scalar in zip(rebuild.PHASES, VECTORS, KEYS, strict=True):
        for uid in (scalar, vector):
            if not uid:
                continue
            suffix = "-after-3-read" if uid == scalar else "-after-3"
            rid = data["checks"][label+suffix]["result"][0]["request_id"]
            req = next(r for r in data["requests"] if r["request_id"] == rid)
            kind = "BTree" if uid == scalar else ("IVF_SQ" if scalar else "IVF_FLAT")
            operation = "open_scalar_index" if uid == scalar else "open_vector_index"
            yield dict(timestamp=stamp(req["start_ns"]+1), type=operation, index_uuid=uid, index_type=kind)
            yield dict(timestamp=stamp(req["end_ns"]-1), type="plan_run", output_rows=10, indices_loaded=1,
                       parts_loaded=4, index_comparisons=32, plan_summary="ScalarIndex" if uid == scalar else "ANNSubIndex")


class RebuildTests(unittest.TestCase):
    def test_compaction_during_training_requires_new_data_and_an_incomplete_index(self):
        host = SimpleNamespace(generation=3)
        base = inventory(host, -1)[0]
        for marker, scalar, final in ((VECTORS[2], False, "index.idx"), (SCALAR, True, "page_lookup.lance")):
            record = detect(SimpleNamespace(generation=3, pids=range(4)), None, set(), scalar)
            record["pending"] = inventory(host)
            record["files"] = [f for f in record["files"] if f["name"] != final]
            for disk in record["pending"]:
                disk["files"].append("merged.lance")
            self.assertEqual(rebuild.paused_version(record, base, scalar), 4)
            for defect in ("no-data", "already-built", "missing-disk", "skipped-version"):
                changed = deepcopy(record)
                if defect == "already-built":
                    changed["files"].append(dict(uuid=marker, name=final))
                elif defect == "missing-disk":
                    changed["pending"].pop()
                else:
                    for disk in changed["pending"]:
                        if defect == "no-data":
                            disk["files"].pop()
                        else:
                            disk["versions"][-1] = f"{DATASET}/6.manifest"
                with self.subTest(defect=defect, scalar=scalar), self.assertRaises((ValueError, VectorMismatch)):
                    rebuild.paused_version(changed, base, scalar)

    @patch.object(rebuild, "SIZES", (16, 32, 40, 60))
    @patch.object(rebuild, "detect", detect)
    @patch.object(storage, "inventory", files)
    @patch.object(storage, "log_events", events)
    @patch.object(compaction, "inventory", inventory)
    def test_second_build_needs_independent_physical_evidence(self):
        sleep = time.sleep
        with patch.object(rebuild.time, "sleep", side_effect=lambda _: sleep(.001)):
            report = archive(BuildCatalog, case=compaction.BUILD)
        self.assertTrue(compaction.complete(report), (report.get("failure"), list(report["checks"])[-5:]))

        def no_btree(host, cancelled, old, scalar):
            return None if scalar else detect(host, cancelled, old, scalar)

        with patch.object(rebuild, "detect", no_btree), patch.object(rebuild.time, "sleep", side_effect=lambda _: sleep(.001)):
            failed = archive(BuildCatalog, case=compaction.BUILD)
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["failure"]["kind"], "BTree")
        self.assertEqual(failed["checks"]["sq-btree-in-progress"]["status"], "failed")
        self.assertGreater(failed["checks"]["sq-btree-in-progress"]["result"]["samples"], 0)

        with patch.object(storage, "log_events", return_value=[]), patch.object(
                rebuild.time, "sleep", side_effect=lambda _: sleep(.001)):
            failed = archive(BuildCatalog, case=compaction.BUILD)
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["checks"]["initial-trace"]["status"], "failed")
        self.assertEqual(failed["checks"]["shutdown"]["status"], "passed")

        class EarlyFailure(BuildCatalog):
            def stop(self, members, abrupt):
                record = super().stop(members, abrupt)
                if self.generation == 0:
                    record["members"][0].update(returncode=1, shutdown_errors=["catalog background shutdown failed"])
                return record

        with patch.object(rebuild.time, "sleep", side_effect=lambda _: sleep(.001)):
            failed = archive(EarlyFailure, case=compaction.BUILD)
        self.assertEqual(failed["checks"]["initial-enable"]["status"], "failed")
        self.assertIn("sq-refresh-btree-trace", failed["checks"])
        self.assertEqual(failed["failure"]["members"][0]["phase"], "initial-enable")
        self.assertEqual(failed["status"], "failed")
        real_score = rebuild.score

        def low_recall(*args):
            return dict(real_score(*args), hits=5, recall_at_k=0.5)

        with patch.object(rebuild.time, "sleep", side_effect=lambda _: sleep(.001)), patch.object(
                rebuild, "score", low_recall):
            failed = archive(BuildCatalog, case=compaction.BUILD)
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["checks"]["sq-refresh-quality"]["status"], "failed")
        self.assertEqual(failed["failure"]["below_minimum"]["sq-refresh-btree_held"], 0.5)
        self.assertIn("sq-refresh-btree-trace", failed["checks"])
        changed = deepcopy(report)
        changed["checks"]["initial-enable"]["result"]["members"][0]["returncode"] = 1
        self.assertFalse(compaction.complete(changed))
        for field in ("pid", "uuid", "paused_ns"):
            changed = deepcopy(report)
            changed["checks"]["refresh-in-progress"]["result"][field] = None
            self.assertFalse(compaction.complete(changed))
        for label in ("refresh-watch-0", "refresh-held-2", "refresh-quality", "initial-trace", "sq-held-1-read",
                      "sq-btree-held-2-read", "sq-refresh-btree-in-progress", "sq-refresh-held-0", "sq-btree-trace",
                      "sq-refresh-btree-trace", "sq-refresh-generation"):
            changed = deepcopy(report)
            del changed["checks"][label]
            self.assertFalse(compaction.complete(changed))
        for label, field, value in (("sq-refresh-btree-trace", "index_uuid", SCALAR), ("sq-trace", "index_type", "IVF_FLAT"),
                                    ("sq-refresh-trace", "index_uuid", VECTORS[2])):
            changed = deepcopy(report)
            changed["checks"][label]["result"][0][field] = value
            self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["sq-btree-trace"]["result"][1]["plan_summary"] = "ANNSubIndex"
        self.assertFalse(compaction.complete(changed))
        changed = deepcopy(report)
        changed["checks"]["sq-refresh-btree-held-2-read"]["result"][0]["response"]["vectors"].pop()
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
