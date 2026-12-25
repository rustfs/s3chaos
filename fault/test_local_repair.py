"""Offline controls for the disposable shard-repair worker."""

from copy import deepcopy
from contextlib import nullcontext
import io
import itertools
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from fault import local_repair as repair
from fault.recovery_data import RecoveryFailure


def fixture():
    ids = itertools.count()

    def http():
        return dict(status=200, retries=0, request_id=f"req-{next(ids)}")

    versions = [dict(version=str(uuid4()), size=repair.SIZE+i, sha256=f"{i+51:064x}",
                     metadata={"revision": str(i)}, etag=f'"{i:032x}"') for i in range(2)]
    names = [str(uuid4()), str(uuid4())]
    files = ["xl.meta", *(n + "/part.1" for n in names)]
    baseline = {f"disk{i}": dict(index=i+1, directories=names, versions=[v["version"] for v in versions],
                                files={k: dict(size=2048 if not j else repair.SIZE//2+1, sha256=f"{3*i+j:064x}")
                                       for j, k in enumerate(files)}) for i in range(4)}
    steps = []
    isolated = {}
    for i, name in enumerate(("write", "current-part", "metadata", "historical-part", "verify")):
        now = 100_000_000 * (i+1)
        step = dict(name=name, pid=i+1, returncode=0, inventory=deepcopy(baseline), ready_ns=now,
                    stopped_ns=now+50_000_000, verified_ns=now+60_000_000)
        sample = dict(start_ns=now+1, end_ns=now+2, listed=repair.history(versions), list_http=http(),
                      reads=[dict(versions[n], requested=None if j == 0 else versions[n]["version"], http=http())
                             for j, n in enumerate((1, 0, 1))])
        if i in (1, 2, 3):
            _, index, revision = repair.FAULTS[i-1]
            path, original = repair.target(baseline, index, revision)
            isolated[name] = dict(original, inode=i+10)
            step.update(path=path, original=isolated[name], removed_ns=now-10, absent=True, absent_at_ready=True,
                        probe_started_ns=now, probes=[dict(sample, elapsed_ns=20_000_000,
                                                        observed_ns=now+20_000_000, file=dict(original, inode=i+20))])
        else:
            step["readback"] = sample
        step["isolated"] = deepcopy(isolated)
        steps.append(step)
    return dict(status="passed", phase="complete", bucket=repair.BUCKET, key=repair.KEY, steps=steps,
                versions=versions, writes=[http(), http()])


def damaged_fixture(scenario):
    record = fixture()
    record["scenario"] = scenario
    steps = record["steps"]
    index = 1 if scenario == "shard-corruption" else 2
    fault = steps[index]
    record["steps"] = [steps[0], fault, steps[-1]]
    control = dict(fault["original"], inode=100, sha256="c"*64)
    fault["mutation"] = dict(offset=repair.OFFSETS[fault["name"]], before=48, after=49,
                             installed_ns=fault["removed_ns"]+2, control=control, installed=dict(control, inode=101))
    for step in record["steps"][1:]:
        step["isolated"] = {fault["name"]: deepcopy(fault["original"]), fault["name"]+".damaged": deepcopy(control)}
    if scenario == "shard-corruption":
        old, new = record["versions"]
        last = steps[-1]
        last["heads"] = [dict({k: v for k, v in row.items() if k not in ("sha256", "http")},
                              http=dict(status=200, retries=0, request_id=f"head{i}"))
                         for i, row in enumerate(last["readback"]["reads"])]
        moved = []
        for i in (1, 2, 3):
            path, obj = repair.target(steps[0]["inventory"], i, 1)
            moved.append(dict(path=path, original=dict(obj, inode=30+i), removed_ns=last["verified_ns"]+i))
        record["excess"] = dict(pid=77, returncode=0, moved=moved, retained=[m["original"] for m in moved],
                                ready_ns=600000000, verified_ns=610000000, stopped_ns=620000000,
                                failures=[dict(requested=key, status=503, code="SlowDownRead", retries=0,
                                               request_id=f"failed{i}") for i, key in enumerate((None, new["version"]))],
                                historical=[dict(old, requested=old["version"],
                                                 http=dict(status=200, retries=0, request_id="old"))])
    return record


class LocalRepairTests(unittest.TestCase):
    def test_second_put_failure_preserves_initial_version_and_original_error(self):
        def response(rid):
            return dict(ResponseMetadata=dict(HTTPStatusCode=200, RetryAttempts=0, RequestId=rid))

        for listing_fails in (False, True):
            writer, reader = Mock(), Mock()
            first = dict(VersionId=str(uuid4()), ETag="etag")
            writer.put_object.side_effect = [response("write") | first, TimeoutError("second PUT")]
            reader.get_object.return_value = dict(response("read"), **first, Body=io.BytesIO(b"first"),
                                                  ContentLength=5, Metadata={"revision": "0"})
            if listing_fails:
                reader.list_object_versions.side_effect = ConnectionError()
            else:
                reader.list_object_versions.return_value = dict(response("list"), Versions=[
                    dict(Key=repair.KEY, VersionId=str(uuid4())), dict(Key=repair.KEY, **first)])
            record = {"scenario": "shard-corruption"}
            with TemporaryDirectory() as tmp, patch.object(repair, "server", return_value=nullcontext(Mock(pid=42))), \
                    patch.object(repair, "client", side_effect=[writer, reader]), \
                    patch.object(repair.secrets, "token_bytes", return_value=b"first"), \
                    patch.object(repair, "isolate") as isolate, self.assertRaisesRegex(TimeoutError, "second PUT"):
                repair._run(None, Path(tmp), record, lambda: None)
            isolate.assert_not_called()
            reader.get_object.assert_called_once_with(Bucket=repair.BUCKET, Key=repair.KEY, VersionId=first["VersionId"])
            reader.list_object_versions.assert_called_once()
            partial = record["steps"][0]["partial_readback"]
            self.assertEqual(partial["verified"], not listing_fails)
            self.assertEqual(partial["reads"][0]["sha256"], repair.digest(b"first")["sha256"])

    def test_corruption_requires_prior_controls_exact_change_and_repaired_bytes(self):
        for scenario in ("shard-corruption", "metadata-corruption"):
            record = damaged_fixture(scenario)
            self.assertTrue(repair.complete(record, scenario))
            self.assertFalse(repair.complete(record, "shard-repair"))
            for mutation in (
                lambda s: s.pop("mutation"),
                lambda s: s["mutation"].update(offset=s["mutation"]["offset"]+1),
                lambda s: s["mutation"].update(after=48),
                lambda s: s["mutation"].update(after=50),
                lambda s: s["mutation"].update(installed_ns=s["ready_ns"]),
                lambda s: s["mutation"]["installed"].update(sha256=s["original"]["sha256"]),
                lambda s: s["mutation"]["installed"].update(inode=s["mutation"]["control"]["inode"]),
                lambda s: s["isolated"].pop(s["name"]+".damaged"),
                lambda s: s["probes"][-1].update(file=s["mutation"]["installed"]),
                lambda s: s["probes"][-1]["file"].update(inode=s["mutation"]["control"]["inode"]),
                lambda s: s.update(snapshot_error="RecoveryFailure"),
                lambda s: s.update(failure_snapshot={}),
                lambda s: s.update(partial_readback={}),
            ):
                broken = deepcopy(record)
                mutation(broken["steps"][1])
                self.assertFalse(repair.complete(broken, scenario))

    def test_excess_loss_requires_version_heads_and_independent_read_failures(self):
        record = damaged_fixture("shard-corruption")
        step = record["excess"]
        version = record["versions"][1]
        step["failures"][1].update(status=200, version=version["version"], code="ResponseStreamingError",
                                    received=0, declared=version["size"])
        self.assertTrue(repair.complete(record, "shard-corruption"))
        for change in (
            lambda r: r.pop("excess"),
            lambda r: r["steps"][-1]["heads"][0].update(size=1),
            lambda r: r["excess"]["moved"][2].update(path=r["excess"]["moved"][1]["path"]),
            lambda r: r["excess"]["moved"].pop(),
            lambda r: r["excess"]["failures"][0].update(status=404, code="NoSuchKey"),
            lambda r: r["excess"]["failures"][0].update(request_id="old"),
            lambda r: r["excess"]["failures"][1].update(received=version["size"]),
            lambda r: r["excess"]["failures"][1].update(code=None),
            lambda r: r["excess"]["historical"][0].update(version=version["version"]),
            lambda r: r["excess"].update(returncode=1),
        ):
            broken = deepcopy(record)
            change(broken)
            self.assertFalse(repair.complete(broken, "shard-corruption"))

    def test_offline_install_retains_both_exact_control_files(self):
        for fault in repair.FAULTS[:2]:
            record = fixture()
            baseline = record["steps"][0]["inventory"]
            relative, expected = repair.target(baseline, fault[1], fault[2])
            body = bytearray(os.urandom(expected["size"]))
            offset = repair.OFFSETS[fault[0]]
            if fault[0] == "metadata":
                marker = b"\xa9PartETags\x91\xd9\x20"
                body[offset-len(marker):offset+32] = marker + record["versions"][1]["etag"].strip('"').encode()
            expected.update(repair.digest(body))
            with TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                (root / "isolated").mkdir()
                path = root / relative
                path.parent.mkdir(parents=True)
                path.write_bytes(body)
                step = dict(repair.isolate(root, baseline, fault), name=fault[0])
                repair.install_damaged_copy(root, step, record["versions"][1], baseline)
                self.assertEqual((root / "isolated" / fault[0]).read_bytes(), body)
                body[offset] ^= 1
                self.assertEqual(path.read_bytes(), body)
                self.assertEqual((root / "isolated" / (fault[0]+".damaged")).read_bytes(), body)
                with self.assertRaises(FileExistsError):
                    repair.install_damaged_copy(root, step, record["versions"][1], baseline)

    def test_rejects_readable_object_without_independent_repair(self):
        self.assertTrue(repair.complete(fixture()))
        for fault in (1, 2, 3):
            for mutation in (
                lambda step: step.update(absent=False),
                lambda step: step.update(path="disk0/elsewhere"),
                lambda step: step.update(removed_ns=step["ready_ns"]),
                lambda step: step.update(returncode=1),
                lambda step: step.update(pid=1),
                lambda step: step["isolated"].clear(),
                lambda step: step["inventory"]["disk0"]["files"].pop("xl.meta"),
                lambda step: step["probes"][0].update(file=None),
                lambda step: step["probes"][0].update(file=step["original"]),
                lambda step: step["probes"][0].update(elapsed_ns=1),
                lambda step: step["probes"][0]["file"].update(sha256="0"*64),
                lambda step: step["probes"][0]["reads"][1].update(requested=None),
                lambda step: step["probes"][0]["reads"][0].update(size=1),
                lambda step: step["probes"][0]["list_http"].update(retries=1),
                lambda step: step["probes"][0]["listed"].pop(),
            ):
                record = fixture()
                mutation(record["steps"][fault])
                with self.subTest(fault=fault, mutation=mutation.__code__.co_firstlineno):
                    self.assertFalse(repair.complete(record))

    def test_completed_run_requires_all_three_faults_and_final_cold_read(self):
        for mutation in (lambda r: r["steps"].pop(), lambda r: r["steps"].pop(2),
                         lambda r: r["steps"].reverse(), lambda r: r["steps"][-1]["readback"]["reads"].pop(),
                         lambda r: r["writes"][0].update(request_id=r["writes"][1]["request_id"]),
                         lambda r: r["versions"].reverse(), lambda r: r.update(status="failed")):
            record = fixture()
            mutation(record)
            self.assertFalse(repair.complete(record))

    def test_timeout_never_restores_the_quarantined_original(self):
        step = fixture()["steps"][1]
        with TemporaryDirectory() as tmp, patch.object(repair, "readback"), \
                patch.object(repair.time, "monotonic_ns", side_effect=[0, repair.TIMEOUT_NS+1]):
            with self.assertRaisesRegex(RecoveryFailure, "No verified repair"):
                repair.wait_for_repair(None, Path(tmp), [], step, lambda: None)
            self.assertIsNone(step["probes"][-1]["file"])
            self.assertFalse(any(Path(tmp).iterdir()))

    def test_rejects_unrelated_roots_links_and_changed_files(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            with self.assertRaises(RecoveryFailure):
                repair.trial(None, root, {}, lambda: None)
            baseline = fixture()["steps"][0]["inventory"]
            relative, expected = repair.target(baseline, 3, None)
            dest = root / "isolated"
            dest.mkdir()
            path = root / relative
            path.parent.mkdir(parents=True)
            original = root / "test-file"
            original.write_bytes(os.urandom(1024))
            expected.update(repair.digest(original.read_bytes()))
            for mode in ("symlink", "hardlink", "changed"):
                if mode == "symlink":
                    path.symlink_to(original)
                elif mode == "hardlink":
                    path.hardlink_to(original)
                else:
                    path.write_bytes(b"unexpected")
                with self.assertRaises(RecoveryFailure):
                    repair.isolate(root, baseline, repair.FAULTS[1])
                self.assertFalse(any(dest.iterdir()))
                path.unlink()
            original.rename(path)
            report = repair.isolate(root, baseline, repair.FAULTS[1])
            self.assertFalse(path.exists())
            self.assertEqual(repair.fingerprint(dest / "metadata"), report["original"])

    def test_metadata_requires_exact_version_directory_and_geometry(self):
        version, directory = uuid4(), uuid4()
        metadata = (b"XL2 \xa2ID\xc4\x10" + version.bytes + b"\xa4DDir\xc4\x10" + directory.bytes
                    + b"\xa6EcAlgo\x01\xa3EcM\x02\xa3EcN\x02\xa7EcBSize\xce\x00\x10\x00\x00\xa7EcIndex\x01")
        self.assertEqual(repair.layout(metadata, str(version)), (str(directory), 1))
        for bad in (metadata+metadata, metadata[:-1], metadata[:-1]+b"\x05",
                    metadata.replace(version.bytes, uuid4().bytes), metadata.replace(directory.bytes, UUID(int=0).bytes)):
            with self.assertRaises(RecoveryFailure):
                repair.layout(bad, str(version))
