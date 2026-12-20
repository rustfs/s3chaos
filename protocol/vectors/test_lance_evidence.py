"""Offline plan correlation tests use different clocks for probes and SDK receipts."""

from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from .lance_evidence import InvalidEvidence, correlate, main, timestamp_ns


EPOCH_NS = 1_735_689_600_000_000_000
NODE = "http://127.0.0.1:9000"


def event(n, plan="FilteredRead"):
    return dict(timestamp=f"2025-01-01T08:00:00.{n:09d}+08:00", type="plan_run", target="lance::execution",
                plan_summary=plan, indices_loaded=0, parts_loaded=0, index_comparisons=0, output_rows=1)


def report():
    def request(op, rid, n):
        return dict(request_id=rid, node=NODE, operation=op, path="/" + op, method="POST", retries=0,
                    outcome="acknowledged", http_status=200, start_ns=EPOCH_NS+n, end_ns=EPOCH_NS+n+10)

    def sample(rid, k=10):
        return dict(request_id=rid, node=NODE, query=0, http_status=200, start_ns=1, end_ns=100,
                    hits=k, recall_at_k=1)

    probes = [(scope, k) for scope in ("all", "half", "tenth") for k in (1, 10, 100)]
    ids = ["one", "two"] + [f"query-{n}" for n in range(2, 11)]
    positions = [11, 25] + list(range(40, 130, 10))
    trial = dict(queries=[dict(scope=scope, top_k=k, concurrency=1, count=1, samples=[sample(ids[i], k)])
                          for i, (scope, k) in enumerate(probes)],
                 nodes=[dict(endpoint=NODE, post_mutation=dict(count=2, samples=[
                     sample(ids[9]), sample(ids[10]) | {"query": 1}]))])
    return dict(case="s3-vectors-quality", status="passed", endpoint=NODE, trials=[trial],
                requests=[request("GetVectors", "read", 1)]
                + [request("QueryVectors", rid, pos) for rid, pos in zip(ids, positions, strict=True)])


def restart_case():
    data = report()
    data["sha256"] = "a"*64
    trial = data["trials"][0]
    full = dict(get_count=1001, list_count=1001, list_pages=3)
    trial.update(rows=1001, dimension=16, data_status="passed", before=full, after_queries=full, resources=[{"arn": "index"}],
                 restart=dict(id="e"*32, status="driver_confirmed", checkpoint="quality", endpoint=NODE, index_arn="index",
                              before_pid=22, after_pid=33))
    trial["nodes"][0].update(deleted_absent=1, integrity=dict(get_count=1000, list_count=1000, list_pages=2))
    history = data["requests"]
    post = history[-2:]
    del history[-2:]
    for n, op in enumerate(["PutVectors", "DeleteVectors", "GetIndex"] + ["GetVectors"]*10
                           + ["ListVectors"]*2 + ["GetVectors"]):
        start = EPOCH_NS + 110 + 10*n + (100 if n >= 2 else 0)
        history.append(history[0] | dict(operation=op, path="/"+op, request_id=f"mutation-{n}",
                                         start_ns=start, end_ns=start+10))
    for i, row in enumerate(post):
        history.append(row | dict(start_ns=EPOCH_NS+400+i*10, end_ns=EPOCH_NS+410+i*10))
    uid = "12345678-1234-5678-9876-123456789012"
    prefix = "rustfs-v-" + "a"*48 + "/.rustfs-table/" + "b"*8 + uid[8:] + "/dataset/_indices/" + uid
    inventory = dict(executable=data["sha256"], before_pid=22, status=-9, recovery_maintenance="off",
                     stopped_ns=EPOCH_NS+200, starting_ns=EPOCH_NS+210,
                     files=[dict(path=f"disk{i}/{prefix}/{name}.idx/xl.meta", size=124, sha256="c"*64)
                            for i in range(4) for name in ("index", "auxiliary")])
    probe = dict(original_pid=11, pid=22, startup_ns=EPOCH_NS+140, get_sent=EPOCH_NS+150,
                 get_id="loaded", loaded=1000, query_start_ns=EPOCH_NS+160, query_end_ns=EPOCH_NS+170,
                 request_id="intermediate", keys=[f"row-{i:07d}" for i in range(2, 12)])
    events = []
    for n in (160, 400):
        events.append(dict(timestamp=event(n+1)["timestamp"], target="lance::io_events",
                           type="open_vector_index", index_type="IVF_FLAT", index_uuid=uid))
        events.append(event(n+5, "ANNSubIndex(ANNIVFPartition)") | dict(indices_loaded=1, parts_loaded=4))
    return dict(report=data, events=events, inventory=inventory, restart_probe=probe)


class LanceEvidenceTests(unittest.TestCase):
    def test_event_windows_do_not_establish_complete_sdk_readback(self):
        data = report()
        self.assertEqual(correlate(data, [])["sdk_readback"], "unverified")
        data["trials"][0]["resources"] = [{"index": "sample"}]
        with self.assertRaises(InvalidEvidence):
            correlate(data, [])

    def test_restart_observation_links_four_disks_without_promoting_quality_status(self):
        case = restart_case()
        for status, expected in (("passed", "inconclusive"), ("failed", "failed")):
            case["report"]["status"] = status
            result = correlate(**case)
            self.assertEqual(result["status"], expected)
            self.assertEqual(set(result["physical_index"].values()), {"unverified"})
            restart = result["restart_observation"]
            self.assertEqual(restart["same_uuid_with_four_disk_metadata"], "observed")
            self.assertEqual(restart["first_post_query"]["type"], "IVF_FLAT")
            self.assertEqual(restart["recovery_maintenance"], "off")
            self.assertEqual(len(restart["files_by_uuid"][restart["intermediate_query"]["uuid"]]), 8)
        with TemporaryDirectory() as root:
            paths = {}
            for name, value in case.items():
                paths[name] = Path(root) / name
                paths[name].write_text(json.dumps(value))
            args = ["--isolated-same-host", str(paths["report"]), str(paths["events"]),
                    "--inventory", str(paths["inventory"]), "--restart-probe", str(paths["restart_probe"])]
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(args), 1)
            payload = json.loads(out.getvalue())
            for name in paths:
                self.assertEqual(payload[name+"_sha256"], hashlib.sha256(paths[name].read_bytes()).hexdigest())
            for private in (NODE, root, "rustfs-v-", ".rustfs-table", "before_pid", "row-0000002"):
                self.assertNotIn(private, out.getvalue())
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(args[:-2]), 2)

    def test_restart_missing_metadata_or_ambiguous_execution_cannot_bind_uuid(self):
        for change in (lambda c: c["inventory"]["files"].pop(),
                       lambda c: c["events"].append(event(404)),
                       lambda c: c["events"].append(c["events"][0]),
                       lambda c: c["events"][0].update(timestamp=event(160)["timestamp"]),
                       lambda c: c["events"][0].update(index_uuid="a"*8+c["events"][0]["index_uuid"][8:]),
                       lambda c: c["events"][2].update(timestamp=event(406)["timestamp"]),
                       lambda c: c["events"][2].update(type="open_scalar_index"),
                       lambda c: c["events"][3].update(indices_loaded=0),
                       lambda c: c["events"][3].update(parts_loaded=0),
                       lambda c: c["events"][3].update(plan_summary="FilteredRead")):
            case = restart_case()
            change(case)
            result = correlate(**case)["restart_observation"]
            self.assertEqual(result["same_uuid_with_four_disk_metadata"], "unverified")

    def test_restart_rejects_mixed_files_intervals_and_missing_readback(self):
        for change in (lambda c: c.pop("inventory"),
                       lambda c: c["inventory"].update(executable="b"*64),
                       lambda c: c["inventory"].update(status=0),
                       lambda c: c["inventory"].update(recovery_maintenance=True),
                       lambda c: c["inventory"].update(starting_ns=EPOCH_NS+230),
                       lambda c: c["inventory"]["files"].append(c["inventory"]["files"][0]),
                       lambda c: c["inventory"]["files"][0].update(sha256="invalid"),
                       lambda c: c["inventory"]["files"][0].update(path="../private"),
                       lambda c: c["inventory"]["files"][0].update(size=0),
                       lambda c: c["report"]["trials"][0].update(dimension=64),
                       lambda c: c["report"]["trials"][0]["restart"].pop("id"),
                       lambda c: c["restart_probe"].update(reader=44, reader_start=EPOCH_NS+139),
                       lambda c: c["restart_probe"].update(pid=33),
                       lambda c: c["restart_probe"].update(loaded=999),
                       lambda c: c["restart_probe"].update(request_id="one"),
                       lambda c: c["restart_probe"].update(query_end_ns=EPOCH_NS+200),
                       lambda c: c["report"]["requests"].pop(-3),
                       lambda c: c["report"]["trials"][0]["nodes"][0].update(deleted_absent=0),
                       lambda c: c["events"][2].update(index_type="IVF_SQ")):
            case = restart_case()
            change(case)
            with self.assertRaises(InvalidEvidence):
                correlate(**case)

    def test_nanosecond_timestamps_and_strict_interval_boundaries(self):
        self.assertEqual(timestamp_ns("2025-01-01T00:00:00.000000001Z"), EPOCH_NS+1)
        self.assertEqual(timestamp_ns("2024-12-31T21:00:00.1-03:00"), EPOCH_NS+100_000_000)
        for bad in ("2025-01-01T00:00:00.001", "2025-01-01T00:00:00.0000000001Z",
                    "2025-01-01T00:00:00+07:60", "2025-01-01T00:00:00-24:00"):
            with self.subTest(timestamp=bad), self.assertRaises(InvalidEvidence):
                timestamp_ns(bad)
        events = [event(i, "ANNSubIndex") for i in (1, 11, 21, 23, 25, 35)]
        result = correlate(report(), events + [event(12), event(34)])
        self.assertEqual(result["plans_outside_requests"], 6)
        self.assertEqual(result["query_windows_with_plan"], 2)
        self.assertEqual(result["query_windows_with_ann"], 0)
        self.assertEqual([q["plans"][0]["timestamp_ns"] for q in result["queries"][:2]], [EPOCH_NS+12, EPOCH_NS+34])
        self.assertTrue(all(q["ann_operator"] == "not_observed" for q in result["queries"][:2]))

    def test_multiple_plans_and_index_opens_cannot_certify_final_path_or_persistence(self):
        opened = dict(timestamp=event(22)["timestamp"], target="lance::io_events", type="open_vector_index",
                      index_uuid="opened", index_type="IVF_SQ")
        plans = [event(3, "MaterializeIndex(ScalarIndexExec)"), event(13, "Projection(ANNSubIndex(ANNIVFPartition))"),
                 event(14), opened, event(27, "FakeANNSubIndex")]
        result = correlate(report(), plans)
        self.assertEqual(result["get_requests_with_scalar_operator"], [0])
        self.assertEqual(result["query_windows_with_ann"], 1)
        self.assertEqual(result["index_open_events"][0]["index_type"], "IVF_SQ")
        self.assertIsNone(result["index_open_events"][0]["request"])
        first, second = result["queries"][:2]
        self.assertEqual([p["event"] for p in first["plans"]], [1, 2])
        self.assertEqual((first["ann_operator"], second["ann_operator"]), ("observed", "not_observed"))
        self.assertEqual((first["request_id"], result["queries"][-1]["scope"]), ("one", "after_mutation"))
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(set(result["physical_index"].values()), {"unverified"})

    def test_untyped_logs_absent_logs_and_nonquery_activity_are_inconclusive(self):
        early = event(12, "ANNSubIndex")
        del early["type"]
        for events in ([], [early], [event(3, "ANNIVFPartition")]):
            result = correlate(report(), events)
            self.assertEqual(result["untyped_execution_events"], int(early in events))
            self.assertEqual(result["query_windows_with_plan"], 0)
            self.assertEqual(result["status"], "inconclusive")
            self.assertEqual([q["ann_operator"] for q in result["queries"]], ["unverified"] * 11)
        failed = correlate(report() | {"status": "failed"}, [event(15, "ANNSubIndex")])
        self.assertEqual(failed["status"], "failed")

    def test_rejects_ambiguous_request_windows_even_when_event_is_outside_overlap(self):
        for change in ({"end_ns": EPOCH_NS+12}, {"end_ns": 0}, {"node": "http://other"},
                       {"request_id": "one"}, {"retries": 1}, {"method": "GET"}, {"outcome": "unknown"}):
            data = report()
            data["requests"][0].update(change)
            with self.subTest(change=change), self.assertRaises(InvalidEvidence):
                correlate(data, [event(15, "ANNSubIndex")])
        for change in ({"concurrency": 2}, {"scope": "stable"}, {"scope": "after_mutation"}, {"samples": []},
                       {"scope": "tenth"}, {"top_k": 10},
                       {"mutations": []}, {"top_k": True}, {"top_k": 1.0}):
            data = report()
            data["trials"][0]["queries"][0].update(change)
            with self.subTest(change=change), self.assertRaises(InvalidEvidence):
                correlate(data, [event(15)])

    def test_serial_probe_order_and_query_ordinals_must_match(self):
        data = report()
        first = data["trials"][0]["queries"][0]["samples"][0]
        second = data["trials"][0]["queries"][1]["samples"][0]
        first["request_id"], second["request_id"] = "two", "one"
        with self.assertRaisesRegex(InvalidEvidence, "in order"):
            correlate(data, [event(15)])
        first["request_id"], second["request_id"] = "one", "two"
        for incorrect in (False, 0.0, 1, -1):
            first["query"] = incorrect
            with self.subTest(query=incorrect), self.assertRaises(InvalidEvidence):
                correlate(data, [event(15)])

    def test_top_k_plan_and_malformed_operator_lists(self):
        plan = "Projection(FilteredRead(SortExec(TopK)(ANNSubIndex(ANNIVFPartition))))"
        observed = correlate(report(), [event(16, plan), event(27, "Union(Scan,Filter(Scan))")])
        self.assertEqual(observed["query_windows_with_ann"], 1)
        for invalid in (plan[:-1], plan + ")", "A)(B", "A(B)(C)", "A()", "A(B,,C)", "A(,B)", "A(B,)", "A,B"):
            with self.subTest(summary=invalid), self.assertRaises(InvalidEvidence):
                correlate(report(), [event(16, invalid)])

    def test_rejects_unbound_query_samples_and_invalid_trace_counters(self):
        for rid in ("other", "two"):
            data = report()
            data["trials"][0]["queries"][0]["samples"][0]["request_id"] = rid
            with self.subTest(request_id=rid), self.assertRaises(InvalidEvidence):
                correlate(data, [event(15)])
        for change in ({"type": "other"}, {"target": "other"}, {"indices_loaded": True},
                       {"parts_loaded": -1}, {"plan_summary": ""}):
            with self.subTest(change=change), self.assertRaises(InvalidEvidence):
                correlate(report(), [event(15) | change])

    def test_offline_cli_hashes_both_sources_and_never_exports_endpoint_or_free_text(self):
        with TemporaryDirectory() as root:
            source, logs = Path(root) / "trial.json", Path(root) / "trial.events"
            source.write_text(json.dumps(report()))
            logs.write_text(json.dumps([event(18, "ANNSubIndexExec") | {"message": "private payload"}]))
            args = ["--isolated-same-host", str(source), str(logs)]
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(args), 1)
            result = json.loads(out.getvalue())
            self.assertEqual(result["report_sha256"], hashlib.sha256(source.read_bytes()).hexdigest())
            self.assertEqual(result["events_sha256"], hashlib.sha256(logs.read_bytes()).hexdigest())
            self.assertEqual(result["query_windows_with_ann"], 1)
            self.assertNotIn(NODE, out.getvalue())
            self.assertNotIn("private payload", out.getvalue())
            logs.write_text("not JSON")
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(args), 2)
            self.assertEqual(json.loads(out.getvalue())["status"], "invalid")
