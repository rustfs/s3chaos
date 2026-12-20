"""Offline evidence for three-node and four-node Iceberg conflict and replay runs."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from protocol import qualification as q


def report(count=3, *, replay=False, pending=None):
    run, table_uuid = uuid4().hex, str(uuid4())
    endpoints = [f"http://n{i}:9000" for i in range(count)]
    nodes = [url + "/iceberg" for url in endpoints]
    ns = "s3chaos_" + run
    root = "/iceberg/v1/warehouse/namespaces"
    namespace = root + "/" + ns
    table = namespace + "/tables/events"
    location = f"s3://warehouse/test-{run}/events"
    requests, snapshots, checks, races = [], [], [], []
    data = dict(case="race", status="passed", phase="finished", cleanup="passed", endpoints=endpoints,
                scenario="replay" if replay else "full", table_uuid=table_uuid, warehouse="warehouse",
                namespace=ns, run_id=run, location=location, requests=requests, history=snapshots,
                readbacks=checks, races=races)
    current, rows, files = None, {}, {}

    def http(i=0, method="GET", path=table, status=200, body=None):
        raw = json.dumps(body).encode() if body is not None else b""
        requests.append(dict(operation_id=uuid4().hex, method=method, node=f"n{i}:9000", path=path, status=status,
                             request_sha256=hashlib.sha256(raw).hexdigest()))

    def snapshot(row_id, value):
        nonlocal current
        parent, current = current, 1000 + len(snapshots)
        if value is None:
            del files[row_id], rows[row_id]
        else:
            files[row_id] = f"{location}/data/{current}.parquet"
            rows[row_id] = value
        snapshots.append(dict(id=current, parent=parent, files=dict.fromkeys(files.values(), 1),
                              rows=[dict(id=i, value=rows[i]) for i in sorted(rows)]))

    def readback():
        for i in reversed(range(count)):
            http(i)
        checks.append(dict(nodes=list(nodes), snapshot_count=len(snapshots), current=current))

    def post(i, kind, number, status):
        key = str(uuid4())
        ids = [] if kind == "schema" else [1000 + len(snapshots) if status == 200 else 10000 + 10 * number]
        if kind == "overwrite":
            ids.append(ids[0] + 1)
        payload = {"identifier": {"namespace": [ns], "name": "events"},
                   "requirements": [{"type": "assert-table-uuid", "uuid": table_uuid},
                                    {"type": "assert-ref-snapshot-id", "ref": "main", "snapshot-id": current}],
                   "updates": [{"action": "add-snapshot", "snapshot": {"snapshot-id": sid, "parent-snapshot-id": base}}
                               for sid, base in zip(ids, [current] + ids)]}
        intent = dict(key=key, kind=kind, payload=payload,
                      row=dict(id=1 if kind == "overwrite" else number, value=f"writer-{number}"))
        receipt = dict(node=nodes[i], kind=kind, idempotency_key=key, status=status, start_ns=1, end_ns=10)
        if status == 200:
            receipt["snapshot_id"] = ids[-1] if ids else current
        http(i, "POST", status=status, body=payload)
        return receipt, intent

    def commit(number, kind):
        if kind == "overwrite":
            snapshot(1, None)
            snapshot(1, f"writer-{number}")
        elif kind == "append":
            snapshot(number, f"writer-{number}")
        elif kind == "delete":
            snapshot(2, None)
        readback()

    http(0, "POST", root, body={"namespace": [ns]})
    http(path=namespace)
    http(0, "POST", namespace + "/tables", body={"name": "events"})
    http()
    for i in (1, 2):
        http(0, "POST", body={"seed": i})
        snapshot(i, f"initial-{i}")
    readback()
    if not replay:
        data["reordered"] = True
        peers = [["append"], ["append"] * (count - 1), ["overwrite"], ["delete"], ["schema"]]
        for number, others in enumerate(peers, 1):
            trial = dict(base=current, attempts=[], retries=[], intents=[], retry_intents=[])
            races.append(trial)
            for i in range(len(others) + 1):
                http(i)
            for i, kind in enumerate(["append"] + others):
                ack, staged = post(i, kind, number * 10 + i, 409 if i else 200)
                trial["attempts"].append(ack)
                trial["intents"].append(staged)
            commit(number * 10, "append")
            for i, kind in enumerate(others, 1):
                http(i)
                ack, staged = post(i, kind, number * 10 + i, 200)
                trial["retries"].append(ack)
                trial["retry_intents"].append(staged)
                commit(number * 10 + i, kind)

    http()
    key, sid = str(uuid4()), 1000 + len(snapshots)
    payload = {"identifier": {"namespace": [ns], "name": "events"},
               "requirements": [{"type": "assert-table-uuid", "uuid": table_uuid},
                                {"type": "assert-ref-snapshot-id", "ref": "main", "snapshot-id": current}],
               "updates": [{"action": "add-snapshot", "snapshot": {"snapshot-id": sid, "parent-snapshot-id": current,
                             "manifest-list": location + "/metadata/snap-test.avro",
                             "summary": {"operation": "append", "added-records": "1"}}},
                           {"action": "set-snapshot-ref", "ref-name": "main", "snapshot-id": sid, "type": "branch"}]}
    data.update(replay=dict(kind="append", key=key, payload=payload, row=dict(id=70, value="writer-70")),
                replayed=dict(kind="append", status=200, node=nodes[1], snapshot_id=sid, idempotency_key=key),
                pointer=location + "/metadata/" + key + ".metadata.json", key_reuse_http_status=422)
    if pending:
        data["unknown_result"] = pending
        http(path=namespace)
        http(1)
        if pending == "committed":
            snapshot(70, "writer-70")
            http(1)
    else:
        data["dropped_reply"] = "HTTP 200"
        http(0, "POST", body=payload)
        snapshot(70, "writer-70")
        readback()
        http(1)
    readback()
    http(1, "POST", body=payload)
    if pending == "absent":
        snapshot(70, "writer-70")
        http(1)
    http(2, "POST", status=422, body=dict(payload, updates=[
        {"action": "set-properties", "updates": {"invalid-replay": "yes"}}]))
    readback()
    for i in range(count):
        http(i)
    http(2)
    http(2, "POST", body={"continued": True})
    snapshot(80, "after-replay")
    readback()
    if not replay:
        http()
        plan = dict(base=current, files=len(files), start_ns=1, end_ns=5)
        http(1, "POST", table + "/maintenance/metadata", body={"compaction": {}})
        append, data["maintenance_intent"] = post(0, "append", 60, 200)
        data["maintenance_race"] = [append, plan]
        commit(60, "append")
    http(path=namespace)
    http(path=namespace + "/tables")
    http()
    for target in (table, namespace):
        http(0, "DELETE", target, 204)
        http(0, "HEAD", target, 404)
    return data


class TableEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.cases = q.catalog()
        self.path = Path(self.enterContext(TemporaryDirectory())) / "report.json"

    def status(self, data):
        self.path.write_text(json.dumps(data))
        row, = q.inspect(self.path, self.cases)["cases"]
        return row["id"], row["status"]

    def test_complete_runs_and_separate_replay(self):
        for n in (3, 4):
            self.assertEqual(self.status(report(n)), ("tables-race", "passed"))
        for pending in (None, "absent", "committed"):
            data = report(replay=True, pending=pending)
            self.assertEqual(self.status(data), ("tables-replay", "passed"))
            self.assertEqual(q.review(self.cases["tables-race"], self.path, 0)["status"], "incomplete")
        legacy = report()
        for race in legacy["races"]:
            del race["intents"], race["retry_intents"]
        del legacy["maintenance_intent"]
        self.assertEqual(self.status(legacy), ("tables-race", "passed"))

    def test_failed_readbacks_cannot_be_relabelled_as_success(self):
        data = report()
        data["failed_readbacks"] = [{"failures": [{"error": "OSError"}]}]
        self.assertEqual(self.status(data)[1], "incomplete")
        data.update(races=[{}], replayed={"status": 200})
        self.assertEqual(self.status(data)[1], "incomplete")
        del data["failed_readbacks"]
        self.assertEqual(self.status(data)[1], "incomplete")
        self.assertFalse(q.complete(self.cases["tables-race"], data, data["requests"]))

    def test_race_requires_independent_consistent_evidence(self):
        valid = report()
        for name, mutate in [
            ("missing round", lambda d: d["races"].pop()),
            ("duplicate node", lambda d: d["endpoints"].__setitem__(1, d["endpoints"][0])),
            ("different base", lambda d: d["races"][1].update(base=7)),
            ("no overlap", lambda d: d["races"][0]["attempts"][1].update(start_ns=10)),
            ("second winner", lambda d: d["races"][0]["attempts"][1].update(status=200)),
            ("wrong actor", lambda d: d["races"][2]["attempts"][1].update(node="http://other/iceberg")),
            ("wrong write", lambda d: d["races"][2]["attempts"][1].update(kind="append")),
            ("staged change", lambda d: d["races"][2]["intents"][1]["payload"].update(updates=[])),
            ("missing retry", lambda d: d["races"][0]["retries"].clear()),
            ("reordered retry", lambda d: d["races"][1]["retries"].reverse()),
            ("wrong retry head", lambda d: d["races"][3]["retries"][0].update(snapshot_id=1)),
            ("wrong retry status", lambda d: d["races"][0]["retries"][0].update(status=503)),
            ("missing wire retry", lambda d: d["requests"].pop(17)),
            ("bad wire status", lambda d: d["requests"][11].update(status=503)),
            ("missing snapshot", lambda d: d["history"].pop(3)),
            ("wrong ancestry", lambda d: d["history"][5].update(parent=1)),
            ("extra snapshot", lambda d: d["history"].append(d["history"][-1])),
            ("repeated ID", lambda d: d["history"][6].update(id=d["history"][5]["id"])),
            ("wrong rows", lambda d: d["history"][1]["rows"][0].update(value="changed")),
            ("missing file", lambda d: d["history"][-1]["files"].popitem()),
            ("missing readback", lambda d: d["readbacks"].pop()),
            ("incomplete readers", lambda d: d["readbacks"][4]["nodes"].pop()),
            ("stale read", lambda d: d["readbacks"][-1].update(current=7)),
            ("wrong maintenance", lambda d: d["maintenance_race"][1].update(base=1)),
            ("wrong candidate count", lambda d: d["maintenance_race"][1].update(files=100)),
            ("hidden worker failure", lambda d: d.update(primary_failure="failed")),
            ("ignored reconciliation", lambda d: d.update(reconciliation=[{"status": "failed"}])),
        ]:
            with self.subTest(name=name):
                data = deepcopy(valid)
                mutate(data)
                self.assertEqual(self.status(data)[1], "incomplete")

    def test_replay_needs_original_current_and_changed_request(self):
        valid = report(replay=True)
        for name, mutate in [
            ("no response", lambda d: d.pop("dropped_reply")),
            ("wrong replay key", lambda d: d["replayed"].update(idempotency_key=str(uuid4()))),
            ("wrong replay node", lambda d: d["replayed"].update(node="http://n0:9000/iceberg")),
            ("wrong replay head", lambda d: d["replayed"].update(snapshot_id=1)),
            ("wrong replay UUID", lambda d: d.update(table_uuid=str(uuid4()))),
            ("wrong metadata target", lambda d: d.update(pointer="s3://warehouse/other/metadata/1.metadata.json")),
            ("different body", lambda d: d["requests"][18].update(request_sha256="d"*64)),
            ("accepted change", lambda d: d["requests"][19].update(status=200)),
            ("missing continuation", lambda d: d["history"].pop()),
            ("missing deletion", lambda d: d["requests"].pop()),
        ]:
            with self.subTest(name=name):
                data = deepcopy(valid)
                mutate(data)
                self.assertEqual(self.status(data)[1], "incomplete")


class PublicationTests(unittest.TestCase):
    def test_import_rollback_and_republication_require_independent_receipts(self):
        prefix = "s3://test/encoded/namespace/tables/events/metadata/"
        key = "/iceberg/v1/test/namespaces/namespace/tables/events/"
        imported = dict(table_id="id", generation=1, snapshot=2)
        stages = ["original", "property", "rollback", "republished"]
        rows = [dict(stage=stage, location=prefix + ("a" if i % 2 == 0 else "b"), generation=6+i, snapshot=3)
                for i, stage in enumerate(stages)]
        data = dict(run_id='trial', warehouse="test", namespace="namespace", endpoints=["http://one"],
                    history=[dict(id=i) for i in (1, 2, 3)],
                    native_checks=["catalog/import", "catalog/rollback", "metadata-location/republish"],
                    table_import=dict(status="passed", reads=[imported, imported.copy()], metadata_location=prefix+"seed"),
                    metadata_publication=dict(status="passed", stale_http_status=409, revisions=rows))
        paths = ["catalog/import"] * 2 + ["metadata-location", "catalog/rollback"] + ["metadata-location"] * 2
        requests = [dict(method="PUT" if op == "metadata-location" else "POST", path=key+op, node="one",
                         request_id=str(i), operation_id=str(i), request_sha256="d"*64,
                         status=409 if i in (2, 4) else 200, error_type="CommitFailedException" if i in (2, 4) else None)
                    for i, op in enumerate(paths)]
        payload = {"metadata-location": prefix+"seed", "properties": {"s3chaos-owner": "trial"}}
        for r in requests[:2]:
            r["request_sha256"] = hashlib.sha256(json.dumps(payload).encode()).hexdigest()
        mutations, requests = requests, []
        table = key.rstrip("/")
        tables = table.removesuffix("/events")

        def record(op, path, status):
            uid = f"read-{len(requests)}"
            requests.append(dict(operation_id=uid, request_id=uid, method=op, path=path,
                                 status=status, request_sha256="b"*64))

        for i, r in enumerate(mutations):
            requests.append(r)
            if i in (0, 1):
                for path in [table, key+"catalog/export", tables]:
                    record("GET", path, 200)
            if i in (3, 5):
                record("GET", table, 200)
                record("GET", key+"metadata-location", 200)
        for path in [table, tables.removesuffix("/tables")]:
            record("DELETE", path, 204)
            record("HEAD", path, 404)
        self.assertTrue(q.publication_complete(data, requests, scheduled=True))
        self.assertTrue(q.publication_complete({}, [], scheduled=False))
        self.assertFalse(q.publication_complete({"native_checks": []}, [], scheduled=True))
        for i in range(len(requests)):
            self.assertFalse(q.publication_complete(data, requests[:i]+requests[i+1:], scheduled=True))
        for target, changes in [(rows[2], dict(location=prefix+"b")), (rows[1], dict(generation=6)),
                                (rows[3], dict(snapshot=4)), (imported, dict(table_id="other")),
                                (data["table_import"], dict(metadata_location=prefix+"wrong")),
                                (mutations[4], dict(status=200)), (mutations[1], dict(request_sha256="c"*64)),
                                (mutations[3], dict(node="two")), (mutations[2], dict(error_type="InvalidRequest"))]:
            saved = target.copy()
            target.update(changes)
            self.assertFalse(q.publication_complete(data, requests, scheduled=True))
            target.update(saved)


if __name__ == "__main__":
    unittest.main()
