"""Validate saved Iceberg catalog, maintenance, race and cross-engine results."""

from collections import Counter
import hashlib
import json
import re
from urllib.parse import urlsplit
from uuid import UUID

from protocol.cross_node import OWNER, origins
from protocol.evidence import positive_int
from .catalog import COMPACTION_REQUEST, EXPIRATION_REQUEST, operator_endpoints, seed_rows
from .smoke import SmokeFailure


def checksum(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def http_receipts(requests):
    return (len({r["operation_id"] for r in requests}) == len(requests)
            and all(r["operation_id"] and positive_int(r["status"]) and re.fullmatch("[0-9a-f]{64}", r["request_sha256"])
                    and not r.get("error") for r in requests))


def table_race_complete(data, requests, *, replay_only):
    """Reconstruct the race from the wire receipts, the write model and each node's readbacks."""
    from protocol.cross_node import require
    from protocol.tables.commits import validate_replay

    full = not replay_only
    if (data["scenario"] != ("replay" if replay_only else "full")
            or any(data.get(k) for k in ("primary_failure", "failed_readbacks", "reconciliation", "errors"))
            or data.get("reordered", False) is not full
            or replay_only and ("maintenance_race" in data or "maintenance_intent" in data)):
        return False
    count = len(data["endpoints"])
    require(count in (3, 4), "wrong node count")
    endpoints = origins(data["endpoints"], count)
    nodes = [url + "/iceberg" for url in endpoints]
    hosts = [urlsplit(url).netloc for url in endpoints]
    run, warehouse, ns = data["run_id"], data["warehouse"], data["namespace"]
    location = f"s3://{warehouse}/test-{run}/events"
    require(re.fullmatch("[a-f0-9]{32}", run) and ns == "s3chaos_" + run and location == data["location"]
            and str(UUID(data["table_uuid"])) == data["table_uuid"], "wrong table identity")
    namespaces = f"/iceberg/v1/{warehouse}/namespaces"
    namespace = namespaces + "/" + ns
    tables = namespace + "/tables"
    table = tables + "/events"
    require(http_receipts(requests), "missing or duplicate HTTP evidence")
    cursor = 0

    def batch(indices, method="GET", path=table, status=200):
        # Concurrent calls finish in either order. Each expected node must appear exactly once.
        nonlocal cursor
        group = requests[cursor:cursor + len(indices)]
        cursor += len(indices)
        require(Counter(r["node"] for r in group) == Counter(hosts[i] for i in indices)
                and all(r["method"] == method and r["path"] == path
                        and (status is None or r["status"] == status) for r in group), "unexpected REST exchange")
        by_node = {r["node"]: r for r in group}
        return [by_node[hosts[i]] for i in indices]

    snapshots = data["history"]
    seen, rows, files = set(), {}, {}
    head = None
    reads = []

    def change(row_id, value):
        nonlocal head
        snapshot = snapshots[len(seen)]
        sid = snapshot["id"]
        require(positive_int(sid) and sid not in seen and snapshot["parent"] == head, "invalid snapshot chain")
        if value is None:
            del rows[row_id], files[row_id]
        else:
            added, = set(snapshot["files"]).difference(files.values())
            require(row_id not in rows and added.startswith(location + "/data/") and added.endswith(".parquet"),
                    "incorrect data file")
            rows[row_id], files[row_id] = value, added
        require(snapshot["rows"] == [{"id": i, "value": rows[i]} for i in sorted(rows)]
                and all(positive_int(row["id"]) for row in snapshot["rows"])
                and snapshot["files"] == dict.fromkeys(files.values(), 1)
                and all(positive_int(n) for n in snapshot["files"].values()), "unexpected historical rows or files")
        seen.add(sid)
        head = sid

    def readback():
        batch(range(count))
        reads.append({"nodes": nodes, "snapshot_count": len(seen), "current": head})

    def digest(payload):
        return hashlib.sha256(json.dumps(payload, allow_nan=False).encode()).hexdigest()

    def concurrent(group):
        require(all(positive_int(r["start_ns"]) and positive_int(r["end_ns"]) and not r.get("error") for r in group)
                and max(r["start_ns"] for r in group) < min(r["end_ns"] for r in group), "calls did not overlap")

    keys, staged_ids = set(), set()
    rounds = [] if replay_only else [["append"] * 2, ["append"] * count, ["append", "overwrite"],
                                     ["append", "delete"], ["append", "schema"]]
    # Earlier reports have wire hashes but no copies of the per-writer staged requests.
    staged = ("maintenance_intent" in data or any("intents" in r or "retry_intents" in r
              or any("request_id" in a for a in r["attempts"]) for r in data["races"]))

    def receipt(record, wire, i, kind, number, intent):
        key, status = record["idempotency_key"], record["status"]
        require(record["node"] == nodes[i] and record["kind"] == kind and not record.get("error")
                and str(UUID(key)) == key and key not in keys and status == wire["status"]
                and record.get("request_id", wire.get("request_id")) == wire.get("request_id"),
                "writer receipt does not match request")
        keys.add(key)
        if status == 409:
            require("snapshot_id" not in record and all(r.get("error_type", "CommitFailedException")
                    == "CommitFailedException" for r in (record, wire)), "unrelated conflict")
        if staged:
            payload = intent["payload"]
            require(intent["kind"] == kind and intent["key"] == key and digest(payload) == wire["request_sha256"]
                    and intent["row"] == {"id": 1 if kind == "overwrite" else number, "value": f"writer-{number}"}
                    and payload["identifier"] == {"namespace": [ns], "name": "events"}
                    and {"type": "assert-table-uuid", "uuid": data["table_uuid"]} in payload["requirements"]
                    and {"type": "assert-ref-snapshot-id", "ref": "main", "snapshot-id": head} in payload["requirements"],
                    "staged request has a different target or base")
            additions = [u["snapshot"] for u in payload["updates"] if u["action"] == "add-snapshot"]
            require(len(additions) == {"append": 1, "delete": 1, "overwrite": 2, "schema": 0}[kind],
                    "wrong staged snapshot count")
            parent = head
            for j, snapshot in enumerate(additions, len(seen)):
                sid = snapshot["snapshot-id"]
                require(positive_int(sid) and sid not in staged_ids and snapshot["parent-snapshot-id"] == parent
                        and (sid == snapshots[j]["id"] if status == 200 else all(s["id"] != sid for s in snapshots)),
                        "incorrect staged ancestry or publication")
                staged_ids.add(sid)
                parent = sid
            require(status == 409 or parent == record["snapshot_id"], "incorrect staged head")

    def accepted(record, number):
        kind = record["kind"]
        if kind in ("delete", "overwrite"):
            change(2 if kind == "delete" else 1, None)
        if kind in ("append", "overwrite"):
            change(1 if kind == "overwrite" else number, f"writer-{number}")
        require(record["status"] == 200 and record["snapshot_id"] == head, "incorrect commit receipt")
        readback()

    batch([0], "POST", namespaces)
    batch([0], path=namespace)
    batch([0], "POST", tables)
    batch([0])
    for i in (1, 2):
        batch([0], "POST")
        change(i, f"initial-{i}")
    readback()
    for number, (trial, kinds) in enumerate(zip(data["races"], rounds, strict=True), 1):
        attempts, retries = trial["attempts"], trial["retries"]
        writers = range(len(kinds))
        require(trial["base"] == head and sorted(r["status"] for r in attempts) == [200] + [409] * (len(kinds) - 1),
                "expected one winner at the common base")
        concurrent(attempts)
        batch(writers)
        posts = batch(writers, "POST", status=None)
        intents = trial["intents"] if staged else [None] * len(kinds)
        for i, (record, wire, intent) in enumerate(zip(attempts, posts, intents, strict=True)):
            receipt(record, wire, i, kinds[i], number * 10 + i, intent)
        winner, = [i for i in writers if attempts[i]["status"] == 200]
        accepted(attempts[winner], number * 10 + winner)
        losers = [i for i in writers if i != winner]
        rebuilt = trial["retry_intents"] if staged else [None] * len(losers)
        for i, retry, intent in zip(losers, retries, rebuilt, strict=True):
            batch([i])
            post, = batch([i], "POST")
            require(post["request_sha256"] != posts[i]["request_sha256"], "retry reused a stale commit")
            receipt(retry, post, i, kinds[i], number * 10 + i, intent)
            accepted(retry, number * 10 + i)

    batch([0])
    intent, replay = data["replay"], data["replayed"]
    pending = data.get("unknown_result")
    if pending is None:
        original, = batch([0], "POST")
        require(original["request_sha256"] == digest(intent["payload"])
                and re.fullmatch(r"HTTP 200(, request_id=[A-Za-z0-9._:/+=-]{1,128})?", data["dropped_reply"]),
                "no accepted commit before the discarded response")
        change(70, "writer-70")
        readback()
        batch([1])
        # A separate resume process rechecks namespace ownership.
        if requests[cursor]["path"] == namespace:
            batch([0], path=namespace)
    else:
        require(pending in ("committed", "absent") and "dropped_reply" not in data, "invalid pending result")
        batch([0], path=namespace)
        batch([1])
        if pending == "committed":
            change(70, "writer-70")
            batch([1])
    readback()
    repeated, = batch([1], "POST")
    if pending == "absent":
        change(70, "writer-70")
        batch([1])
    validate_replay(data | {"phase": "prepared", "history": snapshots[:len(seen)]})
    rejected, = batch([2], "POST", status=422)
    altered = dict(intent["payload"], updates=[{"action": "set-properties", "updates": {"invalid-replay": "yes"}}])
    managed = f"s3://{warehouse}/.rustfs-table/warehouses/default/namespaces/{ns}/tables/events/metadata/"
    require(replay["status"] == 200 and replay["kind"] == "append" and not replay.get("error")
            and replay["node"] == nodes[1] and replay["snapshot_id"] == head
            and replay["idempotency_key"] == intent["key"] and intent["key"] not in keys
            and replay.get("request_id", repeated.get("request_id")) == repeated.get("request_id")
            and repeated["request_sha256"] == digest(intent["payload"])
            and rejected["request_sha256"] == digest(altered) and data["key_reuse_http_status"] == 422
            and rejected.get("error_type", "UnprocessableEntityException") == "UnprocessableEntityException"
            and data["pointer"].startswith((managed, location + "/metadata/"))
            and data["pointer"].endswith(".metadata.json"),
            "invalid replay evidence")
    keys.add(intent["key"])
    readback()
    batch(range(count))
    batch([2])
    batch([2], "POST")
    change(80, "after-replay")
    readback()
    if full:
        batch([0])
        concurrent(data["maintenance_race"])
        append, plan = data["maintenance_race"]
        calls = sorted(requests[cursor:cursor + 2], key=lambda r: r["path"])
        cursor += 2
        require([(r["method"], r["path"], r["node"], r["status"]) for r in calls] ==
                [("POST", table, hosts[0], 200), ("POST", table + "/maintenance/metadata", hosts[1], 200)],
                "missing concurrent maintenance plan")
        receipt(append, calls[0], 0, "append", 60, data.get("maintenance_intent"))
        planned = snapshots[len(seen) - 1] if plan["base"] == head else snapshots[len(seen)]
        require(plan["base"] in (head, append["snapshot_id"]) and positive_int(plan["files"]) and plan["files"] >= 2
                and plan["files"] == len(planned["files"]),
                "wrong maintenance base or file count")
        accepted(append, 60)
    batch([0], path=namespace)
    batch([0], path=tables)
    batch([0])
    for path in (table, namespace):
        batch([0], "DELETE", path, 204)
        batch([0], "HEAD", path, 404)
    return cursor == len(requests) and len(seen) == len(snapshots) and data["readbacks"] == reads


def _maintenance_snapshots(data):
    """Expiration removes the first snapshot, but its data file still belongs to the second."""
    expired = data["expired_snapshot"]
    retained, compacted = data["history"]
    rows = [{"id": i, "value": f"event_{i}"} for i in (1, 2)]
    seen = set()
    parent = None
    files = re.compile(re.escape(data["location"]) + r"/data/[\w.-]+\.parquet")
    for snapshot, expected in ((expired, rows[:1]), (retained, rows), (compacted, rows)):
        sid = snapshot["id"]
        inventory = snapshot["files"]
        if (not positive_int(sid) or sid in seen or snapshot["parent"] != parent
                or parent is not None and not positive_int(snapshot["parent"])
                or snapshot["rows"] != expected or not all(positive_int(r["id"]) for r in snapshot["rows"])
                or not all(files.fullmatch(path) and positive_int(count) for path, count in inventory.items())
                or sum(inventory.values()) != len(expected)):
            return False
        seen.add(sid)
        parent = sid
    before, after = retained["files"], compacted["files"]
    counts = data["compaction"]
    return (expired["files"].items() <= before.items() and data["shared_files_retained"] == sorted(expired["files"])
            and positive_int(counts["files_before"]) and positive_int(counts["files_after"])
            and counts["files_before"] == len(before) and counts["files_after"] == len(after)
            and len(after) < len(before) and before.keys().isdisjoint(after))


def maintenance_complete(data, history):
    """Recheck both committed maintenance operations, their reloads and the owned fixture's removal."""
    try:
        failures = ("primary_failure", "failure", "cleanup_failure", "error", "actual_scan_exception")
        if (data["case"] != "maintenance" or data["status"] != "passed" or data["phase"] != "finished"
                or data["cleanup"] != "passed" or any(data.get(k) for k in failures) or not http_receipts(history)):
            return False
        endpoint, = origins(data["endpoints"], 1)
        host = urlsplit(endpoint).netloc
        run, bucket, ns = data["run_id"], data["warehouse"], data["namespace"]
        location = f"s3://{bucket}/test-{run}/events"
        if (not re.fullmatch("[a-f0-9]{32}", run) or ns != "s3chaos_" + run
                or not re.fullmatch("[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket)
                or data["prefix"] != f"test-{run}/" or data["location"] != location
                or str(UUID(data["table_uuid"])) != data["table_uuid"] or not _maintenance_snapshots(data)):
            return False

        # RustFS can publish a manifest under the table or in the catalog's managed metadata directory.
        managed = re.escape(f"s3://{bucket}/.rustfs-table/warehouses/") + r"[\w-][\w.-]*/namespaces/" + ns + "/tables/events"
        manifest = rf"({re.escape(location)}|{managed})/metadata/[\w.-]+\.avro"
        if data["compaction_manifest_scheme"] != "s3" or not re.fullmatch(manifest, data["compaction_manifest_list"]):
            return False

        namespaces = f"/iceberg/v1/{bucket}/namespaces"
        namespace = namespaces + "/" + ns
        tables = namespace + "/tables"
        table = tables + "/events"
        maintenance = table + "/maintenance/metadata"
        expected = [("POST", namespaces, 200), ("GET", namespace, 200), ("POST", tables, 200),
                    ("GET", table, 200), ("POST", table, 200), ("POST", table, 200), ("GET", table, 200)]
        for body in (EXPIRATION_REQUEST, COMPACTION_REQUEST):
            if history[len(expected)]["request_sha256"] != hashlib.sha256(json.dumps(body).encode()).hexdigest():
                return False
            expected += [("POST", maintenance, 200), ("GET", table, 200)]
        expected += [("GET", namespace, 200), ("GET", tables, 200), ("GET", table, 200),
                     ("DELETE", table, 204), ("HEAD", table, 404),
                     ("DELETE", namespace, 204), ("HEAD", namespace, 404)]
        return ([(r["method"], r["path"], r["status"]) for r in history] == expected
                and len({r["request_id"] for r in history}) == len(history)
                and all(r["node"] == host and isinstance(r["operation_id"], str)
                        and isinstance(r["request_id"], str) and r["request_id"] for r in history))
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure):
        return False


def engines_complete(data):
    engines = data["engines"]
    ids = {data["table_uuid"]} | {e["created_table_uuid"] for e in engines.values()}
    history = data["history"]
    writers = [h["writer"] for h in history]
    snapshots = {h["id"] for h in history}
    if (set(engines) != {"duckdb", "spark", "trino"} or len(ids) != 4 or not all(ids)
            or [h["rows"] for h in history] != [2, 3, 4, 5] or writers[0] != "pyiceberg"
            or set(writers[1:]) != set(engines) or len(snapshots) != 4 or not all(map(positive_int, snapshots))):
        return False
    checks = [{"writer": h["writer"], "rows": h["rows"]} for h in history]
    for name, engine in engines.items():
        initial = engine["initial_snapshots"]
        if not engine["version"] or engine["checks"] != checks:
            return False
        if name == "trino":
            if len(initial) != 1 or not positive_int(initial[0]):
                return False
        elif initial != []:
            return False
    return True


def engine_exchanges(data, requests):
    """Match the pinned PyIceberg client's catalog operations, including each engine's empty table."""
    if not http_receipts(requests) or len({r["request_id"] for r in requests}) != len(requests):
        return False
    host = urlsplit(data["endpoints"][0]).netloc
    namespaces = f"/iceberg/v1/{data['warehouse']}/namespaces"
    namespace = namespaces + "/" + data["namespace"]
    tables = namespace + "/tables"
    events = tables + "/events"
    # The initial append, schema rename and partition evolution each publish a commit.
    expected = [("POST", namespaces, 200), ("GET", namespace, 200), ("POST", tables, 200),
                ("GET", events, 200)] + [("POST", events, 200)] * 3
    expected.extend(("GET", events, 200) for _ in data["history"])

    def verify_drop(path):
        expected.extend([("DELETE", path, 204), ("HEAD", path, 404)])

    for item in data["history"][1:]:
        created = tables + "/" + item["writer"] + "_created"
        expected.append(("GET", created, 200))
        verify_drop(created)
    expected.extend([("GET", namespace, 200), ("GET", tables, 200), ("GET", events, 200)])
    verify_drop(events)
    verify_drop(namespace)
    return (all(r["node"] == host and r["request_id"] for r in requests)
            and [(r["method"], r["path"], r["status"]) for r in requests] == expected)


def publication_complete(data, requests, *, scheduled):
    """Bind the table import and rollback observations to the exact catalog mutations."""
    checks = {"catalog/import", "catalog/rollback", "metadata-location/republish"}
    if (not scheduled and "metadata_publication" not in data and "table_import" not in data
            and not checks.intersection(data.get("native_checks", []))):
        return True  # Historical reports predate these extensions.
    if not checks.issubset(data["native_checks"]):
        return False
    imported, publication = data["table_import"], data["metadata_publication"]
    first, second = imported["reads"]
    rows = publication["revisions"]
    if (imported["status"] != "passed" or publication["status"] != "passed"
            or first != second or not first["table_id"] or not positive_int(first["generation"])
            or first["snapshot"] != data["history"][1]["id"] or publication["stale_http_status"] != 409
            or [r["stage"] for r in rows] != ["original", "property", "rollback", "republished"]
            or any(r["snapshot"] != data["history"][-1]["id"] or not positive_int(r["generation"]) for r in rows)
            or any(r["generation"] != rows[0]["generation"] + i for i, r in enumerate(rows))):
        return False
    a, b, back, final = [r["location"] for r in rows]
    warehouse, namespace = data["warehouse"], data["namespace"]
    prefix = f"/iceberg/v1/{warehouse}/namespaces/{namespace}/tables/events/"
    if (a != back or b != final or a == b
            or any(not path.startswith(f"s3://{warehouse}/") or f"/{namespace}/tables/events/metadata/" not in path
                   for path in [a, b, imported["metadata_location"]])):
        return False
    paths = {prefix + op for op in ("catalog/import", "catalog/rollback", "metadata-location")}
    indices = [i for i, r in enumerate(requests) if r["method"] in ("PUT", "POST") and r["path"] in paths]
    calls = [requests[i] for i in indices]
    if [(r["method"], r["path"][len(prefix):], r["status"]) for r in calls] != [
            ("POST", "catalog/import", 200), ("POST", "catalog/import", 200),
            ("PUT", "metadata-location", 409), ("POST", "catalog/rollback", 200),
            ("PUT", "metadata-location", 409), ("PUT", "metadata-location", 200)]:
        return False
    payload = {"metadata-location": imported["metadata_location"], "properties": {OWNER: data["run_id"]}}
    digest = hashlib.sha256(json.dumps(payload).encode()).hexdigest()
    table = prefix.rstrip("/")
    tables = table.removesuffix("/events")
    ns = tables.removesuffix("/tables")
    trace = [(r["method"], r["path"], r["status"]) for r in requests]
    for i in indices[:2]:
        if trace[i+1:i+4] != [("GET", table, 200), ("GET", prefix+"catalog/export", 200), ("GET", tables, 200)]:
            return False
    for i in (indices[3], indices[5]):
        if trace[i+1:i+3] != [("GET", table, 200), ("GET", prefix+"metadata-location", 200)]:
            return False
    return (http_receipts(requests) and len({r["request_id"] for r in requests}) == len(requests)
            and all(r["request_id"] for r in requests)
            and all(r["node"] == urlsplit(data["endpoints"][0]).netloc for r in calls)
            and all(r["error_type"] == "CommitFailedException" for r in calls if r["status"] == 409)
            and calls[0]["request_sha256"] == calls[1]["request_sha256"] == digest
            and trace[-4:] == [("DELETE", table, 204), ("HEAD", table, 404),
                               ("DELETE", ns, 204), ("HEAD", ns, 404)])


def _operator_exchanges(data, requests, hosts):
    """Match every operator exchange. Only the four concurrent snapshot loads may finish out of order."""
    root = f"/iceberg/v1/{data['warehouse']}"
    catalog = root + "/catalog/"
    namespaces = root + "/namespaces"
    namespace = namespaces + "/" + data["namespace"]
    witness = namespace + "_restore"
    tables = namespace + "/tables"
    table = tables + "/events"
    directory = catalog + "directory"
    backup, bridge = data["backup"], data["bridge"]
    identity = {"backup-id": backup["backup_id"]}
    cursor = 0

    def call(node, method, path, status=200, *, digest=None):
        nonlocal cursor
        receipt = requests[cursor]
        cursor += 1
        if (receipt["method"], receipt["path"], receipt["node"], receipt["status"]) != (method, path, hosts[node], status):
            raise ValueError("missing or out-of-order operator receipt")
        if digest and receipt["request_sha256"] != digest:
            raise ValueError("operator request body differs")
        errors = {400: "BadRequestException", 409: "CommitFailedException"}
        if status in errors and receipt["error_type"] != errors[status]:
            raise ValueError("wrong operator rejection")
        return receipt["request_sha256"]

    def digest(payload):
        return hashlib.sha256(json.dumps(payload).encode()).hexdigest()

    def readback():
        group = requests[cursor:cursor + 4]
        if Counter(r["node"] for r in group) != Counter(hosts):
            raise ValueError("incomplete four-node table read")
        for receipt in group:
            call(hosts.index(receipt["node"]), "GET", table)

    def remove_witness():
        call(0, "GET", witness)
        call(0, "DELETE", witness, 204)
        call(0, "HEAD", witness, 404)

    def visible(node):
        call(node, "GET", tables)
        for index in range(4):
            call(index, "HEAD", table, 204)
        readback()

    for index in range(4):
        call(index, "GET", namespaces)
        call(index, "GET", directory)
    call(0, "POST", namespaces)
    call(0, "GET", namespace)
    call(0, "POST", tables)
    for method in ("GET", "POST", "POST", "GET", "GET", "POST", "GET"):
        call(0, method, table)
    for index in (0, 1):
        call(index, "POST", catalog + "warehouse-index/backfill", 204)
        call(2, "GET", table)
    if "directory_scans" in data:
        for cancel in (True, False):
            call(0, "POST", directory)
            call(1, "GET", directory)
            if not cancel:
                for i in range(len(data["directory_scans"])):
                    call((i + 1) % 4, "POST", directory)
                call(2, "GET", directory)
                visible(3)
            call(3, "DELETE", directory)
            call(0, "GET", directory)
    visible(1)

    call(0, "POST", namespaces)
    call(0, "POST", catalog + "backup", digest=digest({}))
    call(1, "POST", catalog + "backup/export", digest=digest(identity))
    call(0, "GET", table)
    remove_witness()
    bad = call(2, "POST", catalog + "backup/import", 400)
    if bad == backup["artifact_sha256"]:
        return False
    for index in (2, 3):
        call(index, "POST", catalog + "backup/import", digest=backup["artifact_sha256"])
        call(index, "HEAD", witness, 404)
    call(0, "POST", catalog + "backup/export", digest=digest(identity))
    bad = call(1, "POST", catalog + "backup/prepare", 400)
    prepared = call(2, "POST", catalog + "backup/prepare")
    if bad == prepared:
        return False
    call(3, "POST", catalog + "backup/prepare", digest=prepared)
    call(3, "HEAD", witness, 404)
    for index in (1, 2):
        call(index, "POST", catalog + "restore", digest=digest(
            {**identity, "restore-id": data["run_id"], "allow-replace": False}))
    for index in range(4):
        call(index, "GET", witness)
        call(index, "GET", table + "/refs")
    readback()
    call(0, "HEAD", witness, 204)
    remove_witness()

    external = table + "/catalog/external"
    pointer = table + "/metadata-location"
    for method in ("GET", "POST", "GET"):
        call(0, method, table)
    call(0, "GET", pointer)
    call(0, "POST", table + "/catalog/rollback")
    call(1, "GET", pointer)
    source = {"catalog": "glue", "external-namespace": data["namespace"], "external-table": "events",
              "external-table-uuid": data["table_uuid"], "metadata-location": bridge["after"]}
    for index in (0, 1):
        call(index, "PUT", external, digest=digest(source))
        call(2, "GET", external)
        call(3, "GET", pointer)
    sync = call(2, "POST", external + "/sync")
    call(3, "GET", pointer)
    call(0, "POST", external + "/sync", 409, digest=sync)
    call(1, "GET", pointer)
    call(3, "GET", external)
    call(0, "GET", table)
    readback()

    path = table + "/maintenance/"
    job = "jobs/" + data["maintenance_job"]["job"]
    for method, suffix in (("GET", "config"), ("PUT", "config"), ("POST", "scheduler/run"),
                           ("POST", job + "/quarantine"), ("GET", job), ("POST", "worker/run"),
                           ("GET", job), ("PUT", "config")):
        call(0, method, path + suffix)
    call(1, "GET", path + job)
    heartbeat = data["maintenance_job"]["heartbeat_sha256"]
    if not re.fullmatch("[a-f0-9]{64}", heartbeat) or heartbeat in (hashlib.sha256(b"").hexdigest(), digest({})):
        return False
    call(2, "POST", path + job + "/heartbeat", 409, digest=heartbeat)
    call(3, "GET", path + job)
    readback()
    for target in (namespace, tables, table):
        call(0, "GET", target)
    for target in (table, namespace):
        call(0, "DELETE", target, 204)
        call(0, "HEAD", target, 404)
    return cursor == len(requests)


def seeded_table_complete(data, requests, case, readback_count):
    """Check a generated table with two immutable snapshots read through all four nodes."""
    failures = ("primary_failure", "failure", "cleanup_failure", "operator_cleanup_failure", "failed_readbacks", "error")
    if (data["case"] != case or data["status"] != "passed" or data["phase"] != "finished"
            or data["cleanup"] != "passed" or any(data.get(k) for k in failures) or not http_receipts(requests)
            or len({r["request_id"] for r in requests}) != len(requests)
            or not all(isinstance(r["request_id"], str) and r["request_id"] for r in requests)):
        return False
    return two_snapshot_history(data, operator_endpoints(data["endpoints"]), readback_count)


def two_snapshot_history(data, endpoints, readback_count):
    run, bucket, ns = data["run_id"], data["warehouse"], data["namespace"]
    location = f"s3://{bucket}/test-{run}/events"
    if (not re.fullmatch("[a-f0-9]{32}", run) or ns != "s3chaos_" + run
            or not re.fullmatch("[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket)
            or data["prefix"] != f"test-{run}/" or data["location"] != location
            or str(UUID(data["table_uuid"])) != data["table_uuid"]):
        return False
    first, second = data["history"]
    rows = seed_rows(data)
    for snapshot, count in ((first, 1), (second, 2)):
        if (not positive_int(snapshot["id"]) or snapshot["rows"] != rows[:count]
                or len(snapshot["files"]) != count or not all(
                    re.fullmatch(re.escape(location) + r"/data/[\w.-]+\.parquet", uri) and n == 1 and positive_int(n)
                    for uri, n in snapshot["files"].items())):
            return False
    read = {"nodes": [e + "/iceberg" for e in endpoints], "snapshot_count": 2, "current": second["id"]}
    if (first["parent"] is not None or second["parent"] != first["id"] or first["id"] == second["id"]
            or not first["files"].items() <= second["files"].items()
            or data["readbacks"] != [read] * readback_count):
        return False
    return True


def operators_complete(data, requests, *, scheduled):
    """Check the isolated warehouse, repaired file, snapshots and node-specific operation history."""
    try:
        directory = "directory_scans" in data
        if data["operator_cleanup"] != {"directory": "passed" if directory else "not_run", "witness": "passed"}:
            return False
        if scheduled and not directory:
            return False
        if directory:
            scans = data["directory_scans"]
            if (not 1 <= len(scans) <= 32 or not all(type(n) is int and 0 <= n <= 128 for n in scans)
                    or not sum(scans)):
                return False

        if not seeded_table_complete(data, requests, "operators", 5 if directory else 4):
            return False
        first = data["history"][0]
        endpoints, ns, bucket = operator_endpoints(data["endpoints"]), data["namespace"], data["warehouse"]
        backup, bridge, job = data["backup"], data["bridge"], data["maintenance_job"]
        revisions = data["metadata_revisions"]
        if (len(revisions) != 4 or bridge["before"] not in revisions or bridge["after"] in revisions
                or not all(uri.startswith(f"s3://{bucket}/") and f"/{ns}/tables/events/metadata/" in uri
                           and positive_int(item["size_bytes"]) and re.fullmatch("[a-f0-9]{64}", item["sha256"])
                           for uri, item in revisions.items())):
            return False
        prepared = backup["prepared"]
        if (not all(re.fullmatch("[a-f0-9]{64}", h) for h in (backup["backup_id"], backup["artifact_sha256"],
                                                             backup["catalog_fingerprint"], prepared["sha256"]))
                or backup["catalog_fingerprint"] != backup["restored_fingerprint"]
                or f"s3://{bucket}/{prepared['object']}" not in first["files"]
                or not positive_int(prepared["size_bytes"]) or not positive_int(backup["verified_bytes"])
                or backup["verified_bytes"] <= prepared["size_bytes"] + sum(r["size_bytes"] for r in revisions.values())
                or backup["object_count"] < 4 or not positive_int(backup["verified_object_count"])
                or backup["verified_object_count"] < 10
                or not positive_int(bridge["generation"]) or bridge["synced_generation"] != bridge["generation"] + 1
                or bridge["before"] == bridge["after"]
                or not all(uri.startswith(f"s3://{bucket}/") and f"/{ns}/tables/events/metadata/" in uri
                           for uri in (bridge["before"], bridge["after"]))
                or not re.fullmatch("[A-Za-z0-9_-]+", job["job"]) or job["status"] != "SUCCESSFUL"
                or job["late_heartbeat"] != 409 or not positive_int(job["audit_events"])):
            return False
        return _operator_exchanges(data, requests, [urlsplit(e).netloc for e in endpoints])
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure):
        return False
