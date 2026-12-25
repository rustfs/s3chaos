"""Exercise adaptive indexes, snapshot pagination and physical bucket retirement on four private disks."""

from bisect import bisect_left
from collections import Counter
import hashlib
import json
import os
import re
import sys
import time

from . import activity, lance_evidence, recovery
from .concurrency import READ, ranked, snapshot
from .qualification import require
from .recall import distances, score
from .quality import Dataset, adaptive_plan
from .serial_evidence import require as verify
from .smoke import check_vectors, same_value, vector


CASE = "vectors-storage"
PREFIX = "s3chaos-vf-"
PHASES = ("seed", "optimize-flat", "read-flat", "optimize-sq", "read-sq", "retire")
ROWS = (1024, 25000)
DIMENSION = 16
LOG_LEVEL = "warn,lance::execution=info,lance::io_events=info,rustfs_table_catalog::maintenance=debug"
MAX_BYTES = 6 * 1024**3
# Periodic discovery runs every 300 seconds with up to 30 seconds of jitter.
POLL_LIMIT = 210
RETIREMENT_LIMIT = 210
INTERMEDIATE_LIMIT = 660
# 180 objects need at least six passes at 32 objects per discovery page, plus directory cleanup.
EXTENDED_LIMIT = 1350
EXTENDED = "S3CHAOS_VECTOR_EXTENDED_RETIREMENT"
ANN_OBJECTS = ("index.idx", "auxiliary.idx")
PAGE = 1000
MIN_RECALL = 0.95


def start(a, host, phase):
    enabled = "on" if phase.startswith("optimize-") or phase == "retire" else "off"
    if host:
        host.start(phase, settings_override={"RUSTFS_S3VECTORS_MAINTENANCE_ENABLE": enabled,
                                            "RUSTFS_SCANNER_CYCLE": "2", "RUSTFS_SCANNER_START_DELAY_SECS": "0",
                                            "RUSTFS_OBS_LOGGER_LEVEL": LOG_LEVEL, "RUST_LOG": LOG_LEVEL})
        host.report["processes"][-1]["maintenance"] = enabled
    else:
        record = a.data["processes"][PHASES.index(phase)]
        verify(record["phase"] == phase and record["maintenance"] == enabled
               and record["request_start"] == len(a.data["requests"]) - len(a.trace.pending))


def save(a, label, result, *, passed=True):
    a.checks[label] = dict(status="passed" if passed else "failed", result=result)
    if a.nodes is not None:
        a.data["checks"][label] = a.checks[label]


def budget(a, host, label):
    if host:
        total = 0
        for path in host.root.rglob("*"):
            try:
                total += path.stat().st_blocks * 512
            except FileNotFoundError:
                continue
    else:
        total = a.data["checks"][label]["result"]
    require(type(total) is int and 0 < total < MAX_BYTES, "Private disk budget exceeded", allocated=total)
    save(a, label, total)


def inventory(host):
    objects = []
    for slot, disk in enumerate(host.disks):
        for path in disk.glob("rustfs-v-*/.rustfs-table/*/dataset/_indices/*/*/xl.meta"):
            bucket, _, dataset, _, _, uuid, name, _ = path.relative_to(disk).parts
            try:
                with path.open("rb") as file:
                    sha256 = hashlib.file_digest(file, "sha256").hexdigest()
                    size = file.seek(0, 2)
            except FileNotFoundError:
                continue
            objects.append(dict(disk=slot, bucket=bucket, dataset=dataset, uuid=uuid, name=name,
                                size=size, sha256=sha256))
    return sorted(objects, key=lambda o: (o["disk"], o["uuid"], o["name"]))


def layout(objects):
    """Only nonempty per-object metadata present on all disks counts as an index file."""
    seen, grouped, roots = set(), {}, set()
    for item in objects:
        slot, bucket, dataset, uid, name = (item[key] for key in ("disk", "bucket", "dataset", "uuid", "name"))
        key = (slot, uid, name)
        verify(type(slot) is int and slot in range(4) and re.fullmatch(recovery.PATTERN, bucket)
               and lance_evidence.UUID.fullmatch(dataset) and lance_evidence.UUID.fullmatch(uid)
               and re.fullmatch(r"[A-Za-z0-9_-]+[.](idx|lance)", name) and key not in seen
               and type(item["size"]) is int and item["size"] > 0 and re.fullmatch("[0-9a-f]{64}", item["sha256"]))
        seen.add(key)
        grouped.setdefault(uid, {}).setdefault(name, set()).add(slot)
        roots.add((bucket, dataset))
    verify(len(roots) <= 1)
    complete = {uid: {name for name, slots in files.items() if len(slots) == 4} for uid, files in grouped.items()}
    ann = {uid for uid, names in complete.items() if set(ANN_OBJECTS) <= names}
    scalar = {uid for uid, names in complete.items()
              if any(re.fullmatch(r"(part_[0-9]+_)?page_data[.]lance", name) for name in names)
              and "page_lookup.lance" in names}
    return next(iter(roots), None), ann, scalar


def probe(a, target, label, rows):
    items = [rows[0], rows[len(rows)//2], rows[-1]]
    read = a.call(label+"-read", 0, "GetVectors", dict(target, keys=[r["key"] for r in items], **READ))
    check_vectors("GetVectors", read["vectors"], {r["key"]: r for r in items})
    # An exact self-match remains the nearest neighbor before, during and after optimization.
    row = rows[0]
    args = dict(topK=1, queryVector=row["data"], returnDistance=True, returnMetadata=True)
    reply = a.call(label+"-nearest", 0, "QueryVectors", target | args)
    ranked(reply, {row["key"]: row}, args)


def neighbors(a, target, label, rows):
    k = min(10, len(rows))
    samples = []
    by_key = {row["key"]: row for row in rows}
    for i in (0, 1, len(rows)//2, len(rows)-1):
        key = f"{label}-neighbors-{i}"
        query = rows[i]["data"]
        args = dict(target, topK=k, queryVector=query, returnDistance=True, returnMetadata=True)
        response = a.call(key, 0, "QueryVectors", args)
        status = a.checks[key]["result"][0]["http_status"]
        reply = dict(response, ResponseMetadata={"HTTPStatusCode": status})
        sample = score(reply, "euclidean", distances(rows, query["float32"], "euclidean"), k)
        require(all(same_value(r["metadata"], by_key[r["key"]]["metadata"]) for r in reply["vectors"]),
                "Search returned stale metadata", phase=label)
        sample.update(query_key=rows[i]["key"], request_id=a.checks[key]["result"][0]["request_id"])
        samples.append(sample)
    mean = sum(s["hits"] for s in samples)/(len(samples)*k)
    # Keep a failed score while gathering subsequent cold-read and physical cleanup evidence.
    meets_minimum = mean >= MIN_RECALL
    save(a, label+"-recall", dict(samples=samples, mean_recall=mean, minimum=MIN_RECALL,
                                  meets_minimum=meets_minimum), passed=meets_minimum)


def list_all(a, target, label, rows):
    for offset in range(0, len(rows), 100):
        expected = {r["key"]: r for r in rows[offset:offset+100]}
        args = dict(target, keys=list(expected), **READ)
        values = a.call(f"{label}-batch-{offset}", 0, "GetVectors", args)
        check_vectors("GetVectors", values["vectors"], expected)
    received = []
    remaining = len(rows)
    resume = None
    for i in range((len(rows)+PAGE-1)//PAGE):
        key = f"{label}-page-{i}"
        issue = key if remaining > PAGE else None
        page = a.call(key, 0, "ListVectors", dict(target, maxResults=PAGE), resume=resume, issue=issue)
        require(len(page["vectors"]) == min(PAGE, remaining), "Incomplete index page")
        received.extend(page["vectors"])
        remaining -= len(page["vectors"])
        resume = issue
    check_vectors("ListVectors", received, {r["key"]: r for r in rows}, fields=())


def optimize(a, host, target, label, rows, previous):
    prior_root, prior_ann, _ = layout(previous)
    plan = adaptive_plan(len(rows))
    if label == "sq":
        # Publish the replacement before discovery so the build sees a stable 25,000-row head.
        removed = rows[0]["key"]
        a.call("drop-before-optimization", 0, "DeleteVectors", dict(target, keys=[removed]))
        read = a.call("absent-before-optimization", 0, "GetVectors", dict(target, keys=[removed], **READ))
        check_vectors("Deleted before optimization", read["vectors"], {})
        rows[0] = vector(removed, [0.25]*DIMENSION, "reused")
        a.call("reuse-before-optimization", 0, "PutVectors", dict(target, vectors=rows[:1]))
        neighbors(a, target, label+"-reused", rows)
    start(a, host, "optimize-" + label)
    neighbors(a, target, label+"-startup", rows)
    for i in range(POLL_LIMIT):
        key = f"{label}-poll-{i}"
        probe(a, target, key, rows)
        files = inventory(host) if host else a.data["checks"][key]["result"]
        root, ann, scalar = layout(files)
        save(a, key, files)
        if i % 10 == 0:
            budget(a, host, key+"-allocated")
        if ann - prior_ann and (not plan["key_btree"] or scalar):
            require(prior_root is None or prior_root == root, "Optimization switched datasets")
            break
        if host:
            time.sleep(2)
    else:
        if host:
            a.data["optimization_diagnostics"] = diagnostics(host)
        # Preserve read, ranking and retirement evidence even when no build was observed.
    save(a, label+"-plan", plan)
    if host:
        time.sleep(3)
    probe(a, target, label+"-warm", rows)
    neighbors(a, target, label+"-warm", rows)
    start(a, host, "read-" + label)
    key = label + "-after-restart"
    cold = inventory(host) if host else a.data["checks"][key]["result"]
    new_root, new_ann, new_scalar = layout(cold)
    save(a, key, cold)
    stable = (bool(ann - prior_ann) and (not plan["key_btree"] or bool(scalar))
              and root == new_root and (ann - prior_ann) <= new_ann and scalar <= new_scalar
              and all(item in cold for item in files))
    save(a, label+"-persistent-files", stable, passed=stable)
    probe(a, target, label+"-cold", rows)
    neighbors(a, target, label+"-cold", rows)
    list_all(a, target, label, rows)
    return cold


def active_buckets(host):
    return [sorted(p.name for p in disk.glob("rustfs-v-*") if p.is_dir()) for disk in host.disks]


def retired(a, host, target, old):
    row = vector("replacement", [3.0, 4.0], "created-after-delete")
    released = False
    extended = a.data.get("extended_retirement", False)
    verify(type(extended) is bool)
    counts = []
    for i in range(EXTENDED_LIMIT if extended else RETIREMENT_LIMIT):
        key = f"retirement-{i}"
        buckets = active_buckets(host) if host else a.data["checks"][key]["result"]
        verify(len(buckets) == 4 and all(len(set(names) - {old}) == 1 and len(names) == len(set(names))
               and all(re.fullmatch(recovery.PATTERN, b) for b in names) for names in buckets))
        verify(len(set.union(*(set(names) - {old} for names in buckets))) == 1)
        save(a, key, buckets)
        absent = all(old not in names for names in buckets)
        if extended and (absent or i % 30 == 0 or i+1 in (RETIREMENT_LIMIT, INTERMEDIATE_LIMIT, EXTENDED_LIMIT)):
            sample = key+"-objects"
            files = ([remaining(disk, old) for disk in host.disks] if host else a.data["checks"][sample]["result"])
            verify(len(files) == 4)
            for item in files:
                verify(type(item["pending_records"]) is int and item["pending_records"] >= 0
                       and all(type(n) is int and n > 0 for n in item["object_types"].values()))
            save(a, sample, files)
            totals = [sum(item["object_types"].values()) for item in files]
            pending = [item["pending_records"] for item in files]
            absent = absent and not any(totals) and not any(pending)
            counts.append(dict(poll=i, objects=totals, pending=pending, complete=absent))
            if host:
                print(f"vectors-storage poll {i} objects={totals} pending={pending}", file=sys.stderr, flush=True)
        if absent:
            released = True
            break
        if i % 15 == 0:
            current = a.call(key+"-live", 0, "GetVectors", dict(target, keys=["replacement", "row-0000000"], **READ))
            check_vectors("GetVectors during cleanup", current["vectors"], {row["key"]: row})
        if host:
            time.sleep(2)
    if extended:
        baseline = next(row for row in counts if row["poll"] == RETIREMENT_LIMIT-1 or row["complete"])
        progress = all(a1 < a0 for a0, a1 in zip(counts[0]["objects"], counts[-1]["objects"], strict=True))
        save(a, "retirement-progress", dict(samples=counts, original_window_complete=baseline["complete"],
                                            complete_by_660=released and i < INTERMEDIATE_LIMIT,
                                            fewer_objects_on_all_disks=progress, complete=released), passed=released)
    save(a, "physical-reclamation", released, passed=released)
    if not released and host:
        a.data["retained_objects"] = [remaining(disk, old) for disk in host.disks]
    snapshot(a, "after-retirement", target, {row["key"]: row}, [row["key"], "row-0000000"], (0,))
    budget(a, host, "final-allocated")


def remaining(disk, old):
    files = Counter()
    pending = ".rustfs.sys/s3vectors/catalog/bucket-pending-retirements/v1/*/" + old + "/*.json/xl.meta"
    for path in (disk / old).rglob("xl.meta"):
        if path.is_file():
            files[path.parent.suffix] += 1
    return dict(object_types=dict(files), pending_records=len(list(disk.glob(pending))))


def records(host, marker):
    """Read only logs written by the dedicated loopback instance."""
    for path in sorted((host.root / "logs").rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        with path.open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                if marker not in line:
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(record, dict):
                    continue
                if isinstance(record.get("fields", {}), dict):
                    yield record | record.get("fields", {})


def failure_code(event):
    if event.get("event") == "vector_maintenance_runtime" and event.get("result") == "failed":
        codes = ("ResourceChanged", "IdentityDenied", "CapacityExceeded", "StorageUnavailable", "Conflict",
                 "CorruptRecord", "UnknownOutcome", "RetryExhausted", "PartialPublication", "Interrupted")
        return next((code for code in codes if event.get("first_error") == f"Some({code})"), None)


def diagnostics(host):
    """Exclude arbitrary server messages, request bodies and filesystem paths."""
    counts = ("discovered", "queued", "started", "completed", "skipped", "retry_pending", "manual_review", "failed")
    events = []
    for event in records(host, "vector_maintenance"):
        kind = event.get("event")
        if kind in ("vector_maintenance_runtime", "vector_maintenance_admission"):
            values = {key: event[key] for key in counts if type(event.get(key)) is int}
            if code := failure_code(event):
                values["failure_code"] = code
            events.append(dict(event=kind, **values))
    return dict(events=events[-32:], data_files=[
        len(list(d.glob("rustfs-v-*/.rustfs-table/*/dataset/data/*.lance/xl.meta"))) for d in host.disks],
        index_files=[len(list(d.glob("rustfs-v-*/**/_indices/**/xl.meta"))) for d in host.disks])


def log_events(host):
    """Keep only Lance plan fields needed for isolated request-window correlation."""
    for event in records(host, "lance::"):
        kind = event.get("type")
        if event.get("target") == "lance::execution" and kind == "plan_run":
            keys = ("plan_summary", *lance_evidence.COUNTS)
        elif event.get("target") == "lance::io_events" and kind in ("open_vector_index", "open_scalar_index"):
            keys = ("index_uuid", "index_type")
        else:
            continue
        if all(k in event for k in keys) and "timestamp" in event:
            yield dict(type=kind, timestamp=event["timestamp"], **{k: event[k] for k in keys})


def correlate(a, host):
    requests = a.data["requests"]
    starts = [r["start_ns"] for r in requests]
    events = log_events(host) if host else a.data["checks"]["trace"]["result"]["events"]
    selected, windows = [], {}
    for event in events:
        stamp = lance_evidence.timestamp_ns(event["timestamp"])
        slot = bisect_left(starts, stamp) - 1
        req = requests[slot]
        if slot < 0 or stamp >= req["end_ns"] or req["operation"] not in ("QueryVectors", "GetVectors"):
            continue
        rid = req["request_id"]
        record = windows.setdefault(rid, dict(plans=[], openings=[]))
        if event["type"] == "plan_run":
            record["plans"].append(lance_evidence.plan_event(event, len(selected), stamp))
        else:
            verify(event["type"] in ("open_vector_index", "open_scalar_index")
                   and lance_evidence.UUID.fullmatch(event["index_uuid"])
                   and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", event["index_type"]))
            record["openings"].append(len(selected))
        selected.append(event)
    observed = {}
    for stage in ("flat", "sq"):
        files = a.checks[stage+"-after-restart"]["result"]
        _, ann, scalar = layout(files)
        ids = {a.checks[stage+"-cold-"+name]["result"][0]["request_id"]: name for name in ("read", "nearest")}
        matches = []
        for rid in sorted(ids.keys() & windows.keys()):
            window = windows[rid]
            if len(window["plans"]) != 1 or len(window["openings"]) != 1:
                continue
            plan = window["plans"][0]
            for i in window["openings"]:
                opening = selected[i]
                uid = opening["index_uuid"]
                if (lance_evidence.timestamp_ns(opening["timestamp"]) < plan["timestamp_ns"]
                        and plan["indices_loaded"] == 1 and plan["parts_loaded"] > 0
                        and ((ids[rid] == "nearest" and uid in ann and plan["ann"]
                              and opening["type"] == "open_vector_index" and opening["index_type"] in ("IVF_FLAT", "IVF_SQ"))
                             or (ids[rid] == "read" and uid in scalar and plan["scalar"]
                                 and opening["type"] == "open_scalar_index" and opening["index_type"] == "BTree"))):
                    matches.append(dict(request_id=rid, uuid=uid, index_type=opening["index_type"]))
        observed[stage] = matches
    save(a, "trace", dict(events=selected, windows=windows, matched_cold_openings=observed,
                          committed_version="unverified", final_query_path="unverified"))


def verify_observations(a, host):
    # A worker may leave candidate files behind after losing its publication race.
    # Check the actual read windows and the worker exits independently of file presence.
    errors = []
    for name, check in a.checks.items():
        if name.endswith("-recall") and check["result"]["mean_recall"] < MIN_RECALL:
            errors.append(f"{name} {check['result']['mean_recall']:.3f} below {MIN_RECALL}")
    observed = a.checks["trace"]["result"]["matched_cold_openings"]
    flat_root, old_vectors, _ = layout(a.checks["flat-after-restart"]["result"])
    sq_root, _, _ = layout(a.checks["sq-after-restart"]["result"])
    if not flat_root or flat_root != sq_root or flat_root[0] != a.checks["initial-volume"]["result"][0][0]:
        errors.append("dataset identity")
    trace_errors = []
    for stage, expected in (("flat", ("IVF_FLAT",)), ("sq", ("IVF_SQ", "BTree"))):
        if not a.checks[stage+"-persistent-files"]["result"]:
            errors.append(stage + " four-disk metadata")
        for kind in expected:
            if not any(record["index_type"] == kind and (stage == "flat" or record["uuid"] not in old_vectors)
                       for record in observed[stage]):
                trace_errors.append("missing cold " + kind + " observation")
    windows = a.checks["trace"]["result"]["windows"]
    for label in ("flat-warm", "flat-cold", "sq-warm", "sq-cold"):
        samples = a.checks[label+"-recall"]["result"]["samples"]
        plans = [windows.get(sample["request_id"], {}).get("plans", []) for sample in samples]
        if not all(len(events) == 1 and events[0]["ann"] and events[0]["index_comparisons"] > 0
                   and events[0]["output_rows"] >= 10 for events in plans):
            trace_errors.append("missing or ambiguous ANN plan for " + label + " recall samples")
    if trace_errors:
        a.checks["trace"]["status"] = "failed"
        errors.extend(trace_errors)
    if not a.checks["physical-reclamation"]["result"]:
        retained = True
        if a.data.get("extended_retirement"):
            last = a.checks["retirement-progress"]["result"]["samples"][-1]
            if any(last["pending"]):
                errors.append("old bucket retirement records still pending")
            disks = a.checks[f"retirement-{last['poll']}"]["result"]
            old = a.checks["initial-volume"]["result"][0][0]
            retained = any(old in names for names in disks) or any(last["objects"])
        if retained:
            errors.append("old physical bucket still exists")
    for process in a.data["processes"]:
        if process["returncode"] != 0:
            errors.append(process["phase"]+" exited with "+str(process["returncode"]))
    if errors and host:
        a.data["maintenance_diagnostics"] = diagnostics(host)
    require(not errors, "Search quality, physical index or retirement checks failed", observations=errors)


def exercise(a, host=None):
    if host:
        setting = os.getenv(EXTENDED, "0")
        require(setting in ("0", "1"), "Expected 0 or 1 for the retirement observation")
        a.data["extended_retirement"] = setting == "1"
    start(a, host, "seed")
    target = dict(vectorBucketName=a.name, indexName="records")
    with a.fixture(0), a.fixture(0, "records", dimension=DIMENSION):
        buckets = active_buckets(host) if host else a.data["checks"]["initial-volume"]["result"]
        verify(len(buckets) == 4 and len(buckets[0]) == 1 and all(names == buckets[0] for names in buckets)
               and re.fullmatch(recovery.PATTERN, buckets[0][0]))
        save(a, "initial-volume", buckets)
        generated = Dataset(ROWS[-1], DIMENSION, 17, "uniform")
        rows = [generated[key] for key in generated]
        previous = []
        initial_page = dict(target, maxResults=PAGE, **READ)
        for label, begin, end in (("flat", 0, ROWS[0]), ("sq", ROWS[0], ROWS[-1])):
            for offset in range(begin, end, 500):
                batch = rows[offset:min(offset+500, end)]
                a.call(f"seed-{offset}", 0, "PutVectors", dict(target, vectors=batch))
                if (offset-begin) % 5000 == 0:
                    budget(a, host, f"allocated-{offset}")
            if not begin:
                first = a.call("open-snapshot", 0, "ListVectors", initial_page, issue="snapshot")["vectors"]
                require(len(first) == PAGE, "Missing first snapshot page")
                original = {r["key"]: r for r in rows[:end]}
            else:
                deleted = rows[1]["key"]
                rows[0] = vector(rows[0]["key"], [0.125]*DIMENSION, "updated")
                rows[1] = vector("replacement", [-0.25]*DIMENSION, "inserted")
                a.call("overwrite", 0, "PutVectors", dict(target, vectors=rows[:2]))
                a.call("remove", 0, "DeleteVectors", dict(target, keys=[deleted]))
            probe(a, target, label+"-before", rows[:end])
            neighbors(a, target, label+"-before", rows[:end])
            staged = rows[:end]
            previous = optimize(a, host, target, label, staged, previous)
            rows[:end] = staged
        rest = a.call("resume-snapshot", 0, "ListVectors", initial_page, resume="snapshot")["vectors"]
        check_vectors("Snapshot across restart", first+rest, original)
        actual = a.call("latest", 0, "GetVectors", dict(target, keys=[deleted, rows[0]["key"], "replacement"], **READ))
        check_vectors("Current point lookups", actual["vectors"], {r["key"]: r for r in rows[:2]})
        budget(a, host, "before-delete-allocated")
    with a.fixture(0), a.fixture(0, "records"):
        snapshot(a, "new-index", target, {}, ["replacement", "row-0000000"], (0,))
        row = vector("replacement", [3.0, 4.0], "created-after-delete")
        a.call("write-new", 0, "PutVectors", dict(target, vectors=[row]))
        start(a, host, "retire")
        retired(a, host, target, buckets[0][0])
    if host:
        a.nodes[0].close()
        host.stop()
    correlate(a, host)
    verify_observations(a, host)


def complete(data):
    return recovery.windows(data, PHASES) and activity.validate(data, CASE, PREFIX, exercise, count=1)


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, complete))
