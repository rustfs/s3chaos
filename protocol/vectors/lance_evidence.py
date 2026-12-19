"""Correlate isolated same-host Lance logs with saved S3 Vectors SDK requests, offline."""

import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

from protocol.evidence import positive_int
from .evidence import maintenance_wait_valid, quality_group_order, readback_receipts, vector_counts, vector_samples


ANN = {"ANNIVFPartition", "ANNSubIndex", "ANNIvfBatch"}
SCALAR = {"ScalarIndex", "MaterializeIndex", "MapIndex"}
COUNTS = ("indices_loaded", "parts_loaded", "index_comparisons", "output_rows")
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


class InvalidEvidence(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InvalidEvidence(message)


def timestamp_ns(value):
    """Preserve all nine fractional digits. A float timestamp loses boundary precision."""
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?"
                         r"(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)", value)
    require(match, "Expected a timestamp with a time zone and up to nine fractional digits")
    seconds, fraction, offset = match.groups()
    delta = datetime.fromisoformat(seconds + offset) - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + int((fraction or "").ljust(9, "0"))


def windows(report):
    requests = report["requests"]
    require(report["case"] == "s3-vectors-quality" and report["status"] in ("passed", "failed", "inconclusive")
            and isinstance(requests, list) and requests,
            "A quality report with SDK request history is required")
    endpoint = requests[0]["node"]
    url = urlsplit(endpoint)
    require(url.scheme in ("http", "https") and url.hostname and not url.username and not url.password
            and not url.query and not url.fragment and url.path in ("", "/")
            and report.get("endpoint", endpoint) == endpoint, "Invalid origin")
    starts, ids = [], set()
    previous = 0
    for r in requests:
        start, end, rid = r["start_ns"], r["end_ns"], r["request_id"]
        require(type(start) is type(end) is int and 0 < start < end, "Incomplete SDK interval")
        require(start >= previous, "Concurrent or unordered SDK requests prevent exclusive correlation")
        require(r["node"] == endpoint and type(r["retries"]) is int and r["retries"] == 0 and rid not in ids
                and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", rid), "Mixed origins, retries or ambiguous IDs")
        op = r["operation"]
        valid_route = (r["method"] == "GET" and r["path"].startswith("/tags/arn") if op == "ListTagsForResource"
                       else r["method"] == "POST" and r["path"] == "/" + op)
        require(valid_route and ((r["http_status"], r["outcome"]) == (200, "acknowledged")
                                 or (op == "GetIndex" and (r["http_status"], r["outcome"]) == (404, "rejected"))),
                "Incomplete or unsuccessful SDK request")
        ids.add(rid)
        starts.append(start)
        previous = end
    return starts, endpoint


def probes(report, endpoint):
    """Bind query receipts to individual measured samples rather than their monotonic timings."""
    samples = {}
    for trial_id, trial in enumerate(report["trials"]):
        require(len(trial["nodes"]) == 1 and trial["nodes"][0]["endpoint"] == endpoint,
                "Expected one isolated endpoint throughout each trial")
        require(quality_group_order(trial["queries"]), "Unexpected quality scope or top K sequence")
        groups = [(g["scope"], g["top_k"], g) for g in trial["queries"]]
        groups.append(("after_mutation", 10, trial["nodes"][0]["post_mutation"]))
        for scope, k, group in groups:
            require(scope != "stable" and group.get("concurrency", 1) == 1
                    and "mutations" not in group,
                    "Use serial quality probes without competing writers")
            require(type(group["count"]) is int and len(group["samples"]) == group["count"]
                    and vector_samples(group["samples"], k), "Missing or inconsistent query samples")
            for number, sample in enumerate(group["samples"]):
                rid = sample["request_id"]
                require(sample["node"] == endpoint and sample["http_status"] == 200 and rid not in samples,
                        "Invalid or repeated query sample")
                samples[rid] = {"trial": trial_id, "scope": scope, "top_k": k, "query": number}
    query_ids = [r["request_id"] for r in report["requests"] if r["operation"] == "QueryVectors"]
    require(samples and list(samples) == query_ids, "Query samples and SDK receipts do not match in order")
    return samples


def plan_operators(summary):
    """Read Lance's nested operator names, including DataFusion's SortExec(TopK) label."""
    require(isinstance(summary, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_(),]*", summary),
            "Invalid Lance plan summary")
    summary = re.sub(r"\bSortExec\(TopK\)(?=\()", "SortExec", summary)
    depth, previous, operators = 0, None, set()
    for token in re.findall(r"\w+|[(),]", summary):
        if token == "(":
            require(previous == "name", "Invalid plan opening")
            depth += 1
        elif token in (")", ","):
            require(depth > 0 and previous in ("name", ")"), "Invalid plan child list")
            if token == ")":
                depth -= 1
        else:
            require(previous in (None, "(", ",") and token[0].isalpha(), "Invalid plan operator")
            operators.add(token.removesuffix("Exec"))
            token = "name"
        previous = token
    require(depth == 0, "Unclosed plan operator")
    return operators


def plan_event(event, position, stamp):
    summary = event["plan_summary"]
    operators = plan_operators(summary)
    require(all(type(event[k]) is int and event[k] >= 0 for k in COUNTS), "Invalid Lance plan counters")
    return {"event": position, "timestamp_ns": stamp, "plan_summary": summary,
            "ann": bool(operators & ANN), "scalar": bool(operators & SCALAR),
            **{k: event[k] for k in COUNTS}}


def index_files(files):
    """Validate the stopped-device manifest without accessing or exporting any host paths."""
    require(isinstance(files, list), "Missing index file inventory")
    seen, datasets, by_uuid = set(), set(), defaultdict(list)
    for item in files:
        path = item["path"]
        parts = path.split("/")
        require(path not in seen and len(parts) in (9, 10) and re.fullmatch("disk[0-3]", parts[0])
                and re.fullmatch("rustfs-v-[0-9a-f]{48}", parts[1]) and parts[2] == ".rustfs-table"
                and UUID.fullmatch(parts[3]) and parts[4:6] == ["dataset", "_indices"]
                and UUID.fullmatch(parts[6]) and re.fullmatch(r"[A-Za-z0-9_-]+[.](idx|lance)", parts[7])
                and (len(parts) == 9 and parts[8] == "xl.meta" or len(parts) == 10
                     and UUID.fullmatch(parts[8]) and re.fullmatch(r"part[.][1-9][0-9]*", parts[9]))
                and positive_int(item["size"]) and re.fullmatch("[0-9a-f]{64}", item["sha256"]),
                "Invalid or repeated index file")
        seen.add(path)
        datasets.add((parts[1], parts[3]))
        by_uuid[parts[6]].append({"disk": parts[0], "object": parts[7], "file": parts[-1],
                                  "size": item["size"], "sha256": item["sha256"]})
    require(len(datasets) <= 1, "Inventory spans multiple datasets")
    return dict(by_uuid)


def restart_observation(report, inventory, probe, queries, openings, intermediate, untyped):
    """Bind the driver checkpoint to one trial and one uninterrupted SDK readback."""
    require(len(report["trials"]) == 1, "One quality trial per stopped inventory is required")
    trial = report["trials"][0]
    restart, node, rows = trial["restart"], trial["nodes"][0], trial["rows"]
    history = report["requests"]
    deletes = [i for i, r in enumerate(history) if r["operation"] == "DeleteVectors"]
    require(len(deletes) == 1 and deletes[0] > 0 and history[deletes[0]-1]["operation"] == "PutVectors"
            and type(trial.get("dimension")) is int and trial["dimension"] == 16
            and re.fullmatch(r"[a-f0-9]{32}", restart.get("id", ""))
            and restart["status"] == "driver_confirmed" and restart["checkpoint"] == "quality"
            and restart["endpoint"] == node["endpoint"] and len(trial["resources"]) == 1
            and restart["index_arn"] == trial["resources"][0]["arn"] and restart["index_arn"]
            and inventory["executable"] == report["sha256"] and re.fullmatch("[0-9a-f]{64}", report["sha256"])
            and type(inventory["status"]) is int and inventory["status"] == -9
            and inventory.get("recovery_maintenance", "on") in ("off", "on"),
            "Unbound restart or inventory")
    delete = deletes[0]
    page_size = trial.get("readback", {}).get("page_size", 500)
    require(positive_int(page_size) and page_size <= 1000, "Invalid list page size")
    first, second = queries[-2:]
    require(queries[-3]["request"] < delete < first["request"] and second["request"] == first["request"] + 1
            and node["post_mutation"]["count"] == 2 and trial["data_status"] == "passed"
            and positive_int(rows) and 1000 <= rows <= 1_000_000
            and all(vector_counts(trial[k], rows) for k in ("before", "after_queries"))
            and vector_counts(node["integrity"], rows-1)
            and (rows + page_size - 2) // page_size <= node["integrity"]["list_pages"] <= len(history)
            and positive_int(node["deleted_absent"]) and node["deleted_absent"] == 1,
            "Incomplete restart readback")
    reads = history[delete+1:first["request"]]
    require([r["operation"] for r in reads] == (["GetIndex"] + ["GetVectors"] * ((rows+98)//100)
            + ["ListVectors"] * node["integrity"]["list_pages"] + ["GetVectors"])
            and all(r["http_status"] == 200 for r in reads), "Unexpected restart read sequence")
    pids = [probe["original_pid"], probe["pid"], restart["after_pid"]]
    times = [history[delete]["end_ns"], probe["startup_ns"], probe["get_sent"], probe["query_start_ns"],
             probe["query_end_ns"], inventory["stopped_ns"], inventory["starting_ns"], reads[0]["start_ns"]]
    if "reader" in probe or "reader_start" in probe:
        pids.append(probe["reader"])
        times.insert(1, probe["reader_start"])
    require(all(map(positive_int, pids + times)) and len(set(pids)) == len(pids)
            and positive_int(inventory["before_pid"]) and positive_int(restart["before_pid"])
            and inventory["before_pid"] == restart["before_pid"] == probe["pid"]
            and all(a < b for a, b in zip(times, times[1:])), "Invalid process or restart interval")
    if "reader" in probe:
        require(probe["startup_ns"] - probe["reader_start"] >= 20_000_000_000
                and probe["query_start_ns"] - probe["get_sent"] >= 15_000_000_000,
                "Restart probe is shorter than the recorded reader or maintenance wait")
    ids = [probe["get_id"], probe["request_id"]]
    require(all(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", rid) for rid in ids)
            and ids[0] != ids[1] and not set(ids).intersection(r["request_id"] for r in history)
            and positive_int(probe["loaded"]) and probe["loaded"] == rows-1
            and isinstance(probe["keys"], list) and len(set(probe["keys"])) == len(probe["keys"]) == 10
            and all(re.fullmatch("row-[0-9]{7}", k) and int(k[4:]) < rows and int(k[4:]) != 1
                    for k in probe["keys"]), "Missing or ambiguous intermediate read receipts")
    files = index_files(inventory["files"])

    def observed(start, end, plans):
        opened = [o for o in openings if o["type"] == "open_vector_index" and start < o["timestamp_ns"] < end]
        if len(opened) != 1 or len(plans) != 1 or any(start < stamp < end for stamp in untyped):
            return None
        op, plan = opened[0], plans[0]
        if not (UUID.fullmatch(op.get("index_uuid", "")) and op.get("index_type") in ("IVF_FLAT", "IVF_SQ")
                and op["timestamp_ns"] < plan["timestamp_ns"]
                and plan["ann"] and plan["indices_loaded"] == 1 and plan["parts_loaded"] > 0):
            return None
        return {"uuid": op["index_uuid"], "type": op["index_type"], "open_event": op["event"],
                "plan_event": plan["event"]}

    before = observed(probe["query_start_ns"], probe["query_end_ns"], intermediate)
    after = observed(first["start_ns"], first["end_ns"], first["plans"])
    matched = False
    if before and after and before["uuid"] == after["uuid"]:
        require(before["type"] == after["type"], "Conflicting index types for one UUID")
        objects = {(f["disk"], f["object"]) for f in files.get(before["uuid"], []) if f["file"] == "xl.meta"}
        matched = all((f"disk{i}", name) in objects for i in range(4) for name in ("index.idx", "auxiliary.idx"))
    return {"files_by_uuid": files, "reader_interval_recorded": "reader" in probe,
            "recovery_maintenance": inventory.get("recovery_maintenance", "unrecorded"),
            "intermediate_query": before, "first_post_query": after, "post_query_request": first["request"],
            "same_uuid_with_four_disk_metadata": "observed" if matched else "unverified"}


def correlate(report, events, *, inventory=None, restart_probe=None):
    """Analyze a single isolated server. The caller must verify log provenance and clock alignment."""
    starts, endpoint = windows(report)
    # Event-only traces can show temporal correlation, but lack the SDK resource identity.
    sdk = "bucket" in report or any("readback" in t or any("index" in r for r in t.get("resources", []))
                                    for t in report["trials"])
    if sdk:
        require(report.get("bucket") and all(t.get("readback", {}).get("get_workers", 1) == 1 for t in report["trials"])
                and readback_receipts(report, report["requests"]), "Expected complete sequential SDK readbacks")
    require(maintenance_wait_valid(report), "Invalid maintenance wait or SDK timing window")
    samples = probes(report, endpoint)
    requests = report["requests"]
    require(isinstance(events, list), "Expected a JSON array of filtered Lance events")
    plans = defaultdict(list)
    openings = []
    require((inventory is None) == (restart_probe is None), "Supply both inventory and restart probe")
    outside = partition_loads = 0
    untyped, intermediate = [], []
    for number, event in enumerate(events):
        stamp = timestamp_ns(event["timestamp"])
        index = bisect_left(starts, stamp) - 1
        # A timestamp at either boundary cannot be attributed to that SDK call.
        inside = index >= 0 and stamp < requests[index]["end_ns"]
        target, kind = event["target"], event.get("type")
        if target == "lance::execution":
            if kind is None:
                untyped.append(stamp)
                continue
            require(kind == "plan_run", "Unexpected execution event")
            plan = plan_event(event, number, stamp)
            if inside:
                plans[index].append(plan)
            else:
                outside += 1
                if restart_probe is not None and restart_probe["query_start_ns"] < stamp < restart_probe["query_end_ns"]:
                    intermediate.append(plan)
        elif target == "lance::io_events":
            if kind in ("open_vector_index", "open_scalar_index"):
                # Opening can precede initialization and can also happen during maintenance.
                opening = {"event": number, "timestamp_ns": stamp, "type": kind,
                           "request": index if inside else None}
                for field in ("index_type", "index_uuid"):
                    if event.get(field) is not None:
                        require(re.fullmatch(r"[A-Za-z0-9_-]{1,128}", event[field]), "Invalid index observation")
                        opening[field] = event[field]
                openings.append(opening)
            elif kind == "load_vector_part":
                partition_loads += 1
        else:
            raise InvalidEvidence("Unexpected trace target")

    queries = []
    counts = Counter()
    point_reads = []
    for index, r in enumerate(requests):
        observed = plans.get(index, [])
        if r["operation"] == "GetVectors":
            counts["get_windows"] += 1
            counts["get_with_plan"] += bool(observed)
            if any(p["scalar"] for p in observed):
                point_reads.append(index)
        if r["operation"] != "QueryVectors":
            continue
        rid = r["request_id"]
        ann = any(p["ann"] for p in observed)
        counts["query_with_plan"] += bool(observed)
        counts["query_with_ann"] += ann
        queries.append({"request": index, "request_id": rid, **samples[rid],
                        "start_ns": r["start_ns"], "end_ns": r["end_ns"], "plans": observed,
                        "ann_operator": "observed" if ann else "not_observed" if observed else "unverified"})

    extra = {"sdk_readback": "verified" if sdk else "unverified"}
    if inventory is not None:
        extra["restart_observation"] = restart_observation(report, inventory, restart_probe, queries,
                                                           openings, intermediate, untyped)
    return {"case": "s3-vectors-lance-evidence", "status": "failed" if report["status"] == "failed" else "inconclusive",
            "scope": "isolated same-host request windows", "quality_status": report["status"],
            "query_windows": len(queries), "query_windows_with_plan": counts["query_with_plan"],
            "query_windows_with_ann": counts["query_with_ann"], "queries": queries,
            "get_windows": counts["get_windows"], "get_windows_with_plan": counts["get_with_plan"],
            "get_requests_with_scalar_operator": point_reads, "index_open_events": openings,
            "partition_load_events": partition_loads, "plans_outside_requests": outside,
            "untyped_execution_events": len(untyped), **extra,
            "physical_index": {"build": "unverified", "type": "unverified", "final_query_path": "unverified",
                               "persistence": "unverified", "compaction": "unverified"},
            "reason": "Temporal correlation cannot prove the active Catalog version or exclude a fallback scan."}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="Saved quality JSON")
    parser.add_argument("events", type=Path, help="Filtered JSON array of time-stamped Lance events")
    parser.add_argument("--inventory", type=Path, help="Stopped-server device inventory JSON")
    parser.add_argument("--restart-probe", type=Path, help="Intermediate read and query receipt JSON")
    parser.add_argument("--isolated-same-host", action="store_true", required=True,
                        help="confirm this run used a dedicated server, its own logs and the SDK host clock")
    args = parser.parse_args(argv)
    try:
        report, events = args.report.read_bytes(), args.events.read_bytes()
        sources = {}
        for key in ("inventory", "restart_probe"):
            path = getattr(args, key)
            if path is not None:
                sources[key] = path.read_bytes()
        options = {key: json.loads(data) for key, data in sources.items()}
        require(all(isinstance(obj, dict) for obj in options.values()), "Expected restart evidence objects")
        result = correlate(json.loads(report), json.loads(events), **options)
        result.update({key+"_sha256": hashlib.sha256(data).hexdigest() for key, data in sources.items()})
        result.update(report_sha256=hashlib.sha256(report).hexdigest(), events_sha256=hashlib.sha256(events).hexdigest())
    except (OSError, ValueError, TypeError, IndexError, KeyError, OverflowError, AttributeError) as exc:
        message = str(exc) if isinstance(exc, InvalidEvidence) else "Malformed or unreadable SDK or Lance evidence"
        print(json.dumps({"case": "s3-vectors-lance-evidence", "status": "invalid", "reason": message}))
        return 2
    print(json.dumps(result, allow_nan=False))
    return 1


if __name__ == "__main__":
    sys.exit(main())
