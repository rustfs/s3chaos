"""Validate saved index inventories, races, query groups and request receipts."""

from collections import Counter
import math

from protocol.cross_node import origins
from protocol.evidence import all_passed, positive_int
from protocol.tables.smoke import SmokeFailure
from .readback import digest, readback_receipts, vector_counts
from .serial_evidence import serial_receipts


def vector_history(data):
    from protocol.vectors.smoke import verify_history
    verified = dict(data)
    verify_history(verified)
    return verified["status"] == "passed"


def quality_group_order(groups):
    """Each concurrency setting runs one complete, ordered scope and K matrix."""
    scopes = ["all", "half", "tenth"]
    if any(g["scope"] == "stable" for g in groups):
        scopes.append("stable")
    expected = [(scope, k) for scope in scopes for k in (1, 10, 100)]
    if not groups or len(groups) % len(expected):
        return False
    for offset in range(0, len(groups), len(expected)):
        block = groups[offset:offset + len(expected)]
        concurrency = block[0].get("concurrency")
        if (not positive_int(concurrency) or concurrency > 64
                or any(not positive_int(g.get("top_k")) or not positive_int(g.get("concurrency"))
                       or g["concurrency"] != concurrency for g in block)
                or [(g["scope"], g["top_k"]) for g in block] != expected):
            return False
    return True


def maintenance_wait_valid(data):
    """Check one fixed pause per trial against both clocks and the SDK request boundaries."""
    trials = data["trials"]
    command = data.get("command", [])
    requested = None
    for i, option in enumerate(command):
        if option == "--maintenance-wait" or option.startswith("--maintenance-wait="):
            try:
                requested = float(command[i+1] if option == "--maintenance-wait" else option.split("=", 1)[1])
            except (ValueError, TypeError, IndexError):
                return False
    if not any("maintenance_wait" in trial for trial in trials):
        return requested is None
    for trial in trials:
        wait = trial.get("maintenance_wait")
        if not isinstance(wait, dict):
            return False
        seconds, elapsed = wait.get("requested_seconds"), wait.get("elapsed_seconds")
        if (type(seconds) not in (float, int) or not 0 <= seconds <= 3600
                or type(elapsed) not in (float, int) or not math.isfinite(elapsed) or elapsed < seconds
                or requested is not None and requested != seconds):
            return False
        requested = seconds
        if seconds == 0:
            if wait.get("status") != "disabled" or elapsed != 0 or "start_ns" in wait or "end_ns" in wait:
                return False
            continue
        start, end = wait.get("start_ns"), wait.get("end_ns")
        if (wait.get("status") != "completed" or not positive_int(start) or not positive_int(end)
                or end <= start or end-start < seconds * 1e9
                or not math.isclose(elapsed, (end-start) / 1e9, rel_tol=0, abs_tol=.01)):
            return False
    if requested == 0:
        return True
    history = data.get("requests", [])
    starts = [i for i, r in enumerate(history) if r["operation"] == "CreateIndex"]
    if len(starts) != len(trials):
        return False
    for trial, start, end in zip(trials, starts, starts[1:] + [len(history)], strict=True):
        first = next((i for i in range(start, end) if history[i]["operation"] == "QueryVectors"), None)
        if first is None or not trial.get("queries"):
            return False
        listing, query = history[first-1], history[first]
        wait = trial["maintenance_wait"]
        if (listing["operation"] != "ListVectors" or listing.get("http_status") != 200
                or not positive_int(listing.get("end_ns")) or not positive_int(query.get("start_ns"))
                or not listing["end_ns"] <= wait["start_ns"] < wait["end_ns"] <= query["start_ns"]
                or query["request_id"] not in {s["request_id"] for s in trial["queries"][0]["samples"]}):
            return False
    return True


def quality_complete(data, scheduled):
    checks = data["trials"]
    if data["case"] != "s3-vectors-quality" or not all_passed(checks) or not maintenance_wait_valid(data):
        return False
    if scheduled and (len(checks) != 2 or {t["metric"] for t in checks} != {"cosine", "euclidean"}
                      or data["queries_per_scope"] != 8 or data["min_recall"] != 0.95):
        return False
    for trial in checks:
        groups = trial["queries"]
        rows = trial.get("rows")
        nodes = trial["nodes"]
        if (trial["data_status"] != "passed" or trial["query_status"] != "passed" or not groups
                or not scheduled and not quality_group_order(groups)
                or not vector_counts(trial.get("before", {}), rows)
                or not vector_counts(trial.get("after_queries", {}), rows)
                or not nodes or not all(n["post_mutation"]["passed"] is True and positive_int(n.get("deleted_absent"))
                                        and n["deleted_absent"] == 1 and vector_counts(n.get("integrity", {}), rows - 1)
                                        for n in nodes)):
            return False
        try:
            origins([n["endpoint"] for n in nodes], count=len(nodes))
        except SmokeFailure:
            return False
        if scheduled:
            expected = {(k, scope, c) for k in (1, 10, 100)
                        for scope in ("all", "half", "tenth", "stable") for c in (1, 4)}
            if (len(trial["nodes"]) != 4 or len(groups) != len(expected)
                    or {(q["top_k"], q["scope"], q["concurrency"]) for q in groups} != expected):
                return False
        for q in groups:
            if (type(q.get("top_k")) is not int or q["top_k"] not in (1, 10, 100)
                    or q["scope"] not in ("all", "half", "tenth", "stable")
                    or q["passed"] is not True or not 0 <= data["min_recall"] <= q["mean_recall"] <= 1
                    or not q["success"] == q["count"] == len(q["samples"]) == data["queries_per_scope"] > 0
                    or any(not 0 <= s["recall_at_k"] <= 1 for s in q["samples"])
                    or not math.isclose(q["mean_recall"], math.fsum(s["recall_at_k"] for s in q["samples"]) / q["count"])
                    or q["scope"] == "stable" and q["overlap"] is not True):
                return False
    return True


def vector_race_complete(check, endpoints, bucket, history, scheduled):
    from protocol.vectors.smoke import same_value, vector

    writers, observed = check.get("writes", []), check.get("nodes", [])
    proposals = [vector("shared", [float(i+1), 1.0], f"revision-{i}") for i in range(2)]
    if (not endpoints or scheduled and len(endpoints) != 4 or len(writers) != 2 or len(observed) != len(endpoints)
            or [w["node"] for w in writers] != [endpoints[0], endpoints[1 % len(endpoints)]]
            or not same_value([w["row"] for w in writers], proposals)
            or max(w["start"] for w in writers) >= min(w["end"] for w in writers)
            or not vector_counts(check["after_replay"], 1) or check["after_replay"]["list_pages"] != 1):
        return False
    winner, = [i for i, row in enumerate(proposals) if same_value(check["winner"], row)]
    resource, = check["resources"]
    target = dict(vectorBucketName=bucket, indexName=resource["index"])

    if (any(r.get("method") != "POST" or r.get("path") != "/" + r["operation"]
            for r in history if r["operation"] != "ListTagsForResource")
            or [(r["operation"], r["http_status"], r["node"], r["body_sha256"]) for r in history[-2:]]
            != [("DeleteIndex", 200, endpoints[0], digest(**target)), ("GetIndex", 404, endpoints[0], digest(**target))]):
        return False
    puts = [r for r in history if r["operation"] == "PutVectors"]
    if (len(puts) != 3 or any(r["http_status"] != 200 for r in puts)
            or max(r["start_ns"] for r in puts[:2]) >= min(r["end_ns"] for r in puts[:2])):
        return False
    # Earlier archived runs issued one ARN read, then a named Get/List on each node.
    legacy = (not scheduled and all("outcome" not in w for w in writers)
              and all("endpoint" not in n and "observed" not in n for n in observed))
    for i, write in enumerate(writers):
        if (write["http_status"] != 200 or write.get("failure") or not positive_int(write["start"])
                or not positive_int(write["end"])
                or not legacy and write["outcome"] != "acknowledged"
                or not any(r["node"] == write["node"] and r["request_id"] == write["request_id"]
                           and r["body_sha256"] == digest(**target, vectors=[proposals[i]]) for r in puts[:2])):
            return False
    by_arn = digest(indexArn=resource["arn"], keys=["shared"], returnMetadata=True, returnData=True)
    get = digest(**target, keys=["shared"], returnData=True, returnMetadata=True)
    listing = digest(**target, maxResults=500, returnData=True, returnMetadata=True)
    expected = []
    for i, (node, endpoint) in enumerate(zip(observed, endpoints, strict=True)):
        if (node.get("failure") or not vector_counts(node, 1) or node["list_pages"] != 1
                or not legacy and (node["endpoint"] != endpoint or type(node["observed"]) is not int
                                   or node["observed"] != winner)):
            return False
        if not i or not legacy:
            expected.append(("GetVectors", endpoint, by_arn))
        expected.extend([("GetVectors", endpoint, get), ("ListVectors", endpoint, listing)])
    expected.extend([("PutVectors", endpoints[-1], digest(**target, vectors=[proposals[winner]])),
                     ("GetVectors", endpoints[0], get), ("ListVectors", endpoints[0], listing)])
    trace = [r for r in history if r["operation"] in ("GetVectors", "ListVectors", "PutVectors")]
    return (trace[:2] == puts[:2] and all(r["http_status"] == 200 for r in trace)
            and [(r["operation"], r["node"], r["body_sha256"]) for r in trace[2:]] == expected)


def vector_search_complete(scores):
    return (scores["amber"] == scores["ochre"] == [] and len(scores["cedar"]) == 1 and len(scores["EMBER"]) == 2
            and all(type(v) in (int, float) and math.isfinite(v) and v > 0 for v in scores["cedar"] + scores["EMBER"])
            and scores["EMBER"][0] > scores["EMBER"][1] and scores["hybrid"] == scores["EMBER"][::-1])


def vector_case_complete(key, check, data, history, scheduled):
    from protocol.vectors.smoke import same_value

    endpoints = data["endpoints"]
    origins(endpoints, count=len(endpoints))
    calls = Counter((r["operation"], r["http_status"]) for r in history)
    if (data["cross_node"] is not (len(endpoints) > 1) or check.get("failure") or check.get("inconclusive")
            or any(r["node"] not in endpoints for r in history)):
        return False
    if key != "vectors-race" and not serial_receipts(key, data, history, check):
        return False
    if key == "vectors-bounds":
        expected = {"1": 200, "10000": 200, "0": 400, "10001": 400}
        return (check["0"] == check["4097"] == check["float64"] == 400
                and all(check[d]["top_k"] == expected and vector_counts(check[d], 1) for d in ("1", "4096"))
                and calls["CreateIndex", 400] == 3 and calls["GetIndex", 404] == 5
                and calls["QueryVectors", 400] == 6 and calls["QueryVectors", 200] == 5
                and all(calls[op, 400] == 1 for op in ("PutVectors", "GetVectors", "DeleteVectors"))
                and same_value(check["tied_top_k"], [{"key": k, "distance": 0.0} for k in ("a", "z")]))
    if key == "vectors-race":
        return vector_race_complete(check, endpoints, data["bucket"], history, scheduled)
    nodes = check["nodes"]
    rows = 205 if key == "vectors-pages" else 8198
    proof = check["restart"]
    if proof["status"] != "not_run" and (proof["status"] != "driver_confirmed" or proof["endpoint"] != endpoints[0]
            or proof["checkpoint"] != key.removeprefix("vectors-") or proof["index_arn"] != check["resources"][0]["arn"]
            or not positive_int(proof["before_pid"]) or not positive_int(proof["after_pid"])
            or proof["before_pid"] == proof["after_pid"]):
        return False
    if ([node["endpoint"] for node in nodes] != endpoints
            or not all(vector_counts(n["integrity"], rows) and n["deleted_absent"] == 1 for n in nodes)
            or any({r["node"] for r in history if r["operation"] == op and r["http_status"] == 200} != set(endpoints)
                   for op in ("GetVectors", "ListVectors", "QueryVectors"))):
        return False
    if key == "vectors-pages":
        return (check["unmatched_prefix_count"] == 0 and check["prefix_pages"] >= 3
                and check["query_pages"] >= 3 and check["list_pages"] >= 2
                and check["segmented_count"] == 205 and check["wrong_top_k_status"] == 400
                and calls["QueryVectors", 400] == 1 and all(n["query_pages"] >= 3 for n in nodes)
                and calls["QueryVectors", 200] == check["query_pages"] + sum(n["query_pages"] for n in nodes))
    builds = check["builds"]
    return (len(builds) == 2 and all(b["final"] == "ACTIVE" and vector_search_complete(b["search"]) for b in builds)
            and builds[0]["initial"] == builds[0]["after_mutations"] == "BUILDING"
            and check["before_config_status"] == check["mixed_update_status"] == check["removed_status"] == 400
            and calls["UpdateMetadataConfiguration", 200] == 3 and calls["UpdateMetadataConfiguration", 400] == 1
            and calls["QueryVectors", 400] == 2 and all(vector_search_complete(n["search"]) for n in nodes)
            and all(vector_counts(check[phase], rows) for phase in ("before", "after_removal")))


def vector_samples(samples, k):
    if not samples or not positive_int(k):
        return False
    for i, s in enumerate(samples):
        hits = s.get("hits")
        if (type(s.get("query")) is not int or s["query"] != i or type(hits) is not int or not 0 <= hits <= k
                or type(s.get("recall_at_k")) not in (int, float) or not math.isclose(s["recall_at_k"], hits / k)):
            return False
        if hits < k or "exact_top_k" in s or "returned_keys" in s:
            exact, returned = s.get("exact_top_k"), s.get("returned_keys")
            if any(not isinstance(keys, list) or len(keys) != k or not all(isinstance(key, str) and key for key in keys)
                   or len(set(keys)) != k for keys in (exact, returned)):
                return False
            # Equal distances at the cutoff can credit a different key outside the saved top K.
            if len(set(exact).intersection(returned)) > hits:
                return False
    return True


def recall_complete(data, calls, scheduled, *, history=None):
    indexes = data["indexes"]
    rows, count, k = data["rows"], data["queries_per_scope"], data["top_k"]
    threshold = data["min_mean_recall_at_k_per_scope"]
    if (set(indexes) != {"cosine", "euclidean"} or not positive_int(count) or not 0 <= threshold <= 1
            or scheduled and (rows, data["dimension"], count, k, threshold) != (1024, 16, 8, 10, 0.95)
            or not isinstance(data.get("requests"), list) or history is not None and history != data["requests"]
            or calls != Counter((r["operation"], r["http_status"]) for r in data["requests"])
            or calls["QueryVectors", 200] != 4*count or calls["GetIndex", 404] != 2
            or calls["GetVectors", 200] != 2*math.ceil(rows/100)):
        return False
    for index in indexes.values():
        if (index["status"] != "passed" or index["cleanup"] != "passed" or index["deleted_index_status"] != 404
                or not vector_counts(index["integrity"], rows) or set(index["queries"]) != {"filtered", "unfiltered"}):
            return False
        for group in index["queries"].values():
            samples = group["samples"]
            if (group["passed"] is not True or len(samples) != count or not vector_samples(samples, k)
                    or not threshold <= group["recall_at_k"] <= 1
                    or not math.isclose(group["recall_at_k"], sum(s["hits"] for s in samples)/(count*k))):
                return False
    return serial_receipts("s3-vectors-recall", data, data["requests"])


def quality_receipts(data, history):
    requests = [r for r in history if r["operation"] == "QueryVectors"]
    order = [r["request_id"] for r in requests]
    queries = {r["request_id"]: r["node"] for r in requests if r["http_status"] == 200}
    if len(order) != len(queries):
        return False
    position = 0
    writes = {r["request_id"]: (r["node"], r["operation"]) for r in history
              if r["operation"] in ("PutVectors", "DeleteVectors") and r["http_status"] == 200}
    for trial in data["trials"]:
        if trial["queries"] and not quality_group_order(trial["queries"]):
            return False
        nodes = [n["endpoint"] for n in trial["nodes"]]
        groups = [(q, q["top_k"], None) for q in trial["queries"]]
        groups.extend((n["post_mutation"], 10, n["endpoint"]) for n in trial["nodes"])
        for group, k, endpoint in groups:
            samples = group["samples"]
            observed = order[position:position+len(samples)]
            position += len(samples)
            expected = [s["request_id"] for s in samples]
            serial = endpoint is not None or group["concurrency"] == 1
            if (serial and observed != expected) or (not serial and set(observed) != set(expected)):
                return False
            if (not vector_samples(samples, k) or group["count"] != group["success"] or group["count"] != len(samples)
                    or endpoint and len(samples) != 2 or not data["min_recall"] <= group["mean_recall"] <= 1
                    or not math.isclose(group["mean_recall"], sum(s["hits"] for s in samples)/(len(samples)*k))):
                return False
            if group.get("scope") == "stable":
                mutations = group["mutations"]
                if (not mutations or [m["action"] for m in mutations] != ["put", "put", "delete"] * (len(mutations)//3)
                        or not any(max(m["start_ns"], s["start_ns"]) < min(m["end_ns"], s["end_ns"])
                                   for m in mutations for s in samples)):
                    return False
                for mutation in mutations:
                    op = "PutVectors" if mutation["action"] == "put" else "DeleteVectors"
                    if mutation["http_status"] != 200 or writes.pop(mutation["request_id"], None) != (nodes[-1], op):
                        return False
            for sample in samples:
                if (sample["http_status"] != 200 or sample["node"] != queries.pop(sample["request_id"], None)
                        or sample["node"] not in nodes or endpoint and sample["node"] != endpoint):
                    return False
    return not queries
