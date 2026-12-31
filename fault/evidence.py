"""Verify saved fault suite, local process, mixed workload and rolling upgrade results."""

import math
import re
import signal
from urllib.parse import urlsplit

from protocol.cross_node import origins
from protocol.evidence import all_passed, positive_int
from protocol.vectors.evidence import vector_counts


REPAIR_MODES = ("shard-repair", "shard-corruption", "metadata-corruption")
PROCESS_SCENARIOS = ("replication-outage", "scanner-restart", "prefix-usage", *REPAIR_MODES)


def native_smoke_complete(data):
    """The supervisor, suite and each attempt have separate run identifiers."""
    summary = data["summary"]
    if (data["kind"] != "fault" or summary["runId"] != data["record"]["id"]
            or summary["status"] != "passed" or summary["execution"] != "passed"
            or summary["artifactValidation"] != "passed" or type(summary["exitCode"]) is not int
            or summary["exitCode"] != 0 or summary["cleanup"] != "cleaned" or data["cleanup"]["status"] != "cleaned"):
        return False
    plan, suite = data["fault"]["suitePlan"], data["fault"]["suiteSummary"]
    if (plan["suite"] != "rustfs-fault-smoke" or suite["suite"] != plan["suite"]
            or not plan["runId"] or plan["runId"] != suite["runId"]
            or suite["status"] != "succeeded" or suite["failures"] or not suite["attempts"]):
        return False

    def attempts(rows):
        return [(r["index"], r["runId"], r["scenario"], r["repetition"]) for r in rows]

    rows = suite["attempts"]
    return (attempts(plan["attempts"]) == attempts(rows) and len({r["runId"] for r in rows}) == len(rows)
            and all(r["runId"] and r["scenario"] and r["status"] == "succeeded" for r in rows))


def mixed_complete(data, scheduled):
    trials = data["trials"]
    if (data["case"] != "mixed" or not all_passed(trials)
            or [t["seed"] for t in trials] != data["seeds"] or len(set(data["seeds"])) != len(trials)
            or scheduled and (len(trials) != 3 or len(data["endpoints"]) != 4 or data["duration"] != 120)):
        return False
    for trial in trials:
        stats = trial["statistics"]
        if (set(stats) != {"s3", "iceberg", "vectors", "all"}
                or not all(positive_int(s["operations"]) and s["failed"] == 0 and math.isfinite(s["p99_ms"])
                           for s in stats.values())
                or stats["all"]["operations"] != sum(stats[k]["operations"] for k in ("s3", "iceberg", "vectors"))):
            return False
    return True


def mixed_readback(root, data):
    from fault.mixed import validate_trial_evidence

    return validate_trial_evidence(root, data)


def local_quorum_complete(trial):
    from fault import service_quorum
    from fault.recovery_data import RecoveryFailure

    nodes = trial["nodes"]
    endpoints = origins([n["endpoint"] for n in nodes])
    try:
        service_quorum.validate(trial["services"], endpoints)
    except RecoveryFailure:
        return False
    phases = [("healthy-write", 4), ("three-node-write", 3), ("two-node-write", 2),
              ("two-node-finish", 2), ("restored-write", 4), ("complete", 4)]
    verified = trial["verified"]
    rejected = trial["two_node_writes"]
    erasure = trial["erasure_set"]
    return (not trial["failures"] and [n["index"] for n in nodes] == list(range(4))
            and erasure["deployment"] and len(set(erasure["erasure_set"])) == 4
            and set(erasure["erasure_set"]) == set(erasure["disks_in_node_order"])
            and all(n["pid"] == n["killed_pid"] != n["restarted_pid"] for n in nodes[2:])
            and [(p["phase"], p["active_nodes"]) for p in trial["phases"]] == [(k, list(range(n))) for k, n in phases]
            and all(trial[k]["node"] == i and trial[k]["version"] and trial[k]["http"].startswith("HTTP 200")
                    for k, i in (("quorum_write", 1), ("restored_write", 3)))
            and [r["node"] for r in rejected] == [0, 1]
            and all(r["http"].startswith("HTTP 503, code=ServiceUnavailable") and not r.get("error") for r in rejected)
            and verified[0]["phase"] == "three-node-write" and verified[0]["node"] == 2
            and verified[0]["checks"] == ["acknowledged bytes and version", "S3", "Tables", "Vectors"]
            and verified[-1]["checks"] == ["exact bytes and version"]
            and verified[-1]["http"].startswith("HTTP 200, request_id=")
            and [(r["node"], r["phase"], r["checks"]) for r in verified[1:-1]]
            == [(i, "restored-read", [kind]) for i in range(4) for kind in ("fixtures", "services", "versions")]
            and verified[-1]["phase"] == "restored-write" and verified[-1]["node"] == 0
            and verified[-1]["version"] == trial["restored_write"]["version"])


def replication_complete(trial):
    from fault.local_replication import AFTER, CONTROL, EVENT, ordered_history

    if any(name in trial for name in ("pending", "partial_readback", "failed_phase", "recovery_error")):
        return False
    pids = [trial[k] for k in ("source_pid", "destination_pid", "restarted_destination_pid")]
    history = trial["versions"]
    for site in ("source", "destination"):
        address = urlsplit("//" + trial[site])
        if (not address.port or trial[site] != f"127.0.0.1:{address.port}"
                or not trial[site + "_bucket"].strip()):
            return False
    expected = [(CONTROL, "outside replication rule"), (EVENT, "before target outage"), (EVENT, None),
                (EVENT, "written while destination offline"), (EVENT, None),
                (AFTER, "written after destination recovery")]
    if (not all(map(positive_int, pids)) or len(set(pids)) != 3 or trial["destination_stop"] != -signal.SIGKILL
            or trial["offline_replication_status"] not in ("PENDING", "FAILED") or not trial["target_arn"].startswith("arn:")
            or trial["source"] == trial["destination"] or trial["source_bucket"] == trial["destination_bucket"]
            or [(r["key"], r["body"]) for r in history] != expected
            or len({r["version"] for r in history}) != len(history)
            or len({r["http"].rsplit("request_id=", 1)[-1] for r in history}) != len(history)):
        return False
    observations = trial["verified"]
    for i, row in enumerate(history):
        status = "204" if row["marker"] else "200"
        if (row["marker"] is not (row["body"] is None) or row["latest"] is not (i in (0, 4, 5))
                or not isinstance(row["version"], str) or not row["version"].strip() or row["version"] == "null"
                or not re.fullmatch("HTTP " + status + r", request_id=[A-Za-z0-9._:/+=-]{1,128}", row["http"])):
            return False
    for phase, start, end in [("healthy_object", 1, 2), ("healthy_delete_marker", 1, 3),
                              ("offline_source", 0, 5), ("outage_replay", 1, 5),
                              ("final_source", 0, 6), ("final_destination", 1, 6)]:
        actual = observations[phase]
        snapshot = [dict(r, latest=all(t["key"] != r["key"] for t in history[i+1:end]))
                    for i, r in enumerate(history[start:end], start)]
        expected_rows = [dict(key=r["key"], version=r["version"], delete_marker=r["marker"], latest=r["latest"])
                         for r in ordered_history(snapshot)]
        if actual != expected_rows or any(type(r["delete_marker"]) is not bool
                                          or type(r["latest"]) is not bool for r in actual):
            return False
    return True


def process_complete(data, selected=None):
    from fault.local_process_recovery import MODES
    from fault.local_s3_policy import KEYS
    from fault.recovery_data import VECTORS

    trials = data["trials"]
    if (data.get("cleanup") != "passed" or data.get("cleanup_error")
            or set(trials) != ({selected} if selected else set(MODES))
            or not all_passed(trials.values())
            or not re.fullmatch("[a-f0-9]{64}", data.get("binary_sha256", ""))):
        return False
    for mode, trial in trials.items():
        duration = trial["duration_seconds"]
        if (trial["phase"] != "complete" or trial.get("error") or type(duration) not in (float, int)
                or not math.isfinite(duration) or duration <= 0):
            return False
        if selected == "replication-outage":
            return replication_complete(trial)
        if selected == "prefix-usage":
            from fault import local_prefix_usage
            return local_prefix_usage.complete(trial)
        if selected == "scanner-restart":
            from fault import local_scanner
            return local_scanner.complete(trial)
        if selected in REPAIR_MODES:
            from fault import local_repair
            return local_repair.complete(trial, selected)
        if mode != "kms-lifecycle":
            receipt = trial["acknowledged"]
            versions = [*receipt["object_versions"], *receipt["copies"].values(), receipt["delete_marker"],
                        receipt["held_version"], receipt["conditional_version"]]
            if (set(receipt["copies"]) != {"copy", "replace"}
                    or not all(isinstance(v, str) and v.strip() and v != "null" for v in versions)
                    or len(receipt["object_versions"]) != 2 or len(set(receipt["object_versions"])) != 2
                    or not all(receipt[k] for k in ("delete_marker", "held_version", "conditional_version", "table_uuid"))
                    or len(receipt["snapshots"]) != 2 or len(set(receipt["snapshots"])) != 2
                    or receipt["vector_keys"] != [v["key"] for v in VECTORS]):
                return False
        if mode == "cluster-quorum":
            if not local_quorum_complete(trial):
                return False
            continue
        if not positive_int(trial["pid"]):
            return False
        if mode == "pause":
            if trial["signal"] != "SIGSTOP" or trial["observed"] != "HeadBucket read timeout with SDK retries disabled":
                return False
        elif mode == "lost-replies":
            replies = receipt["discarded_replies"]
            if (set(replies) != {"after-call.s3.PutObject", "iceberg-commit", "after-call.s3vectors.PutVectors"}
                    or not all(r.startswith("HTTP 200") for r in replies.values())
                    or not vector_counts(receipt["before_retry"], len(VECTORS))):
                return False
        else:
            expected = ("SIGTERM", 0) if mode == "graceful" else ("SIGKILL", -signal.SIGKILL)
            if (not positive_int(trial["restarted_pid"]) or trial["restarted_pid"] == trial["pid"]
                    or (trial["signal"], trial["returncode"]) != expected):
                return False
            if mode == "replace-drive":
                disk = trial["replacement"]
                if disk["detached_inode"] == disk["new_inode"]:
                    return False
            if mode == "kms-lifecycle":
                refusal = trial["missing_key_response"]
                if (len(set(trial["encrypted_versions"])) != 2 or trial["verified_kms_keys"] != list(KEYS)
                        or refusal["code"] != "KMS.NotFoundException" or not 400 <= refusal["status"] < 500
                        or trial["pre_rule_controls_read_after_restart"] is not True or trial["expired_after_seconds"] < 0):
                    return False
    return True


def upgrade_complete(data, history, journal):
    from fault import distributed_recovery, upgrade

    nodes = origins(data["endpoints"])
    old, new = data["old_sha256"], data["new_sha256"]
    moves, checks = data["transitions"], data["checks"]
    plan = [("upgrade", n) for n in range(1, 5)]
    if data["rollback"]:
        plan.extend(("rollback", n) for n in range(4, 0, -1))
    if (data["cleanup"] != "passed" or data["fixture_cleanup"] != "passed" or journal["phase"] != "cleaned"
            or journal["endpoints"] != nodes or old == new or not all(re.fullmatch("[a-f0-9]{64}", d) for d in (old, new))
            or [(m["direction"], m["node"]) for m in moves] != plan or not all_passed(moves)
            or len(checks) != 2 * len(plan) + 1 or not all_passed(checks)
            or not data["requests"] == len(history) == len({r["operation_id"] for r in history}) > 0
            or any(r["run_id"] != data["run_id"] or not r["request_id"] or r["retries"] != 0
                   or r["http_status"] not in r["expected_status"] or r["outcome"] not in ("acknowledged", "rejected")
                   for r in history)):
        return False

    # Each PUT in the operator window is followed immediately by a read through another survivor.
    writes = [(i, r) for i, r in enumerate(history) if r["operation"] == "put_object"]
    if len(writes) != 2 + sum(m["writes"] for m in moves) or any(r["params"]["Key"] != "baseline" for _, r in writes[:2]):
        return False
    if (not distributed_recovery.acknowledged_stages(journal, checks[0], checks[2])
            or not upgrade.verified_bucket(data, history, [r for _, r in writes])):
        return False
    actors = {name for name, status in data["access"].items() if status == "passed"}
    expected = [old] * 4
    builds = {}
    previous = None
    baseline = checks[0]["membership"]
    deployment = baseline["deployment_id"]
    addresses = {urlsplit(n).netloc for n in nodes}
    if baseline["members"] != dict.fromkeys(addresses, "online") or set(baseline["drives"]) != addresses:
        return False
    versions = 2
    for i, row in enumerate(checks):
        name, target = "baseline", None
        if i:
            move = moves[(i-1)//2]
            direction, number = move["direction"], move["node"]
            name = f"{'before' if i % 2 else 'after'}-{direction}-{number}"
            if not i % 2:
                target = number
                expected[number-1] = new if direction == "upgrade" else old
                overlap = 0
                for j, put in writes[versions:versions + move["writes"]]:
                    get = history[j+1]
                    key = put["params"]["Key"]
                    if (not key.startswith(f"{direction}/{number}/") or get["operation"] != "get_object"
                            or get["params"]["Key"] != key or get["endpoint"] == put["endpoint"]
                            or not {get["endpoint"], put["endpoint"]} <= set(nodes) - {nodes[number-1]}
                            or not put["response"]["VersionId"] or get["response"]["VersionId"] != put["response"]["VersionId"]
                            or get["http_status"] != 200 or put["http_status"] != 200):
                        return False
                    overlap += move["command_start_ns"] <= put["sent_ns"] < get["finished_ns"] <= move["command_end_ns"]
                if move["exit_code"] != 0 or not 0 < move["overlapping_pairs"] <= overlap:
                    return False
                versions += move["writes"]
        if (row["name"] != name or row["membership"] != baseline
                or row["versions_per_node"] != (versions if i else 0)):
            return False
        if i and not upgrade.verified_versions(row, history, nodes, [r for _, r in writes[:versions]], actors):
            return False
        previous = upgrade.check_builds({"deployment_id": deployment, "nodes": row["nodes"]}, deployment,
                                        nodes, expected, builds, previous, target)
        fixture = dict(journal, phase="prepared" if i < 2 else "advanced", writes=journal["writes"][:1 if i < 2 else 2])
        for action in (["prepare", "verify"] if i == 0 else ["advance", "verify"] if i == 2 else ["verify"]):
            if not distributed_recovery.complete(row["readback" if action == "verify" else action], fixture,
                                                 action, [1, 2, 3, 4]):
                return False
    return len(builds) == 2
