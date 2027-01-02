"""Discover, run and review the qualification cases shared with the read-only Console."""

import argparse
from collections import Counter
from contextlib import ExitStack
from importlib import import_module, metadata
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
from urllib.parse import urlsplit
from uuid import uuid4

from fault.evidence import (PROCESS_SCENARIOS, mixed_complete, mixed_readback, native_smoke_complete, process_complete,
                            upgrade_complete)
from protocol.cross_node import save
from protocol.evidence import all_passed, interrupted_exit
from protocol.oidc.evidence import oidc_complete, oidc_ranges
from protocol.tables.evidence import (engine_exchanges, engines_complete, maintenance_complete, operators_complete,
                                      publication_complete, table_race_complete)
from protocol.vectors.evidence import (quality_complete, quality_receipts, readback_receipts, recall_complete,
                                       vector_case_complete, vector_history)
from protocol.data_smoke import CHECKS, now, valid_evidence, validate_summary
from protocol.tables.smoke import SmokeFailure

CATALOG = Path(__file__).resolve().parents[1] / "console/qualification.json"
PROFILES = ("smoke", "regression", "extended", "fault", "performance", "release")
VIEW = "qualification-view.json"
CLEANUP_GRACE_SECONDS = 180
S3_ORIGINS = {"s3-sse-c": "S3CHAOS_SSE_C_ENDPOINT", "s3-virtual": "S3CHAOS_VIRTUAL_ENDPOINT"}

TABLE_WORKERS = {
    'mixed-commits': 'mixed_commits',
    'write-interruption': 'write_interruption',
    'backup-files': 'backup_files',
    'auto-quarantine': 'auto_quarantine',
    'index-recovery': 'index_recovery',
    'worker-takeover': 'worker_takeover',
    'catalog-retirement': 'catalog_retirement',
    'compaction': 'compaction',
    'staged-cleanup': 'staged_cleanup',
    'bucket-access': 'bucket_access',
    'unpublished': 'unpublished',
    'missing-files': 'missing_files',
    'parallel-queues': 'parallel_queues',
    'bucket-races': 'bucket_races',
    'file-cleanup': 'file_cleanup',
    'namespace-churn': 'namespace_churn',
    'catalog-restart': 'catalog_restart',
    'imports': 'imports',
    'publication': 'publication',
    'rolling': 'rolling',
    'expired-heartbeat': 'worker_recovery',
    'worker-recovery': 'worker_recovery',
    'quarantine': 'quarantine',
    'permissions': 'permissions',
    'records': 'records',
    'disaster-recovery': 'disaster_recovery',
    'discovery': 'discovery', 'catalog-conflicts': 'conflicts', 'scheduler': 'scheduler',
    'backup-integrity': 'backup_integrity', 'directory': 'directory', 'revisions': 'revisions',
    'namespace-races': 'namespace_races', 'scope': 'scope', 'restart': 'restart', 'boundaries': 'boundaries',
    'activation': 'activation', 'expiry': 'expiry',
    'heartbeat': 'heartbeat', 'heartbeat-ownership': 'heartbeat',
}
VECTOR_WORKERS = ('lifecycle', 'concurrency', 'controls', 'sessions', 'retirement', 'recovery', 'storage', 'capacity',
                  'interruptions', 'expiration', 'session-retention', 'quota', 'rankings', 'migration', 'accounts', 'cluster', 'compaction',
                  'compaction-control', 'rebuild', 'index-release', 'query-recovery')


def catalog():
    cases = {}
    for group in json.loads(CATALOG.read_text()):
        for case in group.pop("cases"):
            entry = group | case
            for key in ("env", "tools", "packages"):
                entry[key] = group[key] + case.get(key, [])
            entry["env"] += [f"NODE_{i+1}" for i in range(case.get("nodes", 0))]
            if entry["id"] in cases:
                raise ValueError("duplicate case ID")
            cases[entry["id"]] = entry
    return cases


def selected(cases, domain=None, profile=None, case=None, *, listing=False):
    return [c for c in cases.values()
            if (listing or case or not c.get("explicit")) and (not domain or domain == c["domain"])
            and (not case or case == c["id"])
            and (not profile or profile == c["profile"] or profile == "release" and c.get("release"))]


def prerequisites(case):
    """Check local prerequisites only. The workers verify actual service capabilities."""
    override = S3_ORIGINS.get(case["id"])
    required = [override if key == "S3CHAOS_ENDPOINT" and override and os.getenv(override) else key
                for key in case["env"]]
    missing = [key for key in required if not os.getenv(key)]
    if case["id"] == "oidc-console-distributed" and "TARGET" not in missing:
        # The native worker clears inherited protocol variables and imports the saved target's bindings.
        key = "RUSTFS_PROTOCOL_OIDC_BACKENDS"
        try:
            base = os.getenv("XDG_CONFIG_HOME") or Path.home() / ".config"
            config = read(Path(base) / "s3chaos/targets.json")
            source = config["targets"][os.environ["TARGET"]]["protocol"]["oidc"][key]
            names = [part.strip() for part in os.environ[source].split(",")]
            if (not 2 <= len(set(names)) == len(names) <= 32
                    or not all(re.fullmatch("[a-zA-Z0-9_.-]{1,63}", name) for name in names)):
                missing.append(key)
        except (KeyError, TypeError, ValueError, OSError):
            missing.append(key)
    for name in case["packages"]:
        try:
            metadata.version(name)
        except metadata.PackageNotFoundError:
            missing.append(name)
    for tool in case["tools"]:
        path = os.getenv("DUCKDB_BIN") if tool == "duckdb" else None
        if not shutil.which(path or tool):
            missing.append(tool)
    if (case["id"] in ("tables-discovery", "tables-directory", "tables-scope") and os.getenv("S3CHAOS_TABLE_WAREHOUSE")
            and os.getenv("S3CHAOS_TABLE_WAREHOUSE") == os.getenv("S3CHAOS_OPERATOR_WAREHOUSE")):
        missing.append("S3CHAOS_OPERATOR_WAREHOUSE")
    for key in ("S3CHAOS_TIER_CONTROL", "S3CHAOS_REPLICA_CONTROL", "S3CHAOS_RESTORE_CONTROL", "S3CHAOS_FAULT_CONTROL", "S3CHAOS_MEMBER_CONTROL",
                "S3CHAOS_TABLE_WORKER_CONTROL", "RUSTFS_BINARY", "OLD_RUSTFS_BINARY",
                "UPGRADE_IDENTITY", "UPGRADE_TRANSITION"):
        if key in case["env"] and key not in missing:
            path = Path(os.environ[key])
            if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
                missing.append(key)
    if "S3CHAOS_CAPACITY_ROOT" in required and "S3CHAOS_CAPACITY_ROOT" not in missing:
        from protocol.s3.capacity import scratch
        try:
            scratch()
        except (OSError, SmokeFailure, ValueError):
            missing.append("S3CHAOS_CAPACITY_ROOT")
    if case["id"] == "s3-clients":
        from protocol.s3.clients import CLIENTS
        configured = os.getenv("S3CHAOS_CLIENTS")
        if configured is not None and sorted(configured.split(",")) != sorted(CLIENTS):
            missing.append("S3CHAOS_CLIENTS")
        if os.getenv("AWS_SESSION_TOKEN"):
            missing.append("mc requires non-session credentials")
    if "S3CHAOS_ARCHIVE_TIER" in required and "S3CHAOS_ARCHIVE_TIER" not in missing:
        tier = os.environ["S3CHAOS_ARCHIVE_TIER"]
        if not re.fullmatch("[A-Z][A-Z0-9_-]{1,30}", tier) or tier == "STANDARD":
            missing.append("S3CHAOS_ARCHIVE_TIER")
    nodes = set()
    for key in required:
        if key not in missing and (key.startswith("NODE_") or key in ("S3CHAOS_ENDPOINT", "S3CHAOS_REPLICA_ENDPOINT", override)):
            try:
                addr = urlsplit(os.environ[key])
                origin = (addr.scheme, addr.hostname, addr.port or (443 if addr.scheme == "https" else 80))
                if case["id"] == "tables-operators" or case["id"].removeprefix("tables-") in TABLE_WORKERS:
                    origin = origin[1:]
                if (origin in nodes or addr.scheme not in ("http", "https") or not addr.hostname
                        or case["id"] == "s3-sse-c" and addr.scheme != "https"
                        or addr.username is not None or addr.password is not None or addr.query or addr.fragment
                        or addr.path not in ("", "/") or addr.port == 0 or any(c.isspace() for c in os.environ[key])):
                    missing.append(key)
                if key.startswith("NODE_") or key == "S3CHAOS_REPLICA_ENDPOINT":
                    nodes.add(origin)
            except ValueError:
                missing.append(key)
    if not missing and (case["id"].startswith("s3-replication-") or case["id"] == "s3-quota-cycle"):
        from protocol.cross_node import SmokeFailure, origins
        from protocol.s3 import quota, remote
        try:
            endpoints = origins([os.environ[f"NODE_{i}"] for i in range(1, 5)])
            if case["id"] == "s3-quota-cycle":
                quota.management_origin(endpoints)
            else:
                remote.registration_origin(endpoints, os.environ["S3CHAOS_REPLICA_ENDPOINT"])
        except (SmokeFailure, ValueError):
            missing.append("S3CHAOS_RUSTFS_ADMIN_ENDPOINT")
    return missing


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def evidence_file(directory, case):
    if case["runner"] == "oidc":
        return directory / "fixtures" / "report.json"
    if case["runner"] in ("summary", "result"):
        name = case["runner"] + ".json"
        path, = directory.glob("*/" + name)
        return path
    return directory / "result.json"


def native_run_id(directory):
    with (directory / "stdout.log").open("rb") as log:
        header = log.readline(256).decode("ascii", errors="replace").strip()
    match = re.fullmatch(r"Run: ([a-zA-Z0-9][a-zA-Z0-9_.-]*)", header)
    return match[1] if match else None


def native_complete(case, data, root):
    record = data["record"]
    if (not root or not record["id"] or record["id"] != native_run_id(root)
            or record["kind"] != data["kind"] or record["state"] != "finished"
            or type(record["exitCode"]) is not int or record["exitCode"] != 0
            or record["result"] != "passed" or data["result"] != "passed" or data["artifactResult"] != "passed"):
        return False
    summary = data["summary"]
    if case["domain"] == "fault":
        return case["id"] == "fault-smoke" and native_smoke_complete(data)
    # The saved-target CLI runs an individual OIDC case with the custom profile.
    if case["domain"] == "oidc":
        suite, profile = "rustfs-oidc-keycloak", "custom"
    else:
        suite, profile = {"native-smoke": ("rustfs-smoke", "smoke"),
                          "native-regression": ("rustfs-full-regression", "full")}[case["id"]]
    rows = summary["caseResults"]
    if (data["kind"] != "protocol" or summary["suite"] != suite or summary["profile"] != profile
            or not rows or summary["status"] != "passed" or data["cleanup"]["succeeded"] is not True
            or data["cleanup"]["leftovers"] or summary["caseReports"] != [r["report"] for r in rows]
            or len({r["caseId"] for r in rows}) != len(rows)
            or (profile == "custom" and [r["caseId"] for r in rows] != [case["id"]])):
        return False
    verdict = read(root / "certification.json")
    metrics, counts = verdict["metrics"], verdict["summary"]
    return (verdict["status"] == "PASS" and metrics["artifact_validation_valid"] is True
            and metrics["run_id"] == summary["runId"] and metrics["suite"] == suite
            and metrics["profile"] == profile and metrics["cleanup_succeeded"] is True
            and metrics["cleanup_leftovers"] == metrics["expected_divergence_cases"] == metrics["not_run_cases"] == 0
            and counts["total_checks"] == counts["passed"] == len(rows) and counts["skipped"] == counts["failed"] == 0
            and all(r["outcome"] == "passed" and r["cleanupSucceeded"] is True for r in rows))


def complete(case, data, history, *, scheduled=True, root=None):
    """Require the selected operation, complete subresults and cleanup alongside a zero exit."""
    key = case["id"]
    if case["runner"] == "native":
        return native_complete(case, data, root)
    if data.get("status") != "passed" or any(data.get(k) for k in ("failure", "cleanup_failure", "error")):
        return False
    if case["runner"] == "oidc":
        return oidc_complete(key.removeprefix("oidc-"), data, history)
    if key == "data-smoke":
        return validate_summary(data) and vector_history(data["checks"]["s3-vectors-readback"]["evidence"])
    if key in CHECKS:
        return valid_evidence(key, data) and (key != "s3-vectors-readback" or vector_history(data))
    if key == "deployment-quorum":
        from fault.deployment_quorum import verify
        from fault.recovery_data import RecoveryFailure
        if data["case"] != key:
            return False
        try:
            verify(data)
        except (ValueError, RecoveryFailure):
            return False
        return True
    if key.startswith("distributed-"):
        from fault.distributed_recovery import verify_report
        return (data["mode"] == key.removeprefix("distributed-") and root is not None
                and verify_report(data, read(root / "fixtures.json")) is True)
    if key.startswith("member-"):
        from fault.member_recovery import validate_evidence
        healthy = key.endswith("-control")
        return (data["case"] == "member-recovery" and data["healthy"] is healthy
                and (not scheduled or data.get("evidence_version") == 2)
                and data["fault"] == key.removeprefix("member-").removesuffix("-control")
                and root is not None and validate_evidence(root, data) is True)
    if key == "upgrade":
        return data["case"] == key and root is not None and upgrade_complete(data, history, read(root / "fixture.json"))
    if key == "mixed":
        return mixed_complete(data, scheduled)
    if key in PROCESS_SCENARIOS:
        return data["case"] == "process-restart-data-recovery" and process_complete(data, key)
    if key == "process-restart-data-recovery":
        return data["case"] == key and process_complete(data)
    if not history:
        return False
    if (scheduled and key != "s3-vectors-quality" and "nodes" in case
            and len(set(data["endpoints"])) != case["nodes"]):
        return False
    if key == "s3-migration-pages":
        from protocol.s3.migration import complete as migration_complete
        return migration_complete(data, history)
    if key in ("s3-browser-cors", "s3-interoperability"):
        worker = import_module("protocol.s3.browser" if key == "s3-browser-cors" else "protocol.s3.interoperability")
        if data["case"] != key or root is None or data["run_id"] != root.name:
            return False
        try:
            worker.validate(data, history)
        except (SmokeFailure, StopIteration, ValueError, KeyError, TypeError, IndexError, AttributeError):
            return False
        return True
    if case["domain"] == "s3":
        from protocol.s3.evidence import complete_checks
        return (data["case"] == key and data["cleanup"] == "passed" and data["requests"] == len(history)
                and complete_checks(data, history)
                and all(r["request_id"] and r["retries"] == 0 and r["http_status"] in r["expected_status"]
                        and r["outcome"] in ("rejected", "acknowledged") for r in history))
    # Only dispatch to the fixed set of workers above. Each worker validates its own receipts.
    if case.get("domain") == "vectors" and case.get("profile") == "fault":
        from protocol.vectors import faults
        return data["case"] == key and faults.complete(data)
    if key.startswith("vectors-") and key[8:] in VECTOR_WORKERS:
        module = "compaction" if key in ("vectors-compaction-control", "vectors-rebuild") else key[8:].replace("-", "_")
        worker = import_module("protocol.vectors." + module)
        return data["case"] == key and worker.complete(data)
    if key.startswith("tables-") and key[7:] in TABLE_WORKERS:
        worker = import_module("protocol.tables." + TABLE_WORKERS[key[7:]])
        return data["case"] == key[7:] and worker.complete(data, history)
    if key == "tables-operators":
        return operators_complete(data, history, scheduled=scheduled)
    if case["domain"] == "tables":
        worker = {"tables-fresh-bucket": "tables-catalog", "tables-replay": "tables-race"}.get(key, key)
        if (worker != "tables-" + data["case"] or data["cleanup"] != "passed" or data["phase"] != "finished"
                or not data["table_uuid"] or not all(r["operation_id"] and r["status"] for r in history)):
            return False
        if worker == "tables-race":
            if scheduled and key == "tables-replay":
                return False
            try:
                return table_race_complete(data, history, replay_only=key == "tables-replay")
            except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure):
                return False
        if worker == "tables-catalog":
            fresh = key == "tables-fresh-bucket"
            bucket = data if fresh else data["bucket_lifecycle"]
            return (publication_complete(data, history, scheduled=scheduled)
                    and fresh == ("bucket_lifecycle" not in data)
                    and bool(data["views"] and data["history"]) and data["bucket_smoke"]["status"] == "passed"
                    and bucket["cleanup"] == "passed" and bucket["blocked_deletes"] >= 2
                    and sorted(r["status"] for r in bucket["create_race"]) == [200, 409]
                    and (import_module("protocol.tables.fresh_bucket").complete(data, history) if fresh
                         else sorted(r["status"] for r in bucket["delete_race"]) == [204, 404]))
        if key == "tables-maintenance":
            return maintenance_complete(data, history)
        if key == "tables-engine-mutations":
            from protocol.tables.engine_mutations import complete as mutations_complete
            return mutations_complete(data, history)
        return engines_complete(data) and engine_exchanges(data, history)
    if (not vector_history(data) or len({r["request_id"] for r in history}) != len(history)
            or any(r["retries"] != 0 or r["http_status"] not in (200, 400, 404)
                   or r["outcome"] != ("acknowledged" if r["http_status"] == 200 else "rejected")
                   or not 0 < r["start_ns"] <= r["end_ns"] for r in history)):
        return False
    calls = Counter((r["operation"], r["http_status"]) for r in history)
    if key == "s3-vectors-recall":
        return data["case"] == key and recall_complete(data, calls, scheduled, history=history)
    if key == "s3-vectors-quality":
        checks = data["trials"]
        if (not quality_complete(data, scheduled) or not quality_receipts(data, history)
                or not readback_receipts(data, history)):
            return False
    else:
        checks = list(data["checks"].values())
        if (data["case"] != "s3-vectors-qualification" or list(data["checks"]) != [key.removeprefix("vectors-")]
                or checks[0]["request_start"] != 0 or checks[0]["request_end"] != len(history)
                or not vector_case_complete(key, checks[0], data, history, scheduled)):
            return False
    resources = [r for t in checks for r in t["resources"]]
    created = {r["request_id"] for r in history if r["operation"] == "CreateIndex" and r["http_status"] == 200}
    return (all_passed(checks) and all(t["resources"] for t in checks)
            and len(created) == len(resources) == calls["DeleteIndex", 200]
            and created == {r["create"]["request_id"] for r in resources}
            and all(r["cleanup"] == "passed" and r["deleted_status"] == 404 for r in resources))


def observations(data, history):
    """Expose counts and bounded numeric observations. Raw errors and paths stay local."""
    counts = Counter(r.get("http_status", r.get("status")) for r in history)
    result = {"requests": len(history), "http": {str(k): v for k, v in counts.items() if type(k) is int}}
    nodes = {node: i for i, node in enumerate(data.get("endpoints", []), 1)}
    if data.get("case") in ("operators", *TABLE_WORKERS):
        # Iceberg REST receipts identify nodes by authority.
        hosts = [urlsplit(origin).netloc for origin in data.get("endpoints", [])]
        nodes = {host: number for number, host in enumerate(hosts, 1) if hosts.count(host) == 1}
    recent, unexpected = [], []
    for i, request in enumerate(history, 1):
        status = request.get("http_status", request.get("status"))
        mismatched = request.get("outcome") == "unknown" or status not in request.get("expected_status", [status])
        if i <= len(history) - 12 and not mismatched:
            continue
        method = request.get("method")
        node = request.get("node", request.get("endpoint"))
        row = {"number": i, "node": nodes.get(node),
               "method": method if method in ("GET", "PUT", "POST", "PATCH", "HEAD", "DELETE") else "?",
               "status": status if type(status) is int else None}
        if i > len(history) - 12:
            recent.append(row)
        if mismatched and len(unexpected) < 12:
            unexpected.append(row)
    if recent:
        result["recent"] = recent
    if unexpected:
        result["unexpected"] = unexpected
    if data.get("cleanup") in ("passed", "failed", "pending", "unresolved"):
        result["cleanup"] = data["cleanup"]
    if data.get("phase") in ("preflight", "prepare", "verify", "advance", "cleanup", "reconcile",
                             "awaiting-outage", "awaiting-recovery", "finished", "creating"):
        result["phase"] = data["phase"]
    for stage in ("baseline", "during", "restored"):
        if stage in data:
            view = data[stage]
            result[stage] = {"online": sum(v == "online" for v in view["members"].values()),
                             "drives": sum(len(v) for v in view["drives"].values())}
    if "steps" in data:
        result["consistent"] = [s["result"].get("consistent") is True for s in data["steps"]
                                 if s["action"] == "verify" and "result" in s]
        if data["steps"] and data["steps"][-1]["action"] == "cleanup":
            result["cleanup"] = "passed" if data["steps"][-1].get("exit_code") == 0 else "incomplete"
        result["timeline"] = [s["action"] for s in data["steps"] if s["action"] in
                              ("prepare", "verify", "advance", "reconcile", "cleanup")]
    if data.get("case") == "member-recovery":
        result["evidence_version"] = data.get("evidence_version", 1)
    if data.get("case") == "deployment-quorum":
        result["operations"] = len(data.get("probes", {}).get("operations", []))
        result["window_samples"] = sum(int(w.get("samples", 0)) for w in data.get("windows", {}).values())
    if "window" in data:
        field = "periodic_samples" if data.get("case") == "member-recovery" else "samples"
        result["window_samples"] = int(data["window"][field])
    checks = data.get("checks", data.get("trials", data.get("indexes", [])))
    if isinstance(data.get("cases"), dict):
        checks = [c for c in data["cases"].values() if c.get("status") != "not_run"]
    if isinstance(checks, dict):
        checks = list(checks.values())
    # Some workers store snapshots or HTTP receipts here instead of per-check verdicts.
    if checks and any(isinstance(c.get("status"), str) for c in checks):
        result.update(checks=len(checks), passed=sum(c.get("status") == "passed" for c in checks),
                      failed=[i for i, c in enumerate(checks, 1) if c.get("status") not in ("passed","pending","running")])
    if "history" in data and isinstance(data["history"], list):
        result["snapshots"] = len(data["history"])
    if "summary" in data and isinstance(data["summary"], dict):
        results = data["summary"].get("caseResults", [])
        if results:
            result.update(checks=len(results), passed=sum(r["outcome"] == "passed" for r in results),
                          cleanup="passed" if data["cleanup"]["succeeded"] is True else "failed")
    resources = [r for c in checks if isinstance(c.get("resources"), list) for r in c["resources"]]
    if resources:
        result["cleanup"] = "passed" if all(r.get("cleanup") == "passed" for r in resources) else "incomplete"
    if "requests" not in data and not history:
        result.pop("requests")
    if data.get("case") == "mixed":
        stats = [t["statistics"]["all"] for t in checks if "all" in t["statistics"]]
        if stats:
            result.update(operations=sum(int(s["operations"]) for s in stats),
                          max_p99_ms=max(float(s["p99_ms"]) for s in stats))
    if data.get("case") == "s3-vectors-quality":
        queries = [q for trial in checks for q in trial.get("queries", []) if "mean_recall" in q]
        if queries:
            result.update(queries=sum(int(q["count"]) for q in queries),
                          lowest_mean_recall=min(float(q["mean_recall"]) for q in queries))
    return result


def review(case, path, exit_code=None, *, running=False, document=None):
    try:
        data = document if document is not None else read(path)
        history = data.get("requests", [])
        if case["id"] == "data-smoke":
            history = data["checks"]["s3-vectors-readback"].get("evidence", {}).get("requests", [])
        if type(history) is int:
            with path.with_name("requests.jsonl").open(encoding="utf-8") as stream:
                history = [json.loads(line) for line in stream]
        if case["runner"] == "oidc":
            name = case["id"].removeprefix("oidc-")
            check = data["cases"][name]
            first = check.get("first_request", 0)
            evidence = observations(data | {"cases": {name: check}}, history[first:first + check.get("requests", 0)])
        else:
            evidence = observations(data, history)
        json.dumps(evidence, allow_nan=False)
        if running:
            return {"status": "running", **evidence}
        if data.get("status") in ("inconclusive", "not_covered", "timeout", "interrupted", "cleanup_failed"):
            return {"status": data["status"], **evidence}
        if exit_code not in (None, 0) or data.get("status") == "failed":
            status = "failed"
            evidence["reason"] = "worker failure"
            if evidence.get("cleanup") == "failed":
                evidence["reason"] = "cleanup failure"
            elif evidence.get("failed"):
                evidence["reason"] = "worker checks failed"
        else:
            valid = complete(case, data, history, scheduled=exit_code is not None, root=path.parent)
            if valid and case["id"] == "mixed":
                valid = mixed_readback(path.parent, data)
                evidence["cleanup"] = "passed" if valid else "incomplete"
            status = "passed" if valid else "incomplete"
            if not valid:
                evidence["reason"] = "worker evidence does not satisfy the selected case"
        return {"status": status, **evidence}
    except (AttributeError, ValueError, OSError, KeyError, TypeError, IndexError, OverflowError, SmokeFailure):
        return {"status": "running"} if running else {"status": "incomplete", "reason": "missing or malformed evidence"}


def inspect_case(case, directory, exit_code, *, running=False):
    try:
        path = evidence_file(directory, case)
    except ValueError:
        return {"status": "running" if running else "incomplete"}
    return review(case, path, exit_code, running=running)


def snapshot(run_id, rows):
    counts = Counter(row["status"] for row in rows)
    return {"format": "s3chaos-qualification-v1", "run_id": run_id, "updated": now(),
            "counts": dict(counts), "cases": rows}


def evidence_digest(directory, case):
    try:
        path = evidence_file(directory, case)
        if not path.is_file():
            return {}
        hashes = {}
        for source in directory.rglob("*"):
            if source.is_symlink():
                return {}
            if source.is_file() and source.suffix in (".json", ".jsonl"):
                with source.open("rb") as stream:
                    hashes[str(source.relative_to(directory))] = hashlib.file_digest(stream, "sha256").hexdigest()
        return hashes
    except (OSError, ValueError):
        return {}


def inspect(path, cases, expected=None, *, require_oidc=False):
    """Reopen runner evidence. A previous view is never accepted as proof."""
    if path.is_dir():
        if require_oidc:
            raise ValueError("OIDC inspection requires a lifecycle report")
        manifest = read(path / "manifest.json")
        plan = manifest["plan"]
        if (not isinstance(plan, list) or not plan or len(set(plan)) != len(plan)
                or not set(plan) <= cases.keys() or set(plan) != manifest["exits"].keys()
                or set(plan) != manifest["sha256"].keys()):
            raise ValueError("invalid case list")
        if expected is not None and plan != expected:
            raise ValueError("run plan does not match the requested selection")
        rows = []
        for key in plan:
            code = manifest["exits"].get(key)
            result = inspect_case(cases[key], path / key, code) if type(code) is int else {"status": "incomplete"}
            if result["status"] == "passed":
                digest = evidence_digest(path / key, cases[key])
                if not digest or digest != manifest["sha256"].get(key):
                    result.update(status="incomplete", reason="evidence digest differs from the manifest")
            rows.append({"id": key, "exit_code": code if type(code) is int else None, **result})
        run_id = manifest["run_id"]
        if (not re.fullmatch("[a-f0-9]{32}", run_id) or manifest["status"] != "finished"
                or (re.fullmatch("[a-f0-9]{32}", path.name) and run_id != path.name)):
            raise ValueError("run is incomplete")
        return snapshot(run_id, rows)
    if expected is not None:
        raise ValueError("case selection requires a run directory")
    data = read(path)
    if require_oidc:
        required = {c["id"].removeprefix("oidc-") for c in cases.values() if c["runner"] == "oidc"}
        if ("case" in data or set(data["cases"]) != required or not all_passed(data["cases"].values())
                or not oidc_ranges(data["cases"], data["requests"], release=True)
                or not any(r["operation"] == "keycloak_login" for r in data["requests"])):
            raise ValueError("missing required OIDC lifecycle evidence")
    key = data.get("case")
    if key == "s3-vectors-qualification" or "cases" in data:
        field, prefix = ("checks", "vectors-") if key == "s3-vectors-qualification" else ("cases", "oidc-")
        rows = []
        selected_checks = {k: v for k, v in data[field].items()
                           if field != "cases" or v.get("status") != "not_run"}
        for name, check in selected_checks.items():
            key = prefix + name
            item = data.copy() if field == "cases" else data | {field: {name: check}}
            if data.get("status") == "failed" and not all_passed(selected_checks.values()):
                item["status"] = check.get("status")
            if field == "checks" and "request_start" in check and "request_end" in check:
                start, end = check["request_start"], check["request_end"]
                if not 0 <= start < end <= len(data["requests"]):
                    raise ValueError("invalid request range")
                item["requests"] = data["requests"][start:end]
                item["checks"] = {name: check | {"request_start": 0, "request_end": end - start}}
            rows.append({"id": key, **review(cases[key], path, document=item)})
        if not rows:
            raise ValueError("empty result set")
        return snapshot(None, rows)
    if key == "race" and data.get("scenario") == "replay":
        replay = cases["tables-race"] | {"id": "tables-replay"}
        return snapshot(None, [{"id": replay["id"], **review(replay, path, document=data)}])
    if key in ("catalog", "race", "maintenance", "engines", "engine-mutations", "operators", *TABLE_WORKERS):
        key = "tables-fresh-bucket" if key == "catalog" and "arn" in data else "tables-" + key
    elif key == "member-recovery":
        key = "member-" + data["fault"] + ("-control" if data["healthy"] else "")
    elif data.get("mode") in ("control", "outage"):
        key = "distributed-" + data["mode"]
    elif not key and set(data.get("checks", {})) == set(CHECKS):
        key = "data-smoke"
    elif key == "process-restart-data-recovery" and len(data["trials"]) == 1:
        scenario, = data["trials"]
        if scenario in PROCESS_SCENARIOS:
            key = scenario
    if key not in cases:
        raise ValueError("unknown runner")
    return snapshot(None, [{"id": key, **review(cases[key], path, document=data)}])


def command(case, directory):
    variables = {key: os.environ[key] for key in case["env"] if key in os.environ}
    variables["WORK_DIR"] = str(directory / "fixtures")
    args = [variables[token[1:]] if token.startswith("$") else token for token in shlex.split(case["command"])]
    override = S3_ORIGINS.get(case["id"])
    if override and os.getenv(override):
        args.extend(["--endpoint", os.environ[override]])
    if args[0] == "python":
        args[0] = sys.executable
    if case["runner"] in ("summary", "result"):
        args.extend(["--output", str(directory)])
    return args


class WorkerInterrupted(KeyboardInterrupt):
    def __init__(self, returncode, cleanup_timeout=False):
        super().__init__()
        self.returncode = returncode
        self.cleanup_timeout = cleanup_timeout


def cancel_worker(child):
    # Protect the entire cancellation sequence, including signal delivery and reaping.
    with ExitStack() as handlers:
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                previous = signal.signal(sig, signal.SIG_IGN)
                handlers.callback(signal.signal, sig, previous)
        child.send_signal(signal.SIGINT)
        try:
            child.wait(timeout=CLEANUP_GRACE_SECONDS)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except OSError as exc:
            print(f"Cannot terminate worker group {child.pid}: {exc}", file=sys.stderr)
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        raise WorkerInterrupted(child.returncode, cleanup_timeout=True)


def launch(case, directory, progress):
    native = case["runner"] == "native"
    args = command(case, directory)
    if signal.getsignal(signal.SIGINT) == signal.SIG_IGN:
        # Reset inherited SIG_IGN in a fresh interpreter, before exec of any worker.
        wrapper = ("import os, signal, sys\n"
                   "signal.signal(signal.SIGINT, signal.SIG_DFL)\n"
                   "os.execvp(sys.argv[1], sys.argv[1:])")
        args = [sys.executable, "-I", "-S", "-c", wrapper, *args]
    output = directory / ("result.json" if case["runner"] == "stdout" else "stdout.log")
    with output.open("xb") as stdout, (directory / "stderr.log").open("xb") as stderr:
        # Popen.__exit__ can wait indefinitely even after the cleanup deadline.
        child = subprocess.Popen(args, stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            while True:
                try:
                    code = child.wait(timeout=5)
                    break
                except subprocess.TimeoutExpired:
                    progress()
        except BaseException as exc:
            cancel_worker(child)
            if isinstance(exc, KeyboardInterrupt):
                raise WorkerInterrupted(child.returncode) from exc
            raise
        if native:
            # Only a run ID emitted by this invocation may select a native report.
            run_id = native_run_id(directory)
            if run_id:
                with (directory / "result.json").open("xb") as result:
                    report = subprocess.run(["s3chaos", "report", run_id, "--json"], stdout=result, stderr=stderr)
                    if not code or (interrupted_exit(report.returncode) and not interrupted_exit(code)):
                        code = report.returncode
                if not code and case["domain"] != "fault":
                    try:
                        data = read(directory / "result.json")
                        if data["record"]["id"] != run_id or data["kind"] != "protocol":
                            return 1
                        # Validate before the native artifact tree is moved off the runner.
                        with (directory / "certification.json").open("xb") as cert:
                            code = subprocess.run(["s3chaos", "protocol-cert-verdict", data["artifactRoot"],
                                                   "--strict-exit"], stdout=cert, stderr=stderr).returncode
                    except (ValueError, KeyError, TypeError):
                        return 1
    return code


def run(plan, output, run_id=None):
    run_id = run_id or uuid4().hex
    if not re.fullmatch("[a-f0-9]{32}", run_id):
        raise ValueError("run ID must have 32 lowercase hexadecimal characters")
    directory = (output / run_id).resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    print(directory, flush=True)
    rows = [{"id": c["id"], "status": "pending"} for c in plan]
    manifest = {"run_id": run_id, "started": now(), "plan": [r["id"] for r in rows], "exits": {}, "sha256": {}, "status": "running"}

    def checkpoint():
        save(directory / "manifest.json", manifest)
        save(directory / VIEW, snapshot(run_id, rows))

    checkpoint()
    try:
        for case, row in zip(plan, rows, strict=True):
            key = case["id"]
            folder = directory / key
            folder.mkdir()
            row.update(status="running", started=now())
            checkpoint()

            def progress():
                row.update(inspect_case(case, folder, None, running=True))
                checkpoint()

            cancelled = False
            try:
                code = launch(case, folder, progress)
            except WorkerInterrupted as exc:
                code = exc.returncode
                if exc.cleanup_timeout:
                    reason = f"Worker cleanup exceeded {CLEANUP_GRACE_SECONDS}s. Manual cleanup may be needed."
                    manifest["manual_cleanup"] = {"case": key, "reason": reason}
                    manifest["exits"][key] = code
                    row.update(status="interrupted", reason=reason, exit_code=code, finished=now())
                    print(key, reason, file=sys.stderr)
                    raise
                cancelled = True
            except OSError:
                code = 127
            manifest["exits"][key] = code
            row.update(inspect_case(case, folder, code), exit_code=code, finished=now())
            manifest["sha256"][key] = evidence_digest(folder, case)
            if row["status"] == "passed" and not manifest["sha256"][key]:
                row["status"] = "incomplete"
            if cancelled or interrupted_exit(code):
                row["status"] = "interrupted"
            print(key, row["status"], flush=True)
            if row["status"] == "interrupted":
                raise KeyboardInterrupt
            checkpoint()
        manifest["status"] = "finished"
    except KeyboardInterrupt:
        manifest["status"] = "interrupted"
        for row in rows:
            if row["status"] == "running":
                row["status"] = "interrupted"
        return 130
    finally:
        manifest["finished"] = now()
        try:
            checkpoint()
        except OSError as exc:
            if manifest["status"] != "interrupted":
                raise
            print(f"Cannot save interrupted plan: {type(exc).__name__}", file=sys.stderr)
    return 0 if all_passed(rows) else 1


def interrupt(*_):
    raise KeyboardInterrupt


def main(argv=None):
    cases = catalog()
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("show").add_argument("name", choices=cases)
    for action in ("list", "plan", "doctor", "run", "inspect"):
        cmd = commands.add_parser(action)
        group = cmd.add_mutually_exclusive_group()
        group.add_argument("--case", choices=cases)
        group.add_argument("--domain", choices=sorted({c["domain"] for c in cases.values()}))
        cmd.add_argument("--profile", choices=PROFILES)
        if action == "run":
            cmd.add_argument("--output", type=Path, default=Path("target/qualification"))
            cmd.add_argument("--run-id", help="fresh 32-character lowercase hexadecimal run ID")
        if action == "inspect":
            cmd.add_argument("paths", type=Path, nargs="+")
            group.add_argument("--require-oidc", action="store_true",
                               help="require every OIDC lifecycle case in each report")
            cmd.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.action == "show":
        print(json.dumps(cases[args.name], indent=2))
        return 0
    scoped = args.case or args.profile or args.domain
    plan = selected(cases, args.domain, args.profile, args.case, listing=args.action == "list")
    if not plan:
        parser.error("empty selection")
    if args.action == "inspect":
        if args.require_oidc and args.profile:
            parser.error("--require-oidc cannot be combined with --profile")
        expected = [c["id"] for c in plan] if scoped else None
        try:
            reports = [inspect(p, cases, expected, require_oidc=args.require_oidc) for p in args.paths]
            result = reports[0] if len(reports) == 1 else snapshot(None, [r for x in reports for r in x["cases"]])
            encoded = json.dumps(result, indent=2, allow_nan=False)
            if args.output:
                with args.output.open("x", encoding="utf-8") as stream:
                    print(encoded, file=stream)
            else:
                print(encoded)
            return 0 if all_passed(result["cases"]) else 1
        except (OSError, ValueError, AttributeError, KeyError, TypeError):
            print("Cannot verify the selected evidence or create the requested output.", file=sys.stderr)
            return 1
    if args.action == "list":
        for c in plan:
            print(c["id"], c["domain"], c["profile"], c["goal"], sep="\t")
        return 0
    if args.action == "plan":
        print(json.dumps({"estimated_minutes": sum(c["minutes"] for c in plan), "cases": plan}, indent=2))
        return 0
    if args.action == "run" and not scoped:
        parser.error("select a case, domain or profile before running")
    checks = {c["id"]: prerequisites(c) for c in plan}
    if args.action == "doctor" or any(checks.values()):
        print(json.dumps({"missing_or_invalid": checks}, indent=2))
        return int(any(checks.values()))
    signal.signal(signal.SIGTERM, interrupt)
    if args.run_id is not None and not re.fullmatch("[a-f0-9]{32}", args.run_id):
        parser.error("run ID must have 32 lowercase hexadecimal characters")
    try:
        return run(plan, args.output, args.run_id)
    except FileExistsError:
        parser.error("the requested run directory already exists")


if __name__ == "__main__":
    sys.exit(main())
