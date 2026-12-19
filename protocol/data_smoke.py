"""Run the SDK data checks on one dedicated RustFS deployment."""

import argparse
from contextlib import ExitStack, suppress
from datetime import datetime, timezone
from importlib import metadata
import json
import os
import math
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import mkdtemp
from time import monotonic
from urllib.parse import urlsplit
from uuid import uuid4

if __package__:
    from .tables.buckets import TABLE_BUCKET_ACCOUNT_ID
    from .vectors.smoke import verify_history
else:
    from tables.buckets import TABLE_BUCKET_ACCOUNT_ID
    from vectors.smoke import verify_history

CHECKS = {
    "table-bucket-lifecycle": "tables/buckets.py",
    "iceberg-two-snapshot-readback": "tables/smoke.py",
    "s3-vectors-readback": "vectors/smoke.py",
}


def now():
    return datetime.now(timezone.utc).isoformat()


def publish(directory, summary):
    pending = directory / "summary.tmp"
    pending.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    pending.replace(directory / "summary.json")


def sdk_versions():
    versions = {}
    for package in ("boto3", "botocore", "pyiceberg", "pyarrow"):
        try:
            versions[package] = metadata.version(package)
        except metadata.PackageNotFoundError:
            versions[package] = None
    return versions


def wait_for_worker(process, timeout, cancelled):
    deadline = monotonic() + timeout
    while not cancelled() and (remaining := deadline - monotonic()) > 0:
        try:
            process.wait(timeout=min(remaining, 0.1))
            return True
        except subprocess.TimeoutExpired:
            continue
    return False


def valid_evidence(case, evidence, *, region=None, vector_bucket=None):
    """Validate the observations independently of the worker's exit code."""
    if not isinstance(evidence, dict) or evidence.get("case") != case or evidence.get("status") != "passed":
        return False
    if "failure" in evidence or "cleanup_failure" in evidence:
        return False
    try:
        if case == "table-bucket-lifecycle":
            pages = evidence["listed_arns_by_page"]
            names = [name for page in pages for name in page]
            first = evidence["arn"]
            region = region or first.split(":")[3]
            if not region or first != f'arn:aws:s3tables:{region}:{TABLE_BUCKET_ACCOUNT_ID}:bucket/{evidence["bucket"]}':
                return False
            return (evidence["cleanup"] == "passed" and len(pages) == evidence["list_pages"] >= 2
                    and all(isinstance(page, list) and len(page) <= 1 for page in pages)
                    and len(names) == len(set(names)) == 2 and first.endswith(":bucket/" + evidence["bucket"])
                    and first.endswith("-a") and set(names) == {first, first[:-1] + "b"})
        if case == "iceberg-two-snapshot-readback":
            first, second = evidence["snapshot_ids"]
            race = evidence["concurrent_appends"]
            evolution = evidence["schema_evolution"]
            ids = [first, second, race["acknowledged_snapshot_id"], race["retry_snapshot_id"],
                   evolution["before_rename_snapshot_id"], evolution["after_rename_snapshot_id"]]
            commits = race["commits"]
            if len(commits) != 2 or any(type(c[k]) is not int for c in commits for k in ("start_ns", "end_ns")):
                return False
            overlap = min(c["end_ns"] for c in commits) - max(c["start_ns"] for c in commits)
            if race["overlap_ns"] != overlap or not all(
                    c.get("http_status", 200) == 200 for c in commits if c["outcome"] == "acknowledged"):
                return False
            return (evidence["cleanup"] == "passed" and bool(evidence["table_uuid"]) and bool(evidence["namespace"])
                    and len(set(ids)) == 6 and all(type(i) is int and i > 0 for i in ids)
                    and evidence["stale_commit_http_status"] == 409 and evidence["historical_rows"] == 2
                    and evidence["current_rows"] == 3 and race["current_rows"] == 5 and evolution["current_rows"] == 7
                    and race["base_snapshot_id"] == second and evolution["tagged_snapshot_id"] == ids[3]
                    and len(set(evolution["schema_ids"])) == 3 and race["overlap_ns"] > 0
                    and sorted(c["outcome"] for c in commits) == ["acknowledged", "conflict"]
                    and {c["row_id"] for c in commits} == {4, 5}
                    and any(c["outcome"] == "conflict" and c["http_status"] == 409
                            and c["row_id"] == race["retried_row_id"] for c in commits))
        if case == "s3-vectors-readback":
            control = evidence["control"]
            indexes = evidence["indexes"]
            if not evidence["bucket"] or set(indexes) != {"cosine", "euclidean"}:
                return False
            if vector_bucket is not None and evidence["bucket"] != vector_bucket:
                return False
            copy = dict(evidence)
            verify_history(copy)
            if copy["status"] != "passed":
                return False
            required = {"CreateIndex", "PutVectors", "GetVectors", "ListVectors", "QueryVectors", "DeleteVectors",
                        "DeleteIndex", "CreateVectorBucket", "DeleteVectorBucket", "ListTagsForResource"}
            requests = evidence["requests"]
            if not required <= {r["operation"] for r in requests if r["outcome"] == "acknowledged"}:
                return False
            tags = {"ListTagsForResource": "GET", "TagResource": "POST", "UntagResource": "DELETE"}
            for r in requests:
                op = r["operation"]
                path_ok = r["path"].startswith("/tags/arn") if op in tags else r["path"] == "/" + op
                if (r["method"] != tags.get(op, "POST") or not path_ok
                        or (r["outcome"] == "acknowledged") != (200 <= r["http_status"] < 300)
                        or not 0 < r["start_ns"] <= r["end_ns"]):
                    return False
            names = {i["index"] for i in indexes.values()}
            owners = {i["ownership_tag"]["s3chaos-owner"] for i in indexes.values()}
            if not all(names) or not all(owners) or len(names) != 2 or len(owners) != 2:
                return False
            for report in (control, *indexes.values()):
                if (report["status"] != "passed" or report["cleanup"] != "passed"
                        or "failure" in report or "cleanup_failure" in report):
                    return False
            for metric, index in indexes.items():
                checks = index["checks"]
                inserted, near = checks["fresh_query"]
                if (inserted != {"key": "inserted", "distance": 0.0} or near["key"] != "near"
                        or not math.isclose(near["distance"], 1.0 if metric == "cosine" else math.sqrt(2),
                                            rel_tol=1e-5)):
                    return False
                if not (checks["index_tags_verified"] is True and checks["deleted_index_status"] == 404
                        and checks["batch_put_count"] == checks["batch_readback_count"] == 500
                        and checks["batch_delete_count"] == checks["batch_delete_get_absent"] == 500
                        and checks["batch_delete_query"] == [] and checks["invalid_dimension_status"] == 400
                        and checks["snapshot_list_pages"] >= 2 and len(checks["top_k_one"]) == 1
                        and checks["top_k_one"] == checks["fresh_query"][:1]):
                    return False
            checks = control["checks"]
            return (checks["denied_bucket_status"] == 403 and checks["deleted_bucket_status"] == 404
                    and checks["bucket_access_restored"] is True and checks["original_tags_restored"] is True)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        return False
    return False


def validate_summary(summary):
    if (not isinstance(summary, dict) or summary.get("status") != "passed" or not summary.get("run_id")
            or not summary.get("region") or not summary.get("vector_bucket")
            or not isinstance(summary.get("checks"), dict) or set(summary["checks"]) != set(CHECKS)):
        return False
    return all(isinstance(result, dict) and result.get("status") == "passed"
               and type(result.get("exit_code")) is int and result["exit_code"] == 0
               and valid_evidence(name, result.get("evidence"), region=summary["region"],
                                  vector_bucket=summary["vector_bucket"])
               for name, result in summary["checks"].items())


def run_check(directory, case, script, timeout):
    result = {"started_at": now(), "status": "running"}
    interrupts = 0

    def on_interrupt(signum, frame):
        nonlocal interrupts
        interrupts += 1

    output = directory / f"{case}.stdout"
    with output.open("wb") as stdout, (directory / f"{case}.stderr").open("wb") as stderr, ExitStack() as handlers:
        # Remember signals even while Popen is acquiring the process handle.
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(signum, on_interrupt)
            handlers.callback(signal.signal, signum, previous)
        with subprocess.Popen([sys.executable, str(script)], stdout=stdout, stderr=stderr,
                              start_new_session=True) as process:
            completed = wait_for_worker(process, timeout, lambda: interrupts)
            if interrupts or not completed:
                initial_interrupts = interrupts
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGINT)
                wait_for_worker(process, 10, lambda: interrupts != initial_interrupts)
                # Descendants can outlive the group leader or ignore SIGINT.
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
    if interrupts or not completed:
        return {**result, "finished_at": now(), "status": "interrupted" if interrupts else "timeout"}
    result.update(finished_at=now(), exit_code=process.returncode, status="failed")
    try:
        evidence = json.loads(output.read_text(encoding="utf-8").splitlines()[-1])
    except (ValueError, IndexError):
        evidence = None
    expected_status = "passed" if process.returncode == 0 else "failed"
    if (expected_status == "passed" and valid_evidence(
            case, evidence, region=os.environ.get("AWS_DEFAULT_REGION") or "us-east-1",
            vector_bucket=os.environ.get("S3CHAOS_VECTOR_BUCKET"))) or (
            expected_status == "failed" and isinstance(evidence, dict) and evidence.get("case") == case
            and evidence.get("status") == expected_status):
        result.update(status=expected_status, evidence=evidence)
    elif process.returncode == 0:
        result["status"] = "invalid-evidence"
    return result


def run(directory, endpoint, timeout, *, announce=False):
    summary = {
        "schema_version": 1, "run_id": uuid4().hex, "endpoint": endpoint, "started_at": now(), "status": "pending",
        "warehouse": os.environ.get("S3CHAOS_TABLE_WAREHOUSE"),
        "vector_bucket": os.environ.get("S3CHAOS_VECTOR_BUCKET"),
        "region": os.environ.get("AWS_DEFAULT_REGION") or "us-east-1", "sdk_versions": {},
        "checks": {case: {"status": "pending"} for case in CHECKS},
    }
    try:
        publish(directory, summary)
        if announce:
            print(directory, flush=True)
        summary["sdk_versions"] = sdk_versions()
        summary["status"] = "running"
        for case, script in CHECKS.items():
            summary["checks"][case] = {"status": "running", "started_at": now()}
            publish(directory, summary)
            result = run_check(directory, case, Path(__file__).parent / script, timeout)
            summary["checks"][case] = result
            if result["status"] == "interrupted":
                raise KeyboardInterrupt
            publish(directory, summary)
        passed = all(result["status"] == "passed" for result in summary["checks"].values())
        summary.update(status="passed" if passed else "failed", finished_at=now())
        publish(directory, summary)
        return 0 if passed else 1
    except KeyboardInterrupt:
        for result in summary["checks"].values():
            if result["status"] == "running":
                result.update(status="interrupted", finished_at=now())
        summary.update(status="interrupted", finished_at=now())
        publish(directory, summary)
        return 130


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("target/protocol-data"),
                        help="parent directory for newly allocated runs")
    parser.add_argument("--timeout", type=int, default=300, help="seconds allowed per check")
    parser.add_argument("--validate", type=Path, help="verify an existing summary.json without accessing the deployment")
    args = parser.parse_args()
    if args.validate:
        try:
            valid = validate_summary(json.loads(args.validate.read_text()))
        except (OSError, ValueError):
            valid = False
        print("PASS" if valid else "FAIL")
        return 0 if valid else 1
    for name in ("S3CHAOS_ENDPOINT", "S3CHAOS_VECTOR_BUCKET", "S3CHAOS_TABLE_WAREHOUSE",
                 "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        if not os.environ.get(name):
            parser.error(f"{name} is required")
    endpoint = os.environ["S3CHAOS_ENDPOINT"]
    url = urlsplit(endpoint)
    if (url.scheme not in ("http", "https") or not url.hostname or url.username is not None
            or url.password is not None or url.path not in ("", "/") or url.query or url.fragment):
        parser.error("S3CHAOS_ENDPOINT must be an HTTP(S) origin")
    if args.timeout < 1:
        parser.error("--timeout must be positive")
    args.output.mkdir(parents=True, exist_ok=True)
    directory = Path(mkdtemp(prefix="data-smoke-", dir=args.output)).resolve()
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    return run(directory, endpoint, args.timeout, announce=True)


if __name__ == "__main__":
    sys.exit(main())
