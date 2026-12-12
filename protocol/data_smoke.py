"""Run the SDK data checks on one dedicated RustFS deployment."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import mkdtemp
from urllib.parse import urlsplit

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


def run_check(directory, case, script, timeout):
    result = {"started_at": now(), "status": "running"}
    output = directory / f"{case}.stdout"
    with output.open("wb") as stdout, (directory / f"{case}.stderr").open("wb") as stderr:
        with subprocess.Popen([sys.executable, str(script)], stdout=stdout, stderr=stderr,
                              start_new_session=True) as process:
            try:
                process.wait(timeout=timeout)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                interrupted = isinstance(error, KeyboardInterrupt)
                process.send_signal(signal.SIGINT)
                try:
                    process.wait(timeout=10)
                except (subprocess.TimeoutExpired, KeyboardInterrupt) as cleanup_error:
                    interrupted = interrupted or isinstance(cleanup_error, KeyboardInterrupt)
                    process.kill()
                    process.wait()
                outcome = "interrupted" if interrupted else "timeout"
                return {**result, "finished_at": now(), "status": outcome}
    result.update(finished_at=now(), exit_code=process.returncode, status="failed")
    if process.returncode == 0:
        try:
            evidence = json.loads(output.read_text(encoding="utf-8").splitlines()[-1])
        except (ValueError, IndexError):
            evidence = None
        if isinstance(evidence, dict) and evidence.get("case") == case and evidence.get("status") == "passed":
            result.update(status="passed", evidence=evidence)
        else:
            result["status"] = "invalid-evidence"
    return result


def run(directory, endpoint, timeout):
    summary = {
        "schema_version": 1, "endpoint": endpoint, "started_at": now(), "status": "running",
        "warehouse": os.environ.get("S3CHAOS_TABLE_WAREHOUSE"),
        "vector_bucket": os.environ.get("S3CHAOS_VECTOR_BUCKET"),
        "region": os.environ.get("AWS_DEFAULT_REGION") or "us-east-1",
        "checks": {case: {"status": "pending"} for case in CHECKS},
    }
    try:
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
    args = parser.parse_args()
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
    print(directory, flush=True)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    return run(directory, endpoint, args.timeout)


if __name__ == "__main__":
    sys.exit(main())
