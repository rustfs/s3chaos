"""Compare graceful and abrupt restart of a private RustFS process on the same data."""

import argparse
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback
from urllib.error import URLError
from urllib.request import urlopen

from botocore.exceptions import ReadTimeoutError

from fault.evidence import PROCESS_SCENARIOS, REPAIR_MODES
from fault.recovery_data import BUCKET, REGION, RecoveryFailure, check_fixtures, client, require, write_fixtures
from protocol.tables.smoke import SmokeFailure, http_observation


MODES = ("graceful", "abrupt", "pause", "replace-drive", "lost-replies", "cluster-quorum", "kms-lifecycle")


@contextmanager
def server(binary, root, address, disks, settings=None, *, stderr=subprocess.DEVNULL):
    env = {"HOME": str(root), "PATH": os.defpath}
    env.update(RUSTFS_ADDRESS=address, RUSTFS_ACCESS_KEY=os.environ["AWS_ACCESS_KEY_ID"],
               RUSTFS_SECRET_KEY=os.environ["AWS_SECRET_ACCESS_KEY"], RUSTFS_CONSOLE_ENABLE="false",
               RUSTFS_TABLE_CATALOG_BACKING="object", RUSTFS_OBS_LOG_DIRECTORY=str(root / "logs"),
               RUSTFS_UNSAFE_BYPASS_DISK_CHECK="true", RUSTFS_RUNTIME_WORKER_THREADS="4")
    env.update(settings or {})
    process = subprocess.Popen([binary, "server", *disks], cwd=root, env=env,
                               stdout=subprocess.DEVNULL, stderr=stderr)
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            require(process.poll() is None, f"RustFS exited during startup ({process.returncode})")
            try:
                with urlopen(f"http://{address}/health/ready", timeout=1) as response:
                    if response.status == 200:
                        break
            except (URLError, TimeoutError):
                pass
            time.sleep(0.2)
        else:
            raise TimeoutError("RustFS readiness deadline expired")
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def paused_read(proc, endpoint, record):
    with closing(client("s3", endpoint, read_timeout=1)) as s3:
        proc.send_signal(signal.SIGSTOP)
        try:
            _, status = os.waitpid(proc.pid, os.WUNTRACED)
            require(os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGSTOP, "process did not pause")
            try:
                s3.head_bucket(Bucket=BUCKET)
            except ReadTimeoutError:
                record["observed"] = "HeadBucket read timeout with SDK retries disabled"
            else:
                raise RecoveryFailure("paused server responded to HeadBucket")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGCONT)


def trial(binary, root, mode, record, checkpoint):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{reservation.getsockname()[1]}"
    endpoint = "http://" + address
    disks = [root / f"disk{i}" for i in range(4)]
    for disk in disks:
        disk.mkdir()
    if mode == "kms-lifecycle":
        from fault import local_s3_policy
        settings = local_s3_policy.config(root)
        record["phase"] = "encrypted-write"
        with server(binary, root, address, disks, settings) as proc:
            record["pid"] = proc.pid
            checkpoint()
            local_s3_policy.write(endpoint, record)
            record.update(phase="stop", signal="SIGKILL")
            checkpoint()
            proc.kill()
            record["returncode"] = proc.wait(timeout=15)
            require(record["returncode"] == -signal.SIGKILL, "RustFS did not terminate at the KMS test boundary")
        record["phase"] = "restart-with-one-kms-key"
        checkpoint()
        key = root / "local-keys" / f"{local_s3_policy.KEYS[1]}.key"
        detached = root / "unavailable.key"
        key.rename(detached)
        try:
            with server(binary, root, address, disks, settings):
                local_s3_policy.verify_missing_key(endpoint, record)
        finally:
            detached.rename(key)
        record["phase"] = "encrypted-readback"
        checkpoint()
        with server(binary, root, address, disks, settings) as recovered:
            record["restarted_pid"] = recovered.pid
            local_s3_policy.verify(endpoint, record, checkpoint)
        record.update(phase="complete", status="passed")
        return
    record["phase"] = "start"
    with server(binary, root, address, disks) as proc:
        record.update(phase="write", pid=proc.pid, acknowledged={"discarded_replies": {}})
        checkpoint()
        try:
            write_fixtures(endpoint, record["acknowledged"], mode == "lost-replies", checkpoint)
        except (Exception, KeyboardInterrupt):
            record["partial_readback"] = {}
            from fault.recovery_data import check_partial
            try:
                check_partial(endpoint, record["acknowledged"], record["partial_readback"], checkpoint)
            except (Exception, KeyboardInterrupt) as exc:
                record["readback_error"] = type(exc).__name__
            raise
        checkpoint()
        if mode in ("pause", "lost-replies"):
            if mode == "pause":
                record.update(phase="pause", signal="SIGSTOP")
                checkpoint()
                paused_read(proc, endpoint, record)
            record["phase"] = "readback"
            checkpoint()
            check_fixtures(endpoint, record["acknowledged"])
            require(proc.poll() is None, "resumed RustFS exited during readback")
            record.update(phase="complete", status="passed")
            return
        abrupt = mode in ("abrupt", "replace-drive")
        record["phase"] = "stop"
        require(proc.poll() is None, "RustFS exited before the requested stop")
        stop = signal.SIGKILL if abrupt else signal.SIGTERM
        checkpoint()
        proc.send_signal(stop)
        record.update(signal=stop.name, returncode=proc.wait(timeout=30))
        require(record["returncode"] == (-signal.SIGKILL if abrupt else 0), "unexpected RustFS stop result")
    checkpoint()
    if mode == "replace-drive":
        record["phase"] = "replace one offline storage directory"
        old = root / "detached"
        disks[-1].rename(old)
        require((old / ".rustfs.sys").is_dir(), "detached directory has no RustFS data")
        disks[-1].mkdir()
        require(disks[-1].stat().st_ino != old.stat().st_ino and not any(disks[-1].iterdir()),
                "replacement storage directory is not fresh")
        record["replacement"] = {"detached_inode": old.stat().st_ino, "new_inode": disks[-1].stat().st_ino}
    record["phase"] = "restart"
    checkpoint()
    with server(binary, root, address, disks) as recovered:
        record.update(phase="readback", restarted_pid=recovered.pid)
        checkpoint()
        check_fixtures(endpoint, record["acknowledged"])
        require(recovered.poll() is None, "restarted RustFS exited during readback")
    record.update(phase="complete", status="passed")


def save(path, value):
    pending = path.with_suffix(".tmp")
    pending.write_text(json.dumps(value, indent=2) + "\n")
    pending.replace(path)


@contextmanager
def scratch(output, report):
    directory = tempfile.TemporaryDirectory(prefix="s3chaos-process-")
    try:
        yield directory.name
    finally:
        try:
            directory.cleanup()
        except OSError as exc:
            report.update(status="cleanup_failed", cleanup="failed", cleanup_error=type(exc).__name__)
            save(output, report)
            raise
        report["cleanup"] = "passed"


def worker(binary, mode, root, path):
    record = {"status": "running"}
    try:
        def checkpoint():
            save(path, record)

        if mode in REPAIR_MODES:
            from fault import local_repair
            local_repair.trial(binary, root, record, checkpoint)
        elif mode == "replication-outage":
            from fault import local_replication
            local_replication.trial(binary, root, record, checkpoint)
        elif mode == "prefix-usage":
            from fault import local_prefix_usage
            local_prefix_usage.trial(binary, root, record, checkpoint)
        elif mode == "scanner-restart":
            from fault import local_scanner
            local_scanner.trial(binary, root, record, checkpoint)
        elif mode == "cluster-quorum":
            from fault import local_cluster
            local_cluster.trial(binary, root, record, checkpoint)
        else:
            trial(binary, root, mode, record, checkpoint)
    except (Exception, KeyboardInterrupt) as exc:
        record["status"] = "interrupted" if isinstance(exc, KeyboardInterrupt) else "failed"
        frames = traceback.extract_tb(exc.__traceback__)
        record["error"] = {
            "type": type(exc).__name__, "http": http_observation(getattr(exc, "response", None)),
            "where": [f"{Path(f.filename).name}:{f.name}:{f.lineno}" for f in frames
                      if Path(f.filename).resolve().parent == Path(__file__).resolve().parent],
        }
        if isinstance(exc, (RecoveryFailure, SmokeFailure)):
            record["error"]["message"] = str(exc)
    save(path, record)
    return int(record["status"] != "passed")


def main():
    from protocol.data_smoke import wait_for_worker

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="RustFS executable to start on loopback")
    parser.add_argument("--output", type=Path, default=Path("target/process-recovery"))
    parser.add_argument("--timeout", type=int, default=180, help="maximum seconds per trial")
    parser.add_argument("--scenario", choices=(*MODES, *PROCESS_SCENARIOS),
                        help="run one trial (replication, scanner, repair and corruption require explicit selection)")
    args = parser.parse_args()
    modes = (args.scenario,) if args.scenario else MODES
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    binary = args.binary.resolve(strict=True)
    with binary.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    args.output.mkdir(parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix="run-", dir=args.output)).resolve() / "result.json"
    print(output, flush=True)
    report = {"case": "process-restart-data-recovery", "binary_sha256": digest, "trials": {}, "status": "running"}
    save(output, report)
    interrupted = False

    def cancel(signum, frame):
        nonlocal interrupted
        interrupted = True

    signal.signal(signal.SIGINT, cancel)
    signal.signal(signal.SIGTERM, cancel)
    with scratch(output, report) as directory:
        env = {"HOME": directory, "PATH": os.defpath, "AWS_CONFIG_FILE": os.devnull,
               "AWS_SHARED_CREDENTIALS_FILE": os.devnull, "AWS_ACCESS_KEY_ID": secrets.token_hex(10),
               "AWS_SECRET_ACCESS_KEY": secrets.token_hex(24), "AWS_DEFAULT_REGION": REGION,
               "AWS_EC2_METADATA_DISABLED": "true", "NO_PROXY": "*", "no_proxy": "*"}
        for mode in modes:
            if interrupted:
                break
            root = Path(directory) / mode
            root.mkdir()
            path = output.parent / f"{mode}.json"
            command = [sys.executable, "-m", "fault.local_process_recovery", "--worker", str(binary), mode,
                       str(root), str(path)]
            started = time.monotonic()
            with subprocess.Popen(command, start_new_session=True, env=env) as process:
                record = report["trials"][mode] = {"status": "running", "process_group": process.pid}
                finished = False
                try:
                    save(output, report)
                    finished = wait_for_worker(process, args.timeout, lambda: interrupted)
                finally:
                    if not finished:
                        # Let the worker reap its server even if the trial paused that server.
                        try:
                            os.killpg(process.pid, signal.SIGCONT)
                            process.send_signal(signal.SIGINT)
                            process.wait(timeout=3)
                        except (ProcessLookupError, subprocess.TimeoutExpired):
                            pass
                    if process.poll() != 0:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    process.wait()
            record["duration_seconds"] = round(time.monotonic() - started, 3)
            if path.exists():
                record.update(json.loads(path.read_text()))
            if interrupted:
                record["status"] = "interrupted"
            elif not finished:
                record["status"] = "timeout"
            elif path.exists():
                if process.returncode != 0 or record["status"] != "passed":
                    record["status"] = "failed"
            else:
                record.update(status="failed", returncode=process.returncode)
            save(output, report)
    passed = len(report["trials"]) == len(modes) and all(r["status"] == "passed" for r in report["trials"].values())
    report["status"] = "interrupted" if interrupted else "passed" if passed else "failed"
    save(output, report)
    return 130 if interrupted else int(not passed)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        _, _, binary, mode, root, path = sys.argv
        sys.exit(worker(Path(binary), mode, Path(root), Path(path)))
    sys.exit(main())
