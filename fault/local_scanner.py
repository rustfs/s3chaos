"""Exercise a never-certified bucket across a private RustFS process crash (#10810)."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import http.client
import json
import math
import os
import signal
import socket
import time
from urllib.parse import urlencode

from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from fault.local_process_recovery import server
from fault.recovery_data import REGION, RecoveryFailure, client, require
from protocol.evidence import positive_int


HOT, COLD = "scan-hot", "scan-cold"
SEED = 2048
BODY = b"x" * 1024
CONTROL = b"cold"
SETTINGS = {"RUSTFS_SCANNER_ENABLED": "true", "RUSTFS_SCANNER_START_DELAY_SECS": "2",
            "RUSTFS_SCANNER_CYCLE": "1", "RUSTFS_SCANNER_SPEED": "fastest",
            "RUSTFS_SCANNER_DISK_IO_BUDGET_IOPS": "400", "RUSTFS_SCANNER_DISK_IO_BUDGET_BYTES_PER_SEC": "off"}
# Bound the interval from starting the final progress read to SIGKILL to half
# of one 1s scanner cycle so the sampled partial traversal stays credible.
MAX_PROGRESS_TO_KILL_SECONDS = 0.5


def key(index):
    # Append inside an existing shard. Adding new root prefixes during
    # traversal can abort the walk before the publication path under test.
    return f"run/{min(index, SEED - 1) // 1024:02d}/k{index:09d}"


def put(s3, index):
    s3.put_object(Bucket=HOT, Key=key(index), Body=BODY)


def inventory(s3, bucket):
    count = size = 0
    truncated = True
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        truncated = page["IsTruncated"]
        for row in page.get("Contents", []):
            expected = (key(count), len(BODY)) if bucket == HOT else ("control", len(CONTROL))
            require(positive_int(row["Size"]) and (row["Key"], row["Size"]) == expected,
                    f"unexpected {bucket} inventory at {count}")
            count += 1
            size += row["Size"]
    require(truncated is False, f"incomplete {bucket} inventory")
    return {"objects": count, "size": size}


@contextmanager
def pending_admin(address, route, **query):
    path = f"/rustfs/admin/v5/{route}?" + urlencode(dict(view="DETAIL", **query))
    request = AWSRequest(method="GET", url="http://" + address + path)
    credentials = Credentials(os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"])
    S3SigV4Auth(credentials, "s3", REGION).add_auth(request)
    with closing(http.client.HTTPConnection(address, timeout=10)) as connection:
        connection.request("GET", path, headers=dict(request.headers))
        yield connection


def read_admin(connection, route):
    with connection.getresponse() as response:
        require(response.status == 200, f"{route} returned HTTP {response.status}")
        return json.loads(response.read())


def admin(address, route, **query):
    with pending_admin(address, route, **query) as connection:
        return read_admin(connection, route)


def usage(address):
    data = admin(address, "dataUsage")
    require(data.get("snapshot_view") is True, "missing strict usage snapshot")
    measured = {name: {k: row[k] for k in ("objects_count", "size", "usage_value_state", "usage_certification")
                       if k in row} for name, row in data["buckets_usage"].items()}
    view = dict(epoch=data.get("scanner_epoch"), cycle=data.get("scanner_cycle"), measured=measured,
                complete=data["usage_snapshot_complete"], partial=data["usage_snapshot_partial"],
                observational=data.get("usage_snapshot_observational", False),
                converged=data.get("usage_snapshot_converged"), unmeasured=data["unmeasured_buckets"],
                pending=data.get("usage_snapshot_pending_buckets", []), observed=data.get("observed_buckets", {}).get(HOT),
                objects=data["objects_total_count"], size=data["objects_total_size"])
    return view, data.get("initial_scan_progress", {}).get(HOT, {})


def sample(address, written, on_progress=None):
    # Bracket AccountInfo with two reads of the publication. Progress may
    # advance independently. Never compare across a sidecar or epoch change.
    before, progress = usage(address)
    rows = admin(address, "account/usage")["buckets"]
    progress_read_at = time.monotonic()
    after, progress_after = usage(address)
    if before != after:
        return None
    require(sorted(row["name"] for row in rows) == [COLD, HOT], "missing or duplicate account bucket")
    fields = ("objects", "size", "usage_updated_at", "usage_value_state", "observed_usage", "initial_scan", "scan_progress")
    account = {row["name"]: {k: row[k] for k in fields if k in row} for row in rows}
    if on_progress is not None:
        on_progress(progress_read_at)
    return dict(written=written, before=before, account=account, after=after,
                progress=progress, progress_after=progress_after)


def natural(value):
    return type(value) is int and value >= 0


def monotonic_value(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def check_kill_delay(record):
    started = record.get("progress_read_monotonic")
    killed = record.get("kill_monotonic")
    delay = record.get("progress_to_kill_seconds")
    require(monotonic_value(started) and monotonic_value(killed) and monotonic_value(delay),
            "missing or invalid SIGKILL timing evidence")
    elapsed = killed - started
    require(elapsed >= 0 and math.isclose(elapsed, delay, rel_tol=0.0, abs_tol=1e-6),
            "inconsistent SIGKILL timing interval")
    require(delay <= MAX_PROGRESS_TO_KILL_SECONDS and elapsed <= MAX_PROGRESS_TO_KILL_SECONDS,
            f"SIGKILL delayed {delay:.3f}s after final progress read")


def millis(clock):
    sec, nanos = clock["secs_since_epoch"], clock["nanos_since_epoch"]
    require(positive_int(sec) and natural(nanos) and nanos < 10**9, "invalid timestamp")
    return sec * 1000 + nanos // 10**6


def identity(view):
    require(positive_int(view["epoch"]) and natural(view["cycle"]), "invalid scanner publication")
    return view["epoch"], view["cycle"]


def full(view):
    return view["complete"] is True and view["partial"] is False and view["observational"] is False


def exact(frame, bucket, count, size):
    view = frame["before"]
    measured = view["measured"][bucket]
    certificate = measured["usage_certification"]
    account = frame["account"][bucket]
    # A per-bucket certificate may advance ahead of the persisted root
    # cycle while Admin serves a partial projection during recovery.
    certified, published = identity(certificate), identity(view)
    require((measured["usage_value_state"] == "certified"
             or (bucket == COLD and measured["usage_value_state"] == "carried"))
            and (certified <= published or (not full(view) and certified[0] == published[0]))
            and account["usage_value_state"] == measured["usage_value_state"]
            and positive_int(account["usage_updated_at"]) and account["usage_updated_at"] == millis(certificate["certified_at"])
            and positive_int(measured["objects_count"]) and measured["objects_count"] == count
            and positive_int(account["objects"]) and account["objects"] == count
            and positive_int(measured["size"]) and positive_int(account["size"])
            and measured["size"] == account["size"] == size, f"incorrect certified {bucket} result")
    return certificate


def check_frame(frame, quiet=False):
    view = frame["before"]
    transient = (not quiet and view["complete"] is False and view["partial"] is True
                 and view["observational"] is False)
    require(view == frame["after"] and (full(view) or transient), "incomplete or torn usage snapshot")
    pending = [] if quiet else [HOT]
    require(view["pending"] == pending and view["unmeasured"] == pending
            and view["converged"] is quiet and set(view["measured"]) == ({COLD, HOT} if quiet else {COLD}),
            "invalid authority for the pending hot bucket")
    count = frame["written"] if quiet else 0
    require(positive_int(view["objects"]) and view["objects"] == count + 1
            and positive_int(view["size"]) and view["size"] == count * len(BODY) + len(CONTROL),
            "incorrect authoritative totals")
    exact(frame, COLD, 1, len(CONTROL))
    observed, account = view["observed"], frame["account"][HOT]
    if quiet:
        require(account.get("initial_scan") is False, "certified hot bucket still in initial scan")
        if observed is None:
            require("observed_usage" not in account, "stale AccountInfo estimate after certification")
        else:
            check_observation(frame)
        return exact(frame, HOT, count, count * len(BODY))
    require(not {"objects", "size", "usage_value_state", "usage_updated_at"}.intersection(account),
            "AccountInfo promoted an estimate into a certified row")
    return check_observation(frame)


def check_observation(frame):
    observed, account = frame["before"]["observed"], frame["account"][HOT]
    require(isinstance(observed, dict), "complete hot observation disappeared")
    require(positive_int(observed["objects"]) and SEED <= observed["objects"] <= frame["written"]
            and positive_int(observed["size"])
            and observed["size"] == observed["objects"] * len(BODY), "invalid append-only observation")
    completed = millis(observed["completed_at"])
    estimate = account.get("observed_usage")
    require(isinstance(estimate, dict) and all(positive_int(estimate.get(f)) for f in ("objects", "size", "completed_at"))
            and estimate.get("completed_at") == completed
            and estimate.get("objects") == observed["objects"] and estimate.get("size") == observed["size"],
            "AccountInfo lost or changed the complete observation")
    return completed


def reset(frame):
    # The sweep can finish during AccountInfo without changing the publication.
    progress = frame["progress_after"]
    observed = frame["before"]["observed"]
    return (observed and progress.get("stage") == "scanning" and progress.get("partial") is True
            and natural(progress.get("objects")) and progress["objects"] < observed["objects"]
            and positive_int(progress.get("updated_at")) and progress["updated_at"] >= millis(observed["completed_at"]))


def verify(record):
    require(positive_int(record["pid"]) and positive_int(record["restarted_pid"])
            and record["pid"] != record["restarted_pid"] and record["returncode"] == -signal.SIGKILL,
            "no confirmed SIGKILL and process replacement")
    check_kill_delay(record)
    before, after = record["pre_crash"], record["restarted"]
    require(len(before) >= 2 and len(after) >= 2 and reset(before[-1])
            and full(before[0]["before"]) and full(before[-1]["before"]) and full(after[-1]["before"]),
            "missing in-flight progress reset or post-crash samples")
    written, publication, completed, count = SEED, (0, 0), 0, SEED
    for frame in before + after:
        updated = check_frame(frame)
        observed = frame["before"]["observed"]
        require(positive_int(frame["written"]) and frame["written"] > written
                and identity(frame["before"]) >= publication and updated >= completed
                and observed["objects"] >= count, "append-only history regressed")
        written, publication, completed, count = frame["written"], identity(frame["before"]), updated, observed["objects"]
    prior = before[-1]
    previous = prior["before"]["observed"]
    # The persisted old epoch can still be visible just after process start.
    # A replacement on the first new-epoch read cannot prove retention.
    retained = next((f["before"]["observed"] for f in after[:-1]
                     if f["before"]["epoch"] > prior["before"]["epoch"]), None)
    require(retained is not None and all(retained[k] == previous[k] for k in ("objects", "size", "completed_at")),
            "no retained pre-crash observation in the new epoch")
    require(publication[0] > prior["before"]["epoch"] and completed > millis(previous["completed_at"])
            and count > prior["written"], "no fresh traversal covering post-restart writes")
    quiet = record["quiet"]
    expected = {HOT: {"objects": written, "size": written * len(BODY)}, COLD: {"objects": 1, "size": len(CONTROL)}}
    require(positive_int(quiet["written"]) and quiet["written"] == written
            and all(positive_int(n) for item in record["listed"].values() for n in item.values())
            and record["listed"] == expected, "paginated S3 inventory differs from acknowledged PUTs")
    certificate = check_frame(quiet, quiet=True)
    require(identity(certificate) > publication and millis(certificate["certified_at"]) > completed,
            "missing fresh quiet certificate")


def complete(record):
    try:
        verify(record)
    except (RecoveryFailure, AttributeError, IndexError, TypeError, KeyError):
        return False
    return True


def churn(s3, address, frames, checkpoint, prior=None):
    written = prior["written"] if prior else SEED
    # The parent bounds the trial and reaps the worker process group. Save
    # changing evidence through recovery even when AccountInfo is broken.
    while True:
        put(s3, written)
        written += 1
        progress_at = []
        frame = sample(address, written, progress_at.append)
        if frame:
            view = frame["before"]
            require(HOT not in view["measured"], "fixture already certified under writes")
            observed = view["observed"]
            if prior or frames or (observed and full(view) and HOT in view["pending"]):
                if not frames or any(frame[k] != frames[-1][k] for k in ("before", "account", "progress", "progress_after")):
                    frames.append(frame)
                    # Defer checkpoint I/O on the reset frame until after SIGKILL.
                    if not (not prior and len(frames) >= 2 and full(view) and reset(frame)):
                        checkpoint()
                if len(frames) >= 2 and full(view):
                    if not prior and reset(frame):
                        require(len(progress_at) == 1 and monotonic_value(progress_at[0]),
                                "missing final progress read timestamp")
                        return progress_at[0]
                    if prior and observed and observed["objects"] > prior["written"]:
                        return None
        time.sleep(0.4)


def scanner_listeners():
    with socket.socket() as reservation, socket.socket() as management:
        reservation.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{reservation.getsockname()[1]}"
        management.bind(("127.0.0.1", 0))
        admin_address = f"127.0.0.1:{management.getsockname()[1]}"
    listeners = {"RUSTFS_CONSOLE_ADDRESS": admin_address, "RUSTFS_ADMIN_LEGACY_ON_S3": "false"}
    return address, admin_address, listeners


def trial(binary, root, record, checkpoint):
    address, admin_address, listeners = scanner_listeners()
    settings = {**SETTINGS, **listeners}
    endpoint = "http://" + address
    disk = root / "disk"
    disk.mkdir()
    record.update(phase="seed", pre_crash=[], restarted=[])
    checkpoint()
    with (server(binary, root, address, [disk], {**listeners, "RUSTFS_SCANNER_ENABLED": "false"}),
          closing(client("s3", endpoint)) as s3):
        s3.create_bucket(Bucket=HOT)
        s3.create_bucket(Bucket=COLD)
        s3.put_object(Bucket=COLD, Key="control", Body=CONTROL)
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda i: put(s3, i), range(SEED)))

    with server(binary, root, address, [disk], settings) as proc, closing(client("s3", endpoint)) as s3:
        record.update(phase="hot-writes", pid=proc.pid)
        checkpoint()
        progress_at = churn(s3, admin_address, record["pre_crash"], checkpoint)
        proc.kill()
        killed_at = time.monotonic()
        record.update(phase="restart", progress_read_monotonic=progress_at, kill_monotonic=killed_at,
                      progress_to_kill_seconds=killed_at - progress_at)
        record["returncode"] = proc.wait(timeout=15)
        checkpoint()
        require(record["returncode"] == -signal.SIGKILL, "RustFS did not terminate on SIGKILL")
        check_kill_delay(record)

    with server(binary, root, address, [disk], settings) as recovered, closing(client("s3", endpoint)) as s3:
        record.update(phase="resumed-writes", restarted_pid=recovered.pid)
        checkpoint()
        churn(s3, admin_address, record["restarted"], checkpoint, record["pre_crash"][-1])
        written = record["restarted"][-1]["written"]
        record.update(phase="quiet", listed={name: inventory(s3, name) for name in (HOT, COLD)})
        checkpoint()
        while True:
            frame = sample(admin_address, written)
            if frame and HOT in frame["before"]["measured"] and frame["before"]["converged"] is True:
                record["quiet"] = frame
                break
            time.sleep(0.4)
        verify(record)
        require(recovered.poll() is None, "restarted RustFS exited during reconciliation")
    record.update(phase="complete", status="passed")
