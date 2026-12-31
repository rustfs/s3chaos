"""Exercise outstanding prefix usage requests against one paused RustFS process."""

from contextlib import ExitStack, closing
import os
import signal
import time

from fault.local_process_recovery import server
from fault.local_scanner import SETTINGS, admin, pending_admin, read_admin, scanner_listeners
from fault.recovery_data import RecoveryFailure, client, require
from protocol.evidence import positive_int

BUCKET = "scan-concurrent"
ROUTE = f"buckets/{BUCKET}/usage"
PREFIX = "logs"
PEERS = 8
BODIES = (b"first", b"second")


def wait_for_scan(address, count):
    # Probe a separate cache key so the first burst still exercises a cold key.
    for limit in range(count * 120, (count + 1) * 120):
        view = admin(address, ROUTE, prefix=PREFIX, maxEntries=limit)
        if view["detail"].get("usage", {}).get("objects") == count:
            return
        time.sleep(0.5)
    raise RecoveryFailure("scanner did not publish the expected prefix count")


def burst(proc, address):
    def send(prefix):
        return pending_admin(address, ROUTE, prefix=prefix, maxEntries=1)

    with ExitStack() as pending:
        proc.send_signal(signal.SIGSTOP)
        try:
            _, status = os.waitpid(proc.pid, os.WUNTRACED)
            require(os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGSTOP, "server did not pause")
            # Queue all signed requests before the server can reply. Abandon one
            # connection while leaving the other callers waiting on the same key.
            with send(PREFIX):
                peers = [pending.enter_context(send(PREFIX)) for _ in range(PEERS)]
                control = pending.enter_context(send("absent"))
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGCONT)
        return dict(paused=True, disconnected=True, peers=[read_admin(peer, ROUTE) for peer in peers],
                    control=read_admin(control, ROUTE), follow_up=admin(address, ROUTE, prefix=PREFIX, maxEntries=1))


def verify_read(view, prefix, count):
    detail = view["detail"]
    require(view["name"] == ROUTE and detail["bucket"] == BUCKET and detail["prefix"] == prefix,
            "prefix request crossed scopes")
    reporting = detail["setsReporting"]
    require(type(reporting) is int and reporting == int(count > 0)
            and positive_int(detail["setsTotal"]) and detail["setsTotal"] == 1, "incorrect set coverage")
    if not count:
        require(view["entries"] == [] and "usage" not in detail, "missing prefix inherited usage")
        return
    size = sum(map(len, BODIES[:count]))
    usage = detail["usage"]
    require(positive_int(usage["objects"]) and usage["objects"] == count
            and positive_int(usage["size"]) and usage["size"] == size
            and view["entries"] == [dict(prefix=prefix, objects=str(count), sizeBytes=str(size))],
            "stale or inconsistent prefix response")


def verify(record):
    require(positive_int(record["pid"]) and len(record["bursts"]) == len(BODIES), "missing prefix burst")
    for count, batch in enumerate(record["bursts"], 1):
        require(batch["paused"] is True and batch["disconnected"] is True and len(batch["peers"]) == PEERS,
                "missing fault or outstanding caller")
        for view in batch["peers"]:
            verify_read(view, PREFIX, count)
        verify_read(batch["control"], "absent", 0)
        verify_read(batch["follow_up"], PREFIX, count)


def complete(record):
    try:
        verify(record)
    except (RecoveryFailure, TypeError, KeyError):
        return False
    return True


def trial(binary, root, record, checkpoint):
    address, management, binding = scanner_listeners()
    disk = root / "disk"
    disk.mkdir()
    with (server(binary, root, address, [disk], {**SETTINGS, **binding}) as proc,
          closing(client("s3", "http://" + address)) as s3):
        record.update(phase="seed", pid=proc.pid, bursts=[])
        checkpoint()
        s3.create_bucket(Bucket=BUCKET)
        for count, body in enumerate(BODIES, 1):
            s3.put_object(Bucket=BUCKET, Key=f"{PREFIX}/{count}", Body=body)
            record.update(phase="wait-for-scan")
            checkpoint()
            wait_for_scan(management, count)
            record.update(phase="pause")
            checkpoint()
            record["bursts"].append(burst(proc, management))
            checkpoint()
        verify(record)
        require(proc.poll() is None, "server exited after prefix reads")
    record.update(phase="complete", status="passed")
