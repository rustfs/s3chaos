"""Check real-time vector session expiry and retirement of superseded data on private RustFS disks."""

from pathlib import Path
import re
import sys
import time

from . import activity, recovery
from .concurrency import READ, snapshot
from .lance_evidence import UUID
from .qualification import require
from .serial_evidence import require as verify
from .smoke import check_vectors, vector


CASE = "vectors-expiration"
PREFIX = "s3chaos-vt-"
PHASES = ("retain", "collect")
SIZE = 4000
PAGE = 1000
VERSIONS = 20
SESSION_AGE = 902
RETENTION_AGE = 3665
POLL_SECONDS = 15
POLL_LIMIT = 65


def start(a, host, phase):
    if host:
        host.start(phase, settings_override={"RUSTFS_S3VECTORS_MAINTENANCE_ENABLE": "on"})
    else:
        p = a.data["processes"][PHASES.index(phase)]
        verify(p["phase"] == phase and p["request_start"] == len(a.data["requests"])-len(a.trace.pending))


def save(a, label, result):
    a.checks[label] = dict(status="passed", result=result)
    if a.nodes is not None:
        a.data["checks"][label] = a.checks[label]


def objects(host):
    items = []
    for slot, disk in enumerate(host.disks):
        for pattern in ("dataset/data/*.lance", "query-results/*.session"):
            for meta in disk.glob("rustfs-v-*/.rustfs-table/*/" + pattern + "/xl.meta"):
                try:
                    size = meta.stat().st_size
                except FileNotFoundError:
                    continue
                items.append(dict(slot=slot, key=meta.parent.relative_to(disk).as_posix(), size=size))
    return sorted(items, key=lambda item: (item["slot"], item["key"]))


def inspect(a, host, label, *, physical=None):
    files = objects(host) if host else a.data["checks"][label]["result"]
    if host and physical:
        files = [item for item in files if item["key"].startswith(physical+"/")]
    save(a, label, files)
    roots, data, sessions = set(), set(), set()
    for item in files:
        bucket, tables, table, *tail = Path(item["key"]).parts
        slot = item["slot"]
        verify(re.fullmatch(recovery.PATTERN, bucket) and (physical is None or bucket == physical)
               and tables == ".rustfs-table" and UUID.fullmatch(table)
               and type(slot) is int and slot in range(4) and type(item["size"]) is int and item["size"] > 0)
        roots.add((bucket, table))
        key = slot, item["key"]
        if tail[:-1] == ["dataset", "data"]:
            verify(re.fullmatch(r"[a-f0-9-]+[.]lance", tail[-1]) and key not in data)
            data.add(key)
        else:
            verify(tail[:-1] == ["query-results"] and re.fullmatch(r"[a-f0-9]{64}[.]session", tail[-1])
                   and key not in sessions)
            sessions.add(key)
    verify(len(roots) == 1 and {slot for slot, _ in data} == set(range(4)))
    return roots, data, sessions


def receipt(a, label):
    rid = a.checks[label]["result"][0]["request_id"]
    return next(row for row in a.data["requests"] if row["request_id"] == rid)


def wait(a, host, anchor, seconds):
    if host:
        end = receipt(a, anchor)["end_ns"]
        delay = max(0, (end + seconds*10**9 - time.time_ns())/1e9)
        print(f"{CASE} waiting {delay:.1f}s after {anchor}", file=sys.stderr, flush=True)
        time.sleep(delay)


def age(a, first, second, minimum):
    elapsed = receipt(a, second)["start_ns"] - receipt(a, first)["end_ns"]
    require(elapsed >= minimum * 10**9, "Observation preceded retention boundary", phase=second)
    save(a, second+"-age-ns", elapsed)


def exercise(a, host=None):
    start(a, host, "retain")
    target = dict(vectorBucketName=a.name, indexName="records")
    original = [vector(f"old-{i:05d}", [float(i), 1.0], "superseded") for i in range(SIZE)]
    listing = dict(target, maxResults=PAGE, **READ)
    with a.fixture(0), a.fixture(0, "records"):
        for i in range(0, SIZE, 500):
            a.call(f"put-{i}", 0, "PutVectors", dict(target, vectors=original[i:i+500]))
        first = a.call("open", 0, "ListVectors", listing, issue="open")["vectors"]
        require(len(first) == PAGE, "Expected a full first page")
        root, old_files, sessions = inspect(a, host, "pinned")
        require(len({k for _, k in sessions}) == 1 and len(sessions) == 4
                and len(old_files) == 4*len({k for _, k in old_files}), "Incomplete snapshot inventory")
        for i in range(0, SIZE, 500):
            keys = [r["key"] for r in original[i:i+500]]
            a.call(f"remove-{i}", 0, "DeleteVectors", dict(target, keys=keys))
        # Distinct commits move the original snapshot outside the 16-manifest count window.
        for i in range(VERSIONS):
            row = vector("current", [float(i), 2.0], f"generation-{i}")
            a.call(f"revision-{i}", 0, "PutVectors", dict(target, vectors=[row]))
        latest = {"current": row}
        sample = [original[0]["key"], original[-1]["key"], "current"]
        snapshot(a, "new-generation", target, latest, sample, (0,))
        result = first.copy()
        previous = "open"
        for page in range(1, SIZE//PAGE):
            label = f"alive-{page}"
            tail = a.call(label, 0, "ListVectors", listing, resume=previous,
                          issue=label if (page+1)*PAGE < SIZE else None)
            result.extend(tail["vectors"])
            previous = label
        check_vectors("Retained snapshot", result, {r["key"]: r for r in original})
        require(receipt(a, previous)["end_ns"] - receipt(a, "open")["start_ns"] < 900*10**9,
                "Initial read exceeded the session lifetime")
        wait(a, host, "open", SESSION_AGE)
        a.call("expired", 0, "ListVectors", listing, 400, resume="open")
        age(a, "open", "expired", SESSION_AGE)
        snapshot(a, "new-session", target, latest, sample, (0,))
        held_root, held_files, held_sessions = inspect(a, host, "still-protected")
        require(root == held_root and old_files <= held_files and sessions <= held_sessions and held_files-old_files,
                "Session expiry reclaimed protected data early")
        final = f"revision-{VERSIONS-1}"
        wait(a, host, final, RETENTION_AGE)
        start(a, host, "collect")
        for i in range(POLL_LIMIT):
            label = f"collect-{i}"
            current = a.call(label, 0, "GetVectors", dict(target, keys=sample, **READ))
            check_vectors("Current records during retirement", current["vectors"], latest)
            if not i:
                age(a, final, label, RETENTION_AGE)
            observed, files, remaining = inspect(a, host, label+"-files")
            require(observed == root and files-old_files, "Live dataset disappeared during retirement")
            if old_files.isdisjoint(files) and sessions.isdisjoint(remaining):
                break
            if host:
                time.sleep(POLL_SECONDS)
        else:
            require(False, "Superseded data or pagination session still present")
        a.call("collected", 0, "ListVectors", listing, 400, resume="open")
        snapshot(a, "after-retirement", target, latest, sample, (0,))
    if host:
        host.stop()


def complete(data):
    return recovery.windows(data, PHASES) and activity.validate(data, CASE, PREFIX, exercise, count=1)


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, complete))
