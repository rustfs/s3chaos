"""Check real-time vector session expiry and retirement of superseded data on private RustFS disks."""

from pathlib import Path
import re
import sys
import time

from . import activity, compaction, recovery, storage
from .concurrency import READ, snapshot
from .lance_evidence import UUID
from .qualification import require
from .serial_evidence import require as verify
from .smoke import check_vectors, vector
from .storage import save


CASE = "vectors-expiration"
PREFIX = "s3chaos-vt-"
PHASES = ("retain", "collect")
SIZE = 4000
PAGE = 1000
VERSIONS = 20
SURVIVORS = 8
SESSION_TTL = 900
PRE_EXPIRY_AGE = SESSION_TTL - 10
SESSION_AGE = SESSION_TTL + 2
RETENTION_AGE = 3665
POLL_SECONDS = 15
POLL_LIMIT = 65


def start(a, host, phase):
    enabled = "off" if phase == "retain" else "on"
    if host:
        host.start(phase, settings_override={"RUSTFS_S3VECTORS_MAINTENANCE_ENABLE": enabled,
                                            "RUSTFS_OBS_LOGGER_LEVEL": storage.LOG_LEVEL})
        a.data["processes"][-1]["maintenance"] = enabled
    else:
        p = a.data["processes"][0 if phase == "watch" else PHASES.index(phase)]
        verify(p["phase"] == phase and p["maintenance"] == enabled
               and p["request_start"] == len(a.data["requests"])-len(a.trace.pending))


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


def inspect(a, host, label, *, physical=None, dataset=None):
    files = objects(host) if host else a.data["checks"][label]["result"]
    if host and physical:
        files = [item for item in files if item["key"].startswith(physical+"/")]
    if host and dataset:
        files = [item for item in files if item["key"].startswith(f"{physical}/.rustfs-table/{dataset}/")]
    save(a, label, files)
    roots, data, sessions = set(), set(), set()
    for item in files:
        bucket, tables, table, *tail = Path(item["key"]).parts
        slot = item["slot"]
        verify(re.fullmatch(recovery.PATTERN, bucket) and (physical is None or bucket == physical)
               and tables == ".rustfs-table" and UUID.fullmatch(table) and (dataset is None or table == dataset)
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
        print(f"{a.data['case']} waiting {delay:.1f}s after {anchor}", file=sys.stderr, flush=True)
        time.sleep(delay)


def age(a, first, second, minimum):
    elapsed = receipt(a, second)["start_ns"] - receipt(a, first)["end_ns"]
    require(elapsed >= minimum * 10**9, "Observation preceded retention boundary", phase=second)
    save(a, second+"-age-ns", elapsed)


def residual_files(host, keys):
    """A missing xl.meta alone cannot account for data parts left on disk."""
    return [sum(1 for key in keys for path in (disk / key).rglob("*") if path.is_file() or path.is_symlink())
            for disk in host.disks]


def publication(a, host, root, base):
    key = "after-maintenance"
    if host:
        current = compaction.inventory(host, root)
        names = set(current[0]["files"]) - set(base["files"])
        record = dict(disks=current, references=compaction.references(host, current, names, root))
    else:
        record = a.data["checks"][key]["result"]
    save(a, key, record)
    item, version = compaction.validate_inventory(record["disks"])
    verify((item["bucket"], item["dataset"]) == root)
    newer = set(item["files"]) - set(base["files"])
    newest = [entry for entry in item["versions"] if entry.endswith(f"/{version}.manifest")]
    for match in record["references"]:
        verify(type(match["disk"]) is int and match["disk"] in range(4) and match["manifest"] in newest
               and match["marker"] in newer and re.fullmatch("[0-9a-f]{64}", match["sha256"]))
    previous = max(int(v.split("/")[1].split(".")[0]) for v in base["versions"])
    return dict(before=previous, after=version, history_removed=len(set(base["versions"])-set(item["versions"])),
                merged=version >= previous + 2 and len(newest) == 1 and bool(record["references"]))


def collect(a, host, target, latest, sample, root, old_files, sessions):
    physical, dataset = root
    active = dict(target, maxResults=(len(latest)+1)//2, **READ)
    original = latest.copy()
    first = a.call("active", 0, "ListVectors", active, issue="active")["vectors"]
    require(len(first) == active["maxResults"], "Incomplete protected listing")
    final_revision = receipt(a, f"revision-{VERSIONS-1}")["end_ns"]
    require(receipt(a, "active")["start_ns"] - final_revision >= RETENTION_AGE * 10**9,
            "Active snapshot opened before the retention boundary")
    seen = {row["key"] for row in first}
    changed = next(key for key in latest if key not in seen)
    latest[changed] = vector(changed, [2.0, 0.0], "after-snapshot")
    a.call("change-current", 0, "PutVectors", dict(target, vectors=[latest[changed]]))
    baseline = compaction.inventory(host, root) if host else a.data["checks"]["before-maintenance"]["result"]
    save(a, "before-maintenance", baseline)
    base, _ = compaction.validate_inventory(baseline)
    verify((base["bucket"], base["dataset"]) == root and len(base["files"]) >= SURVIVORS
           and {Path(k).name for _, k in old_files} <= set(base["files"]))
    keys = {key for _, key in old_files | sessions}
    # A changing catalog head restarts the GC cursor. Keep writes flowing through a sibling index.
    stream = dict(target, indexName="stream")
    released = False
    with a.fixture(0, "stream"):
        start(a, host, "collect")
        cursor, saved = "active", original
        for i in range(POLL_LIMIT):
            label = f"collect-{i}"
            row = vector("tick", [float(i+1), 0.0], f"write-{i}")
            a.call(label+"-write", 0, "PutVectors", dict(stream, vectors=[row]))
            current = a.call(label, 0, "GetVectors", dict(target, keys=sample, **READ))
            check_vectors("Current records during retirement", current["vectors"], latest)
            if not i:
                age(a, f"revision-{VERSIONS-1}", label, RETENTION_AGE)
            if i and i % 30 == 0:
                cursor, saved = label+"-open", latest
                first = a.call(cursor, 0, "ListVectors", active, issue=cursor)["vectors"]
                require(len(first) == active["maxResults"], "Incomplete refreshed listing")
            tail = a.call(label+"-tail", 0, "ListVectors", active, resume=cursor)
            check_vectors("Live listing during retirement", first+tail["vectors"], saved)
            require(receipt(a, label+"-tail")["end_ns"] - receipt(a, cursor)["start_ns"] < SESSION_TTL*10**9,
                    "Retained listing exceeded the session lifetime")
            observed, files, remaining = inspect(a, host, label+"-files", physical=physical, dataset=dataset)
            require(observed == {root} and files-old_files, "Live dataset disappeared during retirement")
            tick = a.call(label+"-read", 0, "GetVectors", dict(stream, keys=["tick"], **READ))
            check_vectors("Sibling write during retirement", tick["vectors"], {"tick": row})
            if old_files.isdisjoint(files) and sessions.isdisjoint(remaining):
                count = residual_files(host, keys) if host else a.data["checks"][label+"-residual"]["result"]
                save(a, label+"-residual", count)
                verify(len(count) == 4 and all(type(n) is int and n >= 0 for n in count))
                if not any(count):
                    released = True
                    break
            if host and i+1 < POLL_LIMIT:
                time.sleep(POLL_SECONDS)
        result = publication(a, host, root, base)
        # The final manifest inventory is newer than the last poll and must agree on removal.
        final_files = set(a.checks["after-maintenance"]["result"]["disks"][0]["files"])
        retained = {(slot, key) for slot, key in old_files if Path(key).name in final_files}
        result.update(released=released and not retained, polls=i+1, old_fragments=len((old_files & files) | retained),
                      old_sessions=len(sessions & remaining))
        save(a, "retirement", result, passed=result["merged"] and result["history_removed"] > 0 and result["released"])
        if host:
            a.data["maintenance_diagnostics"] = storage.diagnostics(host)
        a.call("collected", 0, "ListVectors", dict(target, maxResults=PAGE, **READ), 400, resume="open")
        snapshot(a, "after-retirement", target, latest, sample, (0,))
    return result


def exercise(a, host=None, *, watch=False):
    start(a, host, "watch" if watch else "retain")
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
        latest = {}
        for i in range(VERSIONS):
            row = vector("current", [float(i), 2.0], f"generation-{i}")
            batch = [row]
            if i >= VERSIONS-SURVIVORS:
                batch.append(vector(f"kept-{i}", [float(i+30), 0.0], "kept"))
            a.call(f"revision-{i}", 0, "PutVectors", dict(target, vectors=batch))
            latest.update((item["key"], item) for item in batch)
        sample = [original[0]["key"], original[-1]["key"], *latest]
        snapshot(a, "new-generation", target, latest, sample, (0,))
        result = first.copy()
        previous = "open"
        for page in range(1, SIZE//PAGE):
            label = f"alive-{page}"
            tail = a.call(label, 0, "ListVectors", listing, resume=previous,
                          issue=label if (page+1)*PAGE < SIZE else None)
            require(len(tail["vectors"]) == PAGE, "Incomplete retained page", phase=label)
            result.extend(tail["vectors"])
            previous = label
        check_vectors("Retained snapshot", result, {r["key"]: r for r in original})
        opened = receipt(a, "open")["start_ns"]
        require(receipt(a, previous)["end_ns"] - opened < SESSION_TTL*10**9,
                "Initial read exceeded the session lifetime")
        # The server issues the session during open. Bound its age using both ends of that request.
        wait(a, host, "open", PRE_EXPIRY_AGE)
        retained = a.call("before-expiry", 0, "ListVectors", listing, resume="open", expect_next="alive-1")
        age(a, "open", "before-expiry", PRE_EXPIRY_AGE)
        require(receipt(a, "before-expiry")["end_ns"] - opened < SESSION_TTL*10**9,
                "Retained page was not observed before session expiry")
        check_vectors("Page before expiry", retained["vectors"], {r["key"]: r for r in result[PAGE:2*PAGE]})
        wait(a, host, "open", SESSION_AGE)
        a.call("expired", 0, "ListVectors", listing, 400, resume="open")
        age(a, "open", "expired", SESSION_AGE)
        snapshot(a, "new-session", target, latest, sample, (0,))
        held_root, held_files, held_sessions = inspect(a, host, "still-protected")
        require(root == held_root and old_files <= held_files and sessions <= held_sessions
                and {slot for slot, _ in held_files-old_files} == set(range(4)),
                "Session expiry reclaimed protected data early")
        if not watch:
            final = f"revision-{VERSIONS-1}"
            wait(a, host, final, RETENTION_AGE)
            result = collect(a, host, target, latest, sample, next(iter(root)), old_files, sessions)
    if host:
        a.nodes[0].close()
        host.stop()
    if watch:
        return
    require(a.checks["retirement"]["status"] == "passed",
            "Incomplete merge, history retirement or orphan reclamation", **result)


def complete(data):
    return recovery.windows(data, PHASES) and activity.validate(data, CASE, PREFIX, exercise, count=1)


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, complete))
