"""Overlap cross-member reads, inserts, updates and deletes with a private Lance file rewrite."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import re
import signal
import sys
import time

from . import cluster, recovery
from .concurrency import READ, ranked
from .interruptions import save
from .lance_evidence import UUID
from .qualification import defer_interrupt, require
from .serial_evidence import require as verify
from .smoke import check_vectors, vector


CASE = "vectors-compaction"
PREFIX = "s3chaos-vm-"
BATCH = 100
FRAGMENTS = 8
LIMIT = 390
FILES = re.compile(r"[A-Za-z0-9_-]+[.]lance")
CHANGED = [vector("row-0000", [901.0, 0.0], "replaced"), vector("added", [0.25, 0.0], "new")]
REMOVED = ["row-0001", "row-0002"]
MEMBER = 3
CONTROL = "vectors-compaction-control"
BUILD = "vectors-rebuild"
CASES = (CASE, CONTROL, BUILD)


def datasets(host):
    folders = []
    for disk in host.disks:
        folder, = disk.glob("rustfs-v-*/.rustfs-table/*/dataset")
        folders.append(folder)
    return folders


def inventory(host):
    reports = []
    for disk, folder in zip(host.disks, datasets(host), strict=True):
        bucket, _, dataset, _ = folder.relative_to(disk).parts
        data = sorted(path.parent.name for path in folder.glob("data/*.lance/xl.meta"))
        manifests = sorted(path.parent.relative_to(folder / "_versions").as_posix()
                           for path in folder.glob("_versions/*/*.manifest/xl.meta"))
        reports.append(dict(bucket=bucket, dataset=dataset, files=data, versions=manifests))
    return reports


def validate_inventory(items):
    verify(len(items) == 4 and all(s == items[0] for s in items))
    item = items[0]
    verify(re.fullmatch(recovery.PATTERN, item["bucket"]) and UUID.fullmatch(item["dataset"])
           and item["files"] == sorted(set(item["files"])) and all(FILES.fullmatch(name) for name in item["files"]))
    versions = []
    for entry in item["versions"]:
        commit, path = entry.split("/")
        verify(UUID.fullmatch(commit) and re.fullmatch(r"[1-9][0-9]*[.]manifest", path))
        versions.append(int(path.split(".")[0]))
    verify(versions and len(set(item["versions"])) == len(versions))
    return item, max(versions)


def rewrite(a, host, pids):
    """Restart only member 3 with optimization enabled and catch its first new data file."""
    if host:
        initial = inventory(host)
        save(a, "initial", initial)
        node = host.nodes[MEMBER]
        stopped = host.stop((MEMBER,), True)
        host.launch(node, maintenance=True)
        event = dict(**stopped, started_ns=time.time_ns(), pid=node.process.pid, maintenance=True)
        a.data["checks"]["rewrite"] = dict(status="failed", result=event)
        folder = datasets(host)[0]
        baseline = set(initial[0]["files"])
        deadline = time.monotonic() + LIMIT
        while time.monotonic() < deadline:
            require(node.process.poll() is None, "Maintenance worker exited early")
            fresh = next((p for p in folder.glob("data/*.lance/xl.meta") if p.parent.name not in baseline), None)
            if fresh:
                break
            time.sleep(0.001)
        else:
            event["observed"] = inventory(host)
            require(False, "No new Lance file appeared during isolated maintenance")
        event.update(observed_ns=time.time_ns(), marker=fresh.parent.name)
        node.process.send_signal(signal.SIGSTOP)
        pid, status = os.waitpid(node.process.pid, os.WUNTRACED)
        require(pid == node.process.pid and os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGSTOP,
                "Worker did not pause")
        event.update(paused_ns=time.time_ns(), pending=inventory(host))
        with fresh.open("rb") as file:
            event.update(marker_sha256=hashlib.file_digest(file, "sha256").hexdigest(), marker_size=file.seek(0, 2))
    else:
        initial = a.data["checks"]["initial"]["result"]
        save(a, "initial", initial)
        event = a.data["checks"]["rewrite"]["result"]
    base, version = validate_inventory(initial)
    verify(len(base["files"]) == FRAGMENTS and version == FRAGMENTS+1)
    verify(event["members"] == [dict(member=MEMBER, pid=pids[MEMBER], returncode=-signal.SIGKILL)]
           and event["maintenance"] is True and type(event["pid"]) is int and event["pid"] > 0 and event["pid"] not in pids
           and event["start_ns"] < event["stopped_ns"] < event["started_ns"] < event["observed_ns"] < event["paused_ns"]
           and FILES.fullmatch(event["marker"]) and event["marker"] not in base["files"]
           and type(event["marker_size"]) is int and event["marker_size"] > 0
           and re.fullmatch("[a-f0-9]{64}", event["marker_sha256"]))
    phases = event["pending"]
    verify(len(phases) == 4 and event["marker"] in phases[0]["files"])
    for disk in phases:
        verify(disk["bucket"] == base["bucket"] and disk["dataset"] == base["dataset"]
               and set(base["files"]) <= set(disk["files"]) <= set(base["files"]) | {event["marker"]})
    cluster.advance(a, "rewrite", event, "paused_ns")
    return event


def release(a, host, first, expected):
    deadline = time.monotonic()+2
    while len(a.data["requests"]) < first+expected and time.monotonic() < deadline:
        time.sleep(.001)
    when = time.time_ns()
    host.nodes[MEMBER].process.send_signal(signal.SIGCONT)
    return when


def overlap(a, host, target, original, event):
    row = original["row-0004"]
    read = dict(target, keys=[row["key"], "row-0003"], **READ)
    query = dict(topK=1, returnDistance=True, returnMetadata=True, queryVector=row["data"])
    operations = [(0, "GetVectors", read), (1, "GetVectors", read), (2, "QueryVectors", target | query),
                  (0, "PutVectors", dict(target, vectors=CHANGED)), (1, "DeleteVectors", dict(target, keys=REMOVED))]
    if a.data.get("control"):
        operations = operations[:3]
    if host:
        first = len(a.data["requests"])
        with ThreadPoolExecutor(max_workers=1) as pool:
            resume = pool.submit(release, a, host, first, len(operations))
            replies = a.group("concurrent", *operations)
            resumed = resume.result()
    else:
        first = len(a.data["requests"])-len(a.trace.pending)
        replies = a.group("concurrent", *operations)
        resumed = a.data["checks"]["resumed"]["result"]
    save(a, "resumed", resumed)
    requests = a.data["requests"][first:first+len(operations)]
    verify(all(event["paused_ns"] <= r["start_ns"] < resumed for r in requests))
    for reply in replies[:2]:
        check_vectors("Read during compaction", reply["response"]["vectors"], {k: original[k] for k in read["keys"]})
    ranked(replies[2]["response"], {row["key"]: row}, query)


def committed(host, event, control):
    from fault.local_cluster import wait_ready, erasure_set

    wait_ready(host.nodes)
    latest = inventory(host)
    # With concurrent mutations, require two additional versions beyond the reserve and rewrite.
    for _ in range(30):
        if all(max(int(v.split("/")[1].split(".")[0]) for v in i["versions"]) >= FRAGMENTS+(3 if control else 5)
               for i in latest):
            break
        time.sleep(1)
        latest = inventory(host)
    refs = []
    for slot, folder in enumerate(datasets(host)):
        version = max(latest[slot]["versions"], key=lambda v: int(v.split("/")[1].split(".")[0]))
        manifest = folder / "_versions" / version
        for path in (manifest / "xl.meta", *manifest.glob("*/part.*")):
            if path.is_file() and not path.is_symlink():
                with path.open("rb") as stream:
                    data = stream.read(1024*1024)
                if event["marker"].encode() in data:
                    refs.append(dict(disk=slot, manifest=version, sha256=hashlib.sha256(data).hexdigest()))
    return dict(files=latest, references=refs, identity=erasure_set(host.nodes), pids=[n.process.pid for n in host.nodes])


def finish(a, host, pids):
    record = host.stop(cluster.MEMBERS, False) if host else a.data["checks"]["shutdown"]["result"]
    verify([(r["member"], r["pid"]) for r in record["members"]] == list(enumerate(pids)))
    cluster.advance(a, "shutdown", record, "stopped_ns")
    return [r for r in record["members"] if r["returncode"] != 0]


def verify_result(a, event, result, exits):
    startup = a.checks["startup"]["result"]
    base, before = validate_inventory(a.checks["initial"]["result"])
    final, after = validate_inventory(result["files"])
    verify(result["identity"] == startup["identity"] and result["pids"] == startup["pids"][:3]+[event["pid"]])
    verify(base["bucket"] == final["bucket"] and base["dataset"] == final["dataset"]
           and event["marker"] in final["files"] and set(base["files"]) < set(final["files"]))
    refs = result["references"]
    for ref in refs:
        verify(ref["disk"] in cluster.MEMBERS and re.fullmatch("[a-f0-9]{64}", ref["sha256"])
               and ref["manifest"] in final["versions"] and ref["manifest"].endswith(f"/{after}.manifest"))
    errors = []
    if not all(i["versions"] == base["versions"] for i in event["pending"]):
        errors.append("a candidate manifest was present before the requests")
    versions = [int(v.split("/")[1].split(".")[0]) for v in final["versions"]]
    minimum = before+(2 if a.data.get("control") else 4)
    if after < minimum or versions.count(after) != 1:
        errors.append("no unambiguous final version after reserve and rewrite")
    if not refs:
        errors.append("no reference to the merged file in the newest manifest")
    if exits:
        errors.append("unexpected member exit")
    require(not errors, "Incomplete compaction evidence", observations=errors, initial_version=before,
            latest_version=after, versions=sorted(versions), merged_references=len(refs), member_failures=exits)


def readback(a, target, current):
    params = dict(queryVector={"float32": [0.0, 0.0]}, topK=8, returnDistance=True, returnMetadata=True)
    keys = sorted(set(current) | set(REMOVED))
    for n in cluster.MEMBERS:
        for offset in range(0, len(keys), BATCH):
            sample = keys[offset:offset+BATCH]
            values = a.call(f"point-{n}-{offset}", n, "GetVectors", dict(target, keys=sample, **READ))
            check_vectors("Point reads after rewrite", values["vectors"], {k: current[k] for k in sample if k in current})
        values = a.call(f"all-{n}", n, "ListVectors", dict(target, maxResults=1000, **READ))
        check_vectors("List after rewrite", values["vectors"], current)
        ranked(a.call(f"nearest-{n}", n, "QueryVectors", target | params), current, params)


def exercise(a, host=None):
    case = a.data["case"]
    verify(case in CASES)
    control = case == CONTROL
    if host:
        a.data.update(control=control, observe_build=case == BUILD)
    verify(a.data["control"] is control and a.data["observe_build"] is (case == BUILD))
    if case == BUILD:
        from . import rebuild

        return rebuild.exercise(a, host)
    pids = cluster.start(a, host, "startup", cluster.MEMBERS, maintenance=False)
    target = dict(vectorBucketName=a.name, indexName="records")
    rows = [vector(f"row-{i:04}", [float(i+1), 0.0], "seed") for i in range(BATCH*FRAGMENTS)]
    original = {r["key"]: r for r in rows}
    current = {k: row for k, row in original.items() if k not in REMOVED}
    current.update((r["key"], r) for r in CHANGED)
    with a.fixture(0), a.fixture(0, "records"):
        for i in range(FRAGMENTS):
            a.call(f"seed-{i}", 0, "PutVectors", dict(target, vectors=rows[i*BATCH:(i+1)*BATCH]))
        params = dict(target, maxResults=len(rows)//2, **READ)
        first = a.call("first", 0, "ListVectors", params, issue="snapshot")["vectors"]
        try:
            with defer_interrupt(a.interrupts):
                event = rewrite(a, host, pids)
            overlap(a, host, target, original, event)
        finally:
            if host and host.nodes[MEMBER].process.poll() is None:
                host.nodes[MEMBER].process.send_signal(signal.SIGCONT)
        result = committed(host, event, control) if host else a.data["checks"]["committed"]["result"]
        save(a, "committed", result)
        rest = a.call("last", 2, "ListVectors", params, resume="snapshot")["vectors"]
        check_vectors("Original snapshot during file rewrite", first+rest, original)
        readback(a, target, original if control else current)
    exits = finish(a, host, result["pids"])
    verify_result(a, event, result, exits)


def complete(data):
    return data.get("case") in CASES and cluster.complete(data, data["case"], PREFIX, exercise)


if __name__ == "__main__":
    sys.exit(cluster.main(CASE, PREFIX, __doc__, exercise, complete, cases=CASES))
