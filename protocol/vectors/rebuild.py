"""Query a live four-member dataset before, during and after two physical IVF_FLAT builds."""

from concurrent.futures import ThreadPoolExecutor
import os
import signal
from threading import Event, Timer
import time

from . import cluster, compaction, lance_evidence, storage
from .expiration import receipt
from .interruptions import save
from .qualification import require
from .quality import Dataset
from .recall import distances, score
from .serial_evidence import require as verify
from .smoke import same_value, vector


MEMBER = compaction.MEMBER
SIZES = (1024, 2048)
DIMENSION = 16
PHASES = ("initial", "refresh")


def restart(a, host, label, pids, maintenance):
    if host:
        from fault.local_cluster import erasure_set, wait_ready

        event = host.stop((MEMBER,), False)
        node = host.nodes[MEMBER]
        host.launch(node, maintenance=maintenance)
        if not maintenance:
            wait_ready(host.nodes)
        event.update(maintenance=maintenance, new_pid=node.process.pid, launched_ns=time.time_ns(),
                     identity=erasure_set(host.nodes))
    else:
        event = a.data["checks"][label]["result"]
    cluster.advance(a, label, event, "launched_ns")
    verify(event["members"] == [dict(member=MEMBER, pid=pids[MEMBER], returncode=0)]
           and event["maintenance"] is maintenance and event["identity"] == a.checks["startup"]["result"]["identity"]
           and event["start_ns"] < event["stopped_ns"] < event["launched_ns"]
           and type(event["new_pid"]) is int and event["new_pid"] > 0 and event["new_pid"] not in pids)
    return pids[:MEMBER]+[event["new_pid"]]


def sample(a, label, node, target, rows, offset):
    query = rows[offset]["data"]
    args = dict(target, topK=10, queryVector=query, returnDistance=True, returnMetadata=True)
    response = a.call(label, node, "QueryVectors", args)
    candidates = distances(rows, query["float32"], "euclidean")
    receipt_data = a.checks[label]["result"][0]
    reply = dict(response, ResponseMetadata=dict(HTTPStatusCode=receipt_data["http_status"]))
    result = score(reply, "euclidean", candidates, 10)
    expected = {r["key"]: r["metadata"] for r in rows}
    require(all(same_value(v["metadata"], expected[v["key"]]) for v in reply["vectors"]),
            "Stale metadata during index rebuild", phase=label)
    result.update(query=rows[offset]["key"], request_id=receipt_data["request_id"])
    save(a, label+"-score", result)
    return result["hits"]


def detect(host, cancelled, old):
    child = host.nodes[MEMBER].process
    folder = compaction.datasets(host)[0]/"_indices"
    deadline = time.monotonic()+compaction.LIMIT
    while not cancelled.is_set() and time.monotonic() < deadline:
        require(child.poll() is None, "Index build worker exited")
        marker = next((p for p in folder.glob("*/*.idx/xl.meta") if p.parent.parent.name not in old), None)
        if marker:
            observed = time.time_ns()
            child.send_signal(signal.SIGSTOP)
            pid, status = os.waitpid(child.pid, os.WUNTRACED)
            require(pid == child.pid and os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGSTOP,
                    "Index build worker did not pause")
            return dict(pid=pid, observed_ns=observed, paused_ns=time.time_ns(), uuid=marker.parent.parent.name,
                        files=storage.inventory(host), pending=compaction.inventory(host))
        cancelled.wait(.002)
    require(False, "No new vector index file appeared during maintenance")


def during(a, host, label, target, rows, previous, pids):
    key = label+"-in-progress"
    old = {item["uuid"] for item in previous}
    offsets = (0, 1, len(rows)//2, len(rows)-1)
    watched = []
    if host:
        cancelled = Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(detect, host, cancelled, old)
            try:
                for i in range(compaction.LIMIT+2):
                    watched.append(sample(a, f"{label}-watch-{i}", i % 3, target, rows, offsets[i % 4]))
                    try:
                        record = future.result(timeout=1)
                        break
                    except TimeoutError:
                        if future.done():
                            record = future.result()
                            break
                else:
                    require(False, "Missing physical index activity")
            finally:
                cancelled.set()
        record["samples"] = len(watched)
    else:
        record = a.data["checks"][key]["result"]
        verify(type(record["samples"]) is int and 1 <= record["samples"] <= compaction.LIMIT+2)
        for i in range(record["samples"]):
            watched.append(sample(a, f"{label}-watch-{i}", i % 3, target, rows, offsets[i % 4]))
    save(a, key, record)
    marker = record["uuid"]
    root, _, _ = storage.layout(record["files"])
    base = a.checks[label+"-base"]["result"][0]
    verify(root == (base["bucket"], base["dataset"]))
    verify(record["pid"] == pids[MEMBER] and marker not in old and lance_evidence.UUID.fullmatch(marker)
           and a.checks[label+"-enable"]["result"]["launched_ns"] < record["observed_ns"] < record["paused_ns"]
           and any(f["disk"] == 0 and f["name"] in storage.ANN_OBJECTS and f["uuid"] == marker for f in record["files"]))
    scores = []
    for i, offset in enumerate(offsets):
        name = f"{label}-held-{i}"
        scores.append(sample(a, name, i % 3, target, rows, offset))
        verify(receipt(a, name)["start_ns"] >= record["paused_ns"])
    return marker, watched, scores


def build(a, host, label, target, rows, pids, previous):
    before = compaction.inventory(host) if host else a.data["checks"][label+"-base"]["result"]
    save(a, label+"-base", before)
    base, version = compaction.validate_inventory(before)
    pids = restart(a, host, label+"-enable", pids, True)
    resumed = []

    def resume():
        if not resumed:
            resumed.append(time.time_ns())
            host.nodes[MEMBER].process.send_signal(signal.SIGCONT)

    if host:
        # A failed peer call must not leave the maintenance child suspended.
        guard = Timer(compaction.LIMIT+15, resume)
        guard.start()
    try:
        marker, watched, held = during(a, host, label, target, rows, previous, pids)
    finally:
        if host:
            guard.cancel()
            resume()
    released = resumed[0] if host else a.data["checks"][label+"-resumed"]["result"]
    save(a, label+"-resumed", released)
    verify(receipt(a, label+"-held-3")["end_ns"] < released)
    if not host:
        a.trace.end = released
    pending = a.checks[label+"-in-progress"]["result"]["pending"]
    verify(len(pending) == 4 and all(s["versions"] == base["versions"] and s["dataset"] == base["dataset"]
                                   and s["bucket"] == base["bucket"] for s in pending))
    if host:
        from fault.local_cluster import wait_ready

        wait_ready(host.nodes)
        time.sleep(3)
    warm = [sample(a, f"{label}-warm-{n}", n, target, rows, n) for n in cluster.MEMBERS]
    pids = restart(a, host, label+"-cold", pids, False)
    cold = [sample(a, f"{label}-after-{n}", n, target, rows, n) for n in (3, 0, 1, 2)]
    current = storage.inventory(host) if host else a.data["checks"][label+"-files"]["result"]
    after = compaction.inventory(host) if host else a.data["checks"][label+"-latest"]["result"]
    save(a, label+"-files", current)
    save(a, label+"-latest", after)
    root, vectors, _ = storage.layout(current)
    final, updated = compaction.validate_inventory(after)
    verify(marker in vectors and root == (base["bucket"], base["dataset"]) == (final["bucket"], final["dataset"])
           and updated > version)
    quality = {phase: sum(counts)/(10*len(counts)) for phase, counts in (
        ("watch", watched), ("held", held), ("warm", warm), ("cold", cold))}
    save(a, label+"-quality", quality)
    storage.list_all(a, target, label, rows)
    return pids, current


def cold_trace(a, host, label):
    request = receipt(a, label+"-after-3")
    key = label+"-trace"
    if host:
        events = [event for event in storage.log_events(host.nodes[MEMBER])
                  if request["start_ns"] < lance_evidence.timestamp_ns(event["timestamp"]) < request["end_ns"]]
    else:
        events = a.data["checks"][key]["result"]
    save(a, key, events)
    marker = a.checks[label+"-in-progress"]["result"]["uuid"]
    require(len(events) == 2, "Expected a single physical IVF_FLAT opening followed by its execution plan", phase=label)
    opening, plan = events
    start = lance_evidence.timestamp_ns(opening["timestamp"])
    end = lance_evidence.timestamp_ns(plan["timestamp"])
    verify(request["start_ns"] < start < end < request["end_ns"]
           and opening["type"] == "open_vector_index" and opening["index_uuid"] == marker
           and opening["index_type"] == "IVF_FLAT" and plan["type"] == "plan_run")
    execution = lance_evidence.plan_event(plan, 1, end)
    require(execution["ann"] and execution["indices_loaded"] == 1 and execution["parts_loaded"] > 0,
            "A cold search did not execute the observed vector index", phase=label)
    require(min(a.checks[label+"-quality"]["result"].values()) >= storage.MIN_RECALL,
            "Rebuild recall below threshold", phase=label)


def exercise(a, host=None):
    if host:
        host.log_level = storage.LOG_LEVEL
    pids = cluster.start(a, host, "startup", cluster.MEMBERS, maintenance=False)
    target = dict(vectorBucketName=a.name, indexName="records")
    dataset = Dataset(SIZES[-1], DIMENSION, 918, "uniform")
    rows = [dataset[k] for k in dataset]
    previous = []
    with a.fixture(0), a.fixture(1, "records", dimension=DIMENSION):
        for label, begin, end in ((PHASES[0], 0, SIZES[0]), (PHASES[1], SIZES[0], SIZES[1])):
            for i in range(begin, end, 500):
                a.call(f"seed-{i}", 1, "PutVectors", dict(target, vectors=rows[i:min(i+500, end)]))
            if begin:
                stale = rows[1]["key"]
                rows[0] = vector(rows[0]["key"], [0.25]*DIMENSION, "replaced")
                rows[1] = vector("inserted", [-0.25]*DIMENSION, "new")
                a.call("replace", 2, "PutVectors", dict(target, vectors=rows[:2]))
                a.call("remove", 0, "DeleteVectors", dict(target, keys=[stale]))
            storage.neighbors(a, target, label+"-before", rows[:end])
            pids, previous = build(a, host, label, target, rows[:end], pids, previous)
    exits = compaction.finish(a, host, pids)
    for label in PHASES:
        cold_trace(a, host, label)
        verify(a.checks[label+"-before-recall"]["result"]["meets_minimum"] is True)
    require(not exits, "Unexpected member stop results", members=exits)
