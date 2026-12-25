"""Check reads and exact recall across physical IVF_FLAT, IVF_SQ and BTree build windows."""

from concurrent.futures import ThreadPoolExecutor
import os
import signal
from threading import Event, Timer
import time

from . import cluster, compaction, lance_evidence, storage
from .concurrency import READ
from .expiration import receipt
from .interruptions import save
from .qualification import require
from .quality import Dataset
from .recall import distances, score
from .serial_evidence import require as verify
from .smoke import check_vectors, same_value, vector


MEMBER = compaction.MEMBER
SIZES = (1024, 2048, 25000, 32000)
DIMENSION = 16
PHASES = ("initial", "refresh", "sq", "sq-refresh")
BTREE_PHASES = PHASES[2:]


def restart(a, host, label, pids, maintenance):
    if host:
        from fault.local_cluster import erasure_set, wait_ready

        event = host.stop((MEMBER,), False)
        a.data["checks"][label] = dict(status="failed", result=event)
        node = host.nodes[MEMBER]
        host.launch(node, maintenance=maintenance)
        if not maintenance:
            wait_ready(host.nodes)
        event.update(maintenance=maintenance, new_pid=node.process.pid, launched_ns=time.time_ns(),
                     identity=erasure_set(host.nodes))
    else:
        event = a.data["checks"][label]["result"]
    cluster.advance(a, label, event, "launched_ns")
    stopped, = event["members"]
    verify(stopped["member"] == MEMBER and stopped["pid"] == pids[MEMBER] and type(stopped["returncode"]) is int
           and event["maintenance"] is maintenance and event["identity"] == a.checks["startup"]["result"]["identity"]
           and event["start_ns"] < event["stopped_ns"] < event["launched_ns"]
           and type(event["new_pid"]) is int and event["new_pid"] > 0 and event["new_pid"] not in pids)
    if stopped != dict(member=MEMBER, pid=pids[MEMBER], returncode=0):
        a.checks[label]["status"] = "failed"
    return pids[:MEMBER]+[event["new_pid"]]


def sample(a, label, node, target, rows, offset):
    expected = {rows[i]["key"]: rows[i] for i in (0, 1, offset, len(rows)-1)}
    values = a.call(label+"-read", node, "GetVectors", dict(target, keys=list(expected), **READ))
    check_vectors("Point lookup during index build", values["vectors"], expected)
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


def detect(host, cancelled, old, scalar):
    child = host.nodes[MEMBER].process
    folder = compaction.datasets(host)[0]/"_indices"
    pattern = "*/*page_data.lance/xl.meta" if scalar else "*/*.idx/xl.meta"
    deadline = time.monotonic()+compaction.LIMIT
    while not cancelled.is_set() and time.monotonic() < deadline:
        require(child.poll() is None, "Index build worker exited")
        marker = next((p for p in folder.glob(pattern) if p.parent.parent.name not in old), None)
        if marker:
            observed = time.time_ns()
            child.send_signal(signal.SIGSTOP)
            pid, status = os.waitpid(child.pid, os.WUNTRACED)
            require(pid == child.pid and os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGSTOP,
                    "Index build worker did not pause")
            return dict(pid=pid, observed_ns=observed, paused_ns=time.time_ns(), uuid=marker.parent.parent.name,
                        files=storage.inventory(host), pending=compaction.inventory(host))
        cancelled.wait(.002)
    return None


def during(a, host, stage, target, rows, previous, pids, scalar):
    label = stage+"-btree" if scalar else stage
    key = label+"-in-progress"
    old = {item["uuid"] for item in previous}
    offsets = (0, 1, len(rows)//2, len(rows)-1)
    watched = []
    if host:
        cancelled = Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(detect, host, cancelled, old, scalar)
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
        if record is None:
            kind = "BTree" if scalar else "ANN"
            a.data["checks"][key] = dict(status="failed", result=dict(kind=kind, samples=len(watched)))
            require(False, "No new index file appeared during maintenance", kind=kind)
        record["samples"] = len(watched)
    else:
        record = a.data["checks"][key]["result"]
        verify(type(record["samples"]) is int and 1 <= record["samples"] <= compaction.LIMIT+2)
        for i in range(record["samples"]):
            watched.append(sample(a, f"{label}-watch-{i}", i % 3, target, rows, offsets[i % 4]))
    save(a, key, record)
    marker = record["uuid"]
    root, _, _ = storage.layout(record["files"])
    base = a.checks[stage+"-base"]["result"][0]
    verify(root == (base["bucket"], base["dataset"]))
    earliest = (a.checks[stage+"-resumed"]["result"] if scalar else a.checks[stage+"-enable"]["result"]["launched_ns"])
    verify(record["pid"] == pids[MEMBER] and marker not in old and lance_evidence.UUID.fullmatch(marker)
           and earliest < record["observed_ns"] < record["paused_ns"]
           and any(f["disk"] == 0 and f["uuid"] == marker
                   and (f["name"].endswith("page_data.lance") if scalar else f["name"] in storage.ANN_OBJECTS)
                   for f in record["files"]))
    scores = []
    for i, offset in enumerate(offsets):
        name = f"{label}-held-{i}"
        scores.append(sample(a, name, i % 3, target, rows, offset))
        verify(receipt(a, name+"-read")["start_ns"] >= record["paused_ns"])
    return marker, watched, scores


def paused_version(record, base, scalar):
    pending, version = compaction.validate_inventory(record["pending"])
    verify((pending["bucket"], pending["dataset"]) == (base["bucket"], base["dataset"]))
    if pending["versions"] != base["versions"]:
        # Compaction can reserve and rewrite a fragment while ANN training is still in progress.
        # Only an unfinished physical index can prove this is a pre-publication observation.
        before = max(int(name.split("/")[1].split(".")[0]) for name in base["versions"])
        extra = set(pending["versions"])-set(base["versions"])
        steps = sorted(int(name.split("/")[1].split(".")[0]) for name in extra)
        final_file = "page_lookup.lance" if scalar else "index.idx"
        incomplete = not any(f["uuid"] == record["uuid"] and f["name"] == final_file for f in record["files"])
        require(set(base["versions"]) < set(pending["versions"])
                and steps in ([before+1], [before+1, before+2])
                and set(base["files"]) < set(pending["files"]) and incomplete,
                "Index publication could not be distinguished from another maintenance commit",
                before=before, paused=version, incomplete=incomplete)
    return version


def observe(a, host, stage, target, rows, previous, pids, *, scalar=False):
    label = stage+"-btree" if scalar else stage
    base = a.checks[stage+"-base"]["result"][0]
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
        marker, watched, held = during(a, host, stage, target, rows, previous, pids, scalar)
    finally:
        if host:
            guard.cancel()
            resume()
    released = resumed[0] if host else a.data["checks"][label+"-resumed"]["result"]
    save(a, label+"-resumed", released)
    verify(receipt(a, label+"-held-3")["end_ns"] < released)
    if not host:
        a.trace.end = released
    pending = a.checks[label+"-in-progress"]["result"]
    return marker, watched, held, paused_version(pending, base, scalar)


def build(a, host, label, target, rows, pids, previous):
    before = compaction.inventory(host) if host else a.data["checks"][label+"-base"]["result"]
    save(a, label+"-base", before)
    base, version = compaction.validate_inventory(before)
    pids = restart(a, host, label+"-enable", pids, True)
    marker, watched, held, paused = observe(a, host, label, target, rows, previous, pids)
    if label in BTREE_PHASES:
        btree, key_watch, key_held, scalar_paused = observe(a, host, label, target, rows, previous, pids, scalar=True)
        verify(marker != btree and scalar_paused >= paused)
        paused = scalar_paused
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
    root, vectors, keys = storage.layout(current)
    final, updated = compaction.validate_inventory(after)
    verify(marker in vectors and root == (base["bucket"], base["dataset"]) == (final["bucket"], final["dataset"])
           and updated > paused >= version and sum(v.endswith(f"/{updated}.manifest") for v in final["versions"]) == 1)
    if label in BTREE_PHASES:
        verify(btree in keys)
    save(a, label+"-generation", dict(rows=len(rows), before=version, after=updated, vector=marker,
                                     btree=btree if label in BTREE_PHASES else None))
    quality = {phase: sum(counts)/(10*len(counts)) for phase, counts in (
        ("watch", watched), ("held", held), ("warm", warm), ("cold", cold))}
    if label in BTREE_PHASES:
        quality.update(btree_watch=sum(key_watch)/(10*len(key_watch)), btree_held=sum(key_held)/(10*len(key_held)))
    save(a, label+"-quality", quality)
    if min(quality.values()) < storage.MIN_RECALL:
        a.checks[label+"-quality"]["status"] = "failed"
    storage.list_all(a, target, label, rows)
    return pids, current


def cold_trace(a, host, label, *, scalar=False):
    request = receipt(a, label+"-after-3"+("-read" if scalar else ""))
    key = label+("-btree" if scalar else "")+"-trace"
    if host:
        events = [event for event in storage.log_events(host.nodes[MEMBER])
                  if request["start_ns"] < lance_evidence.timestamp_ns(event["timestamp"]) < request["end_ns"]]
    else:
        events = a.data["checks"][key]["result"]
    save(a, key, events)
    a.checks[key]["status"] = "failed"
    marker = a.checks[label+"-generation"]["result"]["btree" if scalar else "vector"]
    kind = "BTree" if scalar else ("IVF_SQ" if label in BTREE_PHASES else "IVF_FLAT")
    require(len(events) == 2, "Expected one cold index opening and one execution plan", phase=label, kind=kind)
    opening, plan = events
    start = lance_evidence.timestamp_ns(opening["timestamp"])
    end = lance_evidence.timestamp_ns(plan["timestamp"])
    verify(request["start_ns"] < start < end < request["end_ns"]
           and opening["type"] == ("open_scalar_index" if scalar else "open_vector_index")
           and opening["index_uuid"] == marker and opening["index_type"] == kind and plan["type"] == "plan_run")
    execution = lance_evidence.plan_event(plan, 1, end)
    require(execution["scalar" if scalar else "ann"] and execution["indices_loaded"] == 1
            and execution["parts_loaded"] > 0, "No matching physical index in the cold request", phase=label, kind=kind)
    a.checks[key]["status"] = "passed"


def exercise(a, host=None):
    if host:
        host.log_level = storage.LOG_LEVEL
    pids = cluster.start(a, host, "startup", cluster.MEMBERS, maintenance=False)
    target = dict(vectorBucketName=a.name, indexName="records")
    dataset = Dataset(SIZES[-1], DIMENSION, 918, "uniform")
    rows = [dataset[k] for k in dataset]
    previous = []
    with a.fixture(0), a.fixture(1, "records", dimension=DIMENSION):
        for generation, (label, end) in enumerate(zip(PHASES, SIZES, strict=True)):
            begin = SIZES[generation-1] if generation else 0
            for i in range(begin, end, 500):
                a.call(f"seed-{i}", 1, "PutVectors", dict(target, vectors=rows[i:min(i+500, end)]))
            if begin:
                stale = rows[1]["key"]
                rows[0] = vector(rows[0]["key"], [generation/4]*DIMENSION, "replaced-"+label)
                rows[1] = vector("inserted-"+label, [-generation/4]*DIMENSION, "new-"+label)
                a.call(label+"-replace", 2, "PutVectors", dict(target, vectors=rows[:2]))
                a.call(label+"-remove", 0, "DeleteVectors", dict(target, keys=[stale]))
                missing = a.call(label+"-absent", 0, "GetVectors", dict(target, keys=[stale], **READ))
                check_vectors("Deleted key before rebuild", missing["vectors"], {})
            storage.neighbors(a, target, label+"-before", rows[:end])
            pids, previous = build(a, host, label, target, rows[:end], pids, previous)
    exits = cluster.stop(a, host, pids, abrupt=False)
    misses = {}
    for label in PHASES:
        for suffix in ("-enable", "-cold"):
            key = label+suffix
            transition = a.checks[key]
            if transition["status"] != "passed":
                exits.append(dict(transition["result"]["members"][0], phase=key))
        cold_trace(a, host, label)
        if label in BTREE_PHASES:
            cold_trace(a, host, label, scalar=True)
        scores = dict(a.checks[label+"-quality"]["result"], before=a.checks[label+"-before-recall"]["result"]["mean_recall"])
        misses.update({label+"-"+key: score for key, score in scores.items() if score < storage.MIN_RECALL})
    require(not misses and not exits, "Index rebuild recall or shutdown failed", below_minimum=misses,
            minimum=storage.MIN_RECALL, members=exits)
