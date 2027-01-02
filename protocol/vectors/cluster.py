"""Restart members of a private four-process RustFS erasure set during signed Vectors operations."""

import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace

from . import accounts, activity, interruptions, recovery
from .concurrency import BASE, KEYS, READ, observed, snapshot
from .controls import check_tags
from .interruptions import save
from .lance_evidence import UUID
from .qualification import clients, defer_interrupt, finish, require, worker
from .serial_evidence import require as verify
from .smoke import check_vectors, same_value, vector
from .text_search import ADD, FIELD


CASE = "vectors-cluster"
PREFIX = "s3chaos-vg-"
MEMBERS = (0, 1, 2, 3)
OFFLINE = (0, 3)
TEXT_SIZE = 8193
PAGE = 1000
EXTENDED = "S3CHAOS_VECTOR_EXTENDED_LEASE"


class Cluster:
    def __init__(self, binary, root):
        from fault.local_cluster import Node

        self.binary = binary
        self.nodes = []
        self.management = []
        with ExitStack() as reservations:
            for i in MEMBERS:
                sock = reservations.enter_context(socket.socket())
                sock.bind(("127.0.0.1", 0))
                admin = reservations.enter_context(socket.socket())
                admin.bind(("127.0.0.1", 0))
                self.management.append(dict(RUSTFS_CONSOLE_ADDRESS=f"127.0.0.1:{admin.getsockname()[1]}",
                                            RUSTFS_ADMIN_LEGACY_ON_S3="false"))
                folder = root / f"node-{i}"
                (folder / "disk").mkdir(parents=True)
                self.nodes.append(Node(i, folder, f"127.0.0.1:{sock.getsockname()[1]}"))
        self.disks = [n.root / "disk" for n in self.nodes]
        self.volumes = [f"{n.endpoint}{disk}" for n, disk in zip(self.nodes, self.disks, strict=True)]
        self.endpoint = self.nodes[0].endpoint
        self.iam_settings = self.management[0]

    @property
    def process(self):
        return self.nodes[0].process

    def launch(self, node, *, maintenance=True, explicit_host=False):
        env = dict(HOME=str(node.root), PATH=os.defpath, RUSTFS_ADDRESS=node.address,
                   RUSTFS_ACCESS_KEY=os.environ["AWS_ACCESS_KEY_ID"], RUSTFS_SECRET_KEY=os.environ["AWS_SECRET_ACCESS_KEY"],
                   RUSTFS_CONSOLE_ENABLE="false", RUSTFS_TABLE_CATALOG_BACKING="object",
                   RUSTFS_UNSAFE_BYPASS_DISK_CHECK="true", RUSTFS_OBS_LOG_DIRECTORY=str(node.root / "logs"),
                   RUSTFS_RUNTIME_WORKER_THREADS="2", RUSTFS_S3VECTORS_ENABLE="true",
                   RUSTFS_S3VECTORS_MAINTENANCE_ENABLE="on" if maintenance else "off",
                   RUSTFS_OBS_LOGGER_LEVEL="warn,rustfs_table_catalog::maintenance=debug")
        env.update(self.management[self.nodes.index(node)])
        if explicit_host:
            env.update(RUSTFS_LOCAL_ENDPOINT_HOST=node.address.split(":")[0],
                       RUSTFS_STARTUP_TOPOLOGY_WAIT_MODE="orchestrated")
        if hasattr(self, "log_level"):
            env.update(RUSTFS_OBS_LOGGER_LEVEL=self.log_level, RUST_LOG=self.log_level)
        node.launched_ns = time.time_ns()
        with (node.root / "rustfs.stderr").open("wb") as stderr:
            node.process = subprocess.Popen([self.binary, "server", *self.volumes], cwd=node.root, env=env,
                                            stdout=subprocess.DEVNULL, stderr=stderr)

    def start(self, members, *, maintenance=True):
        from fault.local_cluster import wait_ready, erasure_set

        start_ns = time.time_ns()
        for i in members:
            node = self.nodes[i]
            require(node.process is None or node.process.poll() == -signal.SIGKILL, "Replacing a live member")
            self.launch(node, maintenance=maintenance)
        wait_ready(self.nodes)
        return dict(start_ns=start_ns, members=list(members), identity=erasure_set(self.nodes), maintenance=maintenance,
                    pids=[n.process.pid for n in self.nodes], ready_ns=time.time_ns())

    def stop(self, members, abrupt):
        start_ns = time.time_ns()
        stopped = []
        for i in members:
            child = self.nodes[i].process
            row = dict(member=i, pid=child.pid)
            stopped.append(row)
            if child.poll() is not None:
                row["early_exit"] = True
            elif abrupt:
                child.kill()
            else:
                child.terminate()
        deadline = time.monotonic()+30
        for row in stopped:
            child = self.nodes[row["member"]].process
            try:
                row["returncode"] = child.wait(timeout=max(0, deadline-time.monotonic()))
            except subprocess.TimeoutExpired:
                child.kill()
                row.update(timeout=True, returncode=child.wait(timeout=15))
        result = dict(start_ns=start_ns, members=stopped, stopped_ns=time.time_ns())
        for row in stopped:
            if row.get("early_exit") or (not abrupt and row["returncode"] != 0):
                node = self.nodes[row["member"]]
                since = node.launched_ns if row.get("early_exit") else start_ns
                row["shutdown_errors"] = recovery.shutdown_errors(node, since)
        return result

    def close(self, report):
        forced = []
        for member, node in enumerate(self.nodes):
            if node.process is not None and node.process.poll() is None:
                forced.append(dict(member=member, pid=node.process.pid, signal="SIGKILL", start_ns=time.time_ns()))
                node.process.kill()
        if forced:
            report["emergency_shutdown"] = forced
        for entry in forced:
            child = self.nodes[entry["member"]].process
            entry.update(returncode=child.wait(timeout=15), stopped_ns=time.time_ns())


def advance(a, label, record, end):
    if a.nodes is None:
        verify(a.trace.end < record["start_ns"])
        a.trace.end = record[end]
    verify(type(record["start_ns"]) is int and type(record[end]) is int and 0 < record["start_ns"] < record[end])
    save(a, label, record)


def start(a, host, label, members, previous=None, *, maintenance=True):
    record = host.start(members, maintenance=maintenance) if host else a.data["checks"][label]["result"]
    ids = record["pids"]
    identity = record["identity"]
    disks = identity["disks_in_node_order"]
    verify(record["maintenance"] is maintenance and record["members"] == list(members)
           and all(type(i) is int for i in record["members"])
           and len(ids) == len(set(ids)) == len(disks) == len(set(disks)) == 4
           and len(identity["erasure_set"]) == 4 and set(disks) == set(identity["erasure_set"])
           and all(type(pid) is int and pid > 0 for pid in ids)
           and all(UUID.fullmatch(uid) for uid in [*disks, identity["deployment"]]))
    if previous is not None:
        verify(identity == a.checks["startup"]["result"]["identity"]
               and all((ids[i] != previous[i]) == (i in members) for i in MEMBERS))
    advance(a, label, record, "ready_ns")
    return ids


def stop(a, host, pids, *, abrupt, interrupted=OFFLINE, phase="lost-quorum"):
    members = interrupted if abrupt else MEMBERS
    label = phase if abrupt else "shutdown"
    if host and not abrupt:
        for client in a.nodes.values():
            client.close()
    record = host.stop(members, abrupt) if host else a.data["checks"][label]["result"]
    if host:
        a.data["checks"][label] = dict(status="failed", result=record)
    verify(all(type(r["member"]) is int and type(r["pid"]) is int for r in record["members"])
           and [(r["member"], r["pid"]) for r in record["members"]] == [(i, pids[i]) for i in members])
    advance(a, label, record, "stopped_ns")
    code = -signal.SIGKILL if abrupt else 0
    failed = [r for r in record["members"] if type(r["returncode"]) is not int or
              r != dict(member=r["member"], pid=r["pid"], returncode=code)]
    if failed:
        a.checks[label]["status"] = "failed"
        require(not abrupt, "Unexpected interrupted member exits", members=failed)
    return failed


def interrupted(a, host, operation, params, anchor, pids):
    if host:
        exit_status = {}
        probe = SimpleNamespace(endpoint=host.endpoint, disks=host.disks, report={"processes": [exit_status]})
        with defer_interrupt(a.interrupts):
            record = interruptions.crash(a, probe, host.process, operation, params, anchor)
        record.update(exit_status)
    else:
        record = a.data["checks"][operation]["result"]
    interruptions.check_marker(a, operation, params, anchor, record, pids[0])
    stamps = [record[k] for k in ("start_ns", "sent_ns", "observed_ns", "paused_ns", "kill_ns", "stopped_ns",
                                  "disconnected_ns")]
    verify(record["returncode"] == -signal.SIGKILL and all(type(t) is int for t in stamps)
           and all(u < v for u, v in zip(stamps, stamps[1:])))
    if operation == "DeleteVectors":
        verify(record["scope"] == a.checks["DeleteVectorBucket"]["result"]["scope"])
    advance(a, operation, record, "disconnected_ns")
    return start(a, host, "restart-"+operation, (0,), pids)


def ready(a, label, node, operation, args, *, absent=False):
    allowed = (200, 404, 503) if absent else (200, 503)
    for i in range(46):
        response = a.group(f"{label}-{i}", (node, operation, args, allowed))[0]
        if response["http_status"] != 503:
            return response
        if a.nodes is not None:
            time.sleep(1)
    require(False, "Resource still unavailable after member restart", phase=label)


def retire_bucket(a, host, main, anchor, pids):
    target = dict(vectorBucketName=a.name+"-peer")
    owner = {"s3chaos-owner": a.name[-32:]}
    arn = main["arn"]+"-peer"
    info = a.call("create-peer", 0, "CreateVectorBucket", dict(target, tags=owner))
    require(info["vectorBucketArn"] == arn, "Unrecognized peer bucket")
    resource = dict(arn=arn, ownership_tag=owner)
    check_tags(a, "peer-owner", 1, resource)
    pids = interrupted(a, host, "DeleteVectorBucket", target, anchor, pids)
    status = ready(a, "peer-recovery", 1, "GetVectorBucket", target, absent=True)
    existing = status["http_status"] == 200
    listing = a.call("peer-inventory", 2, "ListVectorBuckets", dict(prefix=target["vectorBucketName"]))["vectorBuckets"]
    if existing:
        require(status["response"]["vectorBucket"]["vectorBucketArn"] == arn and len(listing) == 1
                and listing[0]["vectorBucketArn"] == arn, "Surviving peer bucket lost its identity")
        check_tags(a, "survived-owner", 2, resource)
        require(a.call("usable-peer", 3, "ListIndexes", target)["indexes"] == [], "Stale peer index")
    else:
        require(not listing, "Retired peer remains listed")
        a.call("peer-inaccessible", 3, "ListIndexes", target, 404)
    a.call("peer-retry", 1, "DeleteVectorBucket", target, 200 if existing else 404)
    for n in MEMBERS:
        a.call(f"peer-deleted-{n}", n, "GetVectorBucket", target, 404)
    return pids


def inventory(a, label, main, entries):
    parent = dict(vectorBucketName=a.name)
    for node in MEMBERS:
        key = f"{label}-{node}"
        info = ready(a, key+"-lookup", node, "GetVectorBucket", parent)["response"]["vectorBucket"]
        require(info["vectorBucketArn"] == main["arn"] and info["vectorBucketName"] == a.name
                and info["defaultIndexMode"] == "ENHANCED", "Unexpected public bucket after restart")
        listing = a.call(key+"-indexes", node, "ListIndexes", parent)["indexes"]
        require([(e["indexName"], e["indexArn"]) for e in listing] ==
                [(e["index"], e["arn"]) for e in entries], "Incomplete or repeated index inventory")
        current = dict(info=info, indexes=listing)
        if label != "before" or node != 0:
            verify(same_value(a.checks["before-0-identity"]["result"], current))
        save(a, key+"-identity", current)
        check_tags(a, key+"-owner", node, main)


def retire_rows(a, host, target, anchor, pids):
    original = {r["key"]: r for r in BASE}
    a.call("seed", 1, "PutVectors", dict(target, vectors=BASE))
    snapshot(a, "original", target, original, KEYS)
    listing = dict(target, maxResults=2, **READ)
    first = a.call("rows-first", 3, "ListVectors", listing, issue="rows-cursor")["vectors"]
    deleting = dict(target, keys=["removed", "shared"])
    pids = interrupted(a, host, "DeleteVectors", deleting, anchor, pids)
    current = {k: row for k, row in original.items() if k not in deleting["keys"]}
    data = ready(a, "row-recovery", 2, "GetVectors", dict(target, keys=KEYS, **READ))
    observed(data["response"]["vectors"], [original, current])
    a.call("retry-rows", 1, "DeleteVectors", deleting)
    snapshot(a, "surviving", target, current, KEYS)
    rest = a.call("rows-last", 2, "ListVectors", listing, resume="rows-cursor")["vectors"]
    check_vectors("Pre-crash continuation", first+rest, original)
    return pids


def wait_text(a, label, target, arn, seconds, *, after=None):
    for i in range(0 if after is None else after+1, seconds+1):
        info = a.call(f"{label}-state-{i}", i % 4, "GetIndex", target)["index"]
        states = info["metadataConfiguration"]["textSearchConfigurations"]
        require(info["indexArn"] == arn, "Backfill identity changed")
        if states == [dict(FIELD, status="ACTIVE")]:
            return True
        require(states == [dict(FIELD, status="BUILDING")], "Unexpected text backfill status")
        if a.nodes is not None and i < seconds:
            if i in (0, 120, 390, 900) or i % 300 == 0:
                print(f"vectors-cluster {label} still BUILDING at poll {i}", file=sys.stderr, flush=True)
            time.sleep(1)
    return False


def text_recovery(a, host, entry, pids):
    target = dict(vectorBucketName=a.name, indexName=entry["index"])
    rows = [dict(key=f"doc-{i}", data={"float32": [float(i+8), 1.0]}, metadata={"body": "stone"})
            for i in range(TEXT_SIZE)] + recovery.OLD
    with a.fixture(2, "control") as control:
        baseline = dict(target, indexName="control")
        for i in range(0, len(rows), 500):
            a.call(f"control-batch-{i}", 1, "PutVectors", dict(baseline, vectors=rows[i:i+500]))
        a.call("control-oak", 2, "DeleteVectors", dict(baseline, keys=["removed"]))
        a.call("control-build", 0, "UpdateMetadataConfiguration", dict(baseline, add=ADD))
        require(wait_text(a, "control", baseline, control["arn"], 120), "Control backfill did not complete")
        for node in MEMBERS:
            params = dict(baseline, topK=2, queryTexts=[dict(metadataKey="body", text="cedar")], returnMetadata=True)
            result = a.call(f"control-search-{node}", node, "QueryVectors", params)
            verify(same_value(result["vectors"], [dict(key="before", metadata=recovery.OLD[0]["metadata"])]))
    for i in range(0, len(rows), 500):
        a.call(f"text-batch-{i}", 1, "PutVectors", dict(target, vectors=rows[i:i+500]))
    a.call("remove-oak", 2, "DeleteVectors", dict(target, keys=["removed"]))
    expected = {row["key"]: row for row in rows if row["key"] != "removed"}
    listing = dict(target, maxResults=PAGE, **READ)
    saved = a.call("text-open", 1, "ListVectors", listing, issue="text-0")["vectors"]
    require(len(saved) == PAGE, "Missing initial text snapshot page")
    response = a.call("build", 0, "UpdateMetadataConfiguration", dict(target, add=ADD))
    require(response["indexArn"] == entry["arn"], "Unexpected build target")
    building = [dict(FIELD, status="BUILDING")]
    info = a.call("in-progress", 0, "GetIndex", target)["index"]
    require(info["metadataConfiguration"]["textSearchConfigurations"] == building, "Build already complete")
    stop(a, host, pids, abrupt=True)
    try:
        unavailable = a.group("quorum-status", (1, "GetIndex", target, (200, 503)))[0]
        if unavailable["http_status"] == 200:
            verify(unavailable["response"]["index"]["metadataConfiguration"]["textSearchConfigurations"] == building)
        text = dict(target, topK=2, queryTexts=[dict(metadataKey="body", text="cedar")])
        a.group("quorum-text", (2, "QueryVectors", text, (400, 503)))
        attempt = vector("uncommitted", [7.0, 8.0], "quorum")
        a.call("quorum-blocked", 1, "PutVectors", dict(target, vectors=[attempt]), 503)
    finally:
        pids = start(a, host, "restore-quorum", OFFLINE, pids)
    ready(a, "text-ready", 0, "GetIndex", target)
    # The optional window includes the 900-second lease and one discovery interval with jitter.
    extended = a.data.get("extended_lease", False)
    verify(type(extended) is bool)
    completed = wait_text(a, "rebuilding", target, entry["arn"], 390)
    if completed:
        recovery.recovered_text(a, target, entry["arn"])
    # Consume the original snapshot while its 900-second token is still valid.
    for i in range(1, (len(expected)+PAGE-1)//PAGE):
        issue = f"text-{i}" if (i+1)*PAGE < len(expected) else None
        tail = a.call(f"text-tail-{i}", (i+1) % 4, "ListVectors", listing, resume=f"text-{i-1}", issue=issue)
        require(len(tail["vectors"]) == min(PAGE, len(expected)-len(saved)), "Unexpected text snapshot page size")
        saved = saved + tail["vectors"]
    check_vectors("Snapshot across backfill and quorum loss", saved, expected)
    if extended and not completed:
        completed = wait_text(a, "rebuilding", target, entry["arn"], 1260, after=390)
        if completed:
            recovery.recovered_text(a, target, entry["arn"])
    save(a, "recovered-active", completed)
    if completed:
        expected["after"] = recovery.NEW
    else:
        a.checks["recovered-active"]["status"] = "failed"
    for n in MEMBERS:
        params = dict(target, keys=recovery.KEYS+["uncommitted"], **READ)
        value = a.call(f"text-recovered-{n}", n, "GetVectors", params)
        check_vectors("Recovered text seed", value["vectors"], {k: expected[k] for k in recovery.KEYS if k in expected})
        if completed:
            result = a.call(f"text-cedar-{n}", n, "QueryVectors", dict(text, returnMetadata=True))
            verify(same_value(result["vectors"], [dict(key="before", metadata=recovery.OLD[0]["metadata"])]))
    return pids


def release_bucket(a, target, owner):
    """After a 503, diagnose visibility on peers and clean up only the same owned bucket."""
    for node in MEMBERS:
        label = f"release-main-{node}"
        if node:
            if a.nodes is not None:
                time.sleep(1)
            state = a.group(label+"-lookup", (node, "GetVectorBucket", target, (200, 404, 503)))[0]
            if state["http_status"] == 404:
                return
            if state["http_status"] == 503:
                continue
            bucket = state["response"]["vectorBucket"]
            require(bucket["vectorBucketName"] == owner["bucket"] and bucket["vectorBucketArn"] == owner["arn"],
                    "The cleanup target changed after a service error")
            check_tags(a, label+"-owner", node, owner)
            require(a.call(label+"-indexes", node, "ListIndexes", target)["indexes"] == [],
                    "Indexes remain visible after deletion")
        reply = a.group(label, (node, "DeleteVectorBucket", target, (200, 503)))[0]
        if reply["http_status"] == 200:
            return
        # A peer can complete cleanup without changing the first DELETE outcome.
        a.checks[label]["status"] = "failed"
    require(False, "The owned vector bucket could not be removed after the initial 503")


def exercise(a, host=None):
    if host:
        setting = os.getenv(EXTENDED, "0")
        require(setting in ("0", "1"), "Expected 0 or 1 for the lease observation")
        a.data["extended_lease"] = setting == "1"
    pids = start(a, host, "startup", MEMBERS)
    with a.fixture(0, retire=lambda target: release_bucket(a, target, main)) as main:
        parent = dict(vectorBucketName=a.name)
        a.call("set-default", 0, "PutVectorBucketDefaultIndexMode", dict(parent, defaultIndexMode="ENHANCED"))
        anchor, = interruptions.volumes(host.disks[0]) if host else a.data["checks"]["anchor"]["result"]
        verify(re.fullmatch(recovery.PATTERN, anchor))
        save(a, "anchor", [anchor])
        pids = retire_bucket(a, host, main, anchor, pids)
        with a.fixture(3, suffix="-peer") as peer:
            with accounts.actors(a, host, main["arn"], peer=3) as users:
                verify(len(set(users)) == 2)
                accounts.race(a, main, peer)
        with a.fixture(1, "records") as records, a.fixture(2, "text") as text:
            inventory(a, "before", main, [records, text])
            target = dict(parent, indexName="records")
            pids = retire_rows(a, host, target, anchor, pids)
            inventory(a, "restarted", main, [records, text])
            pids = text_recovery(a, host, text, pids)
            inventory(a, "restored", main, [records, text])
            snapshot(a, "final", target, {r["key"]: r for r in BASE if r["key"] in ("stable", "far")}, KEYS)
    for n in MEMBERS:
        require(a.call(f"empty-{n}", n, "ListVectorBuckets", {})["vectorBuckets"] == [], "Leaked public bucket")
    exits = stop(a, host, pids, abrupt=False)
    first = a.checks["release-main-0"]["result"][0]
    active = a.checks["recovered-active"]["result"]
    require(first["http_status"] == 200 and active and not exits,
            "Text recovery, initial DeleteVectorBucket or shutdown failed",
            http_status=first["http_status"], request_id=first["request_id"], recovered_active=active, members=exits)


def complete(data, case=CASE, prefix=PREFIX, scenario=exercise):
    try:
        verify(data["private_disks_removed"] is True and "emergency_shutdown" not in data and re.fullmatch("[a-f0-9]{64}", data["binary_sha256"])
               and all(re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", url) for url in data["endpoints"]))
    except (ValueError, TypeError, KeyError):
        return False
    return activity.validate(data, case, prefix, scenario)


def main(case=CASE, prefix=PREFIX, description=__doc__, scenario=exercise, inspector=complete, *, cases=None):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--binary", type=Path, default=os.getenv("RUSTFS_BINARY"))
    if cases:
        parser.add_argument("--case", choices=cases, default=case)
    args = parser.parse_args()
    if cases:
        case = args.case
    if not args.binary:
        parser.error("Supply --binary or RUSTFS_BINARY")
    binary = args.binary.resolve(strict=True)
    with binary.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    report = dict(case=case, status="failed", binary_sha256=digest)
    with worker(report) as interrupts, ExitStack() as stack:
        os.environ.update(AWS_ACCESS_KEY_ID=secrets.token_hex(10), AWS_SECRET_ACCESS_KEY=secrets.token_hex(24),
                          AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
                          AWS_EC2_METADATA_DISABLED="true", AWS_DEFAULT_REGION=recovery.REGION, NO_PROXY="*", no_proxy="*")
        for variable in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN", "AWS_DEFAULT_PROFILE"):
            os.environ.pop(variable, None)
        directory = stack.enter_context(TemporaryDirectory(prefix=prefix))
        host = Cluster(binary, Path(directory))
        stack.callback(host.close, report)
        args.endpoint, args.region = [n.endpoint for n in host.nodes], recovery.REGION

        def private(a):
            try:
                scenario(a, host)
            finally:
                with defer_interrupt(interrupts):
                    stack.close()
                    report["private_disks_removed"] = not Path(directory).exists()

        activity.run(clients(args, stack, require_bucket=False), report, prefix, private, inspector, interrupts,
                     observe_unavailable=True)
    return finish(report)


if __name__ == "__main__":
    sys.exit(main())
