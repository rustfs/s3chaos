"""Follow a versioned S3 inventory across four private nodes while RustFS evacuates a pool."""

import argparse
from contextlib import ExitStack, closing
import os
from pathlib import Path
import re
import socket
import sys
import time
from types import SimpleNamespace
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import SmokeFailure
from protocol.s3 import restart
from protocol.s3.cycles import Flow, enable_versions
from protocol.s3.fixture import Node, defer_cancellation, etag, version
from protocol.vectors import cluster, migration
from protocol.vectors.lance_evidence import UUID
from protocol.vectors.qualification import VectorMismatch, finish, require, worker

CASE = "s3-migration-pages"
PREFIX = "s3chaos-mp-"
COUNT = 48
PAGE = 6


def volumes(port):
    # RustFS expands a host range into one pool. Each process has a separate working directory.
    return {name: f"http://127.0.0.{{1...4}}:{port}/proc/self/cwd/{side}/disk"
            for name, side in zip(migration.PATHS, "ab", strict=True)}


class Pools(cluster.Cluster):
    def __init__(self, binary, root, address, result, settings):
        require(sys.platform.startswith("linux") and Path("/proc/self/cwd").resolve() == Path.cwd(),
                "The distributed pool fixture requires Linux procfs")
        super().__init__(binary, root)
        self.report = result
        self.report["processes"] = []
        port = int(address.split(":")[1])
        with ExitStack() as reservations:
            for node in self.nodes:
                ip = f"127.0.0.{node.index+1}"
                reservations.enter_context(socket.socket()).bind((ip, port))
                node.address = f"{ip}:{port}"
                for side in "ab":
                    (node.root / side / "disk").mkdir(parents=True)
        self.endpoint = self.nodes[0].endpoint
        self.report["endpoints"] = [node.endpoint for node in self.nodes]
        self.pool_paths = volumes(port)

    def start(self, phase="baseline"):
        from fault.local_cluster import erasure_set, wait_ready

        self.volumes = [self.pool_paths[key] for key in migration.layout(phase)]
        entry = dict(phase=phase, volumes=self.volumes, start_ns=time.monotonic_ns(), pids=[], sets={})
        self.report["processes"].append(entry)
        try:
            for node in self.nodes:
                require(node.process is None, "Previous RustFS process still present")
                self.launch(node, maintenance=False, explicit_host=True)
                entry["pids"].append(node.process.pid)
            entry["pid"] = self.process.pid
            wait_ready(self.nodes)
            for name, side in zip(migration.PATHS, "ab", strict=True):
                if name in migration.layout(phase):
                    entry["sets"][name] = erasure_set([SimpleNamespace(root=n.root / side) for n in self.nodes])
            entry["ready_ns"] = time.monotonic_ns()
        except BaseException:
            self.close(self.report)
            raise

    def stop(self):
        if self.process is None:
            return
        entry = self.report["processes"][-1]
        entry["stop_ns"] = time.monotonic_ns()
        try:
            entry["shutdown"] = super().stop(cluster.MEMBERS, False)
            entry["end_ns"] = time.monotonic_ns()
        finally:
            self.close(self.report)
            for node in self.nodes:
                node.process = None


def put(key, generation):
    stamp = f"{key}-{generation}"
    return dict(Key=key, Body=stamp.encode() * 4096, Metadata={"revision": stamp})


def acknowledge(state, params, reply):
    key, identifier = params["Key"], version(reply)
    require((key, identifier) not in state, "Reused an acknowledged object version")
    state[key, identifier] = (params, etag(reply))


def pages(flow, state, *, active=False):
    latest = {key: (params, tag) for (key, _), (params, tag) in state.items()}
    expected = sorted(latest)
    tokens, seen = set(), []
    args = {"Prefix": "record-"} if active else {}
    for i in range(len(expected)):
        page = (i % 4, "list_objects_v2", dict(args, MaxKeys=PAGE))
        if active:
            params = put(f"live-{i:02}", 2)
            result, written = flow.parallel(page, ((i+1) % 4, "put_object", params))
            acknowledge(state, params, written)
        else:
            result = flow.call(page[0], page[1], **page[2])
        rows = result["Contents"]
        require(0 < result["KeyCount"] == len(rows) <= PAGE, "Invalid page size")
        for row in rows:
            key = row["Key"]
            require(key in latest and row["Size"] == len(latest[key][0]["Body"]) and etag(row) == latest[key][1],
                    "Listed size or ETag differs from the acknowledged object")
            seen.append(key)
        if result["IsTruncated"] is False:
            require("cursor_sha256" not in result and seen == expected and i >= 3,
                    "Unexpected final page, missing or duplicate keys")
            return
        digest = result["cursor_sha256"]
        require(result["IsTruncated"] is True and re.fullmatch("[A-Za-z0-9+/]{43}=", digest)
                and digest not in tokens, "Invalid continuation chain")
        tokens.add(digest)
        args["ContinuationToken"] = flow.cursor if flow.nodes else digest
    require(False, "Pagination never terminated")


def verify_objects(flow, state):
    history = flow.call(1, "list_object_versions")
    actual = history["Versions"]
    latest = {key: identity for key, identity in state}
    require(history["IsTruncated"] is False and not history.get("DeleteMarkers")
            and sorted((r["Key"], version(r)) for r in actual) == sorted(state), "Version inventory changed")
    for row in actual:
        key, identity = row["Key"], version(row)
        params, tag = state[key, identity]
        require(row["IsLatest"] is (latest[key] == identity) and etag(row) == tag
                and row["Size"] == len(params["Body"]), "Version attributes changed")
    for i, ((key, identity), (params, tag)) in enumerate(state.items()):
        query = {} if identity == latest[key] else {"VersionId": identity}
        value = flow.read((i+1) % 4, key, params["Body"], identity=identity, tag=tag, **query)
        require(value["Metadata"] == params["Metadata"], "Object metadata changed")


def run(data, host=None):
    calls = data["requests"]
    endpoints = data["endpoints"]
    port = urlsplit(endpoints[0]).port
    require(port and endpoints == [f"http://127.0.0.{i+1}:{port}" for i in cluster.MEMBERS]
            and re.fullmatch(PREFIX+"[a-f0-9]{32}", data["bucket"]), "Unexpected private deployment")
    paths = volumes(port)
    a = SimpleNamespace(endpoints=endpoints, data=data, trace=SimpleNamespace(end=0), nodes=host, checks={})
    state, identities, pids = {}, {}, set()
    flow = Flow(endpoints, data["bucket"], {}, calls=None if host else calls)

    def admin(label, action):
        result = action(a, host, label)
        key = label+"-layout" if action is migration.topology else label
        row = a.checks[key]["result"]
        require(flow.previous < row["sent_ns"] < row["finished_ns"]
                and all(pool["cmdline"] == paths[pool["path"]] for pool in row.get("pools", [])),
                "Pool request timing or location changed")
        flow.previous = row["finished_ns"]
        return result

    def record(event):
        if "event" not in event:
            calls.append(event)

    for index, phase in enumerate(migration.PHASES):
        if host and index:
            with defer_cancellation():
                host.start(phase)
        entry = data["processes"][index]
        names = migration.layout(phase)
        ids = entry["pids"]
        require(entry["phase"] == phase and entry["volumes"] == [paths[k] for k in names]
                and set(entry["sets"]) == set(names) and len(ids) == len(set(ids)) == 4
                and ids[0] == entry["pid"] and all(type(p) is int and p > 0 and p not in pids for p in ids)
                and flow.previous < entry["start_ns"] < entry["ready_ns"], "Invalid private startup")
        pids.update(ids)
        for name, identity in entry["sets"].items():
            disks = identity["disks_in_node_order"]
            require(identities.setdefault(name, identity) == identity and UUID.fullmatch(identity["deployment"])
                    and len(disks) == len(set(disks)) == 4 and all(UUID.fullmatch(d) for d in disks)
                    and sorted(disks) == sorted(identity["erasure_set"]), "Pool identity changed")
        require(len({d for s in identities.values() for d in s["erasure_set"]}) == 4*len(identities)
                and len({s["deployment"] for s in identities.values()}) == 1, "Reused disks or foreign deployment")
        flow.previous = entry["ready_ns"]
        with ExitStack() as clients:
            if host:
                flow.nodes = [Node(endpoint, flow.bucket, data["region"], record) for endpoint in endpoints]
                for node in flow.nodes:
                    clients.enter_context(closing(node.client))
            admin(phase, migration.topology)
            if phase == "baseline":
                flow.call(0, "create_bucket")
                enable_versions(flow)
                for generation in range(2):
                    for i in range(COUNT):
                        params = put(f"record-{i:02}", generation)
                        acknowledge(state, params, flow.call(i % 4, "put_object", **params))
                pages(flow, state)
            elif phase == "expanded":
                admin("evacuate", lambda a, host, label: migration.admin(a, host, label, "decommission"))
                require(admin("moving", migration.moving), "Pool finished before live operations")
                first = flow.count
                pages(flow, state, active=True)
                require(admin("progress-0", migration.moving), "Pool finished before the last live page")
                migration.live_calls(a.checks, calls[first:flow.count])
                moved = a.checks["moving"]["result"]["pools"][0]["moved"]
                progress = a.checks["progress-0"]["result"]["pools"][0]["moved"]
                require(0 <= moved < progress, "Pool status showed no movement across live pages")
                for i in range(1, 181):
                    if host:
                        time.sleep(1)
                    label = f"progress-{i}"
                    running = admin(label, migration.moving)
                    current = a.checks[label]["result"]["pools"][0]["moved"]
                    require(current >= progress, "Migration counter decreased")
                    progress = current
                    if not running:
                        require(current >= COUNT, "Too few objects moved")
                        break
                else:
                    require(False, "Pool evacuation did not finish")
            else:
                pages(flow, state)
                verify_objects(flow, state)
        if host:
            with defer_cancellation():
                host.stop()
        stopped = entry["shutdown"]
        require(flow.previous < entry["stop_ns"] < entry["end_ns"] and stopped["start_ns"] < stopped["stopped_ns"]
                and [(r["member"], r["pid"]) for r in stopped["members"]] == list(enumerate(ids)),
                "Private shutdown evidence is incomplete")
        flow.previous = entry["end_ns"]
    require(len(data["processes"]) == 3 and flow.count == len(calls) and data["checks"] == a.checks
            and all(r["outcome"] == "acknowledged" and r["operation_id"] and r["request_id"] and r["code"] is None
                    and r["host"] == urlsplit(r["endpoint"]).netloc and r["sent_ns"] < r["finished_ns"]
                    and "exception" not in r for r in calls)
            and len({r["operation_id"] for r in calls}) == len({r["request_id"] for r in calls}) == len(calls),
            "Incomplete S3 migration evidence")


def complete(data, calls):
    try:
        if (data["case"] != CASE or data["status"] != "passed" or data["region"] != "us-east-1"
                or data["requests"] != calls or not calls or not re.fullmatch("[0-9a-f]{64}", data["binary_sha256"])
                or data["private_disks_removed"] is not True or data["cleanup"] != "passed"
                or data.get("emergency_shutdown") or data.get("failure")):
            return False
        run(data)
        return all(type(row["returncode"]) is int and row == dict(member=i, pid=p["pids"][i], returncode=0)
                   for p in data["processes"] for i, row in enumerate(p["shutdown"]["members"]))
    except (KeyError, TypeError, ValueError, IndexError, StopIteration, AttributeError, SmokeFailure, VectorMismatch):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=os.getenv("RUSTFS_BINARY"))
    args = parser.parse_args()
    args.endpoint = None
    data = dict(case=CASE, bucket=PREFIX+uuid4().hex, status="failed", requests=[], checks={}, cleanup="pending")
    with worker(data):
        try:
            with restart.private(args, data, host_factory=Pools) as host:
                run(data, host)
        finally:
            clean = data.get("private_disks_removed") and not data.get("emergency_shutdown")
            data["cleanup"] = "passed" if clean else "failed"
        require(complete(data | {"status": "passed"}, data["requests"]), "Incomplete migration or unclean shutdown")
        data["status"] = "passed"
    return finish(data)


if __name__ == "__main__":
    sys.exit(main())
