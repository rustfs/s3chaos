"""Expand a loopback RustFS deployment, evacuate its first pool and verify both APIs."""

from contextlib import ExitStack, closing
import json
import sys
import time
from urllib.parse import urlencode

from protocol.s3.cycles import Flow, enable_versions
from protocol.s3.fixture import Node, version
from . import activity, recovery
from .concurrency import BASE, KEYS, REPLACE, snapshot
from .expiration import save
from .lifecycle import policy
from .qualification import require
from .serial_evidence import require as verify


CASE = "vectors-migration"
PREFIX = "s3chaos-mv-"
PHASES = ("baseline", "expanded", "evacuated")
PATHS = ("a{1...4}", "b{1...4}")
TARGET = {"pool": "0", "by-id": "true"}


def start(a, host, phase):
    if host:
        if phase == "baseline":
            for side in "ab":
                for i in range(1, 5):
                    (host.root / f"{side}{i}").mkdir()
        host.disks = [host.root / p for p in layout(phase)]
        host.start(phase)
    else:
        record = a.data["processes"][PHASES.index(phase)]
        verify(record["phase"] == phase and record["request_start"] == len(a.data["requests"]) - len(a.trace.pending))


def layout(phase):
    return {"baseline": PATHS[:1], "expanded": PATHS, "evacuated": PATHS[1:]}[phase]


def admin(a, host, label, action="list"):
    path = "/rustfs/admin/v3/pools/" + action
    method = "POST" if action == "decommission" else "GET"
    query = None if action == "list" else TARGET
    expected = a.endpoints[0] + path + ("?" + urlencode(query) if query else "")
    if host:
        from protocol.oidc.access import signed

        # Never send pool administration to an external origin or an unverified process.
        require(host.endpoint == a.endpoints[0] and host.endpoint.startswith("http://127.0.0.1:")
                and host.process.poll() is None and host.process.pid == host.report["processes"][-1]["pid"],
                "Private server identity changed")
        result = dict(url=expected, method=method, start_ns=time.time_ns(), sent_ns=time.monotonic_ns())
        with signed(host.endpoint, recovery.REGION, method, path, query=query) as response:
            result.update(end_ns=time.time_ns(), finished_ns=time.monotonic_ns(), http=response.status_code)
            require(response.request.method == method and response.request.url == expected
                    and response.request.headers["Authorization"].startswith("AWS4-HMAC-SHA256 ")
                    and response.status_code == 200, "Pool request rejected", phase=label, http=response.status_code)
            if method == "GET":
                payload = response.json()
                rows = payload if action == "list" else [payload["pool"]]
                result["pools"] = []
                paths = host.pool_paths if hasattr(host, "pool_paths") else {name: str(host.root / name) for name in PATHS}
                for row in rows:
                    name = next((name for name, value in paths.items() if value == row["cmdline"]), None)
                    require(name, "Unexpected storage location")
                    info = row.get("decommissionInfo") or {}
                    result["pools"].append(dict(id=row["id"], path=name, status=row["status"],
                                                state=row["decommissionStatus"], complete=info.get("complete"),
                                                failed=info.get("failed"), canceled=info.get("canceled"),
                                                moved=info.get("objectsDecommissioned"),
                                                errors=info.get("objectsDecommissionedFailed")))
                    if hasattr(host, "pool_paths"):
                        result["pools"][-1]["cmdline"] = row["cmdline"]
    else:
        result = a.data["checks"][label]["result"]
        verify(a.trace.end <= result["start_ns"] < result["end_ns"])
        a.trace.end = result["end_ns"]
    verify(result["http"] == 200 and result["url"] == expected and result["method"] == method)
    save(a, label, result)
    return result.get("pools")


def topology(a, host, phase):
    rows = admin(a, host, phase + "-layout")
    verify(tuple(r["path"] for r in rows) == layout(phase))
    for index, row in enumerate(rows):
        verify(row["id"] == index and row["status"] == "active" and row["state"] == "none")


def moving(a, host, label):
    row, = admin(a, host, label, "status")
    verify(row["id"] == 0 and row["path"] == PATHS[0] and row["failed"] is False
           and row["canceled"] is False and row["errors"] == 0)
    if row["complete"] is True:
        verify(row["status"] == "decommissioned" and row["state"] == "complete" and row["moved"] >= 24)
        return False
    verify(row["complete"] is False and row["status"] == "decommissioning" and row["state"] == "running")
    return True


def live_calls(checks, calls):
    first, last = (checks[key]["result"] for key in ("moving", "progress-0"))
    require(first["pools"][0]["state"] == last["pools"][0]["state"] == "running"
            and first["sent_ns"] < first["finished_ns"] < last["sent_ns"] < last["finished_ns"]
            and calls and all(first["finished_ns"] < row["sent_ns"] < row["finished_ns"] < last["sent_ns"]
                              for row in calls), "Migration did not bracket live S3 writes and pagination")


def write(flow, versions, key, generation):
    stamp = key + "-" + str(generation)
    body = stamp.encode() * 4096
    item = flow.call(0, "put_object", Key=key, Body=body, Metadata={"revision": stamp})
    identifier = version(item)
    require(identifier not in ("", "null") and (key, identifier) not in versions, "Duplicate object version")
    versions[key, identifier] = (body, stamp)
    check(flow, key, identifier, body, stamp)


def check(flow, key, identifier, body, stamp):
    value = flow.read(0, key, body, identity=identifier, VersionId=identifier)
    require(value["Metadata"] == {"revision": stamp}, "Object metadata changed")


def pages(flow, expected):
    args, seen = {}, []
    for _ in range(len(expected) + 1):
        page = flow.call(0, "list_objects_v2", MaxKeys=3, **args)
        rows = page.get("Contents", [])
        require(page["KeyCount"] == len(rows) <= 3, "Unexpected inventory page")
        seen.extend(row["Key"] for row in rows)
        if not page["IsTruncated"]:
            break
        require(rows and page["cursor_sha256"], "Missing continuation token")
        args = {"ContinuationToken": flow.cursor if flow.nodes else page["cursor_sha256"]}
    require(page["IsTruncated"] is False and seen == sorted({k for k, _ in expected}), "Inventory changed during move")


def access(flow, versions, *, configure=False):
    if configure:
        statement = dict(Effect="Allow", Principal="*", Action=["s3:GetObject"],
                         Resource="arn:aws:s3:::" + flow.bucket + "/record-00")
        flow.call(0, "put_bucket_policy", Policy=json.dumps(dict(Version="2012-10-17", Statement=[statement])),
                  expected=204)
    identifier, body = next((identifier, body) for (key, identifier), (body, stamp) in versions.items()
                            if key == "record-00" and stamp.endswith("-1"))
    flow.read(0, "record-00", body, identity=identifier, anonymous=True)
    flow.call(0, "get_object", Key="record-01", anonymous=True, error=(403, "AccessDenied"))


def migrate(a, host, flow):
    flow.call(0, "create_bucket")
    enable_versions(flow)
    versions = {}
    for generation in range(2):
        for i in range(12):
            write(flow, versions, f"record-{i:02}", generation)
    pages(flow, versions)
    access(flow, versions, configure=True)
    parent = dict(vectorBucketName=a.name)
    target = dict(parent, indexName="records")
    state = {row["key"]: row for row in BASE}
    with a.fixture(0), a.fixture(0, "records") as index:
        document = policy(index["arn"], ["UntagResource"])
        a.call("grant", 0, "PutVectorBucketPolicy", dict(parent, policy=json.dumps(document)))
        a.call("seed", 0, "PutVectors", dict(target, vectors=BASE))
        snapshot(a, "original", target, state, KEYS, (0,))
        start(a, host, "expanded")
        topology(a, host, "expanded")
        snapshot(a, "expanded", target, state, KEYS, (0,))
        admin(a, host, "evacuate", "decommission")
        require(moving(a, host, "moving"), "Migration completed before the live read/write window")
        begin = flow.count
        for i in range(3):
            write(flow, versions, f"live-{i}", 2)
        pages(flow, versions)
        a.call("replace", 0, "PutVectors", dict(target, vectors=REPLACE))
        state.update({row["key"]: row for row in REPLACE})
        snapshot(a, "during", target, state, KEYS, (0,))
        require(moving(a, host, "progress-0"), "Pool migration finished before live operations could be confirmed")
        live_calls(a.data["checks"], flow.row["requests"][begin:flow.count])
        for i in range(1, 120):
            if not moving(a, host, "progress-" + str(i)):
                break
            if host:
                time.sleep(1)
        else:
            require(False, "Pool evacuation did not complete")
        start(a, host, "evacuated")
        topology(a, host, "evacuated")
        info = a.call("identity", 0, "GetIndex", target)["index"]
        require(info["indexArn"] == index["arn"], "Index identity changed")
        stored = a.call("policy", 0, "GetVectorBucketPolicy", parent)
        require(json.loads(stored["policy"]) == document, "Access policy changed")
        snapshot(a, "remaining", target, state, KEYS, (0,))
        pages(flow, versions)
        access(flow, versions)
        result = flow.call(0, "list_object_versions")
        ids = [(row["Key"], version(row)) for row in result["Versions"]]
        require(not result["IsTruncated"] and not result.get("DeleteMarkers")
                and sorted(ids) == sorted(versions), "Version inventory changed during migration")
        for (key, identifier), (body, stamp) in versions.items():
            check(flow, key, identifier, body, stamp)


def exercise(a, host=None):
    start(a, host, "baseline")
    topology(a, host, "baseline")
    row = a.data.setdefault("objects", {"requests": []})
    calls = row["requests"]
    bucket = a.name + "-objects"

    def record(event):
        if "event" not in event:
            calls.append(event)

    with ExitStack() as stack:
        nodes = None
        if host:
            node = Node(host.endpoint, bucket, recovery.REGION, record)
            stack.enter_context(closing(node.client))
            nodes = [node]
        flow = Flow(a.data["endpoints"], bucket, row, nodes=nodes, calls=None if host else calls)
        migrate(a, host, flow)
        require(flow.count == len(calls) and all(r["request_id"] and r["outcome"] == (
                    "rejected" if r["http_status"] == 403 else "acknowledged") for r in calls)
                and len({r["operation_id"] for r in calls}) == len(calls), "Incomplete object request evidence")
    if host:
        host.stop()


def complete(data):
    return recovery.windows(data, PHASES) and activity.validate(data, CASE, PREFIX, exercise, count=1)


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, complete))
