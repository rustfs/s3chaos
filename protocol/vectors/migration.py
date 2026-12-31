"""Expand a loopback RustFS deployment, evacuate its first pool and verify both APIs."""

from contextlib import ExitStack, closing
from hashlib import sha256
import json
import re
import sys
import time
from urllib.parse import urlencode
from uuid import uuid4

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
        from protocol.s3.restart import management_settings

        host.iam_settings = management_settings([host.endpoint.removeprefix("http://")])
        host.start(phase, settings_override=host.iam_settings)
    else:
        record = a.data["processes"][PHASES.index(phase)]
        verify(record["phase"] == phase and record["request_start"] == len(a.data["requests"]) - len(a.trace.pending))


def layout(phase):
    return {"baseline": PATHS[:1], "expanded": PATHS, "evacuated": PATHS[1:]}[phase]


def archived_pool_call(a, label, action):
    """Read an older receipt without making a request."""
    path = "/rustfs/admin/v3/pools/" + action
    method = "POST" if action == "decommission" else "GET"
    expected = a.endpoints[0] + path + ("" if action == "list" else "?" + urlencode(TARGET))
    result = a.data["checks"][label]["result"]
    verify(result["http"] == 200 and result["url"] == expected and result["method"] == method)
    return result


def pool_rows(page, names, digests, job=None, paths=None):
    verify(page["decommissionStatus"]["state"] == "AVAILABLE" and not page.get("nextPageToken")
           and re.fullmatch(r'"[0-9a-f]{64}"', page["snapshotEtag"]) and len(page["pools"]) == len(names))
    rows = []
    for i, item in enumerate(sorted(page["pools"], key=lambda value: value["poolIndex"])):
        key = names[i]
        verify(type(item["poolIndex"]) is int and item["poolIndex"] == i
               and re.fullmatch(r"pools/[0-9a-f]{64}", item["name"])
               and item["endpointSetHash"] == digests[key])
        row = dict(id=i, path=key, name=item["name"], status="active", state="none")
        if paths:
            row["cmdline"] = paths[key]
        if i == 0 and job is not None:
            receipt = item["decommission"]
            progress = receipt["progress"]
            pair = item["state"], progress["state"]
            verify(pair in (("DECOMMISSIONING", "RUNNING"), ("DECOMMISSIONED", "COMPLETE"))
                   and not progress.get("lastError") and receipt["name"] == job["name"]
                   and receipt["pools"] == job["pools"] == [item["name"]])
            for k in ("objectsDecommissioned", "objectsDecommissionedFailed"):
                verify(re.fullmatch("[0-9]+", progress[k]))
            row.update(status=item["state"].lower(), state=progress["state"].lower(),
                       complete=progress["state"] == "COMPLETE", failed=False, canceled=False,
                       moved=int(progress["objectsDecommissioned"]), errors=int(progress["objectsDecommissionedFailed"]))
        else:
            verify(item["state"] == "CONFIGURED" and "decommission" not in item)
        rows.append(row)
    verify(len({r["name"] for r in rows}) == len(rows))
    return rows


def pool_call(a, host, label, action):
    previous = a.checks
    expanded = previous.get("expanded-layout", {}).get("result")
    if host:
        from protocol.oidc.access import signed

        verify(host.endpoint == a.endpoints[0] and host.process.poll() is None
               and host.process.pid == host.report["processes"][-1]["pid"])
        endpoint = "http://" + host.iam_settings["RUSTFS_CONSOLE_ADDRESS"]
        paths = getattr(host, "pool_paths", None) or {name: str(host.root / name) for name in PATHS}
        result = dict(management=endpoint, hashes={k: "sha256:" + sha256(v.encode()).hexdigest() for k, v in paths.items()})
    else:
        result = a.data["checks"][label]["result"]
        endpoint = result["management"]
    verify(re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", endpoint) and endpoint not in a.data["endpoints"]
           and re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", a.endpoints[0]))
    digests = result["hashes"]
    verify(set(digests) == set(PATHS) and len(set(digests.values())) == 2
           and all(re.fullmatch("sha256:[0-9a-f]{64}", x) for x in digests.values()))
    if previous.get("baseline-layout"):
        verify(previous["baseline-layout"]["result"]["hashes"] == digests)
    if expanded and action != "list":
        verify(expanded["management"] == endpoint)
    post = action == "decommission"
    method = "POST" if post else "GET"
    path, params, body = "/rustfs/admin/v5/pools", {"view": "OPERATIONS"}, None
    if post:
        path = "/rustfs/admin/v5/decommissions"
        if host:
            result["requestId"] = str(uuid4())
        verify(re.fullmatch("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", result["requestId"]))
        params = {"requestId": result["requestId"]}
        body = {"pools": [expanded["pools"][0]["name"]], "etag": expanded["receipt"]["snapshotEtag"]}
    expected = endpoint + path + "?" + urlencode(params)
    if host:
        result.update(url=expected, method=method, start_ns=time.time_ns(), sent_ns=time.monotonic_ns(), body=body)
        with signed(endpoint, recovery.REGION, method, path, payload=body, query=params) as response:
            result.update(end_ns=time.time_ns(), finished_ns=time.monotonic_ns(), http=response.status_code)
            require(response.request.method == method and response.request.url == expected
                    and response.request.headers["Authorization"].startswith("AWS4-HMAC-SHA256 ")
                    and response.status_code == 200, "Pool request rejected", phase=label, http=response.status_code)
            reply = response.json()
            if not post:
                reply = {k: reply[k] for k in ("pools", "snapshotEtag", "decommissionStatus", "nextPageToken") if k in reply}
            result["receipt"] = reply
    verify(result["method"] == method and result["http"] == 200 and result["body"] == body and result["url"] == expected)
    receipt = result["receipt"]
    if post:
        verify(receipt["pools"] == body["pools"] and re.fullmatch("decommissions/[a-f0-9]{64}", receipt["name"]))
    else:
        check = action == "status"
        job = previous["evacuate"]["result"]["receipt"] if check else None
        names = PATHS if check else layout(label.removesuffix("-layout"))
        paths = None
        if len(a.endpoints) == 4:
            from protocol.s3.migration import volumes
            paths = volumes(int(a.endpoints[0].rsplit(":", 1)[1]))
            verify(digests == {k: "sha256:" + sha256(v.encode()).hexdigest() for k, v in paths.items()})
        rows = pool_rows(receipt, names, digests, job, paths)
        if check or label == "evacuated-layout":
            verify([r["name"] for r in rows] == [r["name"] for r in expanded["pools"] if r["path"] in names])
        if label == "expanded-layout":
            verify(rows[0]["name"] == previous["baseline-layout"]["result"]["pools"][0]["name"])
        if host:
            result["pools"] = rows[:1] if check else rows
        verify(result["pools"] == (rows[:1] if check else rows))
    return result


def admin(a, host, label, action="list"):
    if host is None and "management" not in a.data["checks"]["baseline-layout"]["result"]:
        result = archived_pool_call(a, label, action)
    else:
        result = pool_call(a, host, label, action)
    if host is None:
        verify(a.trace.end <= result["start_ns"] < result["end_ns"])
        a.trace.end = result["end_ns"]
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
