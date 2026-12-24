"""Interrupt signed Vectors requests at native storage transitions and verify recovered data."""

from contextlib import closing
import hashlib
from http.client import HTTPConnection, RemoteDisconnected
import json
import os
import re
import select
import signal
import socket
import sys
import time
from urllib.parse import urlsplit

from . import activity, recovery
from .concurrency import BASE, FRESH, KEYS, READ, observed, snapshot
from .controls import check_tags
from .lance_evidence import UUID
from .lifecycle import policy
from .qualification import defer_interrupt, require
from .readback import digest
from .serial_evidence import require as verify
from .smoke import same_value


CASE = "vectors-interruptions"
PREFIX = "s3chaos-vi-"
SUFFIX = "-interrupted"
PHASES = ("CreateVectorBucket", "DeleteVectorBucket", "CreateIndex", "DeleteVectors", "recovered")
CATALOG = ".rustfs.sys/s3vectors/catalog/"
DIRECTORY = CATALOG + "bucket-directory/v1/"
PENDING = CATALOG + "bucket-pending-retirements/v1/"
MANIFEST = ".rustfs-table/*/dataset/_versions/*/1.manifest/xl.meta"
DELETION = ".rustfs-table/*/dataset/_deletions/*/xl.meta"


def start(a, host, phase):
    if host:
        from fault.local_process_recovery import server

        entry = dict(phase=phase, request_start=len(a.data["requests"]), start_ns=time.time_ns())
        child = host.stack.enter_context(server(host.binary, host.root, host.endpoint.removeprefix("http://"),
                                                host.disks, {"RUSTFS_S3VECTORS_ENABLE": "true"}))
        entry.update(pid=child.pid, ready_ns=time.time_ns())
        host.report["processes"].append(entry)
        return child
    record = a.data["processes"][PHASES.index(phase)]
    verify(record["phase"] == phase and record["request_start"] == len(a.data["requests"])-len(a.trace.pending))


def volumes(disk):
    return sorted(s for s in os.listdir(disk) if re.fullmatch(recovery.PATTERN, s))


def scope_for(disk, anchor):
    paths = list(disk.glob(DIRECTORY + "*/" + anchor + "/xl.meta"))
    require(len(paths) == 1, "Missing control bucket directory record")
    return paths[0].parent.parent.name


def send(host, conn, operation, params):
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    body = json.dumps(params).encode()
    path = "/" + operation
    fingerprint = hashlib.sha256(body).hexdigest()
    headers = {"Content-Type": "application/json", "X-Amz-Content-SHA256": fingerprint}
    request = AWSRequest(method="POST", url=host.endpoint+path, data=body, headers=headers)
    credentials = Credentials(os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"])
    SigV4Auth(credentials, "s3vectors", recovery.REGION).add_auth(request)
    prepared = request.prepare()
    start_ns = time.time_ns()
    conn.request(prepared.method, path, body=prepared.body, headers=dict(prepared.headers))
    return dict(operation=operation, method=prepared.method, path=path, node=host.endpoint,
                body_sha256=fingerprint, start_ns=start_ns, sent_ns=time.time_ns())


def crash(a, host, child, operation, params, anchor):
    """Stop only this child, after a fresh on-disk change and before the first byte of its response."""
    disk = host.disks[0]
    scope = scope_for(disk, a.name)
    target = params["vectorBucketName"]
    binding = disk / DIRECTORY / scope / target / "xl.meta"
    baseline = volumes(disk)
    require(anchor in baseline and binding.exists() == (operation != "CreateVectorBucket"),
            "Unexpected bucket state before interruption", operation=operation)
    if operation == "CreateVectorBucket":
        require(baseline == [anchor], "Expected only the control bucket")
    elif operation == "DeleteVectorBucket":
        physical, = set(baseline) - {anchor}
        directory = disk / PENDING / scope / physical
        pattern = "*.json/xl.meta"
    else:
        physical = anchor
        directory = disk / anchor
        pattern = MANIFEST if operation == "CreateIndex" else DELETION
        if operation == "DeleteVectors":
            # The first creation could have been abandoned. Identify the published dataset by its seed fragment.
            seed, = directory.glob(".rustfs-table/*/dataset/data/*.lance/xl.meta")
            pattern = pattern.replace("*/dataset", seed.relative_to(directory).parts[1]+"/dataset")
    if operation != "CreateVectorBucket":
        require(not list(directory.glob(pattern)), "Transition marker already present", operation=operation)
    address = urlsplit(host.endpoint)
    with closing(HTTPConnection(address.hostname, address.port, timeout=10)) as conn:
        record = send(host, conn, operation, params)
        deadline = time.monotonic()+10
        while time.monotonic() < deadline:
            if operation == "CreateVectorBucket":
                found = set(volumes(disk)) - set(baseline)
                if found:
                    physical, = found
                    marker = binding
                    break
            else:
                marker = next(directory.glob(pattern), None)
                if marker:
                    break
            if select.select([conn.sock], [], [], 0)[0]:
                response = conn.getresponse()
                require(False, "Request completed before storage transition", operation=operation,
                        http_status=response.status)
        else:
            require(False, "Storage transition deadline expired", operation=operation)
        record["observed_ns"] = time.time_ns()
        child.send_signal(signal.SIGSTOP)
        pid, state = os.waitpid(child.pid, os.WUNTRACED)
        require(pid == child.pid and os.WIFSTOPPED(state) and os.WSTOPSIG(state) == signal.SIGSTOP,
                "Private child did not pause")
        try:
            record.update(paused_ns=time.time_ns(), pid=pid, scope=scope, physical=physical, before=baseline,
                          marker=marker.relative_to(disk).as_posix(), binding_present=binding.is_file())
            if operation == "DeleteVectors":
                record["seed"] = seed.relative_to(disk).as_posix()
            require(not select.select([conn.sock], [], [], 0)[0], "Server already sent a response")
            require((disk / physical).is_dir(), "No matching physical bucket")
            with marker.open("rb") as raw:
                record.update(marker_sha256=hashlib.file_digest(raw, "sha256").hexdigest(), marker_size=raw.seek(0, 2))
            record["kill_ns"] = time.time_ns()
        finally:
            child.kill()
            code = child.wait(timeout=15)
            host.report["processes"][-1].update(returncode=code, stopped_ns=time.time_ns())
        require(code == -signal.SIGKILL, "Child did not exit from SIGKILL")
        try:
            response = conn.getresponse()
        except (RemoteDisconnected, ConnectionResetError) as exc:
            record.update(disconnected_ns=time.time_ns(), disconnect=type(exc).__name__)
        else:
            require(False, "Interrupted request received a response", http_status=response.status)
    return record


def save(a, label, result):
    a.checks[label] = dict(status="passed", result=result)
    if a.nodes is not None:
        a.data["checks"][label] = a.checks[label]


def interrupt(a, host, process, operation, args, anchor):
    if host:
        with defer_interrupt(a.interrupts):
            record = crash(a, host, process, operation, args, anchor)
    else:
        record = a.data["checks"][operation]["result"]
    phase = a.data["processes"][PHASES.index(operation)]
    check_marker(a, operation, args, anchor, record, phase["pid"])
    if operation != PHASES[0]:
        verify(record["scope"] == a.checks[PHASES[0]]["result"]["scope"])
    save(a, operation, record)


def check_marker(a, operation, args, anchor, record, pid):
    scope, physical = record["scope"], record["physical"]
    verify(record["operation"] == operation and record["method"] == "POST" and record["path"] == "/" + operation
           and record["node"] == a.endpoints[0] and record["body_sha256"] == digest(**args)
           and record["pid"] == pid and re.fullmatch("[a-f0-9]{64}", scope)
           and re.fullmatch(recovery.PATTERN, physical)
           and type(record["marker_size"]) is int and record["marker_size"] > 0
           and re.fullmatch("[a-f0-9]{64}", record["marker_sha256"])
           and record["disconnect"] in ("RemoteDisconnected", "ConnectionResetError"))
    if operation == "CreateVectorBucket":
        verify(physical != anchor and record["before"] == [anchor] and record["binding_present"] is True
               and record["marker"] == DIRECTORY + scope + "/" + args["vectorBucketName"] + "/xl.meta")
    elif operation == "DeleteVectorBucket":
        root = PENDING + scope + "/" + physical + "/"
        marker = record["marker"]
        verify(physical != anchor and record["before"] == sorted([anchor, physical])
               and isinstance(record["binding_present"], bool) and marker.startswith(root) and marker.endswith(".json/xl.meta")
               and UUID.fullmatch(marker[len(root):-len(".json/xl.meta")]))
    else:
        baseline = record["before"]
        verify(physical == anchor and record["binding_present"] is True and anchor in baseline
               and sorted(set(baseline)) == baseline and all(re.fullmatch(recovery.PATTERN, b) for b in baseline))
        parts = record["marker"].split("/")
        verify(parts[:2] == [anchor, ".rustfs-table"] and UUID.fullmatch(parts[2])
               and parts[3] == "dataset" and parts[-1] == "xl.meta")
        if operation == "CreateIndex":
            verify(len(parts) == 8 and parts[4] == "_versions" and UUID.fullmatch(parts[5])
                   and parts[6] == "1.manifest")
        else:
            verify(len(parts) == 7 and parts[4] == "_deletions"
                   and re.fullmatch(r"[0-9]+-[0-9]+-[0-9]+[.](arrow|bin)", parts[5]))
            seed = record["seed"].split("/")
            verify(len(seed) == 7 and seed[:4] == parts[:4] and seed[4] == "data"
                   and re.fullmatch("[a-zA-Z0-9_-]+[.]lance", seed[5]) and seed[6] == "xl.meta")


def recovered(a, label, parent):
    # A published reservation can survive the crash. A discarded reservation must release its public name.
    for i in range(91):
        state = a.group(f"{label}-state-{i}", (0, "GetVectorBucket", parent, (200, 404, 503)))[0]
        if state["http_status"] != 503:
            break
        if a.nodes is not None:
            time.sleep(1)
    else:
        require(False, "Bucket did not converge after restart")
    listed = a.call(label+"-listing", 0, "ListVectorBuckets", dict(prefix=parent["vectorBucketName"]))["vectorBuckets"]
    if state["http_status"] == 404:
        require(listed == [], "Missing bucket still listed")
        return False
    info = state["response"]["vectorBucket"]
    require(len(listed) == 1 and all(listed[0][key] == info[key] for key in
            ("vectorBucketName", "creationTime", "vectorBucketArn")) and info["vectorBucketName"] == parent["vectorBucketName"],
            "Recovered bucket does not match listing")
    return True


def prove_ownership(a, label, parent, owner, arn):
    entry = dict(arn=arn, ownership_tag=owner)
    info = a.call(label+"-lookup", 0, "GetVectorBucket", parent)["vectorBucket"]
    require(info["vectorBucketArn"] == arn and info["vectorBucketName"] == parent["vectorBucketName"],
            "Unexpected recovered bucket identity")
    check_tags(a, label+"-owner", 0, entry)
    return info


def recover_index(a, target, create, arn):
    for attempt in range(61):
        status = a.group(f"index-lookup-{attempt}", (0, "GetIndex", target, (200, 404, 503)))[0]["http_status"]
        if status != 503:
            allowed = (409,) if status == 200 else (200, 409, 503)
            answer = a.group(f"index-retry-{attempt}", (0, "CreateIndex", create, allowed))[0]
            if answer["http_status"] == 200:
                require(answer["response"]["indexArn"] == arn, "Index retry changed identity")
                break
            if status == 200:
                break
        if a.nodes is not None:
            time.sleep(1)
    else:
        require(False, "Index creation did not converge")
    info = a.call("index-published", 0, "GetIndex", target)["index"]
    entries = a.call("index-catalog", 0, "ListIndexes", dict(vectorBucketName=a.name))["indexes"]
    require(info["indexArn"] == arn and len(entries) == 1 and entries[0]["indexArn"] == arn
            and entries[0]["indexName"] == target["indexName"] and all(info[k] == create[k]
            for k in ("indexName", "dimension", "dataType", "distanceMetric")), "Recovered index mismatch")
    check_tags(a, "index-owner", 0, dict(arn=arn, ownership_tag=create["tags"]))


def interrupt_data(a, host, indexing, control, anchor):
    target = dict(vectorBucketName=a.name, indexName="records")
    arn = control["arn"] + "/index/records"
    owner = {"s3chaos-owner": hashlib.sha256(arn.encode()).hexdigest()[:32]}
    create = dict(target, dataType="float32", distanceMetric="euclidean", dimension=2, tags=owner)
    interrupt(a, host, indexing, PHASES[2], create, anchor)
    deleting = start(a, host, PHASES[3])
    recover_index(a, target, create, arn)
    before = {r["key"]: r for r in BASE}
    snapshot(a, "index-empty", target, {}, KEYS, (0,))
    a.call("index-seed", 0, "PutVectors", dict(target, vectors=BASE))
    snapshot(a, "before-deletion", target, before, KEYS, (0,))
    delete = dict(target, keys=["shared", "removed"])
    interrupt(a, host, deleting, PHASES[3], delete, anchor)
    final = start(a, host, PHASES[4])
    after = {key: row for key, row in before.items() if key not in delete["keys"]}
    rows = a.call("delete-recovered", 0, "GetVectors", dict(target, keys=KEYS, **READ))["vectors"]
    observed(rows, [before, after])
    snapshot(a, "delete-recovered", target, {row["key"]: row for row in rows}, KEYS, (0,))
    a.call("repeat-delete", 0, "DeleteVectors", delete)
    snapshot(a, "committed", target, after, KEYS, (0,))
    check_tags(a, "delete-owner", 0, dict(arn=arn, ownership_tag=owner))
    a.call("index-remove", 0, "DeleteIndex", target)
    a.call("index-removed", 0, "GetIndex", target, 404)
    return final


def send_and_discard(host, params):
    address = urlsplit(host.endpoint)
    with closing(HTTPConnection(address.hostname, address.port, timeout=10)) as conn:
        event = send(host, conn, "CreateVectorBucket", params)
        # The test observer peeks at the success status. The client closes without consuming a response.
        require(select.select([conn.sock], [], [], 10)[0], "No create response")
        prefix = conn.sock.recv(13, socket.MSG_PEEK | socket.MSG_WAITALL)
        require(prefix == b"HTTP/1.1 200 ", "Expected HTTP 200 before dropping the reply")
        event.update(readable_ns=time.time_ns(), discarded_http_status=200)
    return dict(event, closed_ns=time.time_ns())


def lost_creation(a, host, control):
    suffix = "-lost"
    parent = dict(vectorBucketName=a.name+suffix)
    arn = control["arn"]+suffix
    owner = {"s3chaos-owner": hashlib.sha256(arn.encode()).hexdigest()[:32]}
    create = dict(parent, tags=owner)
    previous = a.data["requests"][-1]["end_ns"] if host else a.trace.end
    event = send_and_discard(host, create) if host else a.data["checks"]["lost-reply"]["result"]
    verify(event["operation"] == "CreateVectorBucket" and event["method"] == "POST"
           and event["path"] == "/CreateVectorBucket" and event["node"] == a.endpoints[0]
           and event["body_sha256"] == digest(**create) and event["discarded_http_status"] == 200
           and previous <= event["start_ns"] < event["sent_ns"] < event["readable_ns"] < event["closed_ns"])
    if not host:
        a.trace.end = event["closed_ns"]
    save(a, "lost-reply", event)
    original = prove_ownership(a, "lost-original", parent, owner, arn)
    with a.fixture(0, "records", suffix=suffix) as entry:
        target = dict(parent, indexName="records")
        a.call("lost-seed", 0, "PutVectors", dict(target, vectors=BASE))
        rule = policy(entry["arn"], ["UpdateIndexMode"])
        a.call("lost-policy", 0, "PutVectorBucketPolicy", dict(parent, policy=json.dumps(rule)))
        a.call("lost-retry", 0, "CreateVectorBucket", create, 409)
        require(same_value(prove_ownership(a, "lost-retained", parent, owner, arn), original)
                and json.loads(a.call("lost-rule", 0, "GetVectorBucketPolicy", parent)["policy"]) == rule,
                "Replayed creation changed the original bucket or its policy")
        snapshot(a, "lost-rows", target, {r["key"]: r for r in BASE}, KEYS, (0,))
    a.call("lost-delete", 0, "DeleteVectorBucket", parent)
    a.call("lost-deleted", 0, "GetVectorBucket", parent, 404)


def exercise(a, host=None):
    creating = start(a, host, PHASES[0])
    name = a.name + SUFFIX
    parent = dict(vectorBucketName=name)
    indexed = dict(parent, indexName="records")
    owner = {"s3chaos-owner": a.name[-32:]}
    create = dict(parent, tags=owner)
    with a.fixture(0) as control:
        arn = control["arn"] + SUFFIX
        anchor, = volumes(host.disks[0]) if host else a.data["checks"]["control-volume"]["result"]
        verify(re.fullmatch(recovery.PATTERN, anchor))
        save(a, "control-volume", [anchor])
        interrupt(a, host, creating, PHASES[0], create, anchor)
        deleting = start(a, host, PHASES[1])
        published = recovered(a, "create", parent)
        result = a.call("retry-create", 0, "CreateVectorBucket", create, 409 if published else 200)
        if not published:
            require(result["vectorBucketArn"] == arn, "Retry created a different bucket")
        original = prove_ownership(a, "created", parent, owner, arn)
        with a.fixture(0, "records", suffix=SUFFIX) as entry:
            a.call("seed", 0, "PutVectors", dict(indexed, vectors=BASE))
            policy_document = policy(entry["arn"], ["UpdateIndexMode"])
            a.call("policy", 0, "PutVectorBucketPolicy", dict(parent, policy=json.dumps(policy_document)))
            a.call("duplicate", 0, "CreateVectorBucket", create, 409)
            require(same_value(prove_ownership(a, "preserved", parent, owner, arn), original),
                    "Duplicate creation changed the existing bucket")
            snapshot(a, "readback", indexed, {r["key"]: r for r in BASE}, KEYS, (0,))
        interrupt(a, host, deleting, PHASES[1], parent, anchor)
        if published:
            verify(a.checks["CreateVectorBucket"]["result"]["physical"] ==
                   a.checks["DeleteVectorBucket"]["result"]["physical"])
        indexing = start(a, host, PHASES[2])
        survived = recovered(a, "delete", parent)
        if survived:
            require(same_value(prove_ownership(a, "survived", parent, owner, arn), original), "Wrong surviving bucket")
            require(json.loads(a.call("retained-policy", 0, "GetVectorBucketPolicy", parent)["policy"]) == policy_document,
                    "Surviving bucket lost policy")
        a.call("retry-delete", 0, "DeleteVectorBucket", parent, 200 if survived else 404)
        a.call("deleted", 0, "GetVectorBucket", parent, 404)
        with a.fixture(0, suffix=SUFFIX) as replacement, a.fixture(0, "records", suffix=SUFFIX):
            check_tags(a, "new-owner", 0, replacement)
            a.call("old-policy-absent", 0, "GetVectorBucketPolicy", parent, 404)
            snapshot(a, "empty", indexed, {}, KEYS, (0,))
            a.call("fresh", 0, "PutVectors", dict(indexed, vectors=FRESH))
            snapshot(a, "recreated", indexed, {r["key"]: r for r in FRESH}, KEYS, (0,))
        final = interrupt_data(a, host, indexing, control, anchor)
        lost_creation(a, host, control)
        check_tags(a, "control-owner", 0, control)
    require(a.call("empty-prefix", 0, "ListVectorBuckets", dict(prefix=a.name))["vectorBuckets"] == [],
            "Bucket leaked during recovery")
    if host:
        final.terminate()
        host.report["processes"][-1].update(returncode=final.wait(timeout=30), stopped_ns=time.time_ns())


def windows(data):
    try:
        verify(re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", data["endpoints"][0])
               and re.fullmatch("[a-f0-9]{64}", data["binary_sha256"]) and data["private_disks_removed"] is True)
        stages = data["processes"]
        verify(len(stages) == len(PHASES) == len({r["pid"] for r in stages}))
        previous = 0
        for i, phase in enumerate(PHASES):
            record = stages[i]
            end = stages[i+1]["request_start"] if i < len(stages)-1 else len(data["requests"])
            calls = data["requests"][record["request_start"]:end]
            verify(calls and type(record["pid"]) is int and record["pid"] > 0 and record["phase"] == phase
                   and previous < record["start_ns"] < record["ready_ns"] <= calls[0]["start_ns"]
                   and calls[-1]["end_ns"] < record["stopped_ns"]
                   and record["returncode"] == (-signal.SIGKILL if i < len(stages)-1 else 0))
            if i < len(stages)-1:
                event = data["checks"][phase]["result"]
                stamps = [event[k] for k in ("start_ns", "sent_ns", "observed_ns", "paused_ns", "kill_ns")]
                verify(all(type(v) is int for v in stamps) and all(x < y for x, y in zip(stamps, stamps[1:]))
                       and calls[-1]["end_ns"] <= stamps[0] and stamps[-1] < record["stopped_ns"] <= event["disconnected_ns"])
                previous = event["disconnected_ns"]
            else:
                previous = record["stopped_ns"]
    except (AttributeError, KeyError, TypeError, IndexError, ValueError):
        return False
    return True


def complete(data):
    return windows(data) and activity.validate(data, CASE, PREFIX, exercise, count=1)


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, complete))
