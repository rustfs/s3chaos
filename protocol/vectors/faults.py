"""Exercise S3 Vectors against a controlled Kubernetes fault and replay all observations offline."""

import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection, HTTPSConnection
import json
import math
import os
import re
import select
import ssl
import sys
import time
from urllib.parse import urlsplit

from fault.vector_window import (
    CoverageGap, control, describe, identifier, observed, positive, replacement, restoration, window,
)
from . import activity, sessions
from .concurrency import READ, ranked
from .controls import ENCRYPTION, check_tags
from .interruptions import save
from .lifecycle import policy
from .qualification import clients, finish, require, worker
from .readback import digest
from .smoke import VectorMismatch, check_vectors, same_value, vector
from .text_search import ADD, FIELD, REMOVE


PREFIX = "s3chaos-vf-"
INDEX = "records"
PROBE = dict(queryVector={"float32": [0.0, 0.0]}, returnDistance=True, returnMetadata=True)
KMS_CASES = ("vectors-kms-outage", "vectors-kms-revocation", "vectors-rolling", "vectors-restore")


def row(n, version):
    value = vector(f"key-{n:04}", [float(n + version * 10000), 0.0], f"v{version}")
    value["metadata"].update(version=version, body=f"word{n}revision{version}", title=f"topic{n}")
    return value


def mapping(rows):
    return {r["key"]: r for r in rows}


def target(a, name=INDEX):
    return dict(vectorBucketName=a.name, indexName=name)


def put(a, label, node, dest, rows):
    for offset in range(0, len(rows), 500):
        a.call(f"{label}-{offset}", node, "PutVectors", dict(dest, vectors=rows[offset:offset+500]))


def pages(a, label, node, dest, *, resume=None, operation="ListVectors"):
    rows = []
    for i in range(128):
        cursor = f"{label}-{i}"
        receipt, = a.group(cursor, (node, operation, dest), resume=resume, issue=cursor, optional_page=True)
        reply = receipt["response"]
        if operation == "QueryVectors":
            require(reply["distanceMetric"] == "euclidean" and len(reply["vectors"]) <= 100,
                    "Invalid query continuation")
        else:
            require(len(reply["vectors"]) <= dest["maxResults"], "Oversized ListVectors page")
        rows.extend(reply["vectors"])
        if cursor not in a.cursors:
            return rows
        resume = cursor
    raise VectorMismatch("Pagination did not terminate")


def read(a, label, node, dest, expected, *, absent=(), query=True):
    keys = sorted(set(expected) | set(absent))
    for start in range(0, len(keys), 100):
        batch = keys[start:start+100]
        got = a.call(f"{label}-get-{start}", node, "GetVectors", dict(dest, keys=batch, **READ))
        check_vectors(label, got["vectors"], {k: expected[k] for k in batch if k in expected})
    contents = pages(a, label+"-list", node, dict(dest, maxResults=500, **READ))
    check_vectors(label, contents, expected)
    if query:
        request = dict(PROBE, topK=min(100, max(1, len(expected))))
        ranked(a.call(label+"-query", node, "QueryVectors", dest | request), expected, request)
    return contents


def verify_identity(a, label, node, entry, encryption=None):
    bucket = "bucket" in entry
    kind = "VectorBucket" if bucket else "Index"
    params = dict(vectorBucketName=a.name) if bucket else target(a, entry["index"])
    field = "vectorBucket" if bucket else "index"
    found = a.call(label, node, "Get"+kind, params)[field]
    if not bucket:
        require(found["dimension"] == 2 and found["dataType"] == "float32" and found["distanceMetric"] == "euclidean",
                "Recovered index schema changed")
    require(found[field+"Arn"] == entry["arn"] and found.get("encryptionConfiguration") == encryption
            and all(found[k] == v for k, v in params.items()), "Resource identity or encryption changed")
    check_tags(a, label+"-tags", node, entry)
    return found


def receipt(a, label):
    request_id = a.checks[label]["result"][0]["request_id"]
    return next(r for r in a.data["requests"] if r["request_id"] == request_id)


def confirm_outage(a, index):
    sample = control(a, "probe", index=index["arn"])
    observed(sample["uid"] == a.deployment["pods"][0]["uid"] and sample["unavailable"] is True,
             "Workload missed the unavailable interval")


def restart(a, bucket, index):
    dest = target(a)
    seed = [row(i, 1) for i in range(5)]
    put(a, "seed", 0, dest, seed)
    a.call("before-delete", 0, "DeleteVectors", dict(dest, keys=[seed[4]["key"]]))
    base = mapping(seed[:4])
    read(a, "before", 1, dest, base, absent=[seed[4]["key"]])
    # The receiving Pod is serving mutations immediately before eviction.
    updated = [row(0, 2), row(5, 2)]
    put(a, "ack", 0, dest, updated)
    with window(a, index) as fault:
        observed(fault["before"]["unavailable"] is True, "Pod remained available")
        during = [row(1, 3), row(6, 3)]
        put(a, "during", 1, dest, during)
        confirm_outage(a, index)
        a.call("during-delete", 2, "DeleteVectors", dict(dest, keys=[seed[2]["key"]]))
        contenders = [row(3, v) for v in (4, 5)]
        a.group("concurrent", *((i, "PutVectors", dict(dest, vectors=[r])) for i, r in enumerate(contenders, 1)))
    replacement(a, fault)
    final = base | mapping(updated + during)
    del final[seed[2]["key"]]
    winner = a.call("winner", 3, "GetVectors", dict(dest, keys=[seed[3]["key"]], **READ))["vectors"]
    require(any(same_value(winner, [r]) for r in contenders), "No complete acknowledged version won")
    final.update(mapping(winner))
    for node in (3, 0):
        read(a, f"after-{node}", node, dest, final, absent=[seed[i]["key"] for i in (2, 4)])
    save(a, "reconciled", dict(versions={k: r["metadata"]["version"] for k, r in final.items()},
                               deleted=[seed[i]["key"] for i in (2, 4)]))


def open_pages(a, node, dest, label):
    listing = dict(dest, maxResults=17, **READ)
    query = dict(dest, topK=137, **PROBE)
    result = {}
    for op, args in (("ListVectors", listing), ("QueryVectors", query)):
        key = label+"-"+op
        first, = a.group(key, (node, op, args), issue=key, optional_page=True)
        observed(key in a.cursors, "No continuation was issued")
        reply = first["response"]
        if op == "QueryVectors":
            require(reply["distanceMetric"] == "euclidean" and 0 < len(reply["vectors"]) <= 100,
                    "Invalid first query page")
        else:
            require(len(reply["vectors"]) <= listing["maxResults"], "Oversized initial listing")
        result[op] = (key, args, reply["vectors"])
    return result


def resume_pages(a, node, opened, expected):
    for op, (key, args, first) in opened.items():
        start = receipt(a, key)
        now = time.time_ns() if a.nodes is not None else a.trace.end
        observed(now - start["start_ns"] < 900 * 10**9, "Continuation expired before recovery")
        tail = pages(a, key+"-tail", node, args, resume=key, operation=op)
        end = receipt(a, key+"-tail-0")
        observed(end["end_ns"] - start["start_ns"] < 900 * 10**9, "Continuation crossed its expiry deadline")
        if op == "QueryVectors":
            ranked(dict(vectors=first+tail, distanceMetric="euclidean"), expected, args)
        else:
            check_vectors("Original listing", first+tail, expected)


def pagination(a, bucket, index):
    dest = target(a)
    original = [row(i, 1) for i in range(137)]
    put(a, "seed", 0, dest, original)
    read(a, "before", 1, dest, mapping(original))
    opened = open_pages(a, 0, dest, "old")
    seen = {r["key"] for _, _, first in opened.values() for r in first}
    unread = [i for i, r in enumerate(original) if r["key"] not in seen]
    observed(len(unread) >= 2, "Missing unread rows common to both cursors")
    replaced, removed = unread[:2]
    changed = [row(replaced, 2), row(150, 2)]
    with window(a, index) as fault:
        observed(fault["before"]["unavailable"] is True, "Pod remained available")
        put(a, "replace", 1, dest, changed)
        confirm_outage(a, index)
        a.call("remove", 2, "DeleteVectors", dict(dest, keys=[original[removed]["key"]]))
    replacement(a, fault)
    parent = dict(vectorBucketName=a.name)
    deny = json.dumps(policy(index["arn"], list(opened)))
    a.call("deny", 1, "PutVectorBucketPolicy", dict(parent, policy=deny))
    for op, (key, args, _) in opened.items():
        a.call("revoked-"+op, 3, op, args, 403, resume=key)
    a.call("grant", 2, "DeleteVectorBucketPolicy", parent)
    resume_pages(a, 3, opened, mapping(original))
    final = mapping(original+changed)
    del final[original[removed]["key"]]
    read(a, "fresh", 0, dest, final, absent=[original[removed]["key"]])
    args = dict(dest, topK=137, **PROBE)
    current = pages(a, "new-search", 2, args, operation="QueryVectors")
    ranked(dict(vectors=current, distanceMetric="euclidean"), final, args)


def text(a, label, node, dest, term, expected, *, hybrid=False, field="body", status=200):
    params = dict(dest, topK=4, queryTexts=[dict(metadataKey=field, text=term)], returnScores=True,
                  returnMetadata=True)
    if hybrid:
        params["queryVector"] = PROBE["queryVector"]
    reply = a.call(label, node, "QueryVectors", params, status)
    if status != 200:
        return
    matches = []
    require(reply["distanceMetric"] == "euclidean", "Text search metric changed")
    for hit in reply["vectors"]:
        wanted = expected.get(hit["key"])
        require(wanted is not None and same_value(hit["metadata"], wanted["metadata"]),
                "Search returned stale metadata")
        if hybrid:
            require(same_value(hit["scores"].get("vectorDistance"), wanted["data"]["float32"][0]),
                    "Hybrid result has another version's vector distance")
        scores = hit["scores"].get("bm25Scores", [])
        if scores:
            score, = scores
            require(score["metadataKey"] == field and type(score["score"]) in (int, float)
                    and math.isfinite(score["score"]) and score["score"] > 0, "Invalid field relevance")
            matches.append(hit["key"])
        else:
            require(hybrid and "vectorDistance" in hit["scores"], "Missing text score")
    expected_keys = [k for k, r in expected.items() if r["metadata"][field] == term]
    require(sorted(matches) == sorted(expected_keys), "Text results differ from committed terms", term=term)
    if hybrid:
        require(len(reply["vectors"]) == len(expected) and {h["key"] for h in reply["vectors"]} == set(expected),
                "Hybrid vector results differ from point reads")


def enable(a, dest, index, configuration=ADD, *, node=0):
    change = a.call("enable", node, "UpdateMetadataConfiguration", dict(dest, add=configuration))
    require(change["indexArn"] == index["arn"], "Text configuration applied to another index")


def wait_active(a, status):
    for i in range(1261):
        state = status(f"poll-{i}")
        if state == "ACTIVE":
            return
        require(state == "BUILDING", "Unknown build status")
        if a.nodes is not None:
            time.sleep(1)
    raise VectorMismatch("Backfill did not finish after recovery")


def build(a, bucket, index):
    dest = target(a)
    existing = {"textSearchConfigurations": [{"metadataKey": "title"}]}
    enable(a, dest, index, existing)
    rows = [row(i, 1) for i in range(8193)]
    put(a, "seed", 0, dest, rows)
    base = mapping(rows)
    read(a, "before", 1, dest, base, query=False)
    result = a.call("add-body", 0, "UpdateMetadataConfiguration", dict(dest, add=ADD))
    require(result["indexArn"] == index["arn"], "Unexpected build index")

    def status(label):
        info = a.call(label, 1, "GetIndex", dest)["index"]
        fields = {f["metadataKey"]: f["status"] for f in info["metadataConfiguration"]["textSearchConfigurations"]}
        require(info["indexArn"] == index["arn"] and fields["title"] == "ACTIVE", "Existing field unavailable")
        return fields["body"]

    observed(status("in-progress") == "BUILDING", "Build already complete")
    with window(a, index) as fault:
        before = fault["before"]
        observed(before["phase"] == "BUILDING" and before["unavailable"] is True
                 and identifier(before["instance"]) and identifier(before["job"]) and positive(before["version"])
                 and type(before["processed"]) is int and 0 <= before["processed"],
                 "Missing backfill interruption marker")
        text(a, "blocked", 1, dest, "word0revision1", {}, status=400)
        text(a, "existing", 2, dest, "topic0", base, field="title")
        a.call("conflict", 1, "UpdateMetadataConfiguration", dict(dest, delete=REMOVE), 409)
        changed = [row(0, 2), row(8193, 2)]
        put(a, "concurrent", 1, dest, changed)
        a.call("remove", 2, "DeleteVectors", dict(dest, keys=[rows[1]["key"]]))
        observed(status("still-building") == "BUILDING", "Backfill did not overlap mutations")
    replacement(a, fault)
    wait_active(a, status)
    end = control(a, "verify", index=index["arn"])
    observed(end["job"] == before["job"] and end["instance"] == before["instance"]
             and positive(end["version"]) and end["version"] > before["version"]
             and positive(end["processed"]) and end["processed"] > before["processed"] and end["phase"] == "ACTIVE",
             "Incomplete takeover evidence")
    final = base | mapping(changed)
    del final[rows[1]["key"]]
    read(a, "current", 3, dest, final, absent=[rows[1]["key"]], query=False)
    for i, item in enumerate([*rows[:3], *changed]):
        text(a, f"term-{i}", 3, dest, item["metadata"]["body"], final)
    a.call("disable", 2, "UpdateMetadataConfiguration", dict(dest, delete=REMOVE))
    text(a, "removed", 1, dest, row(0, 2)["metadata"]["body"], {}, status=400)
    read(a, "retained", 1, dest, final, query=False)


def disconnect(endpoint, region, op, params):
    """Send a complete signed batch after HTTP 100, then close before consuming the final response."""
    import boto3
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    url = urlsplit(endpoint)
    body = json.dumps(params).encode()
    path = "/" + op
    headers = {"Content-Type": "application/json", "X-Amz-Content-SHA256": digest(**params)}
    request = AWSRequest(method="POST", url=endpoint.rstrip("/")+path, data=body, headers=headers)
    credentials = boto3.Session().get_credentials().get_frozen_credentials()
    SigV4Auth(credentials, "s3vectors", region).add_auth(request)
    if url.scheme == "https":
        context = ssl.create_default_context(cafile=os.getenv("AWS_CA_BUNDLE"))
        conn = HTTPSConnection(url.hostname, url.port, context=context, timeout=10)
    else:
        conn = HTTPConnection(url.hostname, url.port, timeout=10)
    with closing(conn):
        start = time.time_ns()
        conn.putrequest("POST", path)
        for header, value in request.prepare().headers.items():
            conn.putheader(header, value)
        conn.putheader("Expect", "100-continue")
        conn.endheaders()
        interim = bytearray()
        while not interim.endswith(b"\r\n\r\n") and len(interim) < 8192:
            part = conn.sock.recv(1)
            observed(part, "Request closed before HTTP 100")
            interim.extend(part)
        observed(interim.startswith(b"HTTP/1.1 100 ") and interim.endswith(b"\r\n\r\n"),
                 "Missing HTTP 100 Continue")
        accepted = time.time_ns()
        conn.send(body)
        sent = time.time_ns()
        observed(not select.select([conn.sock], [], [], 0)[0], "Response already readable before interruption")
    return dict(operation=op, method="POST", path=path, body_sha256=digest(**params), node=endpoint,
                start_ns=start, accepted_ns=accepted, sent_ns=sent, end_ns=time.time_ns(),
                sent_bytes=len(body), interim=100, outcome="unknown", error="ClientDisconnected")


def attempt(a, label, operation, params, *, client_cut=False):
    """Keep a disconnected SDK exchange separate from requests with server response IDs."""
    if a.nodes is not None and client_cut:
        event = disconnect(a.endpoints[0], a.data["configuration"]["region"], operation, params)
    elif a.nodes is not None:
        from botocore.exceptions import ClientError, ConnectionClosedError, ReadTimeoutError

        history = a.data["requests"]
        start = len(history)
        try:
            activity.invoke(a.nodes[0], operation, params)
        except ClientError as exc:
            if exc.response["ResponseMetadata"]["HTTPStatusCode"] != 500:
                raise
        except (ConnectionClosedError, ReadTimeoutError) as exc:
            # A transport failure can occur before botocore dispatches after-call-error.
            require(len(history) == start+1, "No signed SDK attempt")
            history[-1].setdefault("end_ns", time.time_ns())
            history[-1].setdefault("error", type(exc).__name__)
        require(len(history) == start+1, "Unexpected SDK retries")
        event = history.pop()
    else:
        event = a.data["checks"][label]["result"]
        require(positive(event["start_ns"]) and positive(event["end_ns"])
                and a.trace.end <= event["start_ns"] < event["end_ns"], "Invalid attempt time")
        a.trace.end = event["end_ns"]
    save(a, label, event)
    a.on_mutation(label, params, event)
    require(event["node"] == a.endpoints[0] and event["operation"] == operation and event["method"] == "POST"
            and event["path"] == "/"+operation and event["body_sha256"] == digest(**params), "Wrong mutation")
    if "error" in event:
        if client_cut:
            observed(event["error"] == "ClientDisconnected" and event["interim"] == 100
                     and event["sent_bytes"] == len(json.dumps(params).encode())
                     and positive(event["accepted_ns"]) and positive(event["sent_ns"])
                     and event["start_ns"] < event["accepted_ns"] <= event["sent_ns"] <= event["end_ns"],
                     "Missing complete HTTP request before disconnect")
        else:
            require(event["error"] in ("ConnectionClosedError", "ReadTimeoutError"), "Unexpected transport failure")
        require(event["outcome"] == "unknown"
                and not any(k in event for k in ("request_id", "http_status", "error_code", "retries")),
                "Expected a missing response")
    else:
        status = event["http_status"]
        outcomes = {200: "acknowledged", 503: "rejected", 500: "unknown"}
        require(status in outcomes and event["retries"] == 0 and identifier(event["request_id"])
                and event["outcome"] == outcomes[status]
                and event.get("error_code") == ("InternalServerException" if status == 500 else activity.ERRORS.get(status))
                and all(e["request_id"] != event["request_id"] for e in a.data["requests"]),
                "Unexpected mutation response")
    return event


def reconcile(a, dest, baseline, proposals, event, *, deletion=False, search=False):
    changed = mapping(proposals)
    keys = sorted(set(baseline) | set(changed))
    final = {k: v for k, v in baseline.items() if k not in changed} if deletion else baseline | changed
    outcome = event["outcome"]
    current = (final if outcome == "acknowledged" else baseline).copy()
    pending = outcome == "unknown" and not search

    def snapshot(rows):
        # A disconnected request can still commit between reads. Once visible, a revision cannot regress.
        if pending:
            seen = mapping(rows)
            for key, proposal in changed.items():
                if deletion:
                    if key not in seen:
                        current.pop(key, None)
                elif key in seen and same_value(seen[key]["metadata"], proposal["metadata"]):
                    current[key] = proposal
        return current

    for label, node in (("resolve", 2), ("resolved-get-0", 3)):
        rows = a.call(label, node, "GetVectors", dict(dest, keys=keys, **READ))["vectors"]
        check_vectors(label, rows, snapshot(rows))
        if label == "resolve":
            save(a, "reconciled", {k: current[k]["metadata"]["version"] if k in current else None for k in keys})
    rows = pages(a, "resolved-list", 3, dict(dest, maxResults=500, **READ))
    check_vectors("resolved-list", rows, snapshot(rows))
    probe = dict(PROBE, topK=len(keys) if pending else len(current))
    reply = a.call("resolved-query", 3, "QueryVectors", dest | probe)
    ranked(reply, snapshot(reply["vectors"]), probe)
    if search:
        for i, r in enumerate(list(baseline.values())+proposals):
            for hybrid in (False, True):
                text(a, f"resolved-{i}-{hybrid}", 2, dest, r["metadata"]["body"], current, hybrid=hybrid)
    retry = dict(dest, keys=list(changed)) if deletion else dict(dest, vectors=proposals)
    a.call("retry", 1, event["operation"], retry)
    require(receipt(a, "retry")["body_sha256"] == event["body_sha256"], "Retry changed request content")
    read(a, "retried", 0, dest, final, absent=set(keys)-set(final))
    if search:
        for i, r in enumerate(list(baseline.values())+proposals):
            text(a, f"retried-{i}", 3, dest, r["metadata"]["body"], final)


def interruption(a, bucket, index):
    case = a.data["case"]
    search = case == "vectors-publication"
    deletion = case == "vectors-delete-loss"
    dest = target(a)
    if search:
        enable(a, dest, index)
    original = [row(i, 1) for i in range(3)]
    put(a, "seed", 0, dest, original)
    base = mapping(original)
    read(a, "before", 1, dest, base)
    if search:
        text(a, "before-text", 1, dest, original[0]["metadata"]["body"], base)
    proposals = original[:2] if deletion else [row(0, 2), row(3, 2)]
    op = "DeleteVectors" if deletion else "PutVectors"
    params = dict(dest, keys=list(mapping(proposals))) if deletion else dict(dest, vectors=proposals)
    phase = "text-publication" if search else "request-path"
    with window(a, index, operation=op, body_sha256=digest(**params), phase=phase) as fault:
        observed(fault["before"]["phase"] == phase, "Wrong interruption phase")
        event = attempt(a, "interrupted", op, params, client_cut=not search)
    proof = fault["after"]
    if search:
        observed(event.get("http_status") in (500, 503) and event["request_id"] == proof["request_id"]
                 and proof["phase"] == phase and identifier(proof["instance"])
                 and proof["instance"] == fault["before"]["instance"] and identifier(proof["commit"])
                 and re.fullmatch("[0-9a-f]{64}", proof["digest"]) and positive(proof["files"])
                 and positive(proof["version"]), "Missing native pre-publication failure")
        save(a, "interruption-scope", phase)
        replacement(a, fault)
    else:
        observed(event["outcome"] == "unknown" and event.get("error") == "ClientDisconnected"
                 and proof["phase"] == phase and proof["uid"] == fault["before"]["uid"],
                 "Receiving Pod changed during disconnect")
        save(a, "interruption-scope", "client-request-path")
    reconcile(a, dest, base, proposals, event, deletion=deletion, search=search)


def volume(a, bucket, index):
    dest = target(a)
    seed = [row(i, 1) for i in range(3)]
    put(a, "seed", 0, dest, seed)
    base = mapping(seed)
    read(a, "before", 1, dest, base)
    error = "ENOSPC" if a.data["case"] == "vectors-volume-full" else "EIO"
    changes = [row(0, 2), row(3, 2)]
    params = dict(dest, vectors=changes)
    with window(a, index, errno=error, body_sha256=digest(**params)) as fault:
        before = fault["before"]
        observed(identifier(before["volume"]) and before["errno"] == error and positive(before["required"])
                 and type(before["writable"]) is int and before["writable"] >= 0, "Missing volume or quorum probe")
        result = attempt(a, "volume-write", "PutVectors", params)
        sample = control(a, "probe", volume=before["volume"], index=index["arn"])
        observed(sample["volume"] == before["volume"] and sample["errno"] == error and positive(sample["errors"])
                 and before["required"] == 3 and sample["errors"] in (1, 2)
                 and before["writable"] == 4-sample["errors"]
                 and before["samples"] == sample["samples"] == [error]*sample["errors"] + ["ok"]*before["writable"]
                 and sample["active"] is True and sample["body_sha256"] == result["body_sha256"],
                 "Storage fault did not affect the workload")
        quorum = before["writable"] >= before["required"]
        save(a, "write-quorum", quorum)
        require(quorum or result["outcome"] != "acknowledged", "Write acknowledged without quorum")
    reconcile(a, dest, base, changes, result)
    verify_identity(a, "bucket", 3, bucket)
    verify_identity(a, "index", 2, index)
    enable(a, dest, index)

    def status(label):
        info = a.call(label, 1, "GetIndex", dest)["index"]
        field, = info["metadataConfiguration"]["textSearchConfigurations"]
        require(info["indexArn"] == index["arn"] and field["metadataKey"] == "body", "Wrong maintenance target")
        return field["status"]

    wait_active(a, status)
    text(a, "after-build", 2, dest, changes[0]["metadata"]["body"], base | mapping(changes))
    published = control(a, "verify", index=index["arn"])
    require(positive(published["version"]) and positive(published["files"])
            and positive(published["verified_files"]) and published["verified_files"] == published["files"]
            and type(published["pending"]) is int and published["pending"] == 0 and positive(published["quota"])
            and published["maintenance"] == "completed" and positive(published["usage"])
            and published["usage"] <= published["quota"], "Incomplete manifest, quota or maintenance recovery")


def kms(a, bucket, index):
    dest = target(a)
    encryption = a.encryption
    baseline = [row(0, 1), row(1, 1)]
    put(a, "seed", 0, dest, baseline)
    read(a, "before", 1, dest, mapping(baseline))
    revoked = a.data["case"] == "vectors-kms-revocation"
    status, reason = (403, "denied") if revoked else (503, "unavailable")
    request = dict(dest, vectors=[row(0, 2), row(2, 2)])
    with window(a, index, key=encryption["kmsKeyArn"], reason=reason) as fault:
        observed(fault["before"]["reason"] == reason and fault["before"]["key"] == encryption["kmsKeyArn"],
                 "KMS failure mode unconfirmed")
        # Create the backfill from the unaffected peer once the maintenance Pod is subject to the fault.
        enable(a, dest, index, node=1)
        state = a.call("kms-building", 1, "GetIndex", dest)["index"]["metadataConfiguration"]
        observed(state["textSearchConfigurations"] == [dict(FIELD, status="BUILDING")],
                 "Missing KMS maintenance window")
        a.call("cold-read", 2, "GetVectors", dict(dest, keys=[baseline[0]["key"]], **READ), status)
        read_call = control(a, "probe", label="read-probe", index=index["arn"],
                            requests=[receipt(a, "cold-read")["request_id"]])
        a.call("cold-write", 3, "PutVectors", request, status)
        ids = [receipt(a, k)["request_id"] for k in ("cold-read", "cold-write")]
        probe = control(a, "probe", index=index["arn"], requests=ids)
        calls = probe["calls"]
        observed([entry["operation"] for entry in calls] == ["read", "write", "maintenance"]
                 and read_call["calls"] == calls[:1]
                 and len({e["provider_id"] for e in calls}) == 3
                 and all(identifier(e["provider_id"]) and e["method"] in ("DescribeKey", "Decrypt", "Encrypt",
                                                                           "GenerateDataKey") for e in calls)
                 and all(e["key"] == encryption["kmsKeyArn"] and e["cache"] == "miss"
                         and e["result"] == reason for e in calls), "Missing cold KMS call or maintenance evidence")
    verify_identity(a, "encrypted-bucket", 1, bucket, encryption)
    verify_identity(a, "encrypted-index", 3, index, encryption)

    def kms_status(label):
        info = a.call(label, 1, "GetIndex", dest)["index"]
        field, = info["metadataConfiguration"]["textSearchConfigurations"]
        require(field["metadataKey"] == "body" and info["indexArn"] == index["arn"], "Changed maintenance target")
        return field["status"]

    wait_active(a, kms_status)
    text(a, "restored-text", 2, dest, baseline[0]["metadata"]["body"], mapping(baseline))
    read(a, "recovered", 2, dest, mapping(baseline), absent=[row(2, 2)["key"]])
    a.call("retry", 1, "PutVectors", request)
    read(a, "confirmed", 0, dest, mapping(baseline+request["vectors"]))
    verified = control(a, "verify", index=index["arn"])
    require(verified["maintenance"] == "completed" and positive(verified["objects"])
            and positive(verified["encrypted"]) and verified["encrypted"] == verified["objects"] and verified["key"] == encryption["kmsKeyArn"],
            "KMS recovery or stored encryption incomplete")


def retirement(a):
    dest = target(a)
    args = dict(dest, maxResults=1, **READ)
    with a.fixture(0), a.fixture(0, INDEX) as old:
        seed = [row(0, 1), row(1, 1)]
        put(a, "seed", 0, dest, seed)
        read(a, "before", 1, dest, mapping(seed))
        a.call("open", 1, "ListVectors", args, issue="old")
        original = control(a, "identify", index=old["arn"])
        observed(set(original) == {"instance", "physical"} and identifier(original["instance"])
                 and identifier(original["physical"]), "Unknown source instance")
    # The delete receipts, including the final 404, must precede the retirement observation.
    with ExitStack() as scope:
        with window(a, old, **original) as fault:
            before = fault["before"]
            observed(before["pending"] is True and before["unavailable"] is True
                     and all(before[k] == original[k] for k in ("instance", "physical")),
                     "Retirement finished before the restart")
            bucket = scope.enter_context(a.fixture(1))
            new = scope.enter_context(a.fixture(2, INDEX))
            fresh = [row(0, 2), row(2, 2)]
            put(a, "reuse", 1, dest, fresh)
            a.call("old-token", 3, "ListVectors", args, 400, resume="old")
            observed(receipt(a, "old-token")["end_ns"] - receipt(a, "open")["start_ns"] < 900 * 10**9,
                     "Old token expired before the name was reused")
            verify_identity(a, "reused-bucket", 3, bucket)
            verify_identity(a, "reused-index", 3, new)
            read(a, "replacement", 3, dest, mapping(fresh), absent=[seed[1]["key"]])
        replacement(a, fault)
        complete = control(a, "verify", index=new["arn"], previous=original)
        require(complete["removed"] == original and identifier(complete["physical"])
                and complete["physical"] != original["physical"] and identifier(complete["instance"])
                and complete["instance"] != original["instance"], "Old storage retained or identity reused")
        check_tags(a, "new-owner", 2, new)
        check_tags(a, "new-bucket-owner", 2, bucket)
        read(a, "after-reclamation", 1, dest, mapping(fresh), absent=[seed[1]["key"]])


def protected_indexes(a, scope, node):
    bucket = scope.enter_context(a.fixture(node))
    entries = []
    for name, enc in ((INDEX, None), ("managed", ENCRYPTION), ("customer", a.encryption)):
        options = dict(encryptionConfiguration=enc) if enc else {}
        entry = scope.enter_context(a.fixture(node, name, **options))
        entries.append((entry, enc))
    return bucket, entries


def policy_check(a, label, node, entries, rule):
    parent = dict(vectorBucketName=a.name)
    stored = a.call(label+"-policy", node, "GetVectorBucketPolicy", parent)
    require(same_value(json.loads(stored["policy"]), rule), "Explicit denial changed")
    a.call(label+"-denied", node, "DeleteVectors", dict(target(a), keys=[row(0, 1)["key"]]), 403)
    for entry, enc in entries:
        verify_identity(a, label+"-"+entry["index"], node, entry, enc)


def session_check(a, name, label, expected):
    args = dict(target(a), keys=[expected["key"]], **READ)
    result = a.call(label+"-read", name, "GetVectors", args)
    check_vectors("Scoped session", result["vectors"], {expected["key"]: expected})
    a.call(label+"-scope", name, "GetVectors", dict(args, indexName="managed"), 403)
    a.call(label+"-write", name, "PutVectors", dict(target(a), vectors=[row(0, 4)]), 403)
    issued, = [r for r in a.data["requests"] if r.get("issued_session") == a.sessions[name]]
    observed(receipt(a, label+"-write")["end_ns"] < issued["expires_at"] * 10**9,
             "STS grant expired before verification")


def backup(a):
    restored = a.data["case"] == "vectors-restore"
    parent = dict(vectorBucketName=a.name)
    seed = [row(i, 1) for i in range(137)]
    with ExitStack() as scope:
        bucket, entries = protected_indexes(a, scope, 0)
        plain = entries[0][0]
        rule = policy(plain["arn"], ["DeleteVectors"])
        a.call("deny", 0, "PutVectorBucketPolicy", dict(parent, policy=json.dumps(rule)))
        verify_identity(a, "original-bucket", 1, bucket)
        policy_check(a, "original", 1, entries, rule)
        exports = {}
        for index, _ in entries:
            name = index["index"]
            put(a, "seed-"+name, 0, target(a, name), seed)
            rows = read(a, "export-"+name, 1, target(a, name), mapping(seed))
            exports[name] = sorted(rows, key=lambda r: r["key"])
        sessions.bind(a, scope, 0, "source-read", plain["arn"], ["GetVectors"])
        session_check(a, "source-read", "initial-session", seed[0])
        opened = open_pages(a, 0, target(a), "source")
        versions = control(a, "identify", index=plain["arn"])
        observed(set(versions["versions"]) == set(exports) and all(positive(n) for n in versions["versions"].values()),
                 "Unknown source index versions")
        if restored:
            observed(versions["destination"] == a.deployment["destination"],
                     "Restore requires an independent deployment")
            # RustFS supports a logical export of index definitions and rows. Recreated indexes start new sessions.
            bucket, entries = protected_indexes(a, scope, 2)
            require(entries[0][0]["arn"] == plain["arn"], "Restore changed the public index ARN")
            for index, _ in entries:
                name = index["index"]
                put(a, "import-"+name, 2, target(a, name), exports[name])
            a.call("restore-policy", 2, "PutVectorBucketPolicy", dict(parent, policy=json.dumps(rule)))
            for op, (key, params, _) in opened.items():
                a.call("old-"+op, 3, op, params, 400, resume=key)
            resume_pages(a, 1, opened, mapping(seed))
            resume_pages(a, 3, open_pages(a, 2, target(a), "fresh"), mapping(seed))
            sessions.bind(a, scope, 2, "restored-read", entries[0][0]["arn"], ["GetVectors"])
            session_check(a, "restored-read", "destination-session", seed[0])
            readers = (2, 3)
        else:
            upgrades = []
            for member in range(4):
                with window(a, plain, member=member, label=f"upgrade-{member}") as fault:
                    observed(fault["before"]["unavailable"] is True, "Member was not drained")
                    read(a, f"peer-{member}", (member+1) % 4, target(a), mapping(seed))
                replacement(a, fault, member, upgrade=True)
                upgrades.append(fault["after"])
                policy_check(a, f"stage-{member}", member, entries, rule)
                read(a, f"upgraded-{member}", member, dict(indexArn=plain["arn"]), mapping(seed))
            require(len({p["image"] for p in upgrades}) == 1 and len({p["uid"] for p in upgrades}) == 4,
                    "Inconsistent rolling upgrade")
            resume_pages(a, 3, opened, mapping(seed))
            readers = range(4)
        session_check(a, "source-read", "retained-session", seed[0])
        for node in readers:
            by_name = verify_identity(a, f"bucket-{node}", node, bucket)
            by_arn = a.call(f"bucket-arn-{node}", node, "GetVectorBucket", dict(vectorBucketArn=bucket["arn"]))
            require(same_value(by_name, by_arn["vectorBucket"]), "Name and ARN resolved to different buckets")
            policy_check(a, f"final-{node}", node, entries, rule)
            for index, _ in entries:
                name = index["index"]
                read(a, f"name-{node}-{name}", node, target(a, name), mapping(seed))
                read(a, f"arn-{node}-{name}", node, dict(indexArn=index["arn"]), mapping(seed))
        current = control(a, "verify", index=plain["arn"], member=3)
        require(current["deployment"] == (versions["destination"] if restored else a.deployment["deployment"])
                and current["key"] == a.encryption["kmsKeyArn"] and current["kms"] == "available"
                and positive(current["encrypted"])
                and set(current["versions"]) == set(exports) and all(positive(v) for v in current["versions"].values())
                and (restored or current["versions"] == versions["versions"]), "Restored version or key mismatch")


CASES = {
    "vectors-pod-restart": restart, "vectors-page-restart": pagination,
    "vectors-build-restart": build, "vectors-commit-loss": interruption, "vectors-delete-loss": interruption,
    "vectors-publication": interruption, "vectors-retire-restart": retirement,
    "vectors-volume-full": volume, "vectors-volume-io": volume,
    "vectors-kms-outage": kms, "vectors-kms-revocation": kms,
    "vectors-rolling": backup, "vectors-restore": backup,
}


def exercise(a):
    case = a.data["case"]
    config = a.data["configuration"]
    region = config["region"]
    require(re.fullmatch("[a-z0-9-]+", region) and all(identifier(config[n]) for n in ("boto3", "botocore")),
            "Missing SDK or region information")
    if case in KMS_CASES:
        key = config["key"]
        require(re.fullmatch(r"arn:aws(?:-[a-z0-9-]+)?:kms:"+re.escape(region)+r":[0-9]{12}:key/[a-zA-Z0-9-]+", key),
                "Supply an explicit KMS key ARN for the selected region")
        a.encryption = dict(sseType="aws:kms", kmsKeyArn=key)
    describe(a)
    journal = []
    if a.nodes is not None:
        a.data["mutations"] = journal

    def record(label, params, event):
        revisions = ({r["key"]: r["metadata"]["version"] for r in params["vectors"]}
                     if "vectors" in params else dict.fromkeys(params["keys"]))
        journal.append(dict(label=label, index=params["indexName"], revisions=revisions, **event))

    a.on_mutation = record
    scenario = CASES[case]
    maintenance = [p["maintenance"] for p in a.deployment["pods"]]
    if scenario in (build, retirement, kms, volume) and not any(maintenance):
        raise CoverageGap("Maintenance is disabled", unsupported=True)
    if scenario in (build, kms):
        observed(maintenance == [True, False, False, False], "Isolate maintenance on the first Pod")
    if scenario == retirement:
        observed(maintenance[0], "Selected maintenance Pod is disabled")
    try:
        if scenario in (backup, retirement):
            scenario(a)
        else:
            # Keep the cleanup client on a surviving member.
            options = dict(encryptionConfiguration=a.encryption) if scenario == kms else {}
            with a.fixture(1, **options) as bucket, a.fixture(1, INDEX) as index:
                encryption = options.get("encryptionConfiguration")
                verify_identity(a, "baseline-bucket", 0, bucket, encryption)
                verify_identity(a, "baseline-index", 0, index, encryption)
                scenario(a, bucket, index)
        journal.sort(key=lambda r: r["start_ns"])
        require(same_value(a.data["mutations"], journal), "Mutation history is inconsistent")
        require(all(r["arn"].split(":")[3] == region for r in a.data["resources"]), "Region changed")
    except (KeyboardInterrupt, Exception):
        if case == "vectors-rolling" and a.nodes is not None:
            with restoration(a, "rollback"):
                a.controller.rollback()
        raise


def complete(data):
    case = data.get("case")
    return isinstance(case, str) and case in CASES and activity.validate(data, case, PREFIX, exercise)


def main():
    import boto3
    import botocore

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--endpoint", action="append", required=True)
    parser.add_argument("--region", default=os.getenv("AWS_DEFAULT_REGION") or "us-east-1")
    args = parser.parse_args()
    config = dict(region=args.region, boto3=boto3.__version__, botocore=botocore.__version__)
    if args.case in KMS_CASES:
        config["key"] = os.getenv("S3CHAOS_VECTOR_KMS_KEY_ARN", "")
    report = dict(case=args.case, status="failed", configuration=config)
    with worker(report) as interrupts, ExitStack() as scope:
        nodes = clients(args, scope, require_bucket=False)
        activity.run(nodes, report, PREFIX, exercise, complete, interrupts, observe_unavailable=True)
    failure = report.get("failure", {})
    if failure.get("error") == CoverageGap.__name__ and report.get("cleanup") == "passed":
        report["status"] = "not_covered" if failure.get("unsupported") else "inconclusive"
    return finish(report)


if __name__ == "__main__":
    sys.exit(main())
