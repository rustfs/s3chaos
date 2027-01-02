"""Validate Vector hard quotas and isolation between two private physical buckets."""

import hashlib
import json
import os
import random
import re
import sys
import time

from protocol import bucket_quota
from . import activity, expiration, recovery
from .concurrency import BASE, KEYS, READ, REPLACE, snapshot
from .interruptions import volumes
from .qualification import require
from .serial_evidence import require as verify
from .smoke import check_vectors, vector


CASE = "vectors-quota"
PREFIX = "s3chaos-vq-"
LIMIT = 8 * 1024**2
OPTION = "S3CHAOS_VECTOR_OBSERVE_RELEASE"
SETTINGS = {"RUSTFS_QUOTA_V2": "true", "RUSTFS_SCANNER_CYCLE": "2",
            "RUSTFS_SCANNER_START_DELAY_SECS": "0", "RUSTFS_S3VECTORS_MAINTENANCE_ENABLE": "on"}


def admin(a, host, label, bucket, method, resource="quota", *, etag=None, limit=None):
    stats = resource == "quota-stats"
    historical = host is None and "quota_admin" not in a.data
    if historical:
        endpoint = a.endpoints[0]
        path = f"/rustfs/admin/v3/{resource}/{bucket}"
        payload = dict(quota=limit, quota_type="HARD", reservation_protocol=2) if method == "PUT" else None
    else:
        endpoint = bucket_quota.listener(a.data["quota_admin"], a.endpoints)
        path, payload = bucket_quota.request(bucket, method, stats=stats, etag=etag, limit=limit, protocol=2)
    body = b"" if payload is None else json.dumps(payload).encode()
    request = dict(node=endpoint, method=method, path=path, body_sha256=hashlib.sha256(body).hexdigest())
    if host:
        from protocol.oidc.access import signed
        calls = []
        a.data["checks"][label] = dict(status="failed", result=calls)
        for attempt in range(61):
            event = dict(request, sent_ns=time.time_ns())
            with signed(endpoint, recovery.REGION, method, path, payload=payload) as response:
                raw = response.request
                require(raw.url == endpoint+path and raw.method == method and (raw.body or b"") == body
                        and raw.headers["Authorization"].startswith("AWS4-HMAC-SHA256 "), "Invalid signed quota request")
                event.update(finished_ns=time.time_ns(), http_status=response.status_code)
                calls.append(event)
                if response.status_code == 200:
                    reply = response.json()
                    event["response"] = bucket_quota.observe(reply, bucket, stats)
                    break
                require(response.status_code == 503, "Unexpected quota admin error", phase=label, http=response.status_code)
            time.sleep(1)
    else:
        calls = a.data["checks"][label]["result"]
        verify(1 <= len(calls) <= 61)
        for i, event in enumerate(calls):
            verify(all(event[k] == v for k, v in request.items()) and a.trace.end <= event["sent_ns"] < event["finished_ns"]
                   and event["http_status"] == (200 if i == len(calls)-1 else 503))
            a.trace.end = event["finished_ns"]
    require(calls[-1]["http_status"] == 200, "Quota service did not become available", phase=label)
    response = calls[-1]["response"]
    if historical:
        verify(response["bucket"] == bucket)
    else:
        bucket_quota.verify(response, bucket, stats)
    expiration.save(a, label, calls)
    return response


def limit(a, host, label, bucket, value):
    historical = host is None and "quota_admin" not in a.data
    if historical:
        etag = None
        method = "PUT" if value is not None else "DELETE"
    else:
        etag = admin(a, host, label+"-before", bucket, "GET")["etag"]
        method = "PATCH" if value is not None else "POST"
    mutation = admin(a, host, label+"-"+method, bucket, method, etag=etag, limit=value)
    for row in (mutation, admin(a, host, label+"-GET", bucket, "GET")):
        require(row["quota"] == value and row["quota_type"] == ("UNLIMITED" if value is None and not historical else "HARD")
                and (value is None or row["reservation_protocol"] == 2), "Incorrect hard quota or protocol", phase=label)


def binding(a, host, label, prior):
    names = volumes(host.disks[0]) if host else a.data["checks"][label]["result"]
    verify(len(names) == len(prior) + 1 and len(set(names) - set(prior)) == 1 and set(prior) <= set(names)
           and all(re.fullmatch(recovery.PATTERN, name) for name in names))
    expiration.save(a, label, names)
    return next(iter(set(names) - set(prior)))


def admitted(a, label, target, rows, expected=200):
    # After changing a quota revision, the admission ledger can need an initial usage scan.
    for i in range(61):
        event = a.group(f"{label}-{i}", (0, "PutVectors", dict(target, vectors=rows), (expected, 503)))[0]
        if event["http_status"] == expected:
            return
        if a.nodes is not None:
            time.sleep(1)
    require(False, "Quota admission never reached its expected state", phase=label)


def usage(a, host, label, physical, threshold=None):
    for i in range(121):
        value = admin(a, host, f"{label}-{i}", physical, "GET", "quota-stats")
        used = value["current_usage"]
        require(value["quota_limit"] == LIMIT and (used is None or type(used) is int and 0 <= used <= LIMIT
                and value["remaining_quota"] == LIMIT-used), "Inconsistent quota statistics")
        if used is not None and ((threshold is None and used > 100000) or (threshold is not None and used < threshold)):
            return used
        if host:
            time.sleep(1)
    require(False, "Quota usage did not reflect the stored dataset", phase=label)


def observe_release(a, host, physical, target):
    rng = random.Random(918)
    rows = [vector(f"bulk-{i:03d}", [float(i+1), 100.0], rng.randbytes(680).hex()) for i in range(400)]
    admitted(a, "load", target, rows)
    start = usage(a, host, "before-release", physical)
    root, old_files, _ = expiration.inspect(a, host, "original-files", physical=physical)
    a.call("delete-bulk", 0, "DeleteVectors", dict(target, keys=[row["key"] for row in rows]))
    for i in range(20):
        row = vector("current", [float(i+2), 3.0], f"generation-{i}")
        a.call(f"advance-{i}", 0, "PutVectors", dict(target, vectors=[row]))
    expiration.wait(a, host, "advance-19", expiration.RETENTION_AGE)
    for i in range(expiration.POLL_LIMIT):
        result = a.call(f"current-{i}", 0, "GetVectors", dict(target, keys=["current", "bulk-000", "bulk-399"], **READ))
        check_vectors("GetVectors", result["vectors"], {"current": row})
        if not i:
            expiration.age(a, "advance-19", "current-0", expiration.RETENTION_AGE)
        observed, files, _ = expiration.inspect(a, host, f"release-files-{i}", physical=physical)
        require(observed == root, "Quota usage refers to a different dataset")
        if old_files.isdisjoint(files):
            break
        if host:
            time.sleep(expiration.POLL_SECONDS)
    else:
        require(False, "The superseded data has not been released")
    usage(a, host, "after-release", physical, start)
    admitted(a, "refill", target, rows)
    for offset in range(0, len(rows), 100):
        expected = {r["key"]: r for r in rows[offset:offset+100]}
        result = a.call(f"refilled-{offset}", 0, "GetVectors", dict(target, keys=list(expected), **READ))
        check_vectors("Refilled after release", result["vectors"], expected)


def exercise(a, host=None):
    if host:
        bucket_quota.start(host, a.data, "quota", SETTINGS)
        setting = os.getenv(OPTION, "0")
        require(setting in ("0", "1"), "Expected 0 or 1 for the quota release observation")
        a.data["observe_release"] = setting == "1"
    verify(type(a.data["observe_release"]) is bool and a.data.get("observe_index_release", False) is False)
    target = dict(vectorBucketName=a.name, indexName="records")
    peer = dict(vectorBucketName=a.name+"-control", indexName="records")
    before = {row["key"]: row for row in BASE}
    after = before | {row["key"]: row for row in REPLACE}
    with a.fixture(0), a.fixture(0, "records"):
        physical = binding(a, host, "limited-volume", [])
        a.call("seed", 0, "PutVectors", dict(target, vectors=BASE))
        with a.fixture(0, suffix="-control"), a.fixture(0, "records", suffix="-control"):
            control = binding(a, host, "control-volume", [physical])
            limit(a, host, "isolate", control, LIMIT)
            admitted(a, "seed-control", peer, BASE)
            limit(a, host, "restrict", physical, 1)
            admitted(a, "denied", target, REPLACE, 402)
            snapshot(a, "after-denial", target, before, KEYS, (0,))
            admitted(a, "independent", peer, REPLACE)
            snapshot(a, "control", peer, after, KEYS, (0,))
            denied = admin(a, host, "limit-unchanged", physical, "GET")
            verify(denied["quota"] == 1 and denied["reservation_protocol"] == 2)
            limit(a, host, "lift", physical, None)
            admitted(a, "retry", target, REPLACE)
            snapshot(a, "restored", target, after, KEYS, (0,))
            current = admin(a, host, "control-unchanged", control, "GET")
            verify(current["quota"] == LIMIT and current["reservation_protocol"] == 2)
            limit(a, host, "remove-control", control, None)
        if a.data["observe_release"]:
            limit(a, host, "release-quota", physical, LIMIT)
            a.call("remove-preexisting", 0, "DeleteVectors", dict(target, keys=KEYS))
            observe_release(a, host, physical, target)
            limit(a, host, "remove-release", physical, None)
    if host:
        host.stop()


def complete(data):
    return recovery.windows(data, ("quota",)) and activity.validate(data, CASE, PREFIX, exercise, count=1)


def inspect_run(data, inspector=complete):
    # Run after the temporary directory is removed so a failed shutdown retains the cleanup evidence.
    for event in data["processes"]:
        require(event["returncode"] == 0, "Private RustFS returned a nonzero status after SIGTERM",
                phase="shutdown", process=event["phase"], pid=event["pid"], returncode=event["returncode"])
    return inspector(data)


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, inspect_run))
