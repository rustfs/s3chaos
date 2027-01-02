"""Observe deleted index files, measured usage and a surviving independent vector bucket."""

from contextlib import ExitStack
import random
import sys
import time

from protocol import bucket_quota
from . import activity, expiration, quota, recovery, storage
from .concurrency import BASE, KEYS, READ, snapshot
from .qualification import require
from .serial_evidence import require as verify
from .smoke import check_vectors, vector


CASE = "vectors-index-release"
PREFIX = "s3chaos-vx-"
PHASES = ("index-load", "index-collection")
SUFFIX = "-loaded"
AGE = 905
POLLS = 79
INTERVAL = 5


def dataset_remaining(host, physical, dataset):
    return [sum(1 for p in (disk / physical / ".rustfs-table" / dataset).rglob("*") if p.is_file() or p.is_symlink())
            for disk in host.disks]


def bucket_remaining(host, physical):
    return [dict(storage.remaining(disk, physical), present=(disk / physical).is_dir()) for disk in host.disks]


def sample(a, host, label, physical, dataset=None):
    if host:
        items = dataset_remaining(host, physical, dataset) if dataset else bucket_remaining(host, physical)
    else:
        items = a.data["checks"][label]["result"]
    expiration.save(a, label, items)
    verify(len(items) == 4)
    if dataset:
        verify(all(type(v) is int and v >= 0 for v in items))
        return not any(items)
    for item in items:
        verify(type(item["present"]) is bool and type(item["pending_records"]) is int and item["pending_records"] >= 0
               and all(type(n) is int and n > 0 for n in item["object_types"].values()))
    return all(not r["present"] and not r["pending_records"] and not r["object_types"] for r in items)


def poll(a, host, label, physical, target, row, dataset=None):
    for poll_id in range(POLLS):
        key = f"{label}-{poll_id}"
        if poll_id % 6 == 0:
            data = a.call(key+"-live", 0, "GetVectors", dict(target, keys=[row["key"]], **READ))
            check_vectors("Independent index during collection", data["vectors"], {row["key"]: row})
        if sample(a, host, key, physical, dataset):
            return True
        if host and poll_id+1 < POLLS:
            if poll_id % 12 == 0:
                print(f"{CASE} {label} poll {poll_id}", file=sys.stderr, flush=True)
            time.sleep(INTERVAL)
    return False


def data_rows(count, seed):
    rng = random.Random(seed)
    return [vector(f"bulk-{i:04d}", [float(i+1), 100.0], rng.randbytes(256).hex()) for i in range(count)]


def verify_rows(a, label, target, rows):
    for i in range(0, len(rows), 100):
        selected = {row["key"]: row for row in rows[i:i+100]}
        reply = a.call(f"{label}-{i}", 0, "GetVectors", dict(target, keys=list(selected), **READ))
        check_vectors("Quota-controlled rows", reply["vectors"], selected)


def exercise(a, host=None):
    if host:
        bucket_quota.start(host, a.data, PHASES[0], quota.SETTINGS)
    else:
        verify(a.data["processes"][0]["request_start"] == 0)

    control = dict(vectorBucketName=a.name, indexName="records")
    victim = dict(vectorBucketName=a.name+SUFFIX, indexName="records")
    keeper = dict(victim, indexName="keeper")
    with a.fixture(0), a.fixture(0, "records"):
        other = quota.binding(a, host, "independent-volume", [])
        quota.limit(a, host, "independent-limit", other, quota.LIMIT)
        controls = data_rows(500, 717)
        quota.admitted(a, "independent-seed", control, controls)
        verify_rows(a, "independent-initial", control, controls)
        original_usage = quota.usage(a, host, "independent-before", other)
        with a.fixture(0, suffix=SUFFIX), ExitStack() as indexes:
            physical = quota.binding(a, host, "bulk-volume", [other])
            with a.fixture(0, "records", suffix=SUFFIX):
                quota.limit(a, host, "bulk-limit", physical, quota.LIMIT)
                payload = data_rows(4000, 815)
                for offset in range(0, len(payload), 500):
                    quota.admitted(a, f"bulk-{offset}", victim, payload[offset:offset+500])
                verify_rows(a, "bulk-verified", victim, payload)
                roots, _, _ = expiration.inspect(a, host, "bulk-files", physical=physical)
                _, dataset = next(iter(roots))
                indexes.enter_context(a.fixture(0, "keeper", suffix=SUFFIX))
                quota.admitted(a, "sibling", keeper, BASE)
                initial = quota.usage(a, host, "bulk-before", physical)
                snapshot(a, "sibling-before", keeper, {r["key"]: r for r in BASE}, KEYS, (0,))
            a.call("victim-absent", 0, "GetIndex", victim, 404)
            a.call("victim-inaccessible", 0, "GetVectors", dict(victim, keys=[payload[0]["key"]], **READ), 404)
            require(not sample(a, host, "protected", physical, dataset), "Deleted files disappeared prematurely")
            expiration.wait(a, host, "victim-absent", AGE)
            if host:
                bucket_quota.start(host, a.data, PHASES[1], quota.SETTINGS)
            else:
                second = a.data["processes"][1]
                verify(second["request_start"] == len(a.data["requests"])-len(a.trace.pending))
            require(a.data["processes"][1]["start_ns"] - expiration.receipt(a, "victim-absent")["end_ns"] >= AGE * 10**9,
                    "Index collection restarted before the safety window elapsed")
            released = poll(a, host, "index-collection", physical, keeper, BASE[0], dataset)
            expiration.age(a, "victim-absent", "index-collection-0-live", AGE)
            snapshot(a, "sibling-after", keeper, {r["key"]: r for r in BASE}, KEYS, (0,))
            measured = quota.admin(a, host, "bulk-measured", physical, "GET", "quota-stats")
            if released:
                lower = quota.usage(a, host, "bulk-after", physical, threshold=initial)
            else:
                lower = measured["current_usage"]
            verify(measured["quota_limit"] == quota.LIMIT)
            quota.limit(a, host, "bulk-lift", physical, None)
        retired = poll(a, host, "bucket-collection", physical, control, controls[0])
        verify_rows(a, "independent-final", control, controls)
        final_usage = quota.usage(a, host, "independent-after", other)
        quota.limit(a, host, "independent-lift", other, None)
    if host:
        a.nodes[0].close()
        host.stop()
    result = dict(index_files_removed=released, bucket_removed=retired, original_usage=initial, remaining_usage=lower,
                  independent_before=original_usage, independent_after=final_usage)
    passed = released and retired and type(lower) is int and 0 <= lower < initial and final_usage == original_usage
    expiration.save(a, "index-release", result, passed=passed)
    require(passed, "Index or bucket was not reclaimed within its observation window, or independent usage changed", **result)


def complete(data):
    return recovery.windows(data, PHASES) and activity.validate(data, CASE, PREFIX, exercise, count=1)


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, lambda data: quota.inspect_run(data, complete)))
