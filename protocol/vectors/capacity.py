"""Reject a vector batch under actual storage exhaustion and verify atomic recovery."""

import sys
from types import SimpleNamespace

from protocol.s3.capacity import exhaust, scratch
from . import activity, recovery
from .concurrency import BASE, KEYS, REPLACE, snapshot

CASE = "vectors-capacity"
PREFIX = "s3chaos-vd-"


def exercise(a, host=None):
    recovery.transition(a, host, "initial")
    target = dict(vectorBucketName=a.name, indexName="records")
    before = {r["key"]: r for r in BASE}
    after = before | {r["key"]: r for r in REPLACE}
    with a.fixture(0), a.fixture(0, "records"):
        a.call("seed", 0, "PutVectors", dict(target, vectors=BASE))
        snapshot(a, "before", target, before, KEYS, (0,))
        row = a.data.setdefault("capacity", {})
        with exhaust(SimpleNamespace(nodes=a.nodes, host=host, row=row)):
            a.call("full", 0, "PutVectors", dict(target, vectors=REPLACE), 503)
        snapshot(a, "rejected", target, before, KEYS, (0,))
        a.call("retry", 0, "PutVectors", dict(target, vectors=REPLACE))
        snapshot(a, "committed", target, after, KEYS, (0,))
    if host:
        host.stop()


def complete(data):
    return (recovery.windows(data, ("initial",)) and
            activity.validate(data, CASE, PREFIX, exercise, count=1))


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, complete, scratch=scratch))
