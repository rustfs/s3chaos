"""Check bucket, index and data isolation across four direct RustFS nodes."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
import re
import sys
from uuid import uuid4

from protocol.cross_node import origins
from .qualification import clients, defer_interrupt, finish, require, temporary_index, worker
from .readback import digest
from .serial_evidence import Trace, require as verify
from .smoke import (check_arn, check_query, check_status, check_vectors, expect_error, failure,
                    observe_requests, recover_ownership, response_evidence, same_value, vector, verify_history)
from .text_search import ADD, FIELD


CASE = "vectors-lifecycle"
PROBE = "s3chaos-probe"
INDEX = "records"
READ = dict(keys=["shared", "old", "insert"], returnData=True, returnMetadata=True)
SCAN = dict(maxResults=10, returnData=True, returnMetadata=True)
QUERY = dict(topK=3, queryVector={"float32": [0.0, 0.0]}, returnDistance=True, returnMetadata=True)
ORIGINAL = [vector("shared", [1.0, 0.0], "first"), vector("old", [2.0, 0.0], "first")]
PEER = [vector("shared", [8.0, 0.0], "peer")]
REPLACEMENT = [vector("shared", [3.0, 0.0], "next"), vector("insert", [4.0, 0.0], "next")]
NEW_INDEX = [vector("shared", [5.0, 0.0], "index")]
NEW_BUCKET = [vector("shared", [6.0, 0.0], "bucket")]
PAGE_ROWS = [vector(f"page-{i:03}", [float(i), 0.0], "first") for i in range(3, 102)]
PAGED_QUERY = QUERY | {"topK": len(ORIGINAL) + len(PAGE_ROWS)}
DENY_WRITE = ["PutVectors", "DeleteVectors"]
DENY_READ = ["GetVectors", "ListVectors", "QueryVectors"]


def tags(client, arn, expected):
    require(check_status(client.list_tags_for_resource(resourceArn=arn))["tags"] == expected,
            "Unexpected resource tags", arn=arn)


@contextmanager
def temporary_bucket(client, name, report, interrupts=None, *, create=None, retire=None, **options):
    target = {"vectorBucketName": name}
    owner = {"s3chaos-owner": uuid4().hex}
    resource = f"bucket/{name}"
    entry = {"bucket": name, "ownership_tag": owner, "cleanup": "not_attempted"}
    report["resources"].append(entry)
    print(f"S3 Vectors bucket={name} s3chaos-owner={owner['s3chaos-owner']}", file=sys.stderr, flush=True)
    try:
        try:
            with defer_interrupt(interrupts):
                reply = check_status((create or client.create_vector_bucket)(**target, **options, tags=owner))
        except Exception as exc:
            if failure("CreateVectorBucket", exc).get("http_status") == 409:
                entry["cleanup"] = "creation_conflict"
            raise
        arn = check_arn(reply.get("vectorBucketArn"), client.meta.region_name, resource)
        entry.update(arn=arn, create=response_evidence(reply))
        tags(client, arn, owner)
        yield entry
    finally:
        unwinding = sys.exc_info()[1] is not None
        if entry["cleanup"] != "creation_conflict":
            try:
                with defer_interrupt(interrupts):
                    entry["cleanup"] = recover_ownership(client, client.get_vector_bucket, target, "vectorBucket",
                                                         "vectorBucketArn", resource, owner)
                    require(entry["cleanup"] == "owned", "Cannot confirm bucket ownership during cleanup")
                    if retire is None or unwinding:
                        check_status(client.delete_vector_bucket(**target))
                    else:
                        retire(target)
                    entry["deleted_status"] = expect_error(
                        client.get_vector_bucket, client.exceptions.NotFoundException, 404, **target)
                    entry["cleanup"] = "passed"
            except Exception as exc:
                entry.update(cleanup="failed", cleanup_failure=failure("DeleteVectorBucket", exc))
                if not unwinding:
                    raise


def bucket_page(client, prefix, bucket, *, more, token=None):
    args = dict(prefix=prefix, maxResults=1)
    if token:
        args["nextToken"] = token
    page = check_status(client.list_vector_buckets(**args))
    require([(b["vectorBucketName"], b["vectorBucketArn"]) for b in page["vectorBuckets"]]
            == [(bucket["bucket"], bucket["arn"])], "Unexpected bucket page")
    following = page.get("nextToken")
    require((isinstance(following, str) and following and following != token) if more else "nextToken" not in page,
            "Missing, repeated or unexpected bucket continuation")
    return following


def index_state(client, target, arn, *, text=False):
    info = check_status(client.get_index(**target))["index"]
    fields = info.get("metadataConfiguration", {}).get("textSearchConfigurations", [])
    require(info["indexArn"] == arn and info["indexMode"] == "ENHANCED"
            and fields == ([FIELD | {"status": "ACTIVE"}] if text else []), "Unexpected index state")
    page = check_status(client.list_indexes(vectorBucketName=target["vectorBucketName"]))
    require("nextToken" not in page and len(page["indexes"]) == 1
            and all(page["indexes"][0].get(k) == v for k, v in dict(target, indexArn=arn).items()),
            "ListIndexes returned a different index")


def readback(nodes, target, rows):
    expected = {row["key"]: row for row in rows}
    ranking = [(r["key"], r["data"]["float32"][0]) for r in rows]
    results = []
    for node in nodes:
        response = check_status(node.get_vectors(**target, **READ))
        check_vectors("GetVectors", response["vectors"], expected)
        listing = check_status(node.list_vectors(**target, **SCAN))
        require("nextToken" not in listing, "Unexpected vector continuation")
        check_vectors("ListVectors", listing["vectors"], expected)
        query = check_query(node.query_vectors(**target, **QUERY), "euclidean", ranking,
                            rows[0]["metadata"] if rows else None)
        results.append(dict(endpoint=node.meta.endpoint_url, rows=sorted(response["vectors"], key=lambda r: r["key"]),
                            list_count=len(listing["vectors"]), query=query))
    return results


def policy(arn, actions):
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Deny", "Principal": "*", "Action": ["s3vectors:" + a for a in actions], "Resource": arn}]}


def deny(writer, reader, bucket, arn, actions):
    rule = policy(arn, actions)
    check_status(writer.put_vector_bucket_policy(vectorBucketName=bucket, policy=json.dumps(rule)))
    stored = check_status(reader.get_vector_bucket_policy(vectorBucketName=bucket))["policy"]
    require(json.loads(stored) == rule, "Bucket policy differs on a peer")


def query_session(nodes, checks, target, arn):
    a, b, c, d = nodes
    name = target["vectorBucketName"]
    check_status(d.put_vectors(**target, vectors=PAGE_ROWS))
    first = check_status(a.query_vectors(**target, **PAGED_QUERY))
    token = first.pop("nextToken", None)
    require(isinstance(token, str) and token, "Missing QueryVectors continuation")
    ranking = [(row["key"], row["data"]["float32"][0]) for row in ORIGINAL + PAGE_ROWS]
    checks["query_first_count"] = len(check_query(first, "euclidean", ranking[:100], {"group": "first"}))
    deny(b, c, name, arn, ["QueryVectors"])
    checks["query_revoked"] = expect_error(d.query_vectors, d.exceptions.AccessDeniedException, 403,
                                             **target, **PAGED_QUERY, nextToken=token)
    check_status(a.delete_vector_bucket_policy(vectorBucketName=name))
    continued = b.query_vectors(**target, **PAGED_QUERY, nextToken=token)
    checks["query_resumed"] = check_query(continued, "euclidean", ranking[100:], {"group": "first"})
    return token


def exercise_index(nodes, report, bucket, target, arn, sibling):
    a, b, c, d = nodes
    name = bucket["bucket"]
    checks = report["checks"]
    owner = report["resources"][-1]["ownership_tag"]
    updated = check_status(a.update_metadata_configuration(**target, add=ADD))
    require(updated.get("indexArn") == arn, "Updated text configuration belongs to another index")
    index_state(b, target, arn, text=True)
    check_status(b.put_vectors(**target, vectors=ORIGINAL))
    check_status(c.update_index_mode(**target, indexMode="ENHANCED"))
    index_state(d, target, arn, text=True)
    tags(d, bucket["arn"], bucket["ownership_tag"])
    checks["nonempty_delete"] = expect_error(d.delete_vector_bucket, d.exceptions.ConflictException, 409,
                                               vectorBucketName=name)
    check_status(a.tag_resource(resourceArn=bucket["arn"], tags={PROBE: "bucket"}))
    for value in ("first", "changed"):
        check_status(b.tag_resource(resourceArn=arn, tags={PROBE: value}))
        tags(c, arn, owner | {PROBE: value})
    for node in (c, d):
        check_status(node.untag_resource(resourceArn=arn, tagKeys=[PROBE]))
        tags(a, arn, owner)
    tags(b, bucket["arn"], bucket["ownership_tag"] | {PROBE: "bucket"})
    check_status(c.tag_resource(resourceArn=arn, tags={PROBE: "old-index"}))
    tags(d, arn, owner | {PROBE: "old-index"})
    checks["tag_isolation"] = True

    deny(a, d, name, arn, DENY_WRITE)
    checks["denied_put"] = expect_error(b.put_vectors, b.exceptions.AccessDeniedException, 403,
                                         **target, vectors=REPLACEMENT)
    checks["denied_delete"] = expect_error(c.delete_vectors, c.exceptions.AccessDeniedException, 403,
                                            **target, keys=["old"])
    checks["after_denial"] = readback(nodes, target, ORIGINAL)
    deny(d, b, name, arn, DENY_READ)
    for node, operation, params in ((a, "get_vectors", READ), (b, "list_vectors", SCAN), (c, "query_vectors", QUERY)):
        checks["denied_" + operation] = expect_error(getattr(node, operation), node.exceptions.AccessDeniedException,
                                                      403, **target, **params)
    checks["sibling"] = readback(nodes, sibling, PEER)
    check_status(c.delete_vector_bucket_policy(vectorBucketName=name))
    checks["policy_deleted"] = expect_error(d.get_vector_bucket_policy, d.exceptions.NotFoundException, 404,
                                              vectorBucketName=name)
    check_status(d.put_vectors(**target, vectors=REPLACEMENT))
    check_status(a.delete_vectors(**target, keys=["old", "missing"]))
    checks["restored"] = readback(nodes, target, REPLACEMENT)
    checks["old_filter"] = check_query(b.query_vectors(**target, **QUERY, filter={"group": {"$eq": "first"}}),
                                       "euclidean", [])
    check_status(b.delete_vectors(**target, keys=["shared", "insert", "old"]))
    checks["emptied"] = readback(nodes, target, [])
    check_status(c.put_vectors(**target, vectors=ORIGINAL))
    checks["refilled"] = readback(nodes, target, ORIGINAL)
    return query_session(nodes, checks, target, arn)


def exercise(nodes, report, interrupts=None):
    a, b, c, d = nodes
    prefix = report["prefix"]
    checks = report["checks"]
    with temporary_bucket(a, prefix+"c", report, interrupts) as peer, \
            temporary_index(a, peer["bucket"], report, 2, name=INDEX, interrupts=interrupts) as (sibling, sibling_arn):
        sibling_owner = report["resources"][-1]["ownership_tag"]
        check_status(b.put_vectors(**sibling, vectors=PEER))
        index_state(c, sibling, sibling_arn)
        with temporary_bucket(b, prefix+"a", report, interrupts) as anchor:
            token = bucket_page(a, prefix, anchor, more=True)
        name = prefix+"b"
        with temporary_bucket(c, name, report, interrupts) as bucket:
            after_b = bucket_page(b, prefix, bucket, more=True, token=token)
            bucket_page(c, prefix, peer, more=False, token=after_b)
            listing = dict(prefix=prefix, maxResults=1)
            checks["bucket_pages"] = dict(count=3, after_deleted=digest(**listing, nextToken=token),
                                          after_original=digest(**listing, nextToken=after_b))
            check_status(d.put_vector_bucket_default_index_mode(vectorBucketName=name, defaultIndexMode="ENHANCED"))
            info = check_status(a.get_vector_bucket(vectorBucketName=name))["vectorBucket"]
            require(info["vectorBucketArn"] == bucket["arn"] and info["defaultIndexMode"] == "ENHANCED",
                    "Bucket mode or identity changed")
            with temporary_index(a, name, report, 2, name=INDEX, interrupts=interrupts) as (target, arn):
                query_token = exercise_index(nodes, report, bucket, target, arn, sibling)
            for node, operation, params in ((b, "get_vectors", READ), (c, "list_vectors", SCAN),
                                             (d, "query_vectors", QUERY)):
                checks["deleted_" + operation] = expect_error(getattr(node, operation),
                                                               node.exceptions.NotFoundException, 404, **target, **params)
            with temporary_index(b, name, report, 2, name=INDEX, interrupts=interrupts) as (target, arn):
                index_state(c, target, arn)
                checks["empty_index"] = readback(nodes, target, [])
                check_status(d.put_vectors(**target, vectors=NEW_INDEX))
                checks["stale_query"] = expect_error(c.query_vectors, c.exceptions.ValidationException, 400,
                                                       **target, **PAGED_QUERY, nextToken=query_token)
                checks["new_index"] = readback(nodes, target, NEW_INDEX)
                # Leave a scoped denial in the old bucket to detect leakage after recreation.
                deny(a, b, name, arn, DENY_WRITE)
        with temporary_bucket(d, name, report, interrupts) as fresh:
            checks["old_token"] = expect_error(a.list_vector_buckets, a.exceptions.ValidationException, 400,
                                                 prefix=prefix, maxResults=1, nextToken=after_b)
            next_page = bucket_page(d, prefix, fresh, more=True)
            bucket_page(a, prefix, peer, more=False, token=next_page)
            checks["bucket_pages"]["after_reuse"] = digest(**listing, nextToken=next_page)
            checks["old_policy"] = expect_error(b.get_vector_bucket_policy, b.exceptions.NotFoundException, 404,
                                                  vectorBucketName=name)
            inventory = check_status(c.list_indexes(vectorBucketName=name))
            require(inventory["indexes"] == [] and "nextToken" not in inventory, "Recreated bucket inherited indexes")
            with temporary_index(c, name, report, 2, name=INDEX, interrupts=interrupts) as (target, arn):
                index_state(d, target, arn)
                checks["empty_bucket"] = readback(nodes, target, [])
                check_status(a.put_vectors(**target, vectors=NEW_BUCKET))
                checks["new_bucket"] = readback(nodes, target, NEW_BUCKET)
                checks["sibling_after_reuse"] = readback(nodes, sibling, PEER)
                tags(b, fresh["arn"], fresh["ownership_tag"])
                tags(d, sibling_arn, sibling_owner)


def run(nodes, report, interrupts=None):
    endpoints = [node.meta.endpoint_url for node in nodes]
    origins(endpoints)
    report.update(endpoints=endpoints, cross_node=True, prefix=f"s3chaos-vl-{uuid4().hex}-",
                  resources=[], checks={}, requests=[])
    for client in nodes:
        observe_requests(client, report["requests"])
    try:
        exercise(nodes, report, interrupts)
    except (KeyboardInterrupt, Exception) as exc:
        report["failure"] = failure("lifecycle", exc)
        if isinstance(exc, KeyboardInterrupt):
            raise
        return
    finally:
        report["checks"] = {key: {"status": "passed", "result": value} for key, value in report["checks"].items()}
        report["cleanup"] = "passed" if all(r["cleanup"] == "passed" for r in report["resources"]) else "failed"
    report["status"] = "passed"
    verify_history(report)
    if report["status"] == "passed" and not complete(report):
        report.update(status="failed", failure={"phase": "evidence", "error": "Invalid lifecycle receipts"})


def verify_receipts(data):
    """Rebuild the workload from the generated names and bind every SDK receipt to its phase."""
    nodes, history = data["endpoints"], data["requests"]
    origins(nodes)
    a, b, c, d = nodes
    verify(data["case"] == CASE and data["status"] == "passed" and data["cross_node"] is True
           and not any(k in data for k in ("failure", "cleanup_failure", "error", "signal")))
    verify(len({r["request_id"] for r in history}) == len(history))
    for r in history:
        verify(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", r["request_id"]) and r["retries"] == 0
               and type(r["start_ns"]) is int and type(r["end_ns"]) is int and r["start_ns"] > 0
               and r["outcome"] == ("acknowledged" if r["http_status"] == 200 else "rejected"))
    prefix = data["prefix"]
    verify(re.fullmatch("s3chaos-vl-[0-9a-f]{32}-", prefix))
    resources = data["resources"]
    peer, sibling, anchor, original, old, replacement, fresh, last = resources
    owners = set()
    for entry in resources:
        owner = entry["ownership_tag"]["s3chaos-owner"]
        verify(re.fullmatch("[0-9a-f]{32}", owner) and owner not in owners and len(entry["ownership_tag"]) == 1
               and entry["cleanup"] == "passed" and entry["deleted_status"] == 404
               and "cleanup_failure" not in entry and entry["create"]["http_status"] == 200
               and entry["create"]["request_id"])
        owners.add(owner)
    account = peer["arn"].split(":bucket/")[0]
    verify(re.fullmatch(r"arn:aws(?:-[a-z0-9-]+)?:s3vectors:[a-z0-9-]+:(?:[0-9]{12})?", account))
    t = Trace(history, a, peer["bucket"])
    expected = dict(nonempty_delete=409, tag_isolation=True, denied_put=403, denied_delete=403,
                    denied_get_vectors=403, denied_list_vectors=403, denied_query_vectors=403,
                    policy_deleted=404, old_filter=[], deleted_get_vectors=404, deleted_list_vectors=404,
                    deleted_query_vectors=404, old_token=400, old_policy=404,
                    query_first_count=100, query_revoked=403, stale_query=400,
                    query_resumed=[{"key": "page-101", "distance": 101.0}])
    empty = hashlib.sha256(b"").hexdigest()

    def bucket(node, item, suffix):
        name = prefix + suffix
        verify(item["bucket"] == name and item["arn"] == account + ":bucket/" + name)
        verify(t.take("CreateVectorBucket", node, request_id=item["create"]["request_id"])
               == digest(vectorBucketName=name, tags=item["ownership_tag"]))
        verify(t.take("ListTagsForResource", node, arn=item["arn"]) == empty)

    def remove(node, item):
        target = dict(vectorBucketName=item["bucket"])
        t.call("GetVectorBucket", node, target)
        verify(t.take("ListTagsForResource", node, arn=item["arn"]) == empty)
        t.call("DeleteVectorBucket", node, target)
        t.call("GetVectorBucket", node, target, 404)

    def index(node, parent, entry):
        verify(entry["index"] == INDEX and entry["arn"] == parent["arn"] + "/index/" + INDEX)
        t.writer, t.bucket = node, parent["bucket"]
        return t.create(entry, 2)

    def state(node, target):
        t.call("GetIndex", node, target)
        t.call("ListIndexes", node, dict(vectorBucketName=target["vectorBucketName"]))

    def reads(phase, target, rows):
        expected[phase] = []
        for node in nodes:
            t.call("GetVectors", node, target | READ)
            t.call("ListVectors", node, target | SCAN)
            t.call("QueryVectors", node, target | QUERY)
            expected[phase].append(dict(endpoint=node, rows=sorted(rows, key=lambda r: r["key"]),
                                        list_count=len(rows), query=[dict(key=r["key"], distance=r["data"]["float32"][0])
                                                                     for r in rows]))

    def rule(writer, reader, actions):
        t.call("PutVectorBucketPolicy", writer, dict(parent, policy=json.dumps(policy(arn, actions))))
        t.call("GetVectorBucketPolicy", reader, parent)

    bucket(a, peer, "c")
    other, other_arn = index(a, peer, sibling)
    t.call("PutVectors", b, dict(other, vectors=PEER))
    state(c, other)
    bucket(b, anchor, "a")
    page = dict(prefix=prefix, maxResults=1)
    t.call("ListVectorBuckets", a, page)
    remove(b, anchor)
    bucket(c, original, "b")
    # Opaque tokens are never logged. Reuse of the old b cursor must send the identical body.
    anchor_cursor = t.take("ListVectorBuckets", b)
    old_cursor = t.take("ListVectorBuckets", c)
    verify(len({digest(**page), anchor_cursor, old_cursor}) == 3)
    parent = dict(vectorBucketName=original["bucket"])
    t.call("PutVectorBucketDefaultIndexMode", d, dict(parent, defaultIndexMode="ENHANCED"))
    t.call("GetVectorBucket", a, parent)
    target, arn = index(a, original, old)
    t.call("UpdateMetadataConfiguration", a, dict(target, add=ADD))
    state(b, target)
    t.call("PutVectors", b, dict(target, vectors=ORIGINAL))
    t.call("UpdateIndexMode", c, dict(target, indexMode="ENHANCED"))
    state(d, target)
    verify(t.take("ListTagsForResource", d, arn=original["arn"]) == empty)
    t.call("DeleteVectorBucket", d, parent, 409)
    verify(t.take("TagResource", a, arn=original["arn"]) == digest(tags={PROBE: "bucket"}))
    for value in ("first", "changed"):
        verify(t.take("TagResource", b, arn=arn) == digest(tags={PROBE: value}))
        verify(t.take("ListTagsForResource", c, arn=arn) == empty)
    for node in (c, d):
        verify(t.pending[0]["query_sha256"] == hashlib.sha256(f"tagKeys={PROBE}".encode()).hexdigest())
        verify(t.take("UntagResource", node, arn=arn) == empty)
        t.tags(arn)
    verify(t.take("ListTagsForResource", b, arn=original["arn"]) == empty)
    verify(t.take("TagResource", c, arn=arn) == digest(tags={PROBE: "old-index"}))
    verify(t.take("ListTagsForResource", d, arn=arn) == empty)
    rule(a, d, DENY_WRITE)
    t.call("PutVectors", b, dict(target, vectors=REPLACEMENT), 403)
    t.call("DeleteVectors", c, dict(target, keys=["old"]), 403)
    reads("after_denial", target, ORIGINAL)
    rule(d, b, DENY_READ)
    t.call("GetVectors", a, target | READ, 403)
    t.call("ListVectors", b, target | SCAN, 403)
    t.call("QueryVectors", c, target | QUERY, 403)
    reads("sibling", other, PEER)
    t.call("DeleteVectorBucketPolicy", c, parent)
    t.call("GetVectorBucketPolicy", d, parent, 404)
    t.call("PutVectors", d, dict(target, vectors=REPLACEMENT))
    t.call("DeleteVectors", a, dict(target, keys=["old", "missing"]))
    reads("restored", target, REPLACEMENT)
    t.call("QueryVectors", b, dict(target | QUERY, filter={"group": {"$eq": "first"}}))
    t.call("DeleteVectors", b, dict(target, keys=["shared", "insert", "old"]))
    reads("emptied", target, [])
    t.call("PutVectors", c, dict(target, vectors=ORIGINAL))
    reads("refilled", target, ORIGINAL)
    t.call("PutVectors", d, dict(target, vectors=PAGE_ROWS))
    t.call("QueryVectors", a, target | PAGED_QUERY)
    rule(b, c, ["QueryVectors"])
    query_cursor = t.take("QueryVectors", d, 403)
    verify(query_cursor not in (digest(**target, **PAGED_QUERY), digest(**target, **QUERY)))
    t.call("DeleteVectorBucketPolicy", a, parent)
    verify(t.take("QueryVectors", b) == query_cursor)
    t.cleanup(target, arn)
    t.call("GetVectors", b, target | READ, 404)
    t.call("ListVectors", c, target | SCAN, 404)
    t.call("QueryVectors", d, target | QUERY, 404)
    target, arn = index(b, original, replacement)
    state(c, target)
    reads("empty_index", target, [])
    t.call("PutVectors", d, dict(target, vectors=NEW_INDEX))
    verify(t.take("QueryVectors", c, 400) == query_cursor)
    reads("new_index", target, NEW_INDEX)
    rule(a, b, DENY_WRITE)
    t.cleanup(target, arn)
    remove(c, original)
    bucket(d, fresh, "b")
    verify(t.take("ListVectorBuckets", a, 400) == old_cursor)
    t.call("ListVectorBuckets", d, page)
    new_cursor = t.take("ListVectorBuckets", a)
    verify(new_cursor not in (digest(**page), anchor_cursor, old_cursor))
    expected["bucket_pages"] = dict(count=3, after_deleted=anchor_cursor, after_original=old_cursor, after_reuse=new_cursor)
    t.call("GetVectorBucketPolicy", b, parent, 404)
    t.call("ListIndexes", c, parent)
    target, arn = index(c, fresh, last)
    state(d, target)
    reads("empty_bucket", target, [])
    t.call("PutVectors", a, dict(target, vectors=NEW_BUCKET))
    reads("new_bucket", target, NEW_BUCKET)
    reads("sibling_after_reuse", other, PEER)
    verify(t.take("ListTagsForResource", b, arn=fresh["arn"]) == empty)
    verify(t.take("ListTagsForResource", d, arn=other_arn) == empty)
    t.cleanup(target, arn)
    remove(d, fresh)
    t.writer = a
    t.cleanup(other, other_arn)
    remove(a, peer)
    verify(not t.pending and data["cleanup"] == "passed"
           and same_value(data["checks"], {key: {"status": "passed", "result": value} for key, value in expected.items()}))


def complete(data):
    from protocol.tables.smoke import SmokeFailure

    try:
        verify_receipts(data)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure):
        return False
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", action="append", required=True)
    parser.add_argument("--region", default=os.getenv("AWS_DEFAULT_REGION") or "us-east-1")
    args = parser.parse_args()
    report = {"case": CASE, "status": "failed"}
    with worker(report) as interrupts, ExitStack() as stack:
        run(clients(args, stack, require_bucket=False), report, interrupts)
    return finish(report)


if __name__ == "__main__":
    sys.exit(main())
