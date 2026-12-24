"""Exercise scoped STS sessions, live tag changes and owner-bound ListVectors continuations."""

from contextlib import ExitStack, closing
import hashlib
import json
import re
import sys
import time
from urllib.parse import urlencode

from . import activity
from .concurrency import READ, PROBE, ranked, snapshot
from .controls import FIELDS, ROWS, PEER, EXPECTED, check_tags, text
from .lifecycle import policy
from .qualification import require
from .serial_evidence import require as verify
from .smoke import check_vectors, observe_requests, response_evidence, same_value


CASE = "vectors-sessions"
PREFIX = "s3chaos-vs-"
QUERY = dict(topK=2, queryVector={"float32": [0.0, 0.0]}, returnDistance=True)
SCOPE = ["QueryVectors", "GetVectors", "ListVectors"]


def session_request(name, arn, actions, tag=None):
    grant = dict(Effect="Allow", Action=["s3vectors:" + v for v in actions], Resource=arn)
    if tag:
        grant["Condition"] = {"StringEquals": {"aws:ResourceTag/project": tag}}
    document = dict(Version="2012-10-17", Statement=[grant])
    return dict(RoleArn="arn:aws:iam::000000000000:role/s3chaos-vectors", RoleSessionName="vectors-" + name,
                DurationSeconds=900, Policy=json.dumps(document, separators=(",", ":")))


def bind(a, stack, node, name, arn, actions, tag=None):
    args = session_request(name, arn, actions, tag)
    origin = a.endpoints[node]
    body = urlencode(dict(Action="AssumeRole", Version="2011-06-15", **args))
    expected = dict(node=origin, operation="AssumeRole", method="POST", path="/",
                    body_sha256=hashlib.sha256(body.encode()).hexdigest())
    if a.nodes is not None:
        import boto3
        from botocore.config import Config

        config = Config(connect_timeout=5, read_timeout=30, proxies={}, retries={"total_max_attempts": 1})
        options = dict(endpoint_url=origin, region_name=a.nodes[node].meta.region_name, config=config)
        with closing(boto3.client("sts", **options)) as sts:
            def sign(request, **kwargs):
                require(request.body == body.encode(), "Unrecognized STS request")
                request.headers["X-Amz-Content-SHA256"] = expected["body_sha256"]

            sts.meta.events.register("before-sign.sts.AssumeRole", sign)
            event = dict(expected, start_ns=time.time_ns(), outcome="unknown")
            a.data["requests"].append(event)
            response = sts.assume_role(**args)
            event.update(end_ns=time.time_ns(), retries=response["ResponseMetadata"]["RetryAttempts"],
                         outcome="acknowledged", **response_evidence(response))
        credentials = response["Credentials"]
        require(all(credentials.get(k) for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")),
                "Incomplete STS credentials")
        identity = hashlib.sha256((a.name + ":" + credentials["AccessKeyId"]).encode()).hexdigest()
        event.update(issued_session=identity, expires_at=credentials["Expiration"].timestamp())
        client = stack.enter_context(closing(boto3.client(
            "s3vectors", **options, aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"], aws_session_token=credentials["SessionToken"])))
        observe_requests(client, a.data["requests"], session_id=identity)
        a.nodes[name] = client
    else:
        event = a.trace.pending.popleft()
        verify(all(event[k] == v for k, v in expected.items()) and event["start_ns"] >= a.trace.end and
               event["http_status"] == 200 and "error_code" not in event and "session_id" not in event)
        a.trace.end = event["end_ns"]
        identity = event["issued_session"]
        verify(re.fullmatch("[a-f0-9]{64}", identity) and event["end_ns"] / 1e9 < event["expires_at"]
               <= event["start_ns"] / 1e9 + 960)
    require(identity not in a.sessions.values(), "STS returned the same identity twice")
    a.sessions[name] = identity
    a.endpoints[name] = origin


def limited_query(a, label, node, target, rows, status=200):
    response = a.call(label, node, "QueryVectors", target | QUERY, status)
    if status == 200:
        expected = [dict(key=r["key"], distance=r["data"]["float32"][0]) for r in rows]
        require(response["distanceMetric"] == "euclidean" and same_value(response["vectors"], expected),
                "Unexpected query-only result or protected fields")


def permissions(a, target, index, other, parent):
    role = "search"
    limited_query(a, "search-own", role, target, ROWS)
    limited_query(a, "search-other", role, other, [], 403)
    limited_query(a, "sibling-own", "sibling", other, [PEER])
    limited_query(a, "sibling-other", "sibling", target, [], 403)
    a.call("no-bucket", role, "GetVectorBucket", parent, 403)
    a.call("no-bucket-list", role, "ListVectorBuckets", dict(prefix=a.name), 403)
    a.call("no-index-write", role, "PutVectors", dict(target, vectors=[PEER]), 403)
    a.call("no-mode", role, "UpdateIndexMode", dict(target, indexMode="ENHANCED"), 403)
    a.call("no-tags", role, "ListTagsForResource", dict(resourceArn=index["arn"]), 403)
    a.call("no-metadata", role, "QueryVectors", target | PROBE, 403)
    query = dict(target, topK=2, queryTexts=[dict(metadataKey="title", text="river")])
    a.call("no-text", role, "QueryVectors", query, 403)
    a.call("no-hybrid", role, "QueryVectors", dict(query, queryVector=QUERY["queryVector"]), 403)
    text(a, "authorized-text", "read", target, "title", "shared")
    a.call("no-delete", "read", "DeleteVectors", dict(target, keys=["shared"]), 403)
    a.call("no-write-list", "write", "ListVectors", target, 403)
    snapshot(a, "read", target, EXPECTED, list(EXPECTED), ("read",))
    listing = dict(target, maxResults=1, **READ)
    page = a.call("start", "read", "ListVectors", listing, issue="read-page")
    require(len(page["vectors"]) == 1, "A one-row page must have one row")
    a.call("unrelated-session", "second", "ListVectors", listing, 400, resume="read-page")
    second = a.call("same-session", "read", "ListVectors", listing, resume="read-page")
    check_vectors("ListVectors", page["vectors"] + second["vectors"], EXPECTED)
    snapshot(a, "other-reader", target, EXPECTED, list(EXPECTED), ("second",))


def revoke(a, target, parent, index, other):
    arn = index["arn"]
    block = policy(arn, ["GetVectors", "QueryVectors"])
    body = dict(parent, policy=json.dumps(block))
    a.call("deny-read", 0, "PutVectorBucketPolicy", body)
    a.call("hidden-policy", "read", "GetVectorBucketPolicy", parent, 403)
    replacement = dict(parent, policy=json.dumps(policy(arn, ["DeleteVectors"])))
    a.call("denied-replacement", "read", "PutVectorBucketPolicy", replacement, 403)
    a.call("denied-removal", "read", "DeleteVectorBucketPolicy", parent, 403)
    require(json.loads(a.call("preserved-policy", 3, "GetVectorBucketPolicy", parent)["policy"]) == block,
            "Unauthorized policy edit changed the document")
    for role in ("read", "second"):
        a.call(f"{role}-revoked", role, "GetVectors", dict(target, keys=list(EXPECTED), **READ), 403)
    limited_query(a, "explicit-deny", "search", target, [], 403)
    limited_query(a, "unrelated-grant", "sibling", other, [PEER])
    a.call("write-still-allowed", "write", "PutVectors", dict(target, vectors=[ROWS[0]]))
    a.call("restore", 1, "DeleteVectorBucketPolicy", parent)
    limited_query(a, "access-resumed", "search", target, ROWS)
    ranked(a.call("reader-restored", "read", "QueryVectors", target | PROBE), EXPECTED)
    limited_query(a, "tag-missing", "tagged", target, [], 403)
    resource = dict(resourceArn=arn)
    assign = dict(resource, tags={"project": "research"})
    a.call("no-self-grant", "tagged", "TagResource", assign, 403)
    check_tags(a, "unchanged", 1, index)
    limited_query(a, "self-grant-refused", "tagged", target, [], 403)
    a.call("grant", 2, "TagResource", assign)
    limited_query(a, "granted", "tagged", target, ROWS)
    a.call("change", 3, "TagResource", dict(resource, tags={"project": "archive"}))
    limited_query(a, "lost-grant", "tagged", target, [], 403)
    a.call("grant-again", 1, "TagResource", assign)
    limited_query(a, "tagged-again", "tagged", target, ROWS)
    a.call("remove-grant", 2, "UntagResource", dict(resource, tagKeys=["project"]))
    limited_query(a, "removed-grant", "tagged", target, [], 403)
    check_tags(a, "restored-owner", 0, index)


def exercise(a):
    parent = dict(vectorBucketName=a.name)
    target, other = dict(parent, indexName="records"), dict(parent, indexName="sibling")
    with a.fixture(0), a.fixture(1, "records") as index, a.fixture(2, "sibling") as peer, ExitStack() as stack:
        arn = index["arn"]
        info = a.call("activate", 0, "UpdateMetadataConfiguration", dict(target, add={"textSearchConfigurations": FIELDS}))
        require(info["indexArn"] == arn, "Wrong search index")
        a.call("seed-peer", 1, "PutVectors", dict(other, vectors=[PEER]))
        bind(a, stack, 0, "search", arn, ["QueryVectors"])
        bind(a, stack, 1, "sibling", peer["arn"], ["QueryVectors"])
        bind(a, stack, 2, "read", arn, SCOPE)
        bind(a, stack, 3, "write", arn, ["PutVectors"])
        bind(a, stack, 0, "second", arn, SCOPE)
        bind(a, stack, 1, "tagged", arn, ["QueryVectors"], "research")
        a.call("authorized-write", "write", "PutVectors", dict(target, vectors=ROWS))
        permissions(a, target, index, other, parent)
        revoke(a, target, parent, index, other)
        snapshot(a, "final", target, EXPECTED, list(EXPECTED))
        info = a.call("final-mode", 3, "GetIndex", target)["index"]
        require(info["indexMode"] == "ENHANCED" and info["indexArn"] == arn, "Index mode changed")


def complete(data):
    return activity.validate(data, CASE, PREFIX, exercise)


if __name__ == "__main__":
    sys.exit(activity.main(CASE, __doc__, PREFIX, exercise, complete))
