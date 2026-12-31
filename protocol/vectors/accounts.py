"""Exercise two independent IAM users, named vector bucket grants and grant removal on loopback."""

from contextlib import ExitStack, closing, contextmanager
from hashlib import sha256
import json
import secrets
import sys
from types import SimpleNamespace

from . import activity, recovery
from .concurrency import snapshot
from .controls import check_tags
from .qualification import require
from .serial_evidence import require as verify
from .sessions import limited_query
from .smoke import observe_requests, same_value, vector


CASE = "vectors-accounts"
PREFIX = "s3chaos-va-"
PHASES = ("accounts",)
INDEXES = ("records", "sibling", "independent")
ROWS = [vector("shared", [float(i+1), 0.0], index) for i, index in enumerate(INDEXES)]


def grant(resource, *actions):
    return dict(Effect="Allow", Action=["s3vectors:"+op for op in actions], Resource=resource)


def identity_policy(arn, user):
    statements = [
        grant(arn+"-shared", "CreateVectorBucket", "TagResource"),
        grant(arn if user == 1 else arn+"-peer", "GetVectorBucket"),
    ]
    if user == 1:
        statements.extend([grant("*", "ListVectorBuckets"), grant(arn+"/index/independent", "QueryVectors")])
    return dict(Version="2012-10-17", Statement=statements)


@contextmanager
def actors(a, host, arn, *, peer=0):
    from protocol.s3.accounts import admin
    from protocol.s3.cycles import Flow

    label = "iam"
    receipt = {} if host else a.data["checks"][label]["result"]
    flow = Flow(a.data["endpoints"], a.name, receipt, calls=None if host else [])
    flow.region = recovery.REGION
    if host:
        a.data["checks"][label] = dict(status="failed", result=receipt)
        flow.host = SimpleNamespace(address=host.endpoint.removeprefix("http://"), child=host.process, settings=host.iam_settings)
    accounts = []
    with ExitStack() as stack:
        for user in (1, 2):
            if user in a.endpoints:
                stack.callback(a.endpoints.__setitem__, user, a.endpoints[user])
                if host:
                    stack.callback(a.nodes.__setitem__, user, a.nodes[user])
            else:
                stack.callback(a.endpoints.pop, user, None)
                if host:
                    stack.callback(a.nodes.pop, user, None)
            stack.callback(a.sessions.pop, user, None)
            account = f"va{user}" + a.name[-12:]
            accounts.append(account)
            secret = secrets.token_hex(24) if host else None
            admin(flow, "add-canned-policy", account, policy=identity_policy(arn, user))
            # V5 DeletePolicy is local-only. Distributed cases already require
            # removal of all private drives after the last member exits.
            if not peer or (not host and "iam_admin" not in receipt):
                stack.callback(admin, flow, "remove-canned-policy", account)
            admin(flow, "add-user", account, secret=secret)
            stack.callback(admin, flow, "remove-user", account)
            admin(flow, "idp/builtin/policy/attach", account)
            stack.callback(admin, flow, "detach", account)
            a.sessions[user] = sha256((a.name+":"+account).encode()).hexdigest()
            a.endpoints[user] = a.endpoints[0 if user == 1 else peer]
            if host:
                import boto3
                from botocore.config import Config

                config = Config(connect_timeout=5, read_timeout=30, retries={"total_max_attempts": 1})
                node = stack.enter_context(closing(boto3.client(
                    "s3vectors", endpoint_url=a.endpoints[user], region_name=flow.region, config=config,
                    aws_access_key_id=account, aws_secret_access_key=secret)))
                observe_requests(node, a.data["requests"], session_id=a.sessions[user])
                a.nodes[user] = node
        yield accounts
    expected = (16 if peer else 20) if "iam_admin" in receipt else 10
    verify(len(receipt["probes"]) == expected)
    a.checks[label] = dict(status="passed", result=receipt)
    if host:
        a.data["checks"][label] = a.checks[label]


def visibility(a, label, buckets):
    # ListVectorBuckets is a service-level permission. GetVectorBucket is scoped to each public ARN.
    expected = sorted((item["bucket"], item["arn"]) for item in buckets)
    listings = []
    for user in (0, 1):
        rows = a.call(f"{label}-list-{user}", user, "ListVectorBuckets", {})["vectorBuckets"]
        require([(row["vectorBucketName"], row["vectorBucketArn"]) for row in rows] == expected,
                "Missing, repeated or internal bucket in service inventory")
        listings.append(rows)
    require(same_value(*listings), "Service inventory differs between principals")
    a.call(label+"-denied", 2, "ListVectorBuckets", {}, 403)
    for i, item in enumerate(buckets[:2], 1):
        args = dict(vectorBucketName=item["bucket"])
        info = a.call(f"{label}-own-{i}", i, "GetVectorBucket", args)["vectorBucket"]
        require(info["vectorBucketName"] == item["bucket"] and info["vectorBucketArn"] == item["arn"],
                "Authorized lookup returned a different bucket")
        a.call(f"{label}-other-{i}", 3-i, "GetVectorBucket", args, 403)


def race(a, main, peer):
    target = dict(vectorBucketName=a.name+"-shared")
    arn = main["arn"]+"-shared"
    owners = [{"s3chaos-owner": a.sessions[i][:32]} for i in (1, 2)]
    args = [dict(target, tags=owner) for owner in owners]
    replies = a.group("same-name", *((i, "CreateVectorBucket", request, (200, 409))
                                     for i, request in enumerate(args, 1)))
    statuses = [reply["http_status"] for reply in replies]
    require(sorted(statuses) == [200, 409], "Expected one successful creator")
    winner = statuses.index(200)
    require(replies[winner]["response"]["vectorBucketArn"] == arn, "Wrong shared bucket ARN")
    shared = dict(bucket=target["vectorBucketName"], arn=arn, ownership_tag=owners[winner])
    check_tags(a, "winning-owner", 0, shared)
    visibility(a, "shared", [main, peer, shared])
    a.call("losing-retry", 2-winner, "CreateVectorBucket", args[1-winner], 409)
    check_tags(a, "unchanged-owner", 0, shared)
    a.call("remove-shared", 0, "DeleteVectorBucket", target)
    a.call("shared-absent", 0, "GetVectorBucket", target, 404)
    visibility(a, "after", [main, peer])


def rights(a, label, targets, enabled):
    for user in (1, 2):
        for slot, target in enumerate(targets):
            allowed = (enabled and slot == user-1) or (user == 1 and slot == 2)
            limited_query(a, f"{label}-{user}-{slot}", user, target, [ROWS[slot]], 200 if allowed else 403)
        own = targets[user-1]
        a.call(f"{label}-write-{user}", user, "PutVectors", dict(own, vectors=[ROWS[2]]), 403)
        a.call(f"{label}-read-{user}", user, "GetVectors", dict(own, keys=["shared"], returnData=True), 403)


def exercise(a, host=None):
    if host:
        host.start(PHASES[0])
    else:
        verify(a.data["processes"][0]["request_start"] == 0)
    parent = dict(vectorBucketName=a.name)
    with a.fixture(0) as main, a.fixture(0, suffix="-peer") as peer, ExitStack() as stack:
        entries = [stack.enter_context(a.fixture(0, index)) for index in INDEXES]
        targets = [dict(parent, indexName=index) for index in INDEXES]
        for i, target in enumerate(targets):
            a.call(f"seed-{i}", 0, "PutVectors", dict(target, vectors=[ROWS[i]]))
        with actors(a, host, main["arn"]) as users:
            race(a, main, peer)
            rights(a, "before", targets, False)
            statements = [dict(grant(entries[i]["arn"], "QueryVectors"), Principal={"AWS": [user]})
                          for i, user in enumerate(users)]
            policy = json.dumps(dict(Version="2012-10-17", Statement=statements))
            a.call("named-grants", 0, "PutVectorBucketPolicy", dict(parent, policy=policy))
            rights(a, "granted", targets, True)
            a.call("cannot-revoke", 1, "DeleteVectorBucketPolicy", parent, 403)
            limited_query(a, "grant-intact", 2, targets[1], [ROWS[1]])
            a.call("revoke", 0, "DeleteVectorBucketPolicy", parent)
            a.call("absent", 0, "GetVectorBucketPolicy", parent, 404)
            rights(a, "revoked", targets, False)
        for i, target in enumerate(targets):
            snapshot(a, f"unchanged-{i}", target, {"shared": ROWS[i]}, ["shared"], (0,))
    if host:
        host.stop()


def complete(data):
    return recovery.windows(data, PHASES) and activity.validate(data, CASE, PREFIX, exercise, count=1)


if __name__ == "__main__":
    sys.exit(recovery.private_main(CASE, PREFIX, __doc__, exercise, complete))
