"""Check inherited SSE-S3, independent text fields, tags and policy replacement on four nodes."""

import json
import math
import sys

from . import activity
from .concurrency import PROBE, ranked, snapshot
from .lifecycle import policy
from .qualification import require
from .smoke import same_value, vector
from .text_search import FIELD, REMOVE


CASE = "vectors-controls"
PREFIX = "s3chaos-vc-"
ENCRYPTION = dict(sseType="AES256")
TAG = "project"
TITLE = {"metadataKey": "title"}
FIELDS = [FIELD, TITLE]
ROWS = [dict(vector("shared", [3.0, 0.0], "primary"), metadata={"title": "river", "body": "cedar"}),
        dict(vector("second", [4.0, 0.0], "primary"), metadata={"title": "forest", "body": "river"})]
PEER = vector("shared", [9.0, 0.0], "sibling")
EXPECTED = {r["key"]: r for r in ROWS}


def inventory(a, label, node, entries):
    parent = dict(vectorBucketName=a.name)
    rows = a.call(label, node, "ListIndexes", parent)["indexes"]
    require([row["indexName"] for row in rows] == [e["index"] for e in entries], "Wrong index inventory")
    for row, entry in zip(rows, entries, strict=True):
        target = dict(parent, indexName=entry["index"])
        found = a.call(label + "-" + entry["index"], (node+1) % 4, "GetIndex", target)["index"]
        require(all(row[k] == found[k] == v for k, v in dict(target, indexArn=entry["arn"]).items())
                and row["creationTime"] == found["creationTime"] and found["indexMode"] == "ENHANCED"
                and found["encryptionConfiguration"] == ENCRYPTION and found["dimension"] == 2
                and found["distanceMetric"] == "euclidean" and found["dataType"] == "float32",
                "List and Get disagree or did not inherit SSE-S3 and ENHANCED")


def fields(a, phase, target, arn, descriptors):
    for i in range(4):
        found = a.call(f"{phase}-{i}", i, "GetIndex", target)["index"]
        require(found["indexArn"] == arn and found["encryptionConfiguration"] == ENCRYPTION
                and found["metadataConfiguration"]["textSearchConfigurations"]
                == [dict(item, status="ACTIVE") for item in descriptors], "Inconsistent text index configuration")


def text(a, label, node, target, field, expected):
    args = dict(target, topK=2, queryTexts=[{"metadataKey": field, "text": "river"}],
                returnScores=True, returnMetadata=True)
    reply = a.call(label, node, "QueryVectors", args, 200 if expected else 400)
    if expected:
        row, = reply["vectors"]
        score, = row["scores"]["bm25Scores"]
        require(reply["distanceMetric"] == "euclidean" and row["key"] == expected
                and same_value(row["metadata"], EXPECTED[expected]["metadata"])
                and score["metadataKey"] == field and type(score["score"]) in (float, int)
                and math.isfinite(score["score"]) and score["score"] > 0,
                "Wrong text result, metadata or BM25 score")


def check_tags(a, phase, node, resource, value=None):
    expected = resource["ownership_tag"]
    if value:
        expected = expected | {TAG: value}
    require(a.call(phase, node, "ListTagsForResource", dict(resourceArn=resource["arn"]))["tags"] == expected,
            "Resource tags crossed an ownership boundary", phase=phase)


def policies(a, parent, target, bucket, index, peer):
    arn = index["arn"]
    for n, (resource, tag) in enumerate(((bucket, "bucket"), (index, "public"), (peer, "peer"))):
        a.call(f"tag-{tag}", n, "TagResource", dict(resourceArn=resource["arn"], tags={TAG: tag}))
        check_tags(a, f"read-{tag}", n+1, resource, tag)
    restricted = policy(arn, ["QueryVectors"])
    restricted["Statement"][0]["Condition"] = {"StringEquals": {"aws:ResourceTag/project": "private"}}
    a.call("tag-policy", 0, "PutVectorBucketPolicy", dict(parent, policy=json.dumps(restricted)))
    ranked(a.call("initial-query", 3, "QueryVectors", target | PROBE), EXPECTED)
    a.call("replace-tag", 1, "TagResource", dict(resourceArn=arn, tags={TAG: "private"}))
    check_tags(a, "new-tag", 0, index, "private")
    for i in range(4):
        a.call(f"tag-denied-query-{i}", i, "QueryVectors", target | PROBE, 403)
    for i in (1, 2):
        a.call(f"remove-tag-{i}", i, "UntagResource", dict(resourceArn=arn, tagKeys=[TAG]))
        check_tags(a, f"remaining-tags-{i}", 3, index)
        check_tags(a, f"bucket-tags-{i}", 0, bucket, "bucket")
        check_tags(a, f"sibling-tags-{i}", 1, peer, "peer")
        ranked(a.call(f"tag-restored-{i}", 3, "QueryVectors", target | PROBE), EXPECTED)
    block = policy(arn, ["UpdateIndexMode", "UpdateMetadataConfiguration", "TagResource", "QueryVectors"])
    race = a.group("replace-and-read", (2, "PutVectorBucketPolicy", dict(parent, policy=json.dumps(block))),
                   (3, "GetVectorBucketPolicy", parent))
    require(json.loads(race[1]["response"]["policy"]) in (restricted, block), "Observed partial policy")
    for i in range(4):
        require(json.loads(a.call(f"policy-{i}", i, "GetVectorBucketPolicy", parent)["policy"]) == block,
                "Incomplete or stale policy replacement")
        a.call(f"blocked-{i}", i, "QueryVectors", target | PROBE, 403)
    a.call("denied-mode", 0, "UpdateIndexMode", dict(target, indexMode="ENHANCED"), 403)
    a.call("denied-change", 2, "UpdateMetadataConfiguration", dict(target, delete=REMOVE), 403)
    a.call("denied-tag", 3, "TagResource", dict(resourceArn=arn, tags={TAG: "public"}), 403)
    check_tags(a, "no-new-tags", 1, index)
    fields(a, "denied-fields", target, arn, FIELDS)
    ranked(a.call("sibling-permission", 2, "QueryVectors", dict(indexArn=peer["arn"], **PROBE)), {"shared": PEER})
    a.call("remove-policy", 1, "DeleteVectorBucketPolicy", parent)
    a.call("absent-policy", 2, "GetVectorBucketPolicy", parent, 404)
    ranked(a.call("restored", 0, "QueryVectors", target | PROBE), EXPECTED)
    new = policy(arn, ["DeleteVectors"])
    a.call("republish", 3, "PutVectorBucketPolicy", dict(parent, policy=json.dumps(new)))
    a.call("new-rule", 0, "DeleteVectors", dict(target, keys=["shared"]), 403)
    ranked(a.call("previous-rule-cleared", 1, "QueryVectors", target | PROBE), EXPECTED)
    a.call("clear-rules", 2, "DeleteVectorBucketPolicy", parent)


def exercise(a):
    parent = dict(vectorBucketName=a.name)
    target = dict(parent, indexName="papers")
    other = dict(parent, indexName="other")
    with a.fixture(0, encryptionConfiguration=ENCRYPTION) as bucket:
        a.call("default-mode", 1, "PutVectorBucketDefaultIndexMode", dict(parent, defaultIndexMode="ENHANCED"))
        for i in range(4):
            info = a.call(f"bucket-{i}", i, "GetVectorBucket", parent)["vectorBucket"]
            require(info["vectorBucketName"] == a.name and info["vectorBucketArn"] == bucket["arn"]
                    and info["defaultIndexMode"] == "ENHANCED" and info["encryptionConfiguration"] == ENCRYPTION,
                    "Inconsistent bucket encryption, identity or default mode")
        with a.fixture(2, "other") as peer:
            a.call("seed-sibling", 3, "PutVectors", dict(other, vectors=[PEER]))
            with a.fixture(3, "papers") as index:
                inventory(a, "created", 0, [peer, index])
                arn = index["arn"]
                response = a.call("activate", 0, "UpdateMetadataConfiguration",
                                  dict(target, add={"textSearchConfigurations": FIELDS}))
                require(response["indexArn"] == arn, "Wrong index after enabling text search")
                fields(a, "initial-fields", target, arn, FIELDS)
                a.call("seed", 1, "PutVectors", dict(target, vectors=ROWS))
                text(a, "body-search", 2, target, "body", "second")
                text(a, "title-search", 3, target, "title", "shared")
                snapshot(a, "encrypted", target, EXPECTED, list(EXPECTED))
                snapshot(a, "same-key", other, {"shared": PEER}, list(EXPECTED), (0, 1))
                policies(a, parent, target, bucket, index, peer)
                result = a.call("remove-body", 0, "UpdateMetadataConfiguration", dict(target, delete=REMOVE))
                require(result["indexArn"] == arn, "Removed text field on another index")
                fields(a, "retained-fields", target, arn, [TITLE])
                text(a, "body-disabled", 1, target, "body", None)
                text(a, "title-still-active", 2, target, "title", "shared")
                snapshot(a, "preserved", target, EXPECTED, list(EXPECTED))
            inventory(a, "only-sibling", 3, [peer])
            a.call("deleted", 1, "GetIndex", target, 404)
            second = vector("second", [8.0, 0.0], "sibling")
            a.call("write-to-survivor", 0, "PutVectors", dict(other, vectors=[second]))
            snapshot(a, "survivor", other, {"shared": PEER, "second": second}, list(EXPECTED))
        inventory(a, "unused", 2, [])
    require(a.call("removed", 1, "ListVectorBuckets", dict(prefix=a.name))["vectorBuckets"] == [],
            "Encrypted bucket remains visible after deletion")


def complete(data):
    return activity.validate(data, CASE, PREFIX, exercise)


if __name__ == "__main__":
    sys.exit(activity.main(CASE, __doc__, PREFIX, exercise, complete))
