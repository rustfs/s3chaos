"""Race deletion against writers and creation, then verify isolated replacement resources."""

from contextlib import ExitStack
from datetime import datetime
import sys
from uuid import uuid4

from . import activity
from .concurrency import READ, snapshot
from .controls import check_tags
from .qualification import cleanup_index, require
from .serial_evidence import require as verify
from .smoke import check_vectors, failure, recover_ownership, same_value, vector
from .text_search import ADD, FIELD


CASE = "vectors-retirement"
PREFIX = "s3chaos-vd-"
OLD_SIZE = 4097
OLD_KEYS = ["row-0000", "row-4096", "late"]
FRESH = vector("row-0000", [13.0, 0.0], "fresh")
LATE = vector("late", [6.0, 0.0], "late")
INDEX = "papers"


def original(i):
    return dict(key=f"row-{i:04}", data={"float32": [float(i), 1.0]}, metadata={"body": "cedar"})


def bucket_pages(a, first):
    listing = dict(prefix=a.name, maxResults=1)
    with a.fixture(2, suffix="-c") as last:
        page = a.call("bucket-first", 0, "ListVectorBuckets", listing, issue="bucket-1")
        with a.fixture(1, suffix="-b") as middle:
            second = a.call("bucket-next", 1, "ListVectorBuckets", listing, resume="bucket-1", issue="bucket-2")
            third = a.call("bucket-final", 2, "ListVectorBuckets", listing, resume="bucket-2")
            seen = page["vectorBuckets"] + second["vectorBuckets"] + third["vectorBuckets"]
            complete = a.call("current-buckets", 3, "ListVectorBuckets", dict(prefix=a.name))["vectorBuckets"]
            require(same_value(seen, complete), "Bucket continuation diverged from a fresh listing")
            for n, (bucket, row) in enumerate(zip((first, middle, last), seen, strict=True)):
                info = a.call(f"lookup-{n}", (n+1) % 4, "GetVectorBucket", dict(vectorBucketName=bucket["bucket"]))
                require(row["vectorBucketName"] == bucket["bucket"] and row["vectorBucketArn"] == bucket["arn"]
                        and all(info["vectorBucket"][k] == row[k] for k in ("vectorBucketName", "vectorBucketArn",
                                                                          "creationTime")),
                        "Bucket page differs from individual lookup")
    return seen[0]["creationTime"]


def index_pages(a):
    listing = dict(vectorBucketName=a.name, maxResults=1, prefix="catalog-")
    with ExitStack() as stack:
        stable = [stack.enter_context(a.fixture(i % 4, f"catalog-{2*i+1:02}")) for i in range(6)]
        seen = []
        for i, expected in enumerate(stable):
            # Insert an even name ahead of the cursor and remove it after it becomes the page anchor.
            with a.fixture((i+2) % 4, f"catalog-{2*i+2:02}") as transient:
                first = a.call(f"page-{i}", i % 4, "ListIndexes", listing, resume=f"tail-{i-1}" if i else None,
                               issue=f"stable-{i}")
                second = a.call(f"anchor-{i}", (i+1) % 4, "ListIndexes", listing, resume=f"stable-{i}",
                                issue=f"tail-{i}" if i+1 < len(stable) else None)
                for entry, reply in ((expected, first), (transient, second)):
                    row, = reply["indexes"]
                    require(row["indexName"] == entry["index"] and row["indexArn"] == entry["arn"]
                            and row["vectorBucketName"] == a.name, "Index page returned the wrong resource")
                seen.extend(first["indexes"])
        require(same_value(a.call("surviving-indexes", 3, "ListIndexes", dict(vectorBucketName=a.name))["indexes"],
                           seen), "A stable index was skipped, repeated or changed during listing")


def check_build(a, phase, node, target, arn):
    info = a.call(phase, node, "GetIndex", target)["index"]
    require(info["indexArn"] == arn and info["metadataConfiguration"]["textSearchConfigurations"]
            == [dict(FIELD, status="BUILDING")], "No in-progress build observed", phase=phase)


def replace_build(a):
    target = dict(vectorBucketName=a.name, indexName=INDEX)

    def retire(params):
        check_build(a, "before-delete", 3, params, old["arn"])
        a.group("delete-and-write", (0, "DeleteIndex", params),
                (2, "PutVectors", dict(params, vectors=[LATE]), (200, 404)))

    with a.fixture(0, INDEX, retire=retire) as old:
        for offset in range(0, OLD_SIZE, 500):
            rows = [original(i) for i in range(offset, min(offset+500, OLD_SIZE))]
            a.call(f"batch-{offset}", 0, "PutVectors", dict(target, vectors=rows))
        sample = {r["key"]: r for r in (original(0), original(OLD_SIZE-1))}
        get = dict(target, keys=OLD_KEYS, **READ)
        change, reading = a.group("activate-with-reader", (1, "UpdateMetadataConfiguration", dict(target, add=ADD)),
                                  (2, "GetVectors", get))
        require(change["response"]["indexArn"] == old["arn"], "Wrong index after starting text build")
        check_vectors("Concurrent GetVectors", reading["response"]["vectors"], sample)
        check_build(a, "during-build", 3, target, old["arn"])
        query = dict(target, topK=2, queryTexts=[dict(metadataKey="body", text="cedar")])
        a.call("unavailable-text", 2, "QueryVectors", query, 400)
        check_vectors("Building GetVectors", a.call("during-read", 3, "GetVectors", get)["vectors"], sample)
    with a.fixture(1, INDEX) as fresh:
        info = a.call("replacement", 2, "GetIndex", target)["index"]
        require(info["indexArn"] == fresh["arn"] and not info.get("metadataConfiguration", {}).get(
            "textSearchConfigurations"), "Recreated index inherited a build")
        snapshot(a, "empty", target, {}, OLD_KEYS, (3,))
        a.call("new-row", 2, "PutVectors", dict(target, vectors=[FRESH]))
        a.call("unconfigured-text", 3, "QueryVectors", query, 400)
        snapshot(a, "replacement", target, {FRESH["key"]: FRESH}, OLD_KEYS)
        check_tags(a, "replacement-owner", 0, fresh)
        # Listing after other catalog activity must still show only the replacement generation.
        entries = a.call("replacement-inventory", 3, "ListIndexes", dict(vectorBucketName=a.name))["indexes"]
        require(len(entries) == 1 and entries[0]["indexArn"] == fresh["arn"]
                and entries[0]["creationTime"] == info["creationTime"], "Replacement inventory mismatch")


def bucket_race(a, parent, bucket):
    if a.nodes is not None:
        a.data["contender_owner"] = uuid4().hex
    owner = a.data["contender_owner"]
    verify(len(owner) == 32 and all(c in "0123456789abcdef" for c in owner))
    tags = {"s3chaos-owner": owner}
    name = "contender"
    target = dict(parent, indexName=name)
    arn = bucket["arn"] + "/index/" + name
    if a.nodes is not None:
        print(f"S3 Vectors bucket={a.name} index={name} s3chaos-owner={owner}", file=sys.stderr, flush=True)
    try:
        creation = dict(target, dataType="float32", distanceMetric="euclidean", dimension=2, tags=tags)
        delete, create = a.group("bucket-vs-index", (0, "DeleteVectorBucket", parent, (200, 409)),
                                 (1, "CreateIndex", creation, (200, 404)))
        if delete["http_status"] == 200:
            require(create["http_status"] == 404, "Index published after bucket deletion")
            a.call("no-orphan", 2, "GetIndex", target, 404)
            return
        require(create["http_status"] == 200 and create["response"]["indexArn"] == arn,
                "Failed bucket deletion did not leave a usable index")
        entry = dict(index=name, arn=arn, ownership_tag=tags, cleanup="not_attempted",
                     create=dict(http_status=200, request_id=create["request_id"]))
        if a.nodes is not None:
            a.data["resources"].append(entry)
        check_tags(a, "creation-owner", 3, entry)
        a.call("winner-write", 0, "PutVectors", dict(target, vectors=[LATE]))
        snapshot(a, "winner", target, {LATE["key"]: LATE}, OLD_KEYS, (2,))
        require(a.call("winner-lookup", 1, "GetIndex", target)["index"]["indexArn"] == arn, "Lost index")
        check_tags(a, "winner-owner", 1, entry)
        a.call("winner-delete", 1, "DeleteIndex", target)
        a.call("winner-absent", 1, "GetIndex", target, 404)
        entry.update(cleanup="passed", deleted_status=404)
        if a.nodes is None:
            verify(same_value(next(a.resources), entry))
        require(a.call("winner-bucket", 0, "GetVectorBucket", parent)["vectorBucket"]["vectorBucketArn"]
                == bucket["arn"], "Wrong surviving bucket")
        check_tags(a, "winner-bucket-owner", 0, bucket)
        a.call("winner-bucket-delete", 0, "DeleteVectorBucket", parent)
    except Exception:
        if a.nodes is not None:
            # If either acknowledgement was lost, only clean up resources with our own exact tag.
            try:
                client = a.nodes[0]
                cleanup_index(client, target, dict(ownership_tag=tags), f"bucket/{a.name}/index/{name}")
                if recover_ownership(client, client.get_vector_bucket, parent, "vectorBucket", "vectorBucketArn",
                                     f"bucket/{a.name}", bucket["ownership_tag"]) == "owned":
                    client.delete_vector_bucket(**parent)
            except Exception as exc:
                a.data["cleanup_failure"] = failure("contender", exc)
        raise


def exercise(a):
    parent = dict(vectorBucketName=a.name)
    with a.fixture(0, retire=lambda params: bucket_race(a, params, bucket)) as bucket:
        created = bucket_pages(a, bucket)
        index_pages(a)
        replace_build(a)
    with a.fixture(3) as fresh:
        info = a.call("new-bucket", 1, "GetVectorBucket", parent)["vectorBucket"]
        require(info["vectorBucketArn"] == fresh["arn"] and info["defaultIndexMode"] == "ENHANCED"
                and datetime.fromisoformat(info["creationTime"]) > datetime.fromisoformat(created),
                "Recreated bucket did not acquire a fresh creation time and default configuration")
        check_tags(a, "new-bucket-tags", 2, fresh)
        require(a.call("fresh-inventory", 0, "ListIndexes", parent)["indexes"] == [], "Inherited old indexes")
        with a.fixture(2, INDEX):
            target = dict(parent, indexName=INDEX)
            a.call("write-fresh", 3, "PutVectors", dict(target, vectors=[FRESH]))
            snapshot(a, "fresh", target, {FRESH["key"]: FRESH}, OLD_KEYS)
    require(a.call("empty-prefix", 2, "ListVectorBuckets", dict(prefix=a.name))["vectorBuckets"] == [],
            "A deleted bucket remains in the inventory")


def complete(data):
    return activity.validate(data, CASE, PREFIX, exercise)


if __name__ == "__main__":
    sys.exit(activity.main(CASE, __doc__, PREFIX, exercise, complete))
