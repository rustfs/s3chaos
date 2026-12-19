"""Verify text backfill, BM25 ranking, hybrid fusion and removal on a populated index."""

import math
import time

from .smoke import (VectorMismatch, check_absent, check_contents, check_query, check_status, expect_error,
                    same_value, vector)


FIELD = {"metadataKey": "body", "language": "en"}
ADD = {"textSearchConfigurations": [FIELD]}
REMOVE = {"textSearchConfigurations": [{"metadataKey": "body"}]}


def record(key, position, text, group="included"):
    row = vector(key, [float(position)], group)
    row["metadata"]["body"] = text
    return row


def text_request(arn, term):
    return {"indexArn": arn, "queryTexts": [{"metadataKey": "body", "text": term}],
            "filter": {"group": {"$eq": "included"}}, "topK": 2,
            "returnScores": True, "returnMetadata": True, "returnDistance": True}


def field_status(client, arn):
    info = check_status(client.get_index(indexArn=arn))["index"]
    metadata = info["metadataConfiguration"]
    if info["indexArn"] != arn or metadata.get("nonFilterableMetadataKeys") != ["body"]:
        raise VectorMismatch("GetIndex changed the index or the non-filterable keys")
    fields = metadata.get("textSearchConfigurations", [])
    if fields == []:
        return None
    for state in ("BUILDING", "ACTIVE"):
        if fields == [FIELD | {"status": state}]:
            return state
    raise VectorMismatch("Unexpected text search configuration")


def wait_active(client, arn, deadline):
    polls = 0
    while True:
        state = field_status(client, arn)
        polls += 1
        if state == "ACTIVE":
            return polls
        if state != "BUILDING":
            raise VectorMismatch("Text configuration disappeared during build")
        if time.monotonic() >= deadline:
            raise TimeoutError("Text index did not become ACTIVE")
        time.sleep(0.5)


def check_results(reply, expected, keys, hybrid=False):
    rows = check_status(reply)["vectors"]
    if ("nextToken" in reply or reply.get("distanceMetric") != "euclidean"
            or [r["key"] for r in rows] != keys):
        raise VectorMismatch("Incorrect full-text or hybrid ranking", expected_keys=keys)
    scores = []
    for row in rows:
        key = row["key"]
        if not same_value(row.get("metadata"), expected[key]["metadata"]):
            raise VectorMismatch("Incorrect text search metadata", key=key)
        score = row["scores"]
        bm25 = score["bm25Scores"]
        if (len(bm25) != 1 or bm25[0]["metadataKey"] != "body" or type(bm25[0]["score"]) not in (float, int)
                or not math.isfinite(bm25[0]["score"]) or bm25[0]["score"] <= 0):
            raise VectorMismatch("Missing or invalid BM25 field score", key=key)
        scores.append(bm25[0]["score"])
        if hybrid:
            # y-both is second on both lists. a-text is first on the text list only.
            fused = 2 / 62 if key == "y-both" else 1 / 61
            if not math.isclose(score["fused"], fused, abs_tol=1e-7):
                raise VectorMismatch("Incorrect reciprocal rank fusion", key=key)
        elif "fused" in score:
            raise VectorMismatch("Unexpected fused score for a text-only result")
        if hybrid and key == "y-both":
            if not same_value(row["distance"], 1.0) or not same_value(score["vectorDistance"], 1.0):
                raise VectorMismatch("Incorrect hybrid vector distance")
        elif "distance" in row or "vectorDistance" in score:
            raise VectorMismatch("A text-only match returned a vector distance", key=key)
    if not hybrid and len(scores) > 1 and scores[0] <= scores[1]:
        raise VectorMismatch("Full-text relevance scores do not explain the ordering")
    return scores


def verify_search(client, arn, expected):
    if field_status(client, arn) != "ACTIVE":
        raise VectorMismatch("Text index is not ACTIVE")
    results = {}
    for term, keys in [("amber", []), ("ochre", []), ("cedar", ["new"]), ("EMBER", ["a-text", "y-both"])]:
        query = text_request(arn, term)
        results[term] = check_results(client.query_vectors(**query), expected, keys)
    hybrid = text_request(arn, "EMBER") | {"queryVector": {"float32": [0.0]}}
    results["hybrid"] = check_results(client.query_vectors(**hybrid), expected, ["y-both", "a-text"], True)
    if results["hybrid"] != results["EMBER"][::-1]:
        raise VectorMismatch("Hybrid query changed the text relevance scores")
    projected = check_status(client.query_vectors(**(hybrid | {"returnScores": False, "returnMetadata": False})))
    if ("nextToken" in projected or [r["key"] for r in projected["vectors"]] != ["y-both", "a-text"]
            or any("scores" in r or "metadata" in r for r in projected["vectors"])):
        raise VectorMismatch("Hybrid projection changed ranks or exposed extra fields")
    return results


def text_rows(background_rows=8193):
    # RustFS limits one text backfill batch to 4096 rows. Fill several batches to observe live changes.
    rows = [record("z-near", 0, "stone"), record("y-both", 1, "amber"), record("a-text", 30, "ember ember"),
            record("gone", 3, "ochre"), record("excluded", 0, "ember ember ember", "excluded")]
    rows.extend(record(f"doc-{i}", 10, "sand", "background") for i in range(background_rows))
    return rows


def text_lifecycle(nodes, target, arn, report, restart, *, background_rows=8193, timeout=600):
    client = nodes[0]
    rows = text_rows(background_rows)
    for offset in range(0, len(rows), 500):
        check_status(client.put_vectors(**target, vectors=rows[offset:offset+500]))
    expected = {row["key"]: row for row in rows}
    report["before"] = check_contents(client, target, expected)
    inactive = text_request(arn, "amber")
    invalid = client.exceptions.ValidationException
    report["before_config_status"] = expect_error(client.query_vectors, invalid, 400, **inactive)
    report["mixed_update_status"] = expect_error(client.update_metadata_configuration, invalid, 400,
                                                  indexArn=arn, add=ADD, delete=REMOVE)
    if field_status(client, arn) is not None:
        raise VectorMismatch("Rejected metadata update changed the index")
    builds = report["builds"] = []
    for cycle in range(2):
        started = time.monotonic()
        result = check_status(client.update_metadata_configuration(**target, add=ADD))
        if result.get("indexArn") != arn:
            raise VectorMismatch("UpdateMetadataConfiguration returned an unrelated ARN")
        initial = field_status(client, arn)
        build = {"initial": initial}
        builds.append(build)
        if cycle == 0:
            # Distinguish a rapid build from a verified overlap with writes.
            check_query(client.query_vectors(**target, topK=1, queryVector={"float32": [0.0]},
                                             returnMetadata=True, returnDistance=True,
                                             filter={"group": {"$eq": "included"}}),
                        "euclidean", [("z-near", 0.0)], expected["z-near"]["metadata"])
            updated = [record("y-both", 1, "ember"), record("new", 50, "cedar")]
            check_status(nodes[-1].put_vectors(**target, vectors=updated))
            check_status(nodes[-1].delete_vectors(**target, keys=["gone"]))
            del expected["gone"]
            expected.update({r["key"]: r for r in updated})
            build["after_mutations"] = field_status(client, arn)
            if initial != "BUILDING" or build["after_mutations"] != "BUILDING":
                report["inconclusive"] = "BUILDING did not surround all mutations"
        build["active_polls"] = wait_active(client, arn, started + timeout)
        build.update(final="ACTIVE", elapsed_seconds=time.monotonic()-started)
        build["search"] = verify_search(client, arn, expected)
        if cycle == 0:
            result = check_status(client.update_metadata_configuration(indexArn=arn, delete=REMOVE))
            if result["indexArn"] != arn or field_status(client, arn) is not None:
                raise VectorMismatch("Text configuration remained after removal")
            report["removed_status"] = expect_error(client.query_vectors, invalid, 400, **text_request(arn, "ember"))
            report["after_removal"] = check_contents(client, target, expected)
    restart()
    report["nodes"] = [{"endpoint": node.meta.endpoint_url, "search": verify_search(node, arn, expected),
                        "deleted_absent": check_absent(node, target, ["gone"]),
                        "integrity": check_contents(node, target, expected)} for node in nodes]
