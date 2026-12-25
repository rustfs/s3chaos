"""Drive the real SDK serializers against a shared in-memory vector catalog."""

from contextlib import ExitStack, closing, redirect_stderr
from copy import deepcopy
import io
import json
import math
from pathlib import Path
import signal
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit

import boto3

from protocol import qualification
from . import lifecycle as case
from .recall import Interrupts
from .test_smoke import client_with_vectors


class Catalog:
    def __init__(self):
        self.buckets = {}
        self.indexes = {}
        self.tags = {}
        self.cursors = {}
        self.queries = {}
        self.count = 0

    def __call__(self, model, params, **kwargs):
        self.count += 1
        url = urlsplit(params["url"])
        body = json.loads(params["body"] or b"{}")
        result = self.execute(model.name, body, url)
        code = result if isinstance(result, int) else 200
        if code != 200:
            error = {400: "ValidationException", 403: "AccessDeniedException",
                     404: "NotFoundException", 409: "ConflictException"}[code]
            result = dict(Error={"Code": error})
        return SimpleNamespace(status_code=code), dict(result, ResponseMetadata=dict(
            HTTPStatusCode=code, RequestId=f"request-{self.count}", RetryAttempts=0))

    def execute(self, op, body, url):
        name = body.get("vectorBucketName")
        arn = f"arn:aws:s3vectors:us-east-1::bucket/{name}"
        if op == "CreateVectorBucket":
            if name in self.buckets:
                return 409
            self.tags[arn] = body["tags"]
            self.buckets[name] = dict(vectorBucketName=name, vectorBucketArn=arn,
                                      defaultIndexMode="ENHANCED", generation=self.count)
            return dict(vectorBucketArn=arn)
        if op == "ListVectorBuckets":
            anchor, generation = self.cursors.get(body.get("nextToken"), ("", 0))
            if anchor in self.buckets and self.buckets[anchor]["generation"] != generation:
                return 400
            names = sorted(n for n in self.buckets if n.startswith(body["prefix"]) and n > anchor)
            page = dict(vectorBuckets=[self.buckets[n] for n in names[:body["maxResults"]]])
            if len(names) > body["maxResults"]:
                token = str(self.count)
                self.cursors[token] = names[0], self.buckets[names[0]]["generation"]
                page.update(nextToken=token)
            return page
        if url.path.startswith("/tags/"):
            tags = self.tags[unquote(url.path[6:])]
            if op == "ListTagsForResource":
                return dict(tags=tags.copy())
            if op == "TagResource":
                tags.update(body["tags"])
            else:
                for key in parse_qs(url.query)["tagKeys"]:
                    tags.pop(key, None)
            return {}
        if name not in self.buckets:
            return 404
        bucket = self.buckets[name]
        if op == "GetVectorBucket":
            return dict(vectorBucket=bucket)
        if op == "DeleteVectorBucket":
            if name in self.indexes:
                return 409
            del self.buckets[name], self.tags[arn]
            return {}
        if op == "PutVectorBucketDefaultIndexMode":
            bucket["defaultIndexMode"] = body["defaultIndexMode"]
            return {}
        if op == "GetVectorBucketPolicy":
            return dict(policy=bucket["policy"]) if "policy" in bucket else 404
        if op == "PutVectorBucketPolicy":
            bucket["policy"] = body["policy"]
            return {}
        if op == "DeleteVectorBucketPolicy":
            del bucket["policy"]
            return {}
        if op == "ListIndexes":
            return dict(indexes=[entry["info"] for key, entry in self.indexes.items() if name == key])
        index = arn + "/index/" + body["indexName"]
        if op == "CreateIndex":
            info = dict(body, indexArn=index, indexMode=bucket["defaultIndexMode"])
            self.tags[index] = info.pop("tags")
            self.indexes[name] = dict(info=info, rows={}, generation=self.count)
            return dict(indexArn=index)
        if name not in self.indexes:
            return 404
        if "policy" in bucket:
            rule = json.loads(bucket["policy"])["Statement"][0]
            if rule["Resource"] == index and "s3vectors:" + op in rule["Action"]:
                return 403
        entry = self.indexes[name]
        info, rows = entry["info"], entry["rows"]
        if op == "GetIndex":
            return dict(index=info)
        if op == "DeleteIndex":
            del self.indexes[name], self.tags[index]
        elif op == "UpdateIndexMode":
            info["indexMode"] = body["indexMode"]
        elif op == "UpdateMetadataConfiguration":
            fields = [dict(f, status="ACTIVE") for f in body["add"]["textSearchConfigurations"]]
            info["metadataConfiguration"] = dict(textSearchConfigurations=fields)
            return dict(indexArn=index)
        elif op == "PutVectors":
            rows.update((r["key"], r) for r in body["vectors"])
        elif op == "DeleteVectors":
            for key in body["keys"]:
                rows.pop(key, None)
        elif op == "GetVectors":
            return dict(vectors=[rows[k] for k in body["keys"] if k in rows])
        elif op == "ListVectors":
            return dict(vectors=list(rows.values()))
        elif op == "QueryVectors":
            if "nextToken" in body:
                generation, rest = self.queries[body["nextToken"]]
                if generation != entry["generation"]:
                    return 400
                return dict(distanceMetric=info["distanceMetric"], vectors=rest)
            group = body.get("filter", {}).get("group", {}).get("$eq")
            matches = [dict(key=k, metadata=r["metadata"], distance=math.dist(
                r["data"]["float32"], body["queryVector"]["float32"])) for k, r in rows.items()
                       if not group or r["metadata"]["group"] == group]
            matches.sort(key=lambda m: m["distance"])
            page = dict(distanceMetric=info["distanceMetric"], vectors=matches[:100])
            if len(matches) > 100:
                token = f"query-{self.count}"
                self.queries[token] = entry["generation"], matches[100:]
                page["nextToken"] = token
            return page
        else:
            raise AssertionError(op)
        return {}


def archive(backend):
    with ExitStack() as stack, redirect_stderr(io.StringIO()):
        sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
        nodes = [stack.enter_context(closing(sdk.client("s3vectors", endpoint_url=f"http://node{i}:9000")))
                 for i in range(4)]
        for node in nodes:
            node.meta.events.register_last("before-call.s3vectors", backend)
        report = dict(case=case.CASE, status="failed")
        case.run(nodes, report)
        return json.loads(json.dumps(report))


class LifecycleTests(unittest.TestCase):
    def test_cross_node_round_trip_and_evidence(self):
        catalog = Catalog()
        result = archive(catalog)
        self.assertEqual(result["status"], "passed", (result.get("failure"), result["requests"][-5:]))
        self.assertTrue(case.complete(result))
        self.assertEqual((catalog.buckets, catalog.indexes, catalog.tags), ({}, {}, {}))
        self.assertEqual(len({r["operation"] for r in result["requests"]}), 22)
        self.assertEqual(len(result["resources"]), 8)
        for index in range(len(result["requests"])):
            with self.subTest(index=index):
                receipts = result["requests"]
                self.assertFalse(case.complete(dict(result, requests=receipts[:index] + receipts[index+1:])))
                corrupted = receipts.copy()
                corrupted[index] = dict(receipts[index], body_sha256="0"*64)
                self.assertFalse(case.complete(dict(result, requests=corrupted)))
        for change in (dict(request_id=""), dict(node="http://other"), dict(retries=1),
                       dict(body_sha256="0"*64), dict(method="GET"), dict(path="/PutVectors"),
                       dict(end_ns=1), dict(outcome="unknown")):
            changed = deepcopy(result)
            changed["requests"][0].update(change)
            self.assertFalse(case.complete(changed))
        for change in (dict(cleanup="failed"), dict(deleted_status=200), dict(ownership_tag={}),
                       dict(arn=result["resources"][0]["arn"])):
            changed = deepcopy(result)
            changed["resources"][-1].update(change)
            self.assertFalse(case.complete(changed))
        changed = deepcopy(result)
        untag = next(r for r in changed["requests"] if r["operation"] == "UntagResource")
        untag.pop("query_sha256")
        self.assertFalse(case.complete(changed))
        changed = deepcopy(result)
        changed["resources"][0]["create"]["request_id"] = None
        self.assertFalse(case.complete(changed))
        changed = deepcopy(result)
        changed["checks"]["new_index"]["result"][0]["rows"][0]["metadata"]["group"] = "stale"
        self.assertFalse(case.complete(changed))
        changed = deepcopy(result)
        denied = next(r for r in changed["requests"] if r["http_status"] == 403)
        denied.update(http_status=200, outcome="acknowledged", error_code=None)
        self.assertFalse(case.complete(changed))
        self.assertFalse(case.complete(dict(result, endpoints=result["endpoints"][:3])))
        self.assertFalse(case.complete(dict(result, checks={})))

    def test_catalog_requires_all_four_nodes_and_complete_evidence(self):
        entry = qualification.catalog()[case.CASE]
        self.assertEqual(entry["nodes"], 4)
        self.assertNotIn("S3CHAOS_VECTOR_BUCKET", entry["env"])
        result = archive(Catalog())
        path = Path("lifecycle.json")
        summary = qualification.review(entry, path, 0, document=result)
        self.assertEqual(summary["status"], "passed")
        self.assertEqual(summary["passed"], len(result["checks"]))
        result["checks"].pop("query_revoked")
        self.assertEqual(qualification.review(entry, path, 0, document=result)["status"], "incomplete")

    def test_stale_or_missing_data_fails_and_removes_owned_resources(self):
        for defect in ("leak", "ranking", "denial", "cursor", "revocation", "stale", "resume"):
            backend = Catalog()
            execute = backend.execute

            def broken(op, body, url):
                response = execute(op, body, url)
                if defect == "leak" and op == "ListVectors" and response == {"vectors": []}:
                    return dict(vectors=case.ORIGINAL)
                if defect == "ranking" and op == "QueryVectors" and isinstance(response, dict):
                    response["vectors"].reverse()
                if defect == "denial" and response == 403:
                    return {}
                if op == "QueryVectors" and "nextToken" in body:
                    if (defect == "revocation" and response == 403) or (defect == "stale" and response == 400):
                        return {}
                    if defect == "resume" and isinstance(response, dict):
                        response["vectors"].clear()
                if defect == "cursor" and op == "ListVectorBuckets" and "nextToken" in body:
                    return dict(vectorBuckets=[], nextToken=body["nextToken"])
                return response

            with self.subTest(defect=defect), patch.object(backend, "execute", side_effect=broken):
                result = archive(backend)
                self.assertEqual(result["status"], "failed")
                self.assertEqual(result["failure"]["error"], "VectorMismatch")
                self.assertEqual((backend.buckets, backend.indexes, backend.tags), ({}, {}, {}))

    def test_bucket_cleanup_rechecks_ownership_and_preserves_original_failure(self):
        client = client_with_vectors()
        report = {"resources": []}
        with redirect_stderr(io.StringIO()), self.assertRaisesRegex(ValueError, "case failed"):
            with case.temporary_bucket(client, "temporary", report) as bucket:
                client.tag_resource(resourceArn=bucket["arn"], tags={"s3chaos-owner": "foreign"})
                raise ValueError("case failed")
        client.delete_vector_bucket.assert_not_called()
        self.assertEqual(report["resources"][0]["cleanup"], "failed")

    def test_lost_create_response_is_reconciled_using_the_exact_tag(self):
        client = client_with_vectors()
        create = client.create_vector_bucket.side_effect

        def lost(**params):
            create(**params)
            raise TimeoutError()

        client.create_vector_bucket.side_effect = lost
        report = {"resources": []}
        with redirect_stderr(io.StringIO()), self.assertRaises(TimeoutError):
            with case.temporary_bucket(client, "temporary", report):
                self.fail("Lost create response")
        client.delete_vector_bucket.assert_called_once_with(vectorBucketName="temporary")
        self.assertEqual(report["resources"][0]["cleanup"], "passed")

    def test_conflicting_create_never_removes_existing_bucket(self):
        client = client_with_vectors()
        conflict = RuntimeError()
        conflict.response = {"ResponseMetadata": {"HTTPStatusCode": 409}}
        client.create_vector_bucket.side_effect = conflict
        report = {"resources": []}
        with redirect_stderr(io.StringIO()), self.assertRaises(RuntimeError):
            with case.temporary_bucket(client, "occupied", report):
                self.fail("Unexpected bucket creation")
        client.get_vector_bucket.assert_not_called()
        client.delete_vector_bucket.assert_not_called()
        self.assertEqual(report["resources"][0]["cleanup"], "creation_conflict")

    def test_interrupt_during_create_reconciles_before_exit(self):
        client = client_with_vectors()
        interrupts = Interrupts()
        create = client.create_vector_bucket.side_effect

        def interrupted(**params):
            interrupts.handle(signal.SIGTERM, None)
            return create(**params)

        client.create_vector_bucket.side_effect = interrupted
        report = {"resources": []}
        with redirect_stderr(io.StringIO()), self.assertRaises(KeyboardInterrupt):
            with case.temporary_bucket(client, "interrupted", report, interrupts):
                self.fail("Interrupted bucket creation")
        client.delete_vector_bucket.assert_called_once_with(vectorBucketName="interrupted")
        self.assertEqual(report["resources"][0]["cleanup"], "passed")
