"""Exercise real SDK serialization and check rejection of inconsistent archived vector evidence."""

from contextlib import ExitStack, closing, redirect_stderr
from copy import deepcopy
import io
import json
from threading import Lock, current_thread, main_thread
from urllib.parse import parse_qs, unquote
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import time
import unittest

import boto3
from botocore.awsrequest import AWSResponse

from . import activity, concurrency, controls, retirement, sessions
from .test_lifecycle import Catalog
from .smoke import VectorMismatch


class ConcurrentCatalog(Catalog):
    def __init__(self):
        super().__init__()
        self.lock = Lock()

    def __call__(self, **kwargs):
        if current_thread() is not main_thread():
            time.sleep(.01)
        with self.lock:
            return super().__call__(**kwargs)

    def execute(self, op, body, url):
        name = body.get("vectorBucketName")
        if op == "CreateIndex" and name in self.indexes:
            return 409
        if op == "ListVectorBuckets":
            body.setdefault("maxResults", 500)
        reply = super().execute(op, body, url)
        if op == "QueryVectors" and isinstance(reply, dict):
            rows = sorted(reply["vectors"], key=lambda row: (row["distance"], row["key"]))
            reply["vectors"] = rows[:body["topK"]]
        return reply


class ControlsCatalog(ConcurrentCatalog):
    def __init__(self):
        super().__init__()
        self.tables = {}

    def execute(self, op, body, url):
        name = body.get("vectorBucketName")
        if op == "CreateVectorBucket":
            result = super().execute(op, body, url)
            self.buckets[name]["encryptionConfiguration"] = body.get("encryptionConfiguration")
            return result
        if op == "ListIndexes":
            return dict(indexes=[self.tables[k][name]["info"] for k in sorted(self.tables)])
        arn = body.get("indexArn", unquote(url.path[6:]) if url.path.startswith("/tags/") else "")
        if "/index/" in arn:
            name, index = arn.split(":bucket/")[1].split("/index/")
            body = dict(body, vectorBucketName=name, indexName=index)
        if "indexName" not in body:
            return super().execute(op, body, url)
        index = body["indexName"]
        self.indexes = self.tables.get(index, {})
        if op == "CreateIndex":
            result = super().execute(op, body, url)
            self.tables[index] = self.indexes
            self.indexes[name]["info"].update(creationTime="2026-01-01T00:00:00Z",
                                             encryptionConfiguration=controls.ENCRYPTION)
            return result
        if index not in self.tables:
            return 404
        if op == "DeleteIndex":
            del self.tables[index]
        entry = self.indexes[name]
        info, rows = entry["info"], entry["rows"]
        if "policy" in self.buckets[name]:
            rule = json.loads(self.buckets[name]["policy"])["Statement"][0]
            if rule["Resource"] == info["indexArn"] and "s3vectors:" + op in rule["Action"]:
                if "Condition" not in rule or self.tags[info["indexArn"]].get("project") == "private":
                    return 403
                if op == "QueryVectors":
                    original = self.buckets[name].pop("policy")
                    try:
                        return super().execute(op, body, url)
                    finally:
                        self.buckets[name]["policy"] = original
        if op == "UpdateMetadataConfiguration" and "delete" in body:
            metadata = info["metadataConfiguration"]
            metadata["textSearchConfigurations"] = [f for f in metadata["textSearchConfigurations"]
                                                    if f["metadataKey"] != "body"]
            return dict(indexArn=info["indexArn"])
        if op == "QueryVectors" and "queryTexts" in body:
            field = body["queryTexts"][0]["metadataKey"]
            if not any(f["metadataKey"] == field for f in info["metadataConfiguration"]["textSearchConfigurations"]):
                return 400
            score = dict(bm25Scores=[dict(metadataKey=field, score=1.0)])
            return dict(distanceMetric="euclidean",
                        vectors=[dict(key=row["key"], metadata=row["metadata"], scores=score)
                                 for row in rows.values() if row["metadata"][field] == "river"])
        return super().execute(op, body, url)


class SessionsCatalog(ControlsCatalog):
    def __init__(self):
        super().__init__()
        self.claims = {}
        self.who = None

    def issue(self, request, **kwargs):
        fields = parse_qs(request.body)
        role = fields["RoleSessionName"][0].removeprefix("vectors-")
        self.claims[role] = json.loads(fields["Policy"][0])["Statement"][0]
        expires = (datetime.now(timezone.utc) + timedelta(seconds=900)).isoformat()
        body = (f"<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>access-{role}</AccessKeyId>"
                f"<SecretAccessKey>private-credential</SecretAccessKey><SessionToken>session-token</SessionToken>"
                f"<Expiration>{expires}</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>")

        class Raw:
            def stream(self):
                yield body.encode()

        return AWSResponse(request.url, 200, {"x-amz-request-id": f"granted-{role}"}, Raw())

    def client(self, service, **kwargs):
        sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture")
        client = sdk.client(service, **kwargs)
        if service == "sts":
            client.meta.events.register("before-send.sts.AssumeRole", self.issue)
        else:
            def session(**event):
                self.who = kwargs["aws_access_key_id"].removeprefix("access-")
                try:
                    return self(**event)
                finally:
                    self.who = None

            client.meta.events.register_last("before-call.s3vectors", session)
        return client

    def execute(self, op, body, url):
        if not self.who:
            return super().execute(op, body, url)
        grant = self.claims[self.who]
        if "s3vectors:" + op not in grant["Action"] or not grant["Resource"].endswith("/" + body.get("indexName", "")):
            return 403
        if self.who == "tagged" and self.tags[grant["Resource"]].get("project") != "research":
            return 403
        if op == "QueryVectors" and "s3vectors:GetVectors" not in grant["Action"] and (
                body.get("returnMetadata") or body.get("queryTexts")):
            return 403
        reply = super().execute(op, body, url)
        if isinstance(reply, dict) and op == "QueryVectors" and not body.get("returnMetadata"):
            for row in reply["vectors"]:
                del row["metadata"]
        if op == "ListVectors" and body["maxResults"] == 1:
            if "nextToken" not in body:
                return dict(vectors=reply["vectors"][:1], nextToken="private-cursor")
            if self.who != "read":
                return 400
            return dict(vectors=reply["vectors"][1:])
        return reply


class RetirementCatalog(ControlsCatalog):
    def __init__(self, delete_first):
        super().__init__()
        self.delete_first = delete_first
        self.index_cursors = {}

    def __call__(self, **kwargs):
        op = kwargs["model"].name
        if current_thread() is not main_thread() and op == ("CreateIndex" if self.delete_first else "DeleteVectorBucket"):
            time.sleep(.01)
        return super().__call__(**kwargs)

    def execute(self, op, body, url):
        name = body.get("vectorBucketName")
        if op == "CreateIndex" and name not in self.buckets:
            return 404
        if op == "ListIndexes" and "maxResults" in body:
            previous = self.index_cursors.get(body.get("nextToken"), "")
            names = sorted(k for k in self.tables if k.startswith(body["prefix"]) and k > previous)
            response = dict(indexes=[self.tables[names[0]][name]["info"]])
            if len(names) > 1:
                token = str(self.count)
                self.index_cursors[token] = names[0]
                response["nextToken"] = token
            return response
        if op == "QueryVectors" and "queryTexts" in body:
            return 400
        result = super().execute(op, body, url)
        if op == "CreateVectorBucket":
            self.buckets[name]["creationTime"] = f"2026-01-01T00:00:00.{self.count:06}Z"
        if op == "UpdateMetadataConfiguration":
            info = self.indexes[name]["info"]
            info["metadataConfiguration"]["textSearchConfigurations"][0]["status"] = "BUILDING"
        return result


def archive(module, backend):
    with ExitStack() as stack, redirect_stderr(io.StringIO()):
        sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
        nodes = [stack.enter_context(closing(sdk.client("s3vectors", endpoint_url=f"http://node{i}:9000")))
                 for i in range(4)]
        for node in nodes:
            node.meta.events.register_last("before-call.s3vectors", backend)
        report = dict(case=module.CASE, status="failed")
        activity.run(nodes, report, module.PREFIX, module.exercise, module.complete)
        return json.loads(json.dumps(report))


class ActivityTests(unittest.TestCase):
    def assert_archive(self, module, result):
        self.assertEqual(result["status"], "passed", (result.get("failure"), result["requests"][-5:]))
        self.assertTrue(module.complete(result))
        for field in ("request_id", "body_sha256", "start_ns", "http_status", "node", "retries", "operation"):
            with self.subTest(field=field):
                changed = deepcopy(result)
                del changed["requests"][0][field]
                self.assertFalse(module.complete(changed))
        changed = deepcopy(result)
        changed["resources"][-1]["ownership_tag"] = changed["resources"][0]["ownership_tag"]
        self.assertFalse(module.complete(changed))
        for index in range(len(result["requests"])):
            with self.subTest(index=index):
                history = list(result["requests"])
                history[index] = dict(history[index], body_sha256="0"*64)
                self.assertFalse(module.complete(dict(result, requests=history)))
        for key in result["checks"]:
            with self.subTest(key=key):
                checks = dict(result["checks"])
                del checks[key]
                self.assertFalse(module.complete(dict(result, checks=checks)))

    def test_reader_and_final_state_must_agree_on_write_order(self):
        def by_key(*keys):
            return {key: {"key": key} for key in keys}

        before, put, deleted = by_key("old"), by_key("old", "new"), {}
        put_last, delete_last = by_key("new", "shared"), by_key("new")
        for final, allowed, impossible in ((put_last, deleted, put), (delete_last, put, deleted)):
            args = final, before, put, deleted, put_last, delete_last
            concurrency.check_interleaving(list(allowed.values()), *args)
            with self.assertRaises(VectorMismatch):
                concurrency.check_interleaving(list(impossible.values()), *args)

    @patch.object(retirement, "OLD_SIZE", 17)
    @patch.object(retirement, "OLD_KEYS", ["row-0000", "row-0016", "late"])
    def test_build_finishing_before_retirement_is_a_clean_failure(self):
        backend = RetirementCatalog(True)
        with patch.object(retirement, "check_build", side_effect=[None, VectorMismatch("build already finished")]):
            report = archive(retirement, backend)
        self.assertEqual(report["status"], "failed")
        self.assertEqual((backend.buckets, backend.tables, backend.tags), ({}, {}, {}))

    def test_concurrent_receipts(self):
        catalog = ConcurrentCatalog()
        result = archive(concurrency, catalog)
        self.assert_archive(concurrency, result)
        self.assertEqual((catalog.buckets, catalog.indexes, catalog.tags), ({}, {}, {}))
        for key, pos in (("batch-winner", 0), ("reader-writer-delete", 2), ("both-batches-2-get", 0),
                         ("mode-writer-reader", 2), ("new-session-3-list", 0), ("reinserted-1-query", 0)):
            changed = deepcopy(result)
            changed["checks"][key]["result"][pos]["response"]["vectors"][0]["metadata"]["group"] = "torn"
            self.assertFalse(concurrency.complete(changed))
        for key in ("reader-writer-delete", "mode-writer-reader", "batch-writers"):
            changed = deepcopy(result)
            ids = {item["request_id"] for item in result["checks"][key]["result"]}
            group = [r for r in changed["requests"] if r["request_id"] in ids]
            group[0]["end_ns"] = group[-1]["start_ns"]
            self.assertFalse(concurrency.complete(changed))

    def test_missing_conflict_fails_and_removes_our_bucket(self):
        class Defect(ConcurrentCatalog):
            def execute(self, op, body, url):
                reply = super().execute(op, body, url)
                return {} if op == "CreateIndex" and reply == 409 else reply

        backend = Defect()
        report = archive(concurrency, backend)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["cleanup"], "passed")
        self.assertEqual((backend.buckets, backend.indexes, backend.tags), ({}, {}, {}))

    def test_controls_receipts(self):
        backend = ControlsCatalog()
        result = archive(controls, backend)
        self.assert_archive(controls, result)
        self.assertEqual((backend.buckets, backend.tables, backend.tags), ({}, {}, {}))
        for name in ("bucket-1", "created-other", "new-tag", "remaining-tags-2", "policy-0", "replace-and-read",
                     "title-still-active", "retained-fields-1", "survivor-1-get"):
            with self.subTest(name=name):
                changed = deepcopy(result)
                changed["checks"][name]["result"][-1]["response"] = {}
                self.assertFalse(controls.complete(changed))
        changed = deepcopy(result)
        event = next(r for r in changed["requests"] if r["operation"] == "UntagResource")
        event.pop("query_sha256")
        self.assertFalse(controls.complete(changed))

    def test_sts_session_evidence(self):
        backend = SessionsCatalog()
        with patch("boto3.client", side_effect=backend.client):
            result = archive(sessions, backend)
        self.assert_archive(sessions, result)
        self.assertEqual((backend.buckets, backend.tables, backend.tags), ({}, {}, {}))
        for hidden in ("access-read", "private-credential", "session-token", "private-cursor"):
            self.assertNotIn(hidden, json.dumps(result))
        for event in [r for r in result["requests"] if r.get("session_id")]:
            with self.subTest(operation=event["operation"]):
                original = event["session_id"]
                event["session_id"] = "a"*64
                self.assertFalse(sessions.complete(result))
                event["session_id"] = original
        changed = deepcopy(result)
        first, second = [e for e in changed["requests"] if e["operation"] == "AssumeRole"][:2]
        second["issued_session"] = first["issued_session"]
        self.assertFalse(sessions.complete(changed))

    @patch.object(retirement, "OLD_SIZE", 17)
    @patch.object(retirement, "OLD_KEYS", ["row-0000", "row-0016", "late"])
    def test_both_bucket_race_orders(self):
        for delete_first in (True, False):
            backend = RetirementCatalog(delete_first)
            result = archive(retirement, backend)
            self.assert_archive(retirement, result)
            self.assertEqual((backend.buckets, backend.tables, backend.tags), ({}, {}, {}))
            pair = result["checks"]["bucket-vs-index"]["result"]
            self.assertEqual([r["http_status"] for r in pair], [200, 404] if delete_first else [409, 200])
            for name in ("during-build", "before-delete", "new-bucket", "page-3"):
                with self.subTest(name=name):
                    changed = deepcopy(result)
                    changed["checks"][name]["result"][0]["response"] = {}
                    self.assertFalse(retirement.complete(changed))
