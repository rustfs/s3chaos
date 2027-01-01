"""Serialize real SDK calls and replay fault cases against two independent in-memory catalogs."""

from contextlib import ExitStack, closing, redirect_stderr, redirect_stdout
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import sys
from threading import Lock
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import unquote, urlsplit

import boto3

from fault import vector_window
from protocol import qualification
from . import activity, faults
from .test_activity import SessionsCatalog
from .test_lifecycle import Catalog


KEY = "arn:aws:kms:us-east-1:123456789012:key/key-3558"
NODES = [f"http://pod-{i}.headless.lab.svc:9000" for i in range(4)]


class Service(Catalog):
    def __init__(self, driver, prefix):
        super().__init__()
        self.driver, self.prefix = driver, prefix
        self.tables = {}
        self.who = None
        self.claims = {}
        self.lock = Lock()

    issue = SessionsCatalog.issue
    client = SessionsCatalog.client

    def __call__(self, model, params, **kwargs):
        if self.driver.active and self.driver.case == "vectors-pod-restart":
            time.sleep(.01)
        with self.lock:
            self.count += 1
            url = urlsplit(params["url"])
            body = json.loads(params["body"] or b"{}")
            result = self.execute(model.name, body, url)
            status = result if isinstance(result, int) else 200
            if self.driver.case == "vectors-publication" and self.driver.active and model.name == "PutVectors":
                self.driver.failure_id = self.prefix+str(self.count)
            if status != 200:
                result = {"Error": {"Code": activity.ERRORS[status]}}
            return SimpleNamespace(status_code=status), dict(result, ResponseMetadata=dict(
                HTTPStatusCode=status, RequestId=self.prefix+str(self.count), RetryAttempts=0))

    def execute(self, op, body, url):
        driver = self.driver
        if self.who:
            grant = self.claims[self.who]
            if "s3vectors:"+op not in grant["Action"] or not grant["Resource"].endswith("/"+body["indexName"]):
                return 403
        if "vectorBucketArn" in body:
            body["vectorBucketName"] = body["vectorBucketArn"].split(":bucket/")[1]
        name = body.get("vectorBucketName")
        arn = body.get("indexArn", unquote(url.path[6:]) if url.path.startswith("/tags/") else "")
        if "/index/" in arn:
            name, index = arn.split(":bucket/")[1].split("/index/")
            body = dict(body, vectorBucketName=name, indexName=index)
        if op == "CreateVectorBucket":
            result = super().execute(op, body, url)
            self.buckets[name]["encryptionConfiguration"] = body.get("encryptionConfiguration")
            return result
        if "indexName" not in body:
            return super().execute(op, body, url)
        index = body["indexName"]
        self.indexes = self.tables.setdefault(index, {})
        if op == "CreateIndex":
            result = super().execute(op, body, url)
            self.indexes[name]["info"].setdefault("encryptionConfiguration", self.buckets[name]["encryptionConfiguration"])
            return result
        if name not in self.indexes:
            return 404
        entry = self.indexes[name]
        info, rows = entry["info"], entry["rows"]
        if "policy" in self.buckets[name]:
            rule = json.loads(self.buckets[name]["policy"])["Statement"][0]
            if rule["Resource"] == info["indexArn"] and "s3vectors:"+op in rule["Action"]:
                return 403
        if driver.active and driver.case.startswith("vectors-kms") and op in ("GetVectors", "PutVectors"):
            return 403 if driver.case.endswith("revocation") else 503
        if driver.active and driver.case.startswith("vectors-volume") and op == "PutVectors":
            if driver.volume_status != 200:
                return driver.volume_status
        if driver.active and driver.case == "vectors-publication" and op == "PutVectors":
            return 503
        if op == "UpdateMetadataConfiguration":
            config = info.setdefault("metadataConfiguration", {})
            fields = config.setdefault("textSearchConfigurations", [])
            if driver.active and "delete" in body:
                return 409
            if "delete" in body:
                fields[:] = [f for f in fields if f["metadataKey"] != "body"]
            else:
                state = "BUILDING" if rows else "ACTIVE"
                fields.extend(dict(f, status=state) for f in body["add"]["textSearchConfigurations"])
            return dict(indexArn=info["indexArn"])
        if op == "GetIndex" and driver.ended:
            for field in info.get("metadataConfiguration", {}).get("textSearchConfigurations", []):
                field["status"] = "ACTIVE"
        if op == "QueryVectors" and "queryTexts" in body:
            q, = body["queryTexts"]
            field = q["metadataKey"]
            if not any(f["status"] == "ACTIVE" and f["metadataKey"] == field
                       for f in info["metadataConfiguration"]["textSearchConfigurations"]):
                return 400
            hits = []
            for r in rows.values():
                match = r["metadata"][field] == q["text"]
                if match or "queryVector" in body:
                    scores = dict(bm25Scores=[dict(metadataKey=field, score=1.0)] if match else [])
                    if "queryVector" in body:
                        scores.update(vectorDistance=r["data"]["float32"][0])
                    hits.append(dict(key=r["key"], metadata=r["metadata"], scores=scores))
            return dict(vectors=hits, distanceMetric="euclidean")
        if op in ("QueryVectors", "ListVectors"):
            if "nextToken" in body:
                generation, values = self.cursors.get(body["nextToken"], (None, None))
                if generation != entry["generation"]:
                    return 400
            else:
                values = list(rows.values())
                if op == "QueryVectors":
                    values = sorted((dict(key=r["key"], metadata=r["metadata"], distance=r["data"]["float32"][0])
                                     for r in values), key=lambda r: r["distance"])[:body["topK"]]
            limit = 100 if op == "QueryVectors" else min(401, body["maxResults"])
            result = dict(vectors=values[:limit])
            if op == "QueryVectors":
                result["distanceMetric"] = "euclidean"
            if len(values) > limit:
                token = self.prefix+"-private-"+str(self.count)
                self.cursors[token] = entry["generation"], values[limit:]
                result["nextToken"] = token
            return result
        return super().execute(op, body, url)


class Driver:
    def __init__(self, case, *, torn=False, volume_status=503):
        self.case, self.torn, self.volume_status = case, torn, volume_status
        self.active = self.ended = False
        self.events = []
        self.source, self.other = Service(self, "source"), Service(self, "other")

    def __call__(self, request):
        self.events.append(request["action"])
        return dict(nonce=request["nonce"], observation=self.sample(request))

    def disconnect(self, endpoint, region, op, params, *, delivered=1):
        start = time.time_ns()
        field = "vectors" if op == "PutVectors" else "keys"
        if delivered:
            partial = params | {field: params[field][:delivered]}
            self.source.execute(op, deepcopy(partial), urlsplit(endpoint+"/"+op))
        if self.torn:
            self.source.indexes[params["vectorBucketName"]]["rows"]["key-0000"]["metadata"]["version"] = 99
        return dict(operation=op, method="POST", path="/"+op, body_sha256=faults.digest(**params), node=endpoint,
                    start_ns=start, accepted_ns=start+1, sent_ns=start+2, end_ns=time.time_ns(),
                    sent_bytes=len(json.dumps(params).encode()), interim=100, outcome="unknown", error="ClientDisconnected")

    def sample(self, request):
        action, i = request["action"], request["member"]
        case = self.case
        existing = dict(instance="old-index", physical="old-storage")
        versions = dict.fromkeys(("records", "managed", "customer"), 7)
        if action == "describe":
            destination = dict(destination="backup") if case == "vectors-restore" else {}
            return dict(deployment="source", namespace="lab", tenant="test", **destination, pods=[
                dict(name=f"pod-{j}", uid=f"uid-{j}", endpoint=e, image="rustfs:old", ready=True, maintenance=j == 0)
                for j, e in enumerate(NODES)])
        if action == "begin":
            self.active = True
            self.request = request
            result = dict(uid=f"uid-{i}", active=True)
            if case in ("vectors-pod-restart", "vectors-page-restart", "vectors-rolling"):
                result.update(unavailable=True)
            elif case == "vectors-publication":
                result.update(phase="text-publication", instance="original")
            elif case == "vectors-retire-restart":
                result.update(pending=True, unavailable=True, **existing)
            elif case == "vectors-build-restart":
                result.update(job="backfill", instance="original", unavailable=True, version=2, processed=1, phase="BUILDING")
            elif case.startswith("vectors-volume"):
                self.samples = [request["errno"]]*(2 if self.volume_status == 503 else 1)
                self.samples += ["ok"]*(4-len(self.samples))
                result.update(volume="drive", errno=request["errno"], samples=self.samples, required=3,
                              writable=2 if self.volume_status == 503 else 3)
            elif case.startswith("vectors-kms"):
                result.update(key=KEY, reason=request["reason"])
            else:
                result.update(phase="request-path")
            return result
        if action == "end":
            self.active, self.ended = False, True
            sample = dict(ready=True, active=False)
            if case in ("vectors-pod-restart", "vectors-page-restart", "vectors-rolling", "vectors-publication",
                        "vectors-build-restart", "vectors-retire-restart"):
                sample.update(name=f"pod-{i}", uid=f"new-{i}", image="rustfs:new" if case == "vectors-rolling" else "rustfs:old")
            if case == "vectors-publication":
                sample.update(phase="text-publication", instance="original", version=3,
                              request_id=self.failure_id, commit="change", digest="a"*64, files=3)
            elif "phase" in request:
                sample.update(phase="request-path", uid=request["uid"])
            if case.startswith("vectors-volume"):
                sample.update(volume="drive", writable=4, uid=request["uid"])
            if case.startswith("vectors-kms"):
                sample.update(reason="available", uid=request["uid"])
            return sample
        if action == "identify":
            return existing if case == "vectors-retire-restart" else dict(versions=versions, destination="backup")
        if action == "probe":
            if case in ("vectors-pod-restart", "vectors-page-restart"):
                return dict(unavailable=True, uid="uid-0")
            if case.startswith("vectors-volume"):
                return dict(volume="drive", errno=self.request["errno"], errors=2 if self.volume_status == 503 else 1, active=True,
                            samples=self.samples, body_sha256=self.request["body_sha256"])
            return dict(calls=[dict(operation=op, key=KEY, cache="miss", provider_id="kms-"+op,
                                    method="DescribeKey", result=self.request["reason"])
                               for op in (("read",) if len(request["requests"]) == 1 else ("read", "write", "maintenance"))])
        if action == "verify":
            if case == "vectors-retire-restart":
                return dict(removed=existing, instance="fresh", physical="recreated")
            if case == "vectors-build-restart":
                return dict(job="backfill", instance="original", version=5, processed=3, phase="ACTIVE")
            if case.startswith("vectors-volume"):
                return dict(files=4, verified_files=4, version=4, pending=0, maintenance="completed", usage=120, quota=300)
            if case.startswith("vectors-kms"):
                return dict(objects=4, encrypted=4, key=KEY, maintenance="completed")
            return dict(deployment="backup" if case=="vectors-restore" else "source", versions=versions,
                        key=KEY, kms="available", encrypted=4)
        raise AssertionError(action)


def archive(driver, *, client_cut=False):
    with ExitStack() as stack, redirect_stderr(io.StringIO()), patch.object(vector_window, "controller", return_value=driver):
        if not client_cut:
            stack.enter_context(patch.object(faults, "disconnect", driver.disconnect))
        sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
        nodes = [stack.enter_context(closing(sdk.client("s3vectors", endpoint_url=ep))) for ep in NODES]
        for i, node in enumerate(nodes):
            service = driver.other if driver.case == "vectors-restore" and i >= 2 else driver.source
            node.meta.events.register_last("before-call.s3vectors", service)
        if driver.case in ("vectors-rolling", "vectors-restore"):
            def issue(service, **kwargs):
                secondary = driver.case == "vectors-restore" and kwargs["endpoint_url"] in NODES[2:]
                return (driver.other if secondary else driver.source).client(service, **kwargs)

            stack.enter_context(patch("boto3.client", issue))
        config = dict(region="us-east-1", boto3="1.44.18", botocore="1.44.18")
        if driver.case in faults.KMS_CASES:
            config["key"] = KEY
        report = dict(case=driver.case, status="failed", configuration=config)
        activity.run(nodes, report, faults.PREFIX, faults.exercise, faults.complete, observe_unavailable=True)
    return json.loads(json.dumps(report))


class VectorFaultTests(unittest.TestCase):
    def test_cases_serialize_and_replay(self):
        for name in faults.CASES:
            with self.subTest(name=name):
                driver = Driver(name)
                report = archive(driver)
                self.assertEqual(report["status"], "passed", (report.get("failure"), list(report["checks"])[-3:]))
                self.assertTrue(faults.complete(report))
                self.assertFalse(driver.source.buckets or driver.other.buckets or driver.active)
                self.assertNotIn("-private-", json.dumps(report))
                self.assertNotIn("session-token", json.dumps(report))
                self.assertNotIn("private-credential", json.dumps(report))
                pods = report["checks"]["describe"]["result"]["response"]["observation"]["pods"]
                if name == "vectors-build-restart":
                    pods[1]["maintenance"] = True
                    self.assertFalse(faults.complete(report))
                    pods[1]["maintenance"] = False
                pods[0]["uid"] = "uid-1"
                self.assertFalse(faults.complete(report))

    def test_fault_cases_require_explicit_selection_and_target(self):
        cases = qualification.catalog()
        self.assertEqual({name for name, c in cases.items() if c["domain"] == "vectors" and c["profile"] == "fault"},
                         set(faults.CASES))
        env = dict(AWS_ACCESS_KEY_ID="sample", AWS_SECRET_ACCESS_KEY="sample",
                   S3CHAOS_VECTOR_KMS_KEY_ARN=KEY, **{f"NODE_{i+1}": n for i, n in enumerate(NODES)})
        with patch.dict(os.environ, env, clear=True):
            for name in faults.CASES:
                case = cases[name]
                self.assertNotIn(case, qualification.selected(cases, profile="fault"))
                self.assertNotIn(case, qualification.selected(cases, "vectors"))
                self.assertIn("RUSTFS_FAULT_TEST_EXPECTED_CONTEXT", qualification.prerequisites(case))
                self.assertEqual("not_covered", qualification.review(
                    case, Path("."), 1, document=dict(status="not_covered"))["status"])
                with patch.dict(os.environ, {k:"test" for k in case["env"] if k not in env}), \
                        patch("shutil.which", return_value="/usr/bin/kubectl"):
                    self.assertEqual([], qualification.prerequisites(case))
                    args = qualification.command(case, Path("."))
                    self.assertEqual(args[:5], [sys.executable, "-m", "protocol.vectors.faults", "--case", name])
                    self.assertEqual(args[6::2], NODES)
                    self.assertEqual("S3CHAOS_VECTOR_KMS_KEY_ARN" in case["env"], name in faults.KMS_CASES)

    def test_unavailable_capabilities_and_untrusted_observations_never_pass(self):
        for unsupported in (False, True):
            argv = ["vectors", "--case", "vectors-publication"]
            for endpoint in NODES:
                argv.extend(["--endpoint", endpoint])
            output = io.StringIO()

            def describe(request):
                self.assertEqual(request["action"], "describe")
                if unsupported:
                    raise vector_window.CoverageGap("Missing native Catalog worker", unsupported=True)
                return dict(nonce=request["nonce"], observation=dict(secret="private-data"))

            with patch.object(sys, "argv", argv), patch.object(vector_window, "controller", return_value=describe), \
                    patch.dict(os.environ, AWS_ACCESS_KEY_ID="fixture", AWS_SECRET_ACCESS_KEY="fixture"), \
                    patch("boto3.client", side_effect=lambda service, **kwargs: boto3.Session().client(service, **kwargs)), \
                    redirect_stdout(output):
                self.assertEqual(faults.main(), 1)
            self.assertNotIn("private-data", output.getvalue())
            data = json.loads(output.getvalue())
            self.assertEqual(data["status"], "not_covered" if unsupported else "inconclusive")
            self.assertFalse(data["resources"] or faults.complete(data))

    def test_tampered_snapshots_and_duplicate_results_fail_replay(self):
        data = archive(Driver("vectors-page-restart"))
        self.assertTrue(faults.complete(data))
        for label in ("old-QueryVectors-tail-0", "old-ListVectors-tail-0", "fresh-list-0"):
            copy = deepcopy(data)
            results = copy["checks"][label]["result"][0]["response"]["vectors"]
            results.append(results[0])
            self.assertFalse(faults.complete(copy))
        revoked = data["checks"]["revoked-QueryVectors"]["result"][0]["request_id"]
        next(r for r in data["requests"] if r["request_id"] == revoked)["body_sha256"] = "a"*64
        self.assertFalse(faults.complete(data))

    def test_client_disconnect_after_continue_replays_without_server_ack(self):
        for case in ("vectors-commit-loss", "vectors-delete-loss"):
            driver = Driver(case)
            conn = Mock()
            conn.sock.recv.side_effect = [bytes([n]) for n in b"HTTP/1.1 100 Continue\r\n\r\n"]
            with patch.object(faults, "HTTPConnection", return_value=conn), \
                    patch.object(faults.select, "select", return_value=([], [], [])), \
                    patch.dict(os.environ, AWS_ACCESS_KEY_ID="example", AWS_SECRET_ACCESS_KEY="example-key",
                               AWS_SESSION_TOKEN="temporary-token"):
                data = archive(driver, client_cut=True)
            self.assertEqual(data["status"], "passed", data.get("failure"))
            event = data["checks"]["interrupted"]["result"]
            self.assertEqual(event["outcome"], "unknown")
            self.assertNotIn("temporary-token", json.dumps(data))
            self.assertEqual(event["sent_bytes"], len(conn.send.call_args.args[0]))
            headers = {call.args[0].lower(): call.args[1] for call in conn.putheader.call_args_list}
            self.assertEqual(int(headers["content-length"]), event["sent_bytes"])
            self.assertIn("authorization", headers)
            self.assertEqual(headers["expect"], "100-continue")
            conn.close.assert_called_once()
            event["sent_bytes"] -= 1
            self.assertFalse(faults.complete(data))

    def test_lost_batch_is_reconciled_per_key_and_retried_verbatim(self):
        for case in ("vectors-commit-loss", "vectors-delete-loss"):
            data = archive(Driver(case))
            lost, retry = data["mutations"][-2:]
            self.assertEqual((lost["outcome"], retry["outcome"]), ("unknown", "acknowledged"))
            self.assertEqual(lost["body_sha256"], retry["body_sha256"])
            decisions = data["checks"]["reconciled"]["result"]
            self.assertEqual(decisions["key-0000"], None if case == "vectors-delete-loss" else 2)
            self.assertEqual(decisions["key-0001"], 1)
            if case != "vectors-delete-loss":
                self.assertIsNone(decisions["key-0003"])
            damaged = deepcopy(data)
            damaged["checks"]["interrupted"]["result"]["sent_ns"] = lost["end_ns"]+1
            self.assertFalse(faults.complete(damaged))
            damaged = deepcopy(data)
            damaged["mutations"][-1]["revisions"]["key-0000"] = 99
            self.assertFalse(faults.complete(damaged))
            data["checks"]["resolve"]["result"][0]["response"]["vectors"][0]["metadata"]["version"] = 99
            self.assertFalse(faults.complete(data))
        driver = Driver("vectors-commit-loss", torn=True)
        bad = archive(driver)
        self.assertEqual(bad["status"], "failed")
        self.assertEqual(bad["cleanup"], "passed")
        self.assertNotIn("retry", bad["checks"])

    def test_disconnected_batch_can_finish_between_reconciliation_reads(self):
        for case in ("vectors-commit-loss", "vectors-delete-loss"):
            for phase in ("resolved-get-0", "resolved-list-0", "resolved-query"):
                with self.subTest(case=case, phase=phase):
                    driver = Driver(case)
                    group = activity.Activity.group
                    disconnect = driver.disconnect

                    def defer(endpoint, region, op, params):
                        driver.pending = op, params, urlsplit(endpoint+"/"+op)
                        return disconnect(endpoint, region, op, params, delivered=0)

                    def finish_request(a, label, *requests, **kwargs):
                        if label == phase and a.nodes is not None:
                            driver.source.execute(*driver.pending)
                        return group(a, label, *requests, **kwargs)

                    with patch.object(driver, "disconnect", defer), patch.object(activity.Activity, "group", finish_request):
                        data = archive(driver)
                    self.assertTrue(faults.complete(data), data.get("failure"))
                    self.assertEqual(data["checks"]["reconciled"]["result"]["key-0000"], 1)
                    results = data["checks"][phase]["result"][0]["response"]["vectors"]
                    revisions = {r["key"]: r["metadata"]["version"] for r in results}
                    if case == "vectors-delete-loss":
                        self.assertEqual(revisions, {"key-0002": 1})
                    else:
                        self.assertEqual((revisions["key-0000"], revisions["key-0003"]), (2, 2))
                    results[0]["metadata"]["version"] = 99
                    self.assertFalse(faults.complete(data))

    def test_backfill_requires_a_single_maintenance_owner(self):
        driver = Driver("vectors-build-restart")
        sample = driver.sample

        def multiple_owners(request):
            reply = sample(request)
            if request["action"] == "describe":
                reply["pods"][1]["maintenance"] = True
            return reply

        with patch.object(driver, "sample", multiple_owners):
            report = archive(driver)
        self.assertEqual(report["failure"]["error"], "CoverageGap")
        self.assertFalse(report["resources"])
        self.assertEqual(driver.events, ["describe"])

    def test_cold_kms_calls_and_publication_receipts_are_mandatory(self):
        for case in ("vectors-kms-outage", "vectors-kms-revocation"):
            data = archive(Driver(case))
            data["checks"]["probe"]["result"]["response"]["observation"]["calls"][0]["cache"] = "hit"
            self.assertFalse(faults.complete(data))
        data = archive(Driver("vectors-publication"))
        proof = data["checks"]["fault-end"]["result"]["response"]["observation"]
        rid = proof["request_id"]
        proof["request_id"] = "unrelated"
        self.assertFalse(faults.complete(data))
        proof["request_id"] = rid
        # The old vector can match, but the rejected proposal must not contribute a text score.
        scores = data["checks"]["resolved-3-True"]["result"][0]["response"]["vectors"][0]["scores"]
        scores["bm25Scores"] = [dict(metadataKey="body", score=1.0)]
        self.assertFalse(faults.complete(data))

    def test_controller_evidence_is_bound_to_the_http_timeline(self):
        data = archive(Driver("vectors-pod-restart"))
        case = qualification.catalog()["vectors-pod-restart"]
        self.assertEqual(qualification.review(case, Path("."), 0, document=data)["status"], "passed")
        for label, key, value in (("fault-end", "uid", "uid-0"), ("fault-end", "ready", False),
                                  ("probe", "unavailable", False), ("fault-begin", "active", False)):
            damaged = deepcopy(data)
            damaged["checks"][label]["result"]["response"]["observation"][key] = value
            self.assertFalse(faults.complete(damaged))
        data["checks"]["fault-begin"]["result"]["end_ns"] = data["checks"]["fault-end"]["result"]["end_ns"]
        self.assertFalse(faults.complete(data))

    def test_recovery_runs_on_missing_activation_and_failed_workload(self):
        for failure in ("begin", "probe"):
            driver = Driver("vectors-page-restart")
            original = driver.sample

            def fail(req):
                sample = original(req)
                if req["action"] == failure:
                    if failure == "begin":
                        raise TimeoutError()
                    sample["unavailable"] = False
                return sample

            with patch.object(driver, "sample", fail):
                data = archive(driver)
            self.assertEqual(driver.events[-1], "end")
            self.assertEqual(data["cleanup"], "passed")
            self.assertFalse(driver.active)
            self.assertFalse(faults.complete(data))

    def test_failed_fault_recovery_is_reported_even_after_sdk_cleanup(self):
        for primary in (False, True):
            driver = Driver("vectors-page-restart")
            sample = driver.sample

            def fail(request):
                if request["action"] == "begin" and primary:
                    raise RuntimeError("Eviction rejected")
                if request["action"] == "end":
                    raise TimeoutError("Recovery unconfirmed")
                return sample(request)

            with patch.object(driver, "sample", fail):
                data = archive(driver)
            self.assertEqual(data["status"], "failed")
            self.assertTrue(all(r["cleanup"] == "passed" for r in data["resources"]))
            self.assertEqual(data["cleanup"], "failed")
            self.assertEqual(data["cleanup_failure"]["fault-end"]["error"], "TimeoutError")
            self.assertEqual(data["failure"]["error"], "RuntimeError" if primary else "TimeoutError")

    def test_rolling_restores_template_on_abort_including_after_last_eviction(self):
        for action in ("begin", "verify"):
            driver = Driver("vectors-rolling")
            sample = driver.sample
            driver.rollback = Mock(side_effect=TimeoutError if action == "verify" else None)

            def fail(request):
                if request["action"] == action:
                    raise RuntimeError("Upgrade aborted")
                return sample(request)

            with patch.object(driver, "sample", fail):
                data = archive(driver)
            self.assertEqual(data["failure"]["error"], "RuntimeError")
            driver.rollback.assert_called_once_with()
            self.assertEqual(data["cleanup"], "failed" if action == "verify" else "passed")
            if action == "verify":
                self.assertEqual(data["cleanup_failure"]["rollback"]["error"], "TimeoutError")

    def test_ready_pods_do_not_hide_unrestored_volume_or_key_access(self):
        for case, change in (("vectors-volume-full", {"writable": 3}), ("vectors-kms-outage", {"reason": "denied"})):
            driver = Driver(case)
            sample = driver.sample

            def incomplete(request):
                reply = sample(request)
                if request["action"] == "end":
                    reply.update(change)
                return reply

            with patch.object(driver, "sample", incomplete):
                data = archive(driver)
            self.assertEqual((data["status"], data["cleanup"]), ("failed", "failed"))
            self.assertIn("fault-end", data["cleanup_failure"])

    def test_volume_quorum_and_publication_checks(self):
        for status in (200, 503):
            data = archive(Driver("vectors-volume-io", volume_status=status))
            self.assertTrue(faults.complete(data))
            self.assertEqual(data["checks"]["write-quorum"]["result"], status == 200)
            data["checks"]["verify"]["result"]["response"]["observation"]["verified_files"] -= 1
            self.assertFalse(faults.complete(data))

    def test_rolling_upgrade_and_restore_require_distinct_identities(self):
        data = archive(Driver("vectors-rolling"))
        altered = deepcopy(data)
        next(r for r in reversed(altered["requests"]) if r.get("session_id"))["session_id"] = "a"*64
        self.assertFalse(faults.complete(altered))
        data["checks"]["upgrade-2-end"]["result"]["response"]["observation"]["image"] = "rustfs:old"
        self.assertFalse(faults.complete(data))
        data = archive(Driver("vectors-restore"))
        data["checks"]["identify"]["result"]["response"]["observation"]["destination"] = "source"
        self.assertFalse(faults.complete(data))
