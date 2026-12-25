"""Replay real SDK request bodies and reject invalid actor, grant, ownership and cleanup evidence."""

from contextlib import closing, nullcontext, redirect_stderr
from copy import deepcopy
import io
import json
from threading import local
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import boto3

from . import accounts, activity
from .test_activity import ControlsCatalog


class AccountCatalog(ControlsCatalog):
    def __init__(self, data, endpoint):
        super().__init__()
        self.data, self.endpoint = data, endpoint
        self.signer = local()
        self.process = SimpleNamespace(poll=lambda: None)

    def start(self, label):
        now = time.time_ns()
        self.data["processes"].append(dict(phase=label, pid=48, request_start=0, start_ns=now-1, ready_ns=now))

    def stop(self):
        now = time.time_ns()
        self.data["processes"][-1].update(returncode=0, signal="SIGTERM", stop_requested_ns=now-1, stopped_ns=now)

    def client(self, service, **kwargs):
        node = boto3.Session().client(service, **kwargs)

        def actor(**event):
            self.signer.account = kwargs["aws_access_key_id"]
            try:
                return self(**event)
            finally:
                self.signer.account = None

        node.meta.events.register_last("before-call.s3vectors", actor)
        return node

    def execute(self, op, body, url):
        account = getattr(self.signer, "account", None)
        name = body.get("vectorBucketName")
        if op == "ListVectorBuckets":
            body.setdefault("prefix", "")
        if not account:
            return super().execute(op, body, url)
        first = account.startswith("va1")
        if op == "QueryVectors":
            table = self.tables[body["indexName"]][name]
            policy = json.loads(self.buckets[name].get("policy", "{}"))
            assigned = any(account in rule["Principal"]["AWS"] and rule["Resource"] == table["info"]["indexArn"]
                           for rule in policy.get("Statement", []))
            if assigned or (first and body["indexName"] == "independent"):
                row = table["rows"]["shared"]
                return dict(distanceMetric="euclidean", vectors=[dict(key=row["key"], distance=row["data"]["float32"][0])])
        if (op == "ListVectorBuckets" and first or op == "CreateVectorBucket" and name.endswith("-shared")
                or op == "GetVectorBucket" and first != name.endswith("-peer")):
            return super().execute(op, body, url)
        return 403


def archive():
    data = dict(case=accounts.CASE, status="failed", processes=[], binary_sha256="d"*64)
    sdk = boto3.Session(aws_access_key_id="fixture", aws_secret_access_key="fixture", region_name="us-east-1")
    with redirect_stderr(io.StringIO()), closing(sdk.client("s3vectors", endpoint_url="http://127.0.0.1:9988")) as node:
        host = AccountCatalog(data, node.meta.endpoint_url)
        node.meta.events.register_last("before-call.s3vectors", host)
        request = SimpleNamespace(headers={"Authorization": "AWS4-HMAC-SHA256 fixture"})
        response = SimpleNamespace(status_code=200, request=request)

        def exercise(a):
            accounts.exercise(a, host)
            data["private_disks_removed"] = True

        with patch("protocol.oidc.access.signed", return_value=nullcontext(response)), patch.object(boto3, "client", host.client):
            activity.run([node], data, accounts.PREFIX, exercise, accounts.complete, count=1)
    return json.loads(json.dumps(data))


class AccountTests(unittest.TestCase):
    def test_grants_and_signers(self):
        data = archive()
        self.assertEqual(data["status"], "passed", (data.get("failure"), list(data["checks"])[-4:]))
        self.assertTrue(accounts.complete(data))
        self.assertNotIn("secretKey", json.dumps(data))
        for field in ("account_sha256", "policy_sha256", "http_status", "signed"):
            altered = deepcopy(data)
            altered["checks"]["iam"]["result"]["probes"][0][field] = None
            self.assertFalse(accounts.complete(altered))
        altered = deepcopy(data)
        altered["checks"]["iam"]["result"]["probes"].pop()
        self.assertFalse(accounts.complete(altered))
        for label in ("granted-1-0", "revoked-1-2", "revoked-2-1", "shared-denied", "losing-retry"):
            altered = deepcopy(data)
            rid = altered["checks"][label]["result"][0]["request_id"]
            next(r for r in altered["requests"] if r["request_id"] == rid)["session_id"] = "0"*64
            self.assertFalse(accounts.complete(altered))
        altered = deepcopy(data)
        altered["checks"]["winning-owner"]["result"][0]["response"]["tags"]["s3chaos-owner"] = "x"*32
        self.assertFalse(accounts.complete(altered))
        altered = deepcopy(data)
        altered["checks"]["revoked-1-2"]["result"][0]["response"]["vectors"] = []
        self.assertFalse(accounts.complete(altered))
