"""Run the same vector business assertions on live SDK responses and archived request evidence."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import datetime
import hashlib
import json
import os
import re
from threading import Barrier
import traceback
from uuid import uuid4

from protocol.cross_node import origins
from protocol.tables.smoke import SmokeFailure
from .lifecycle import temporary_bucket
from .qualification import clients, defer_interrupt, finish, require, temporary_index, worker
from .readback import digest
from .serial_evidence import Trace, require as verify
from .smoke import failure, observe_requests, response_evidence, same_value, verify_history


EMPTY = hashlib.sha256(b"").hexdigest()
ERRORS = {400: "ValidationException", 402: "ServiceQuotaExceededException",
          403: "AccessDeniedException",
          404: "NotFoundException", 409: "ConflictException", 503: "ServiceUnavailableException"}


def invoke(client, operation, params):
    from botocore import xform_name
    from botocore.exceptions import ClientError

    try:
        return getattr(client, xform_name(operation))(**params)
    except ClientError as exc:
        if response_evidence(exc.response).get("http_status") not in ERRORS:
            raise
        return exc.response


def parallel(calls, interrupts):
    barrier = Barrier(len(calls))

    def perform(args):
        barrier.wait(timeout=10)
        return invoke(*args)

    pending = None if interrupts and interrupts.deferred else interrupts
    with defer_interrupt(pending), ThreadPoolExecutor(max_workers=len(calls)) as pool:
        return list(pool.map(perform, calls))


def overlap(receipts):
    return max(r["start_ns"] for r in receipts) < min(r["end_ns"] for r in receipts)


def payload(reply):
    # Times are returned as SDK datetimes. Never persist opaque cursors, credentials or HTTP headers.
    if "Error" in reply:
        require(not any(k in reply for k in ("vectors", "index", "vectorBucket", "tags", "indexes", "policy",
                                             "vectorBuckets", "vectorBucketArn", "indexArn")), "Error disclosed data")
        return {}
    values = {k: v for k, v in reply.items() if k not in ("ResponseMetadata", "nextToken")}
    return json.loads(json.dumps(values, allow_nan=False, default=lambda v: datetime.isoformat(v)))


class Activity:
    def __init__(self, data, nodes=None, interrupts=None):
        self.data, self.interrupts = data, interrupts
        self.nodes = dict(enumerate(nodes)) if nodes is not None else None
        self.endpoints = dict(enumerate(data["endpoints"]))
        self.sessions = {}
        self.cursors = {}
        self.on_mutation = None
        self.name = data["bucket"]
        self.checks = {}
        if nodes is None:
            self.resources = iter(data["resources"])
            self.trace = Trace(data["requests"], self.endpoints[0], self.name)

    def group(self, label, *requests, issue=None, resume=None, expect_next=None, optional_page=False):
        """Preserve caller order in results and actual HTTP start order in the trace."""
        require(label not in self.checks, "Repeated phase", phase=label)
        require(not expect_next or (resume and not issue and len(requests) == 1 and expect_next in self.cursors),
                "Expected a previously issued continuation for a repeated page", phase=label)
        if self.nodes is not None:
            calls = [(self.nodes[i], op, params) for i, op, params, *_ in requests]
            if resume:
                calls = [(client, op, dict(params, nextToken=self.cursors[resume])) for client, op, params in calls]
            history = self.data["requests"]
            start = len(history)
            replies = ([invoke(*calls[0])] if len(calls) == 1 else parallel(calls, self.interrupts))
            require(len(replies) == 1 or overlap(history[start:]), "HTTP requests did not overlap", phase=label)
            if optional_page and "nextToken" not in replies[0]:
                issue = None
            results = []
            for reply in replies:
                evidence = response_evidence(reply)
                if issue or expect_next:
                    token = reply.get("nextToken")
                    if expect_next:
                        require(token == self.cursors[expect_next], "Continuation changed on repeated page", phase=label)
                    else:
                        require(isinstance(token, str) and token and token not in self.cursors.values(),
                                "Missing or repeated continuation", phase=label)
                        self.cursors[issue] = token
                    evidence["next_request_sha256"] = digest(**requests[0][2], nextToken=token)
                else:
                    require("nextToken" not in reply, "Unexpected continuation", phase=label)
                results.append(dict(evidence, response=payload(reply)))
            self.data["checks"][label] = dict(status="failed", result=results)
        else:
            results = self.data["checks"][label]["result"]
            verify(isinstance(results, list) and len(requests) == len(results))
            if optional_page and "next_request_sha256" not in results[0]:
                issue = None
            by_id = {r["request_id"]: spec for r, spec in zip(results, requests, strict=True)}
            group = [self.trace.pending[i] for i in range(len(requests))]
            verify(len(group) == 1 or overlap(group))
            after = self.trace.end
            for event in group:
                node, op, args, *_ = by_id.pop(event["request_id"])
                verify(event.get("session_id") == self.sessions.get(node))
                arn = args.get("resourceArn")
                body = self.trace.take(op, self.endpoints[node], event["http_status"], after=after, arn=arn)
                if op == "UntagResource":
                    verify(event["query_sha256"] == hashlib.sha256(("tagKeys=" + args["tagKeys"][0]).encode()).hexdigest())
                if resume:
                    verify(resume in self.cursors and body == self.cursors[resume] and body != digest(**args))
                elif arn:
                    verify(body == (digest(tags=args["tags"]) if op == "TagResource" else EMPTY))
                else:
                    verify(body == digest(**args))
                if issue:
                    continuation = results[0]["next_request_sha256"]
                    verify(re.fullmatch("[a-f0-9]{64}", continuation) and issue not in self.cursors
                           and continuation not in self.cursors.values())
                    self.cursors[issue] = continuation
                elif expect_next:
                    verify(results[0]["next_request_sha256"] == self.cursors[expect_next])
                verify(next(r["http_status"] for r in results if r["request_id"] == event["request_id"])
                       == event["http_status"])
        for result, spec in zip(results, requests, strict=True):
            allowed = spec[3] if len(spec) == 4 else (200,)
            status = result["http_status"]
            require(type(status) is int and status in allowed and result.get("error_code") == ERRORS.get(status)
                    and ("next_request_sha256" in result) == bool(issue or expect_next)
                    and isinstance(result["response"], dict) and "nextToken" not in result["response"]
                    and (status == 200 or not result["response"]), "Unexpected vector response", phase=label,
                    operation=spec[1], http_status=status)
            if self.on_mutation and spec[1] in ("PutVectors", "DeleteVectors"):
                event = next(r for r in reversed(self.data["requests"]) if r["request_id"] == result["request_id"])
                self.on_mutation(label, spec[2], event)
        self.checks[label] = dict(status="passed", result=results)
        if self.nodes is not None:
            self.data["checks"][label] = self.checks[label]
        return results

    def call(self, label, node, operation, args, status=200, *, issue=None, resume=None, expect_next=None):
        results = self.group(label, (node, operation, args, (status,)), issue=issue, resume=resume, expect_next=expect_next)
        return results[0]["response"]

    def create_pair(self, op, node, peer, params):
        # Both clients submit exactly the same run-owned create. A timeout is reconciled by the fixture.
        replies = parallel([(self.nodes[i], op, params) for i in (node, peer)], None)
        statuses = [response_evidence(reply)["http_status"] for reply in replies]
        require(sorted(statuses) == [200, 409], "Concurrent create must have exactly one winner", operation=op)
        require(overlap(self.data["requests"][-2:]), "Create requests did not overlap", operation=op)
        return replies[statuses.index(200)]

    @contextmanager
    def fixture(self, node, index=None, *, peer=None, retire=None, suffix="", dimension=2, **options):
        op = "CreateIndex" if index else "CreateVectorBucket"
        name = self.name + suffix
        if self.nodes is not None:
            create = None
            if peer is not None:
                def create(**params):
                    return self.create_pair(op, node, peer, params)
            client = self.nodes[node]
            if index:
                resource = temporary_index(client, name, self.data, dimension, name=index, create=create, retire=retire,
                                           interrupts=self.interrupts, **options)
            else:
                resource = temporary_bucket(client, name, self.data, self.interrupts, create=create, retire=retire, **options)
            with resource:
                yield self.data["resources"][-1]
            return

        entry = next(self.resources)
        endpoint, t = self.endpoints[node], self.trace
        t.writer = endpoint
        parent = dict(vectorBucketName=name)
        target = dict(parent, indexName=index) if index else parent
        arn = self.data["resources"][0]["arn"] + suffix + ("/index/" + index if index else "")
        verify(entry["arn"] == arn and (entry["index"] == index if index else entry["bucket"] == name))
        config = dict(dataType="float32", distanceMetric="euclidean", dimension=dimension) if index else {}
        body = digest(**target, **config, **options, tags=entry["ownership_tag"])
        if peer is not None:
            first, second = t.pending[0], t.pending[1]
            verify(overlap([first, second]) and sorted([first["http_status"], second["http_status"]]) == [200, 409]
                   and {first["node"], second["node"]} == {endpoint, self.endpoints[peer]})
            after = t.end
            for event in (first, second):
                status = event["http_status"]
                rid = entry["create"]["request_id"] if status == 200 else None
                verify(t.take(op, event["node"], status, request_id=rid, after=after) == body)
        else:
            verify(t.take(op, endpoint, request_id=entry["create"]["request_id"]) == body)
        if index:
            t.call("GetIndex", endpoint, target)
        t.tags(arn)
        yield entry
        t.writer = endpoint
        kind = "Index" if index else "VectorBucket"
        t.call("Get" + kind, endpoint, target)
        t.tags(arn)
        if retire is None:
            t.call("Delete" + kind, endpoint, target)
        else:
            retire(target)
        t.call("Get" + kind, endpoint, target, 404)


def validate(data, case, prefix, exercise, *, count=4):
    try:
        origins(data["endpoints"], count)
        verify(data["case"] == case and data["cross_node"] is (count > 1) and data["status"] == data["cleanup"] == "passed"
               and not any(k in data for k in ("failure", "cleanup_failure", "error", "signal")))
        verify(re.fullmatch(prefix + "[0-9a-f]{32}", data["bucket"]))
        verify(re.fullmatch(r"arn:aws(?:-[a-z0-9-]+)?:s3vectors:[a-z0-9-]+:(?:[0-9]{12})?:bucket/" + data["bucket"],
                            data["resources"][0]["arn"]))
        owners, ids = set(), set()
        for entry in data["resources"]:
            owner = entry["ownership_tag"]["s3chaos-owner"]
            verify(re.fullmatch("[0-9a-f]{32}", owner) and owner not in owners and len(entry["ownership_tag"]) == 1
                   and entry["cleanup"] == "passed" and entry["deleted_status"] == 404 and "cleanup_failure" not in entry
                   and entry["create"]["http_status"] == 200 and entry["create"]["request_id"])
            owners.add(owner)
        for r in data["requests"]:
            rid = r["request_id"]
            verify(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", rid) and rid not in ids
                   and type(r["retries"]) is int and r["retries"] == 0 and "error" not in r
                   and type(r["start_ns"]) is int and type(r["end_ns"]) is int and 0 < r["start_ns"] < r["end_ns"]
                   and type(r["http_status"]) is int and r["http_status"] in (200, *ERRORS)
                   and r["outcome"] == ("acknowledged" if r["http_status"] == 200 else "rejected"))
            ids.add(rid)
        activity = Activity(data)
        exercise(activity)
        verify(not activity.trace.pending and next(activity.resources, None) is None
               and same_value(data["checks"], activity.checks))
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, OverflowError, StopIteration,
            RuntimeError, SmokeFailure):
        return False
    return True


def run(nodes, report, prefix, exercise, complete, interrupts=None, *, count=4, observe_unavailable=False):
    endpoints = [node.meta.endpoint_url for node in nodes]
    origins(endpoints, count)
    report.update(endpoints=endpoints, cross_node=count > 1, bucket=prefix + uuid4().hex, resources=[], checks={}, requests=[])
    for client in nodes:
        observe_requests(client, report["requests"], observe_unavailable=count == 1 or observe_unavailable)
    try:
        exercise(Activity(report, nodes, interrupts))
    except (KeyboardInterrupt, Exception) as exc:
        report["failure"] = failure(report["case"], exc)
        report["failure"]["where"] = [f"{frame.name}:{frame.lineno}" for frame in traceback.extract_tb(exc.__traceback__)
                                       if "/protocol/vectors/" in frame.filename]
        if isinstance(exc, KeyboardInterrupt):
            raise
        return
    finally:
        cleaned = "cleanup_failure" not in report and all(r["cleanup"] == "passed" for r in report["resources"])
        report["cleanup"] = "passed" if cleaned else "failed"
    report["status"] = "passed"
    verify_history(report)
    if report["status"] == "passed" and not complete(report):
        report.update(status="failed", failure={"phase": "evidence", "error": "Invalid vector receipts"})


def main(case, description, prefix, exercise, complete):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--endpoint", action="append", required=True)
    parser.add_argument("--region", default=os.getenv("AWS_DEFAULT_REGION") or "us-east-1")
    args = parser.parse_args()
    report = {"case": case, "status": "failed"}
    with worker(report) as interrupts, ExitStack() as stack:
        run(clients(args, stack, require_bucket=False), report, prefix, exercise, complete, interrupts)
    return finish(report)
