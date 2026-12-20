"""Run the serial workers against in-memory clients, then damage their saved journals."""

from contextlib import redirect_stderr
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import quote

from protocol import qualification as audit
from . import qualification, recall
from .test_qualification import match, pager
from .test_recall import recall_client
from .test_smoke import NotFoundException, ValidationException, client_with_index, client_with_vectors, ok
from .text_search import FIELD


class Recorded:
    """Record the parameters supplied by the worker before the mock SDK handles them."""

    def __init__(self, client, i):
        self.backend = client
        self.meta = SimpleNamespace(region_name="us-east-1", endpoint_url=f"http://node{i}:9000")
        self.exceptions = client.exceptions
        self.history = []

    def __getattr__(self, name):
        def call(**params):
            op = "".join(w.title() for w in name.split("_"))
            tag = name == "list_tags_for_resource"
            pos = len(self.history)
            body = b"" if tag else json.dumps(params).encode()
            entry = dict(operation=op, node=self.meta.endpoint_url, method="GET" if tag else "POST",
                         path="/tags/" + quote(params["resourceArn"], safe="") if tag else "/" + op,
                         body_sha256=hashlib.sha256(body).hexdigest(), request_id=str(pos), retries=0,
                         outcome="acknowledged", http_status=200, start_ns=2*pos+1, end_ns=2*pos+2)
            self.history.append(entry)
            try:
                result = getattr(self.backend, name)(**params)
            except (ValidationException, NotFoundException) as exc:
                entry.update(http_status=exc.response["ResponseMetadata"]["HTTPStatusCode"],
                             outcome="rejected", error_code=type(exc).__name__)
                raise
            result["ResponseMetadata"]["RequestId"] = str(pos)
            return result
        return call


def vectors_backend():
    client = client_with_index()
    create, get = client.create_index.side_effect, client.get_index.side_effect
    rows, states = {}, iter([None, "BUILDING", "BUILDING", "BUILDING", "ACTIVE", "ACTIVE", None,
                             "BUILDING", "ACTIVE", "ACTIVE"] + ["ACTIVE"]*4)
    arn, active = None, False

    def create_index(**kwargs):
        nonlocal arn
        if kwargs["indexName"].startswith("s3chaos-invalid-"):
            raise ValidationException()
        result = create(**kwargs)
        arn = result["indexArn"]
        rows.clear()
        return result

    def get_index(**kwargs):
        nonlocal active
        if "indexName" in kwargs:
            return get(**kwargs)
        state = next(states)
        active = state == "ACTIVE"
        configs = [dict(FIELD, status=state)] if state else []
        return ok(index=dict(indexArn=arn, metadataConfiguration=dict(nonFilterableMetadataKeys=["body"],
                                                                      textSearchConfigurations=configs)))

    def update(**kwargs):
        if "add" in kwargs and "delete" in kwargs:
            raise ValidationException()
        return ok(indexArn=arn)

    def put(vectors, **kwargs):
        if len(vectors) > 500:
            raise ValidationException()
        rows.update((r["key"], r) for r in vectors)
        return ok()

    def remove(keys, **kwargs):
        if len(keys) > 500:
            raise ValidationException()
        for key in keys:
            del rows[key]
        return ok()

    def fetch(keys, **kwargs):
        if len(keys) > 100:
            raise ValidationException()
        return ok(vectors=[rows[k] for k in keys if k in rows])

    def listing(maxResults, nextToken="0", **kwargs):
        end = int(nextToken) + maxResults
        return ok(vectors=list(rows.values())[int(nextToken):end], **({"nextToken": str(end)} if end < len(rows) else {}))

    def query(topK, **kwargs):
        if "queryTexts" in kwargs:
            if not active:
                raise ValidationException()
            term = kwargs["queryTexts"][0]["text"]
            keys = {"cedar": ["new"], "EMBER": ["a-text", "y-both"]}.get(term, [])
            hybrid = "queryVector" in kwargs
            items = []
            for i, key in enumerate(keys):
                extra = ({"fused": 1/61} if i == 0 else {"fused": 2/62, "distance": 1}) if hybrid else {}
                items.append(match(key, 2-i, rows[key]["metadata"], **extra) if kwargs["returnScores"] else {"key": key})
            return ok(distanceMetric="euclidean", vectors=items[::-1] if hybrid else items)
        if not 1 <= topK <= 10000 or len(kwargs["queryVector"]["float32"]) == 2:
            raise ValidationException()
        keys = ["a", "z"] if topK == 2 else ["one" if "one" in rows else "z-near"]
        return ok(distanceMetric="euclidean", vectors=[dict(key=k, distance=0., metadata=rows[k]["metadata"]) for k in keys])

    client.create_index.side_effect = create_index
    client.get_index.side_effect = get_index
    client.update_metadata_configuration.side_effect = update
    client.query_vectors.side_effect = query
    client.put_vectors.side_effect = put
    client.delete_vectors.side_effect = remove
    client.get_vectors.side_effect = fetch
    client.list_vectors.side_effect = listing
    return client


def paging_backend():
    client = pager(client_with_vectors())
    listing = client.list_vectors.side_effect

    def segment(segmentIndex=None, segmentCount=None, **kwargs):
        if segmentIndex is None:
            return listing(**kwargs)
        rows = listing(indexName=kwargs["indexName"], maxResults=500)["vectors"][segmentIndex::segmentCount]
        start = int(kwargs.get("nextToken", "0"))
        end = start + kwargs["maxResults"]
        return ok(vectors=rows[start:end], **({"nextToken": str(end)} if end < len(rows) else {}))

    client.list_vectors.side_effect = segment
    return client


def archive(case):
    if case == "s3-vectors-recall":
        client = Recorded(recall_client(), 0)
        return dict(recall.run(client, "bucket"), requests=client.history)
    backend = paging_backend() if case == "vectors-pages" else vectors_backend()
    nodes = [Recorded(backend, i) for i in range(4 if case != "vectors-bounds" else 1)]
    with patch.object(qualification, "observe_requests", side_effect=lambda n, h: setattr(n, "history", h)), \
            patch("protocol.vectors.text_search.time.sleep"):
        return qualification.run(nodes, "bucket", [case.removeprefix("vectors-")])


class SerialEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = audit.catalog()
        with redirect_stderr(io.StringIO()):
            cls.reports = {name: archive(name) for name in
                           ("s3-vectors-recall", "vectors-pages", "vectors-text", "vectors-bounds")}

    def verdict(self, key, report):
        if "checks" in report:
            next(iter(report["checks"].values()))["request_end"] = len(report["requests"])
        return audit.review(self.cases[key], Path("result.json"), 0, document=report)["status"]

    def test_all_workloads_require_every_stage_even_when_end_offset_is_adjusted(self):
        for key, original in self.reports.items():
            with self.subTest(case=key):
                self.assertEqual(self.verdict(key, original), "passed")
            for op in {r["operation"] for r in original["requests"] if r["http_status"] == 200}:
                broken = deepcopy(original)
                broken["requests"] = [r for r in broken["requests"] if (r["operation"], r["http_status"]) != (op, 200)]
                with self.subTest(case=key, operation=op):
                    self.assertEqual(self.verdict(key, broken), "incomplete")

    def test_one_call_per_node_cannot_replace_a_full_scan(self):
        for key, count in (("vectors-pages", 37), ("vectors-text", 590)):
            broken = deepcopy(self.reports[key])
            keep = []
            seen = set()
            for receipt in broken["requests"]:
                call = receipt["operation"], receipt["node"]
                if call[0] in ("GetVectors", "ListVectors") and call in seen:
                    continue
                keep.append(receipt)
                seen.add(call)
            self.assertEqual(len(broken["requests"])-len(keep), count)
            broken["requests"] = keep
            self.assertEqual(self.verdict(key, broken), "incomplete")

    def test_body_origin_cleanup_and_variable_poll_counts_are_bound(self):
        for key, original in self.reports.items():
            for op in ("CreateIndex", "PutVectors", "GetVectors", "ListVectors", "QueryVectors", "DeleteIndex"):
                broken = deepcopy(original)
                first = next(r for r in broken["requests"] if r["operation"] == op and r["http_status"] == 200)
                first["body_sha256"] = "0"*64
                with self.subTest(case=key, operation=op):
                    self.assertEqual(self.verdict(key, broken), "incomplete")
        for key in ("vectors-pages", "vectors-text"):
            broken = deepcopy(self.reports[key])
            next(r for r in broken["requests"] if r["operation"] == "DeleteVectors")["node"] = broken["endpoints"][0]
            self.assertEqual(self.verdict(key, broken), "incomplete")
        broken = deepcopy(self.reports["vectors-text"])
        broken["checks"]["text"]["builds"][0]["active_polls"] += 1
        self.assertEqual(self.verdict("vectors-text", broken), "incomplete")

    def test_legacy_omissions_do_not_exempt_ownership_and_readback(self):
        for key in ("vectors-bounds", "vectors-text"):
            old = deepcopy(self.reports[key])
            if key == "vectors-bounds":
                old["checks"]["bounds"].pop("invalid_indexes")
            else:
                for build in old["checks"]["text"]["builds"]:
                    build.pop("active_polls")
            self.assertEqual(self.verdict(key, old), "passed")
            old["requests"].pop(-3)
            self.assertEqual(self.verdict(key, old), "incomplete")

    def test_single_missing_poll_batch_or_continuation_fails(self):
        for key, operation, occurrence in (("vectors-text", "GetIndex", 5),
                                           ("vectors-text", "GetVectors", 100),
                                           ("vectors-pages", "ListIndexes", 2),
                                           ("vectors-pages", "ListVectors", -1),
                                           ("vectors-pages", "QueryVectors", 2),
                                           ("vectors-bounds", "GetIndex", 0),
                                           ("s3-vectors-recall", "PutVectors", 1)):
            broken = deepcopy(self.reports[key])
            positions = [i for i, r in enumerate(broken["requests"]) if r["operation"] == operation]
            broken["requests"].pop(positions[occurrence])
            with self.subTest(case=key, operation=operation):
                self.assertEqual(self.verdict(key, broken), "incomplete")

    def test_repeated_page_and_altered_invalid_index_do_not_match(self):
        broken = deepcopy(self.reports["vectors-pages"])
        lists = [r for r in broken["requests"] if r["operation"] == "ListVectors"]
        lists[-1]["body_sha256"] = lists[-2]["body_sha256"]
        self.assertEqual(self.verdict("vectors-pages", broken), "incomplete")
        broken = deepcopy(self.reports["vectors-bounds"])
        broken["checks"]["bounds"]["invalid_indexes"]["float64"]["index"] += "-changed"
        self.assertEqual(self.verdict("vectors-bounds", broken), "incomplete")
