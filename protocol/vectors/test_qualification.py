import io
import json
from contextlib import redirect_stderr
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from .qualification import check_ranking, check_ties, pages, pagination, race, restart_checkpoint, temporary_index
from .smoke import VectorMismatch, check_vectors, vector
from .test_smoke import ValidationException, client_with_index, client_with_vectors, ok
from .text_search import FIELD, check_results, field_status, record, text_lifecycle, wait_active


def pager(client):
    client.meta.endpoint_url = "http://writer"
    active = {}
    create = client.create_index.side_effect
    delete = client.delete_index.side_effect

    def creating(indexName, vectorBucketName, **options):
        result = create(indexName=indexName, vectorBucketName=vectorBucketName, **options)
        active[indexName] = {"vectorBucketName": vectorBucketName, "indexName": indexName,
                             "indexArn": result["indexArn"]}
        return result

    def deleting(indexName, **target):
        del active[indexName]
        return delete(indexName=indexName, **target)

    def indexes(prefix, nextToken="", **target):
        names = sorted(k for k in active if k.startswith(prefix) and k > nextToken)
        return ok(indexes=[active[names[0]]] if names else [], **({"nextToken": names[0]} if len(names) > 1 else {}))

    listing = client.list_vectors.side_effect

    def segmented(segmentIndex=None, segmentCount=None, **params):
        page = listing(**params)
        if segmentCount:
            page["vectors"] = [r for r in page["vectors"] if int(r["key"][4:]) % segmentCount == segmentIndex]
        return page

    cursors = {}

    def query(indexName, topK, nextToken=None, **params):
        if nextToken:
            if topK != 205:
                raise ValidationException()
            rows = cursors[nextToken]
        else:
            rows = [{"key": r["key"], "distance": r["data"]["float32"][0], "metadata": r["metadata"]}
                    for r in listing(indexName=indexName, maxResults=500)["vectors"]]
            rows.sort(key=lambda r: r["distance"])
        more = {}
        if len(rows) > 100:
            token = str(len(cursors))
            cursors[token] = rows[100:]
            more = {"nextToken": token}
        return ok(distanceMetric="euclidean", vectors=rows[:100], **more)

    client.create_index.side_effect = creating
    client.delete_index.side_effect = deleting
    client.list_indexes.side_effect = indexes
    client.list_vectors.side_effect = segmented
    client.query_vectors.side_effect = query
    return client


def match(key, bm25, metadata, *, fused=None, distance=None):
    row = {"key": key, "metadata": metadata, "scores": {"bm25Scores": [{"metadataKey": "body", "score": bm25}]}}
    if fused is not None:
        row["scores"]["fused"] = fused
    if distance is not None:
        row["scores"]["vectorDistance"] = distance
        row["distance"] = distance
    return row


class VectorQualificationTests(unittest.TestCase):
    def test_float32_roundtrip_checks_wire_values(self):
        expected = {"x": vector("x", [0.10000000149011612], "sample")}
        check_vectors("GetVectors", [vector("x", [0.1], "sample")], expected)
        for wrong in [True, 0.10000001, float("nan")]:
            with self.assertRaises(VectorMismatch):
                check_vectors("GetVectors", [vector("x", [wrong], "sample")], expected)

    def test_resource_and_dataset_pagination(self):
        for defect in (None, "missing", "repeat", "stale"):
            with self.subTest(defect=defect), redirect_stderr(io.StringIO()):
                client = pager(client_with_vectors())
                reader = Mock(wraps=client)
                reader.exceptions = client.exceptions
                reader.meta.endpoint_url = "http://reader"
                original = client.query_vectors.side_effect

                def query(**params):
                    response = original(**params)
                    if defect and params.get("nextToken") == "0":
                        rows = response["vectors"]
                        if defect == "missing":
                            rows.pop()
                        elif defect == "repeat":
                            rows[-1] = rows[0]
                        else:
                            rows[-1]["metadata"] = {"group": "changed"}
                    return response

                reader.query_vectors.side_effect = query
                report = {}
                if defect is None:
                    pagination([client, reader], "bucket", report, None)
                    self.assertEqual((report["prefix_pages"], report["query_pages"]), (3, 3))
                    self.assertEqual(report["segmented_count"], 205)
                    self.assertEqual(len(report["nodes"]), 2)
                    self.assertGreater(reader.query_vectors.call_count, 2)
                else:
                    with self.assertRaises(VectorMismatch):
                        pagination([client, reader], "bucket", report, None)
                self.assertEqual(client.delete_index.call_count, 3)

    def test_equal_distances_use_utf8_order_before_truncation(self):
        client = Mock()
        client.put_vectors.return_value = ok()
        for pair in (["a", "z"], ["z", "a"], ["a", "é"]):
            rows = [{"key": k, "distance": 0.0, "metadata": {"group": "tied"}} for k in pair]
            client.query_vectors.return_value = ok(distanceMetric="euclidean", vectors=rows)
            if pair == ["a", "z"]:
                self.assertEqual(len(check_ties(client, {}, {})), 2)
            else:
                with self.assertRaises(VectorMismatch):
                    check_ties(client, {}, {})

    def test_ignored_prefix_is_detected_with_only_matching_indexes_in_the_bucket(self):
        client = pager(client_with_vectors())
        original = client.list_indexes.side_effect
        client.list_indexes.side_effect = lambda prefix, **args: original(prefix="", **args)
        with self.assertRaisesRegex(VectorMismatch, "unmatched prefix"), redirect_stderr(io.StringIO()):
            pagination([client], "bucket", {}, None)
        self.assertEqual(client.delete_index.call_count, 2)

    def test_page_contract_rejects_repeat_extra_and_wrong_distance(self):
        repeated = ok(vectors=[], nextToken="same")
        with self.assertRaisesRegex(VectorMismatch, "Repeated"):
            pages(Mock(return_value=repeated), {}, "vectors", repeated, 4, 100)
        expected = {"a": vector("a", [0.0], "a")}
        for bad in (1, False):
            row = {"key": "a", "metadata": {"group": "a"}, "distance": bad}
            with self.assertRaisesRegex(VectorMismatch, "distance"):
                check_ranking(Mock(), {}, ok(distanceMetric="euclidean", vectors=[row]), expected)

    def test_ranked_pages_stop_at_top_k_and_must_make_progress(self):
        expected = {str(i): vector(str(i), [float(i)], "original") for i in range(205)}
        results = [{"key": k, "distance": float(k), "metadata": v["metadata"]} for k, v in expected.items()]

        def chunk(start, end, **args):
            return ok(distanceMetric="euclidean", vectors=results[start:end], **args)

        first = chunk(0, 100, nextToken="a")
        second = chunk(100, 200, nextToken="b")
        last = chunk(200, 205)
        query = Mock(side_effect=[second, last])
        self.assertEqual(check_ranking(query, {"topK": 205}, first, expected), 3)
        query = Mock(side_effect=[second, last | {"nextToken": "c"}, chunk(205, 205)])
        with self.assertRaisesRegex(VectorMismatch, "continued after topK"):
            check_ranking(query, {"topK": 205}, first, expected)
        self.assertEqual(query.call_count, 2)
        query = Mock(side_effect=[chunk(100, 100, nextToken="c"), second, last])
        with self.assertRaisesRegex(VectorMismatch, "no progress"):
            check_ranking(query, {"topK": 205}, first, expected)
        self.assertEqual(query.call_count, 1)

    def test_cleanup_reports_failures_and_preserves_original_error(self):
        for fail in (True, False):
            client = client_with_index()
            client.delete_index.side_effect = TimeoutError()
            details = {}
            with redirect_stderr(io.StringIO()), self.assertRaises(ValueError if fail else TimeoutError):
                with temporary_index(client, "bucket", details, 2):
                    if fail:
                        raise ValueError("case failure")
            self.assertEqual(details["resources"][0]["cleanup"], "failed")

    def test_build_activation_requires_valid_sequence_and_timeout(self):
        client = Mock()
        for states in (["BUILDING", "ACTIVE"], ["BUILDING", None]):
            with patch("protocol.vectors.text_search.field_status", side_effect=states), patch("time.sleep"):
                if states[-1] is None:
                    with self.assertRaisesRegex(VectorMismatch, "disappeared"):
                        wait_active(client, "arn", time.monotonic() + 5)
                else:
                    wait_active(client, "arn", time.monotonic() + 5)
        with patch("protocol.vectors.text_search.field_status", return_value="BUILDING"):
            with self.assertRaises(TimeoutError):
                wait_active(client, "arn", 0)
        client.get_index.return_value = ok(index={"indexArn": "arn", "metadataConfiguration": {
            "nonFilterableMetadataKeys": ["body"], "textSearchConfigurations": [FIELD | {"status": "unknown"}]}})
        with self.assertRaisesRegex(VectorMismatch, "configuration"):
            field_status(client, "arn")

    def test_text_lifecycle_preserves_changes_and_proves_overlap(self):
        for early in (False, True):
            with self.subTest(early=early):
                client = client_with_vectors()
                client.meta.endpoint_url = "http://writer"
                client.update_metadata_configuration.side_effect = [
                    ValidationException(), ok(indexArn="arn"), ok(indexArn="arn"), ok(indexArn="arn")]
                client.query_vectors.side_effect = [
                    ValidationException(), ok(distanceMetric="euclidean", vectors=[
                        {"key": "z-near", "distance": 0.0, "metadata": {"group": "included", "body": "stone"}}]),
                    ValidationException()]
                states = [None, "BUILDING", "ACTIVE" if early else "BUILDING", "ACTIVE", None, "BUILDING", "ACTIVE"]
                report = {}
                with patch("protocol.vectors.text_search.field_status", side_effect=states), \
                        patch("protocol.vectors.text_search.verify_search") as verify:
                    # The in-memory fixture stores 1-D rows for this case.
                    put = client.put_vectors.side_effect

                    def write(vectors, **params):
                        for r in vectors:
                            r["data"]["float32"].append(0.0)
                        return put(vectors=vectors, **params)

                    client.put_vectors.side_effect = write
                    text_lifecycle([client], {"indexName": "test"}, "arn", report, Mock(), background_rows=10)
                self.assertEqual("inconclusive" in report, early)
                self.assertEqual(verify.call_count, 3)
                self.assertEqual(report["nodes"][0]["integrity"]["get_count"], 15)
                self.assertEqual(len(report["builds"]), 2)

    def test_hybrid_rejects_invalid_fusion_distance_and_ranking(self):
        expected = {key: record(key, x, text) for key, x, text in
                    [("a-text", 30, "ember ember"), ("y-both", 1, "ember")]}
        for defect in (None, "distance", "fusion", "rank", "bm25", "metadata"):
            both = match("y-both", 0.2, expected["y-both"]["metadata"], distance=1.0, fused=2 / 62)
            text = match("a-text", 0.3, expected["a-text"]["metadata"], fused=1 / 61)
            rows = [both, text]
            if defect == "distance":
                both["distance"] = 3
            elif defect == "fusion":
                text["scores"]["fused"] = 1
            elif defect == "bm25":
                del both["scores"]["bm25Scores"][0]
            elif defect == "metadata":
                text["metadata"] = {}
            elif defect == "rank":
                rows.reverse()
            args = (ok(distanceMetric="euclidean", vectors=rows), expected, ["y-both", "a-text"], True)
            if defect:
                with self.assertRaises(VectorMismatch):
                    check_results(*args)
            else:
                self.assertEqual(check_results(*args), [0.2, 0.3])

    def test_restart_receipt_must_correspond_to_current_request(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            with self.assertRaises(TimeoutError):
                restart_checkpoint(directory, {}, "pages", "arn", "http://origin", 0)
            request, = directory.glob("*.ready")
            event = json.loads(request.read_text())
            request.with_suffix(".restarted").write_text(json.dumps(event | {"before_pid": 1, "after_pid": 2}))
            with self.assertRaises(TimeoutError):
                restart_checkpoint(directory, {}, "pages", "arn", "http://origin", 0)

    def test_race_collects_both_writes_and_reads_all_nodes_before_cleanup_after_timeout(self):
        for committed, read_error in ((False, False), (True, False), (True, True)):
            with self.subTest(committed=committed, read_error=read_error), redirect_stderr(io.StringIO()):
                writer, peer = client_with_vectors(), client_with_vectors()
                writer.meta.endpoint_url, peer.meta.endpoint_url = "http://one", "http://two"
                put, get = writer.put_vectors.side_effect, writer.get_vectors.side_effect
                stored = threading.Event()
                index = {}

                def success(**params):
                    index["indexName"] = params["indexName"]
                    response = put(**params)
                    stored.set()
                    return response

                def timeout(**params):
                    self.assertTrue(stored.wait(timeout=2))
                    if committed:
                        put(**params)
                    raise TimeoutError("lost response")

                writer.put_vectors.side_effect, peer.put_vectors.side_effect = success, timeout
                peer.get_vectors.side_effect = lambda **params: get(**(params | index))
                writer.get_vectors.side_effect = ValueError() if read_error else peer.get_vectors.side_effect
                peer.list_vectors.side_effect = writer.list_vectors.side_effect
                report = {}
                with self.assertRaisesRegex(TimeoutError, "lost response"):
                    race([writer, peer], "bucket", report, None)
                self.assertEqual([w["outcome"] for w in report["writes"]], ["acknowledged", "unknown"])
                self.assertEqual(report["writes"][1]["failure"]["error"], "TimeoutError")
                self.assertEqual(report["nodes"][1]["observed"], int(committed))
                self.assertTrue(writer.get_vectors.called and peer.get_vectors.called)
                self.assertEqual(writer.put_vectors.call_count + peer.put_vectors.call_count, 2)
                self.assertNotIn("after_replay", report)
                self.assertEqual(report["resources"][0]["cleanup"], "passed")

    def test_race_rejects_merged_coordinates_and_metadata(self):
        for defect in (False, True):
            with self.subTest(defect=defect), redirect_stderr(io.StringIO()):
                client = client_with_vectors()
                client.meta.endpoint_url = "http://origin"
                put, get = client.put_vectors.side_effect, client.get_vectors.side_effect
                entered = threading.Barrier(2)
                index = {}

                def store(**params):
                    index["indexName"] = params["indexName"]
                    if client.put_vectors.call_count <= 2:
                        entered.wait(timeout=1)
                    return put(**params)

                def read(**params):
                    result = get(**(params | index))
                    if defect:
                        result["vectors"][0]["metadata"] = {"group": "unrelated"}
                    return result

                client.put_vectors.side_effect = store
                client.get_vectors.side_effect = read
                if defect:
                    with self.assertRaisesRegex(VectorMismatch, "tore"):
                        race([client], "bucket", {}, None)
                else:
                    report = {}
                    race([client], "bucket", report, None)
                    self.assertNotIn("inconclusive", report)
                    self.assertEqual(report["after_replay"]["list_count"], 1)
