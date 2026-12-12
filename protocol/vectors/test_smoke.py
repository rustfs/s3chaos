import math
import unittest
from unittest.mock import Mock

from protocol.vectors.smoke import check_listing, check_query, check_vectors, run, run_index, vector


class NotFound(Exception):
    response = {"ResponseMetadata": {"HTTPStatusCode": 404}}


def ok(**body):
    return {"ResponseMetadata": {"HTTPStatusCode": 200}, **body}


def client_with_index():
    client = Mock()
    client.exceptions.NotFoundException = NotFound
    indexes = {}

    def create_index(indexName, **config):
        indexes[indexName] = {"indexName": indexName, **config}
        return ok()

    def get_index(indexName, **target):
        if indexName not in indexes:
            raise NotFound()
        return ok(index=indexes[indexName])

    def delete_index(indexName, **target):
        del indexes[indexName]
        return ok()

    client.create_index.side_effect = create_index
    client.get_index.side_effect = get_index
    client.delete_index.side_effect = delete_index
    return client


def client_with_vectors(rank_by_distance=True):
    client = client_with_index()
    stored = {}

    def put_vectors(indexName, vectors, **target):
        stored.setdefault(indexName, {}).update((row["key"], row) for row in vectors)
        return ok()

    def list_vectors(indexName, nextToken="0", **target):
        rows = list(stored[indexName].values())
        index = int(nextToken)
        page = ok(vectors=rows[index:index + 1])
        if index + 1 < len(rows):
            page["nextToken"] = str(index + 1)
        return page

    def delete_vectors(indexName, keys, **target):
        for key in keys:
            del stored[indexName][key]
        return ok()

    def query_vectors(indexName, queryVector, topK, filter, returnDistance, returnMetadata, **target):
        metric = client.get_index(indexName=indexName, **target)["index"]["distanceMetric"]
        point = queryVector["float32"]
        neighbors = []
        for row in stored[indexName].values():
            if row["metadata"]["group"] != filter["group"]["$eq"]:
                continue
            values = row["data"]["float32"]
            if metric == "cosine":
                dot = sum(x * y for x, y in zip(point, values, strict=True))
                distance = 1 - dot / (math.hypot(*point) * math.hypot(*values))
            else:
                distance = math.dist(point, values)
            neighbors.append((row, distance))
        if rank_by_distance:
            neighbors.sort(key=lambda item: item[1])
        return ok(distanceMetric=metric, vectors=[
            {"key": row["key"], "metadata": row["metadata"], "distance": distance}
            for row, distance in neighbors[:topK]
        ])

    client.put_vectors.side_effect = put_vectors
    client.get_vectors.side_effect = lambda indexName, keys, **target: ok(
        vectors=[stored[indexName][key] for key in keys if key in stored[indexName]])
    client.list_vectors.side_effect = list_vectors
    client.delete_vectors.side_effect = delete_vectors
    client.query_vectors.side_effect = query_vectors
    return client


def query_result(metric, *neighbors):
    return ok(distanceMetric=metric, vectors=[
        {"key": key, "metadata": {"group": "sample"}, "distance": distance}
        for key, distance in neighbors
    ])


class VectorSmokeTests(unittest.TestCase):
    def test_get_detects_duplicates_and_stale_upserts(self):
        near = vector("near", [1.0, 0.0], "sample")
        expected = {"near": near}
        for rows in ([near, near], [vector("near", [-1.0, 0.0], "old")], []):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                check_vectors("GetVectors", rows, expected)

    def test_list_checks_every_page(self):
        near = vector("near", [1.0, 0.0], "sample")
        far = vector("far", [0.0, 1.0], "sample")
        client = Mock()
        client.list_vectors.side_effect = [
            ok(vectors=[far], nextToken="second"),
            ok(vectors=[near]),
        ]
        check_listing(client, {}, {"near": near, "far": far})
        self.assertEqual(client.list_vectors.call_args.kwargs["nextToken"], "second")

    def test_list_rejects_repeated_token(self):
        client = Mock()
        client.list_vectors.return_value = ok(vectors=[], nextToken="same")
        with self.assertRaisesRegex(ValueError, "repeated"):
            check_listing(client, {}, {})
        self.assertEqual(client.list_vectors.call_count, 2)

    def test_query_checks_ranking_filter_metadata_and_distances(self):
        near = {"key": "near", "distance": 0, "metadata": {"group": "sample"}}
        far = {"key": "far", "distance": 1, "metadata": {"group": "sample"}}
        expected = [("near", 0.0), ("far", 1.0)]
        check_query(ok(vectors=[near, far], distanceMetric="cosine"), "cosine", expected)
        for rows in ([far, near], [near], [near, far | {"key": "other"}],
                     [near, far | {"distance": 0}], [near, far | {"metadata": {}}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                check_query(ok(vectors=rows, distanceMetric="cosine"), "cosine", expected)

    def test_initial_batch_loss_or_corruption_fails_before_upsert(self):
        far = vector("far", [1.0, 1.0], "sample")
        other = vector("other", [1.0, 0.25], "excluded")
        bad_coordinates = vector("near", [1.0, 0.0], "old")
        bad_metadata = vector("near", [-1.0, 0.0], "sample")
        for rows in ([far, other], [far, bad_coordinates, other], [far, bad_metadata, other]):
            with self.subTest(rows=rows):
                client = client_with_index()
                client.put_vectors.return_value = ok()
                client.get_vectors.return_value = ok(vectors=rows)
                report = run_index(client, "test-bucket", "cosine")
                self.assertEqual(report["failure"]["phase"], "GetVectors before upsert")
                self.assertEqual(report["cleanup"], "passed")
                client.put_vectors.assert_called_once()

    def test_query_in_insertion_order_fails_live_case(self):
        client = client_with_vectors(rank_by_distance=False)
        report = run_index(client, "test-bucket", "cosine")
        self.assertEqual(report["checks"]["initial_readback_keys"], 3)
        self.assertEqual(report["failure"]["phase"], "QueryVectors after upsert")
        self.assertIn("ranking", report["failure"]["message"])
        self.assertEqual(report["cleanup"], "passed")

    def test_queries_on_both_indexes_after_upsert_and_delete(self):
        client = client_with_vectors()
        report = run(client, "test-bucket")
        self.assertEqual(report["status"], "passed")
        self.assertEqual(set(report["indexes"]), {"cosine", "euclidean"})
        self.assertEqual(len({entry["index"] for entry in report["indexes"].values()}), 2)
        for metric, result in report["indexes"].items():
            self.assertEqual(result["cleanup"], "passed")
            queries = [call.kwargs for call in client.query_vectors.call_args_list
                       if call.kwargs["indexName"] == result["index"]]
            self.assertEqual(queries, [{
                "queryVector": {"float32": [1.0, 0.0]}, "topK": 2, "filter": {"group": {"$eq": group}},
                "returnDistance": True, "returnMetadata": True, "vectorBucketName": "test-bucket",
                "indexName": result["index"],
            } for group in ("sample", "old", "sample")])
            self.assertEqual(result["checks"]["old_group_query"], [])
            survivor, = result["checks"]["delete_query"]
            self.assertEqual(survivor["key"], "far")
            self.assertAlmostEqual(survivor["distance"], 0.29289322 if metric == "cosine" else 1.0)

    def test_incorrect_success_status_fails_even_with_correct_data(self):
        for operation, call_number, phase in [
            ("create_index", 1, "CreateIndex"), ("get_index", 1, "GetIndex"),
            ("put_vectors", 1, "PutVectors"), ("put_vectors", 2, "PutVectors upsert"),
            ("get_vectors", 1, "GetVectors before upsert"), ("list_vectors", 2, "ListVectors after upsert"),
            ("query_vectors", 1, "QueryVectors after upsert"), ("delete_vectors", 1, "DeleteVectors"),
            ("delete_index", 1, "DeleteIndex"),
        ]:
            with self.subTest(phase=phase):
                client = client_with_vectors()
                method = getattr(client, operation)
                original = method.side_effect

                def wrong_status(**params):
                    reply = original(**params)
                    if method.call_count == call_number:
                        reply["ResponseMetadata"]["HTTPStatusCode"] = 204
                    return reply

                method.side_effect = wrong_status
                report = run_index(client, "test-bucket", "cosine")
                self.assertEqual(report["status"], "failed")
                failure = report["cleanup_failure" if phase == "DeleteIndex" else "failure"]
                self.assertEqual(failure["phase"], phase)
                self.assertEqual(failure["expected_http_status"], 200)
                self.assertEqual(failure["http_status"], 204)
                self.assertEqual(report["cleanup"], "failed" if phase == "DeleteIndex" else "passed")
                client.delete_index.assert_called_once()

    def test_stale_deleted_neighbor_fails_run_even_when_get_and_list_are_current(self):
        client = client_with_vectors()
        cosine = query_result("cosine", ("near", 0), ("far", 0.29289322))
        client.query_vectors.side_effect = [
            cosine, query_result("cosine"), cosine,
            query_result("euclidean", ("far", 1), ("near", 3)), query_result("euclidean"), query_result("euclidean", ("far", 1)),
        ]
        report = run(client, "test-bucket")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["indexes"]["euclidean"]["status"], "passed")
        cosine = report["indexes"]["cosine"]
        self.assertEqual(cosine["checks"]["remaining_keys"], 2)
        self.assertEqual(cosine["checks"]["delete_list_pages"], 2)
        self.assertEqual(cosine["failure"]["phase"], "QueryVectors after delete")
        self.assertEqual(cosine["cleanup"], "passed")

    def test_old_filter_still_matching_after_upsert_fails(self):
        client = client_with_vectors()
        client.query_vectors.side_effect = [
            query_result("cosine", ("near", 0), ("far", 0.29289322)),
            ok(distanceMetric="cosine", vectors=[{"key": "near", "metadata": {"group": "old"}, "distance": 2}]),
        ]
        report = run_index(client, "test-bucket", "cosine")
        self.assertEqual(report["failure"]["phase"], "QueryVectors for replaced metadata")
        self.assertEqual(report["cleanup"], "passed")

    def test_euclidean_reports_squared_and_stale_distances_and_sanitizes_invalid_values(self):
        for distance, recorded in ((9.0, 9.0), (2.0, 2.0), (math.inf, None), ("sensitive details", None)):
            with self.subTest(distance=distance):
                client = client_with_vectors()
                client.query_vectors.side_effect = [query_result("euclidean", ("far", 1.0), ("near", distance))]
                report = run_index(client, "test-bucket", "euclidean")
                failure = report["failure"]
                self.assertEqual(failure["phase"], "QueryVectors after upsert")
                self.assertEqual(failure["key"], "near")
                self.assertEqual(failure["expected_distance"], 3.0)
                self.assertEqual(failure["actual_distance"], recorded)
                self.assertNotIn("sensitive", str(report))
                self.assertEqual(report["cleanup"], "passed")

    def test_failed_create_does_not_delete_index(self):
        client = Mock()
        client.create_index.side_effect = RuntimeError("index already exists")
        report = run_index(client, "test-bucket", "cosine")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["failure"], {"phase": "CreateIndex", "error": "RuntimeError"})
        client.delete_index.assert_not_called()

    def test_failed_assertion_cleans_up_created_index(self):
        client = client_with_index()
        client.get_index.side_effect = [ok(index={}), NotFound()]
        report = run_index(client, "test-bucket", "cosine")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["failure"]["phase"], "GetIndex")
        self.assertEqual(report["cleanup"], "passed")
        target = client.create_index.call_args.kwargs
        client.delete_index.assert_called_once_with(
            vectorBucketName="test-bucket", indexName=target["indexName"]
        )

    def test_reports_data_and_cleanup_failures_without_sdk_messages(self):
        client = client_with_index()
        client.get_index.side_effect = RuntimeError("sensitive request details")
        client.delete_index.side_effect = TimeoutError("sensitive endpoint details")
        report = run_index(client, "test-bucket", "cosine")
        self.assertEqual(report["failure"], {"phase": "GetIndex", "error": "RuntimeError"})
        self.assertEqual(report["cleanup_failure"], {"phase": "DeleteIndex", "error": "TimeoutError"})
        self.assertEqual(report["status"], "failed")
        self.assertNotIn("sensitive", str(report))


if __name__ == "__main__":
    unittest.main()
