import unittest
from unittest.mock import Mock

from protocol.vectors.smoke import check_listing, check_query, check_vectors, run, vector


class NotFound(Exception):
    response = {"ResponseMetadata": {"HTTPStatusCode": 404}}


def client_with_index():
    client = Mock()
    client.exceptions.NotFoundException = NotFound

    def get_index(**target):
        if client.delete_index.called:
            raise NotFound()
        return {"index": client.create_index.call_args.kwargs}

    client.get_index.side_effect = get_index
    return client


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
            {"vectors": [far], "nextToken": "second"},
            {"vectors": [near]},
        ]
        check_listing(client, {}, {"near": near, "far": far})
        self.assertEqual(client.list_vectors.call_args.kwargs["nextToken"], "second")

    def test_list_rejects_repeated_token(self):
        client = Mock()
        client.list_vectors.return_value = {"vectors": [], "nextToken": "same"}
        with self.assertRaisesRegex(ValueError, "repeated"):
            check_listing(client, {}, {})
        self.assertEqual(client.list_vectors.call_count, 2)

    def test_query_checks_ranking_filter_metadata_and_distances(self):
        near = {"key": "near", "distance": 0, "metadata": {"group": "sample"}}
        far = {"key": "far", "distance": 1, "metadata": {"group": "sample"}}
        check_query({"vectors": [near, far], "distanceMetric": "cosine"})
        for rows in ([far, near], [near], [near, far | {"key": "other"}],
                     [near, far | {"distance": 0}], [near, far | {"metadata": {}}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                check_query({"vectors": rows, "distanceMetric": "cosine"})

    def test_initial_batch_loss_or_corruption_fails_before_upsert(self):
        far = vector("far", [0.0, 1.0], "sample")
        other = vector("other", [1.0, 0.25], "excluded")
        bad_coordinates = vector("near", [1.0, 0.0], "old")
        bad_metadata = vector("near", [-1.0, 0.0], "sample")
        for rows in ([far, other], [far, bad_coordinates, other], [far, bad_metadata, other]):
            with self.subTest(rows=rows):
                client = client_with_index()
                client.get_vectors.return_value = {"vectors": rows}
                report = run(client, "test-bucket")
                self.assertEqual(report["failure"]["phase"], "GetVectors before upsert")
                self.assertEqual(report["cleanup"], "passed")
                client.put_vectors.assert_called_once()

    def test_query_in_insertion_order_fails_live_case(self):
        client = client_with_index()
        stored = {}

        def put_vectors(vectors, **target):
            stored.update((row["key"], row) for row in vectors)

        def list_vectors(nextToken="0", **target):
            index = int(nextToken)
            page = {"vectors": [list(stored.values())[index]]}
            if index + 1 < len(stored):
                page["nextToken"] = str(index + 1)
            return page

        def query_vectors(**request):
            filtered = [row for row in stored.values() if row["metadata"]["group"] == "sample"]
            return {"distanceMetric": "cosine", "vectors": [
                {"key": row["key"], "metadata": row["metadata"], "distance": 1.0 - row["data"]["float32"][0]}
                for row in filtered
            ]}

        client.put_vectors.side_effect = put_vectors
        client.get_vectors.side_effect = lambda **request: {"vectors": list(stored.values())}
        client.list_vectors.side_effect = list_vectors
        client.query_vectors.side_effect = query_vectors
        report = run(client, "test-bucket")
        self.assertEqual(report["checks"]["initial_readback_keys"], 3)
        self.assertEqual(report["failure"]["phase"], "QueryVectors")
        self.assertIn("ranking", report["failure"]["message"])
        self.assertEqual(report["cleanup"], "passed")

    def test_failed_create_does_not_delete_index(self):
        client = Mock()
        client.create_index.side_effect = RuntimeError("index already exists")
        report = run(client, "test-bucket")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["failure"], {"phase": "CreateIndex", "error": "RuntimeError"})
        client.delete_index.assert_not_called()

    def test_failed_assertion_cleans_up_created_index(self):
        client = Mock()
        client.exceptions.NotFoundException = NotFound
        client.get_index.side_effect = [{"index": {}}, NotFound()]
        report = run(client, "test-bucket")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["failure"]["phase"], "GetIndex")
        self.assertEqual(report["cleanup"], "passed")
        target = client.create_index.call_args.kwargs
        client.delete_index.assert_called_once_with(
            vectorBucketName="test-bucket", indexName=target["indexName"]
        )

    def test_reports_data_and_cleanup_failures_without_sdk_messages(self):
        client = Mock()
        client.get_index.side_effect = RuntimeError("sensitive request details")
        client.delete_index.side_effect = TimeoutError("sensitive endpoint details")
        report = run(client, "test-bucket")
        self.assertEqual(report["failure"], {"phase": "GetIndex", "error": "RuntimeError"})
        self.assertEqual(report["cleanup_failure"], {"phase": "DeleteIndex", "error": "TimeoutError"})
        self.assertEqual(report["status"], "failed")
        self.assertNotIn("sensitive", str(report))


if __name__ == "__main__":
    unittest.main()
