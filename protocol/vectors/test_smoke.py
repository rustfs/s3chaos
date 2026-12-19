import io
import json
import math
import unittest
from contextlib import redirect_stderr
from unittest.mock import Mock, patch

from protocol.vectors.smoke import (
    VectorMismatch, check_listing, check_query, check_status, check_vectors, expect_error, failure,
    listing_pages, run, run_bucket, run_index, vector, verify_history,
)


class NotFoundException(Exception):
    response = {"ResponseMetadata": {"HTTPStatusCode": 404}, "Error": {"Code": "NotFoundException"}}


class AccessDeniedException(Exception):
    response = {"ResponseMetadata": {"HTTPStatusCode": 403}, "Error": {"Code": "AccessDeniedException"}}


class ValidationException(Exception):
    response = {"ResponseMetadata": {"HTTPStatusCode": 400}, "Error": {"Code": "ValidationException"}}


def ok(**body):
    return {"ResponseMetadata": {"HTTPStatusCode": 200}, **body}


def client_with_index():
    client = Mock()
    client.exceptions.NotFoundException = NotFoundException
    client.exceptions.ValidationException = ValidationException
    client.meta.region_name = "us-east-1"
    indexes = {}

    index_tags = {}

    def create_index(indexName, tags, **config):
        arn = f"arn:aws:s3vectors:us-east-1::bucket/{config['vectorBucketName']}/index/{indexName}"
        indexes[indexName] = {"indexName": indexName, "indexArn": arn, **config}
        index_tags[arn] = tags.copy()
        return ok(indexArn=arn)

    def get_index(indexName, **target):
        if indexName not in indexes:
            raise NotFoundException()
        return ok(index=indexes[indexName])

    def delete_index(indexName, **target):
        del indexes[indexName]
        return ok()

    def update_index_mode(indexName, indexMode, **target):
        if indexMode == "CLASSIC":
            raise ValidationException()
        indexes[indexName]["indexMode"] = indexMode
        return ok()

    client.list_indexes.side_effect = lambda prefix, **params: ok(indexes=[indexes[prefix]])
    client.update_index_mode.side_effect = update_index_mode
    client.list_tags_for_resource.side_effect = lambda resourceArn: ok(tags=index_tags[resourceArn].copy())
    client.create_index.side_effect = create_index
    client.get_index.side_effect = get_index
    client.delete_index.side_effect = delete_index
    return client


def add_bucket_operations(client):
    client.exceptions.AccessDeniedException = AccessDeniedException
    buckets = {}

    def create(vectorBucketName, tags):
        arn = f"arn:aws:s3vectors:us-east-1::bucket/{vectorBucketName}"
        buckets[vectorBucketName] = {"vectorBucketName": vectorBucketName, "vectorBucketArn": arn,
                                    "tags": tags.copy(), "defaultIndexMode": "ENHANCED"}
        return ok(vectorBucketArn=arn)

    def get(vectorBucketName):
        if vectorBucketName not in buckets:
            raise NotFoundException()
        if "policy" in buckets[vectorBucketName]:
            raise AccessDeniedException()
        return ok(vectorBucket=buckets[vectorBucketName])

    def set_mode(vectorBucketName, defaultIndexMode):
        if defaultIndexMode == "CLASSIC":
            raise ValidationException()
        buckets[vectorBucketName]["defaultIndexMode"] = defaultIndexMode
        return ok()

    def tags(resourceArn):
        return buckets[resourceArn.rsplit("/", 1)[1]]["tags"]

    def tag(resourceArn, tags):
        buckets[resourceArn.rsplit("/", 1)[1]]["tags"].update(tags)
        return ok()

    def untag(resourceArn, tagKeys):
        for key in tagKeys:
            del tags(resourceArn)[key]
        return ok()

    def put_policy(vectorBucketName, policy):
        buckets[vectorBucketName]["policy"] = policy
        return ok()

    def get_policy(vectorBucketName):
        if "policy" not in buckets[vectorBucketName]:
            raise NotFoundException()
        return ok(policy=buckets[vectorBucketName]["policy"])

    def delete_policy(vectorBucketName):
        del buckets[vectorBucketName]["policy"]
        return ok()

    def delete(vectorBucketName):
        del buckets[vectorBucketName]
        return ok()

    client.create_vector_bucket.side_effect = create
    client.get_vector_bucket.side_effect = get
    client.delete_vector_bucket.side_effect = delete
    client.list_vector_buckets.side_effect = lambda prefix, **params: ok(vectorBuckets=[buckets[prefix]])
    client.put_vector_bucket_default_index_mode.side_effect = set_mode
    client.tag_resource.side_effect = tag
    client.untag_resource.side_effect = untag
    index_tags = client.list_tags_for_resource.side_effect
    client.list_tags_for_resource.side_effect = lambda resourceArn: (
        index_tags(resourceArn) if "/index/" in resourceArn else ok(tags=tags(resourceArn).copy())
    )
    client.put_vector_bucket_policy.side_effect = put_policy
    client.get_vector_bucket_policy.side_effect = get_policy
    client.delete_vector_bucket_policy.side_effect = delete_policy
    return client


def client_with_vectors(rank_by_distance=True):
    client = add_bucket_operations(client_with_index())
    stored = {}
    continuations = {}

    def put_vectors(indexName, vectors, **target):
        if any(len(row["data"]["float32"]) != 2 for row in vectors):
            raise ValidationException()
        stored.setdefault(indexName, {}).update((row["key"], row) for row in vectors)
        return ok()

    def get_vectors(indexName, keys, returnData=False, returnMetadata=False, **target):
        rows = []
        for key in keys:
            if key in stored[indexName]:
                record = stored[indexName][key]
                row = {"key": key}
                if returnData:
                    row["data"] = record["data"]
                if returnMetadata:
                    row["metadata"] = record["metadata"]
                rows.append(row)
        return ok(vectors=rows)

    def list_vectors(indexName, maxResults, nextToken=None, **target):
        rows = list(stored[indexName].values()) if nextToken is None else continuations[indexName, nextToken]
        page = ok(vectors=rows[:maxResults])
        if len(rows) > maxResults:
            token = f"page-{len(continuations)}"
            continuations[indexName, token] = rows[maxResults:]
            page["nextToken"] = token
        return page

    def delete_vectors(indexName, keys, **target):
        for key in keys:
            stored[indexName].pop(key, None)
        return ok()

    def matches(condition, metadata):
        field, operators = next(iter(condition.items()))
        value = metadata.get(field)
        if "$gte" in operators:
            return value is not None and value >= operators["$gte"]
        if "$eq" in operators:
            return value == operators["$eq"]
        return value not in operators["$nin"]

    def query_vectors(indexName, queryVector, topK, filter, returnDistance, returnMetadata, **target):
        metric = client.get_index(indexName=indexName, **target)["index"]["distanceMetric"]
        point = queryVector["float32"]
        neighbors = []
        for row in stored[indexName].values():
            if not all(matches(condition, row["metadata"]) for condition in filter.get("$and", [filter])):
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
    client.get_vectors.side_effect = get_vectors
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
    def test_pass_requires_every_request_to_have_an_http_outcome_and_id(self):
        good = {"http_status": 200, "outcome": "acknowledged", "request_id": "test-id", "end_ns": 10}
        for history in ([], [good, good | {"outcome": "unknown"}], [good | {"request_id": ""}],
                        [good | {"http_status": None}], [good | {"end_ns": None}]):
            result = {"status": "passed", "requests": history}
            verify_history(result)
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["failure"]["phase"], "evidence")
        result = {"status": "passed", "requests": [good, good | {"http_status": 404, "outcome": "rejected"}]}
        verify_history(result)
        self.assertEqual(result["status"], "passed")

    def test_resource_name_and_public_tag_are_logged_before_create(self):
        for bucket in (True, False):
            client = client_with_vectors()
            creator = client.create_vector_bucket if bucket else client.create_index
            create = creator.side_effect
            output = io.StringIO()

            def inspect_log(**args):
                text = output.getvalue()
                self.assertIn(args["vectorBucketName"], text)
                if not bucket:
                    self.assertIn(args["indexName"], text)
                self.assertIn(f"s3chaos-owner={args['tags']['s3chaos-owner']}", text)
                return create(**args)

            creator.side_effect = inspect_log
            with redirect_stderr(output):
                result = run_bucket(client) if bucket else run_index(client, "test-bucket", "cosine")
            self.assertEqual(result["status"], "passed")

    def test_sdk_error_keeps_only_bounded_error_code_and_request_id(self):
        exc = RuntimeError("sensitive request details")
        exc.response = {
            "ResponseMetadata": {"HTTPStatusCode": 500, "HTTPHeaders": {"x-amz-request-id": "req-123",
                                                                        "authorization": "sensitive header"}},
            "Error": {"Code": "InternalServerException", "Message": "sensitive server details"},
        }
        info = failure("CreateIndex", exc)
        self.assertEqual(info, {"phase": "CreateIndex", "error": "RuntimeError", "http_status": 500,
                                "request_id": "req-123", "error_code": "InternalServerException"})
        exc.response["ResponseMetadata"]["RequestId"] = "x" * 129
        exc.response["Error"]["Code"] = "injected\nheader"
        info = failure("CreateIndex", exc)
        self.assertNotIn("request_id", info)
        self.assertNotIn("error_code", info)

    def test_status_and_error_assertions_keep_request_id_and_actual_code(self):
        success = {"ResponseMetadata": {"HTTPStatusCode": 201, "RequestId": "req-201"}}
        with self.assertRaises(VectorMismatch) as wrong_status:
            check_status(success)
        self.assertEqual(wrong_status.exception.evidence["request_id"], "req-201")
        with self.assertRaises(VectorMismatch) as unexpected_success:
            expect_error(Mock(return_value=success), NotFoundException, 404)
        self.assertEqual(unexpected_success.exception.evidence["request_id"], "req-201")
        exc = NotFoundException()
        exc.response = {"ResponseMetadata": {"HTTPStatusCode": 404, "RequestId": "req-404"},
                        "Error": {"Code": "UnrelatedException", "Message": "response body"}}
        with self.assertRaises(VectorMismatch) as wrong_error:
            expect_error(Mock(side_effect=exc), NotFoundException, 404)
        self.assertEqual(wrong_error.exception.evidence, {"http_status": 404, "expected_http_status": 404,
                         "request_id": "req-404", "expected_error_code": "NotFoundException",
                         "error_code": "UnrelatedException"})

    def test_invalid_create_index_arn_fails_and_recovers_only_the_tagged_index(self):
        for arn in (None, "arn:aws:s3vectors:us-east-1::bucket/other/index/other",
                    "arn:aws:s3vectors:us-west-2::bucket/test-bucket/index/other"):
            for owned in (True, False):
                with self.subTest(arn=arn, owned=owned):
                    client = client_with_index()
                    create = client.create_index.side_effect

                    def broken_create(**params):
                        if not owned:
                            params["tags"] = {"s3chaos-owner": "another-run"}
                        create(**params)
                        return ok(indexArn=arn) if arn is not None else ok()

                    client.create_index.side_effect = broken_create
                    result = run_index(client, "test-bucket", "cosine")
                    self.assertEqual(result["failure"]["phase"], "CreateIndex")
                    self.assertEqual(result["cleanup"], "passed" if owned else "not_owned")
                    self.assertEqual(client.delete_index.call_count, int(owned))
                    client.update_index_mode.assert_not_called()

    def test_get_index_arn_must_equal_create_index_arn(self):
        client = client_with_index()
        get = client.get_index.side_effect

        def different_account(**target):
            result = get(**target)
            result["index"]["indexArn"] = result["index"]["indexArn"].replace("::bucket/", ":123456789012:bucket/")
            return result

        client.get_index.side_effect = different_account
        result = run_index(client, "test-bucket", "cosine")
        self.assertEqual(result["failure"]["phase"], "GetIndex")
        self.assertEqual(result["cleanup"], "passed")
        client.update_index_mode.assert_not_called()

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
        check_listing(listing_pages(client, {}), {"near": near, "far": far})
        request = {"maxResults": 1, "returnData": True, "returnMetadata": True}
        self.assertEqual([call.kwargs for call in client.list_vectors.call_args_list],
                         [request, request | {"nextToken": "second"}])

    def test_list_rejects_repeated_token(self):
        client = Mock()
        client.list_vectors.return_value = ok(vectors=[], nextToken="same")
        with self.assertRaisesRegex(ValueError, "repeated"):
            check_listing(listing_pages(client, {}), {})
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
        control = report["control"]
        self.assertNotEqual(control["bucket"], "test-bucket")
        self.assertEqual(control["checks"]["denied_bucket_status"], 403)
        self.assertTrue(control["checks"]["bucket_access_restored"])
        self.assertEqual(control["checks"]["deleted_policy_status"], 404)
        self.assertEqual(control["checks"]["deleted_bucket_status"], 404)
        put = client.put_vector_bucket_policy.call_args.kwargs
        self.assertEqual(put["vectorBucketName"], control["bucket"])
        statement, = json.loads(put["policy"])["Statement"]
        self.assertEqual(statement, {"Effect": "Deny", "Principal": "*", "Action": "s3vectors:GetVectorBucket",
                                     "Resource": f"arn:aws:s3vectors:us-east-1::bucket/{control['bucket']}"})
        self.assertEqual(client.tag_resource.call_args.kwargs["resourceArn"], statement["Resource"])
        self.assertEqual(client.untag_resource.call_args.kwargs["resourceArn"], statement["Resource"])
        self.assertEqual(set(report["indexes"]), {"cosine", "euclidean"})
        self.assertEqual(len({entry["index"] for entry in report["indexes"].values()}), 2)
        for metric, result in report["indexes"].items():
            self.assertEqual(result["cleanup"], "passed")
            self.assertEqual(result["checks"]["index_mode"], "ENHANCED")
            self.assertEqual(result["checks"]["index_list_pages"], 1)
            queries = [call.kwargs for call in client.query_vectors.call_args_list
                       if call.kwargs["indexName"] == result["index"]]
            base = {
                "queryVector": {"float32": [1.0, 0.0]}, "topK": 2,
                "returnDistance": True, "returnMetadata": True, "vectorBucketName": "test-bucket",
                "indexName": result["index"],
            }
            self.assertEqual(queries, [
                *(base | {"filter": {"group": {"$eq": group}}} for group in ("sample", "old", "sample")),
                base | {"topK": 3, "filter": {"group": {"$nin": ["sample", "excluded"]}}},
                base | {"topK": 1, "filter": {"group": {"$nin": ["sample", "excluded"]}}},
                base | {"queryVector": {"float32": [499.0, 1.0]},
                        "filter": {"$and": [{"number": {"$gte": 498}}, {"even": {"$eq": True}}]}},
                base | {"queryVector": {"float32": [499.0, 1.0]}, "topK": 1, "filter": {"group": {"$eq": "bulk"}}},
            ])
            self.assertEqual(result["checks"]["old_group_query"], [])
            survivor, = result["checks"]["delete_query"]
            self.assertEqual(survivor["key"], "far")
            self.assertAlmostEqual(survivor["distance"], 0.29289322 if metric == "cosine" else 1.0)
            self.assertEqual(result["checks"]["snapshot_list_pages"], 3)
            self.assertEqual(result["checks"]["fresh_list_pages"], 3)
            self.assertEqual(result["checks"]["snapshot_mutations"],
                             {"updated_key": "near", "deleted_key": "other", "inserted_key": "inserted"})
            fresh = result["checks"]["fresh_query"]
            self.assertEqual([row["key"] for row in fresh], ["inserted", "near"])
            self.assertAlmostEqual(fresh[1]["distance"], 1.0 if metric == "cosine" else math.sqrt(2))
            checks = result["checks"]
            self.assertEqual(checks["invalid_dimension_status"], 400)
            self.assertEqual((checks["batch_put_count"], checks["batch_readback_count"], checks["batch_delete_count"]),
                             (500, 500, 500))
            self.assertEqual(checks["get_projections"], ["keys", "data", "metadata"])
            self.assertEqual(checks["compound_query"][0]["key"], "bulk-498")
            reads = [call.kwargs["keys"] for call in client.get_vectors.call_args_list
                     if call.kwargs["indexName"] == result["index"] and len(call.kwargs["keys"]) == 100]
            self.assertEqual([key for chunk in reads for key in chunk], [f"bulk-{i:03}" for i in range(500)] * 2)
            self.assertTrue(checks["index_tags_verified"])
            self.assertEqual(checks["batch_delete_get_absent"], 500)
            self.assertEqual(checks["batch_delete_query"], [])

    def test_ignored_topk_and_spurious_pagination_fail(self):
        for defect in ("topK", "nextToken"):
            with self.subTest(defect=defect):
                client = client_with_vectors()
                query = client.query_vectors.side_effect

                def broken_query(**params):
                    if defect == "topK":
                        return query(**(params | {"topK": 100}))
                    return query(**params) | {"nextToken": "unexpected"}

                client.query_vectors.side_effect = broken_query
                result = run_index(client, "test-bucket", "cosine")
                self.assertEqual(result["status"], "failed")
                self.assertIn("QueryVectors", result["failure"]["phase"])

    def test_metadata_boolean_is_not_a_number(self):
        for actual, expected in [(0, False), (1, True), (True, 1)]:
            with self.subTest(actual=actual):
                wanted = {"row": {"metadata": {"field": [expected]}}}
                row = {"key": "row", "metadata": {"field": [actual]}}
                with self.assertRaisesRegex(VectorMismatch, "incorrect metadata"):
                    check_vectors("GetVectors", [row], wanted, ("metadata",))
                with self.assertRaisesRegex(VectorMismatch, "incorrect metadata"):
                    check_query(ok(vectors=[row | {"distance": 1}], distanceMetric="cosine"), "cosine",
                                [("row", 1)], wanted["row"]["metadata"])

    def test_batch_delete_stale_read_paths_fail(self):
        for method in ("get_vectors", "query_vectors"):
            with self.subTest(method=method):
                client = client_with_vectors()
                read = getattr(client, method)
                original = read.side_effect

                def stale(**params):
                    result = original(**params)
                    if client.delete_vectors.call_count == 3:
                        result["vectors"].append(vector("bulk-499", [500.0, 1.0], "bulk"))
                    return result

                read.side_effect = stale
                result = run_index(client, "test-bucket", "cosine")
                self.assertEqual(result["status"], "failed")
                self.assertIn("after maximum batch deletion", result["failure"]["phase"])

    def test_missing_index_tag_prevents_data_writes_and_cleanup(self):
        client = client_with_vectors()
        client.list_tags_for_resource.side_effect = lambda **kwargs: ok(tags={})
        result = run_index(client, "test-bucket", "cosine")
        self.assertEqual((result["status"], result["cleanup"]), ("failed", "not_owned"))
        client.put_vectors.assert_not_called()
        client.delete_index.assert_not_called()

    def test_snapshot_and_fresh_listing_reject_mixed_versions(self):
        for defect in ("updated_data", "updated_metadata", "missing_deleted", "added_insert", "stale_fresh"):
            with self.subTest(defect=defect):
                client = client_with_vectors()
                original = client.list_vectors.side_effect
                fresh = False

                def list_mixed(**params):
                    nonlocal fresh
                    page = original(**params)
                    if client.delete_vectors.call_count < 2:
                        return page
                    fresh |= "nextToken" not in params
                    updated, inserted = client.put_vectors.call_args.kwargs["vectors"]
                    deleted, = client.delete_vectors.call_args.kwargs["keys"]
                    row, = page["vectors"]
                    if not fresh and row["key"] == updated["key"] and defect in ("updated_data", "updated_metadata"):
                        field = defect.removeprefix("updated_")
                        page["vectors"] = [row | {field: updated[field]}]
                    if not fresh and row["key"] == deleted and defect in ("missing_deleted", "added_insert"):
                        page["vectors"] = [inserted] if defect == "added_insert" else []
                    if fresh and row["key"] == inserted["key"] and defect == "stale_fresh":
                        page["vectors"] = []
                    return page

                client.list_vectors.side_effect = list_mixed
                report = run_index(client, "test-bucket", "cosine")
                phase = "on a fresh snapshot" if defect == "stale_fresh" else "continuing the original snapshot"
                self.assertEqual(report["failure"]["phase"], "ListVectors " + phase)
                self.assertEqual(report["cleanup"], "passed")

    def test_query_after_snapshot_writes_rejects_an_ignored_nin_filter(self):
        client = client_with_vectors()
        query = client.query_vectors.side_effect

        def ignore_nin(**params):
            if "$nin" in params["filter"]["group"]:
                params["filter"] = {"group": {"$nin": []}}
            return query(**params)

        client.query_vectors.side_effect = ignore_nin
        report = run_index(client, "test-bucket", "cosine")
        self.assertEqual(report["failure"]["phase"], "QueryVectors after snapshot mutations")
        self.assertEqual(report["cleanup"], "passed")

    def test_invalid_dimension_must_reject_the_entire_batch(self):
        for defect in ("accepted", "wrong_error", "replaced_existing", "inserted_prefix"):
            with self.subTest(defect=defect):
                client = client_with_vectors()
                put = client.put_vectors.side_effect

                def partial_write(**params):
                    rows = params["vectors"]
                    if rows[-1]["key"] != "wrong-dimension":
                        return put(**params)
                    if defect == "accepted":
                        return ok()
                    if defect == "wrong_error":
                        raise AccessDeniedException()
                    position = 0 if defect == "replaced_existing" else 1
                    put(**(params | {"vectors": [rows[position]]}))
                    raise ValidationException()

                client.put_vectors.side_effect = partial_write
                report = run_index(client, "test-bucket", "cosine")
                phase = ("PutVectors mixed batch with invalid dimension" if defect in ("accepted", "wrong_error")
                         else "GetVectors after rejected batch")
                self.assertEqual(report["failure"]["phase"], phase)
                self.assertEqual(report["cleanup"], "passed")

    def test_projection_detects_exposed_or_omitted_fields(self):
        for extra in (True, False):
            with self.subTest(extra=extra):
                client = client_with_vectors()
                get = client.get_vectors.side_effect

                def incorrect_projection(**params):
                    if params.get("returnMetadata") and not params.get("returnData"):
                        params["returnData"] = extra
                        params["returnMetadata"] = extra
                    return get(**params)

                client.get_vectors.side_effect = incorrect_projection
                report = run_index(client, "test-bucket", "cosine")
                self.assertEqual(report["failure"]["phase"], "GetVectors field projections")
                self.assertEqual(report["cleanup"], "passed")

    def test_compound_filter_requires_both_predicates(self):
        for position in (0, 1):
            with self.subTest(position=position):
                client = client_with_vectors()
                query = client.query_vectors.side_effect

                def drops_predicate(**params):
                    if "$and" in params["filter"]:
                        params["filter"] = params["filter"]["$and"][position]
                    return query(**params)

                client.query_vectors.side_effect = drops_predicate
                report = run_index(client, "test-bucket", "euclidean")
                self.assertEqual(report["failure"]["phase"], "QueryVectors compound metadata filter")
                self.assertEqual(report["cleanup"], "passed")

    def test_batch_delete_must_remove_every_key_and_accept_retries(self):
        for defect in ("partial_delete", "reject_absent", "delete_unrelated"):
            with self.subTest(defect=defect):
                client = client_with_vectors()
                delete = client.delete_vectors.side_effect

                def bad_delete(**params):
                    if len(params["keys"]) == 500 and defect == "partial_delete":
                        params["keys"] = params["keys"][1:]
                    if "absent" in params["keys"]:
                        if defect == "reject_absent":
                            raise NotFoundException()
                        if defect == "delete_unrelated":
                            params["keys"] = [*params["keys"], "inserted"]
                    return delete(**params)

                client.delete_vectors.side_effect = bad_delete
                report = run_index(client, "test-bucket", "cosine")
                phase = {"partial_delete": "ListVectors after maximum batch deletion",
                         "reject_absent": "DeleteVectors repeated and missing keys",
                         "delete_unrelated": "ListVectors after batch deletions"}[defect]
                self.assertEqual(report["failure"]["phase"], phase)
                self.assertEqual(report["cleanup"], "passed")

    def test_recovery_identifies_a_bucket_after_a_lost_create_reply(self):
        for owned in (True, False):
            with self.subTest(owned=owned):
                client = add_bucket_operations(client_with_index())
                create = client.create_vector_bucket.side_effect

                def timeout(vectorBucketName, tags):
                    create(vectorBucketName, tags if owned else {"s3chaos-owner": "another-run"})
                    raise TimeoutError()

                client.create_vector_bucket.side_effect = timeout
                result = run_bucket(client)
                self.assertEqual(result["failure"]["phase"], "CreateVectorBucket")
                self.assertEqual(client.delete_vector_bucket.call_count, int(owned))
                self.assertEqual(result["cleanup"], "passed" if owned else "not_owned")
                client.put_vector_bucket_policy.assert_not_called()
                client.tag_resource.assert_not_called()

    def test_foreign_arn_from_create_cannot_redirect_tag_or_policy_operations(self):
        client = add_bucket_operations(client_with_index())
        client.create_vector_bucket.side_effect = lambda **params: ok(
            vectorBucketArn="arn:aws:s3vectors:us-east-1::bucket/preconfigured"
        )
        with patch("protocol.vectors.smoke.time.sleep"):
            result = run_bucket(client)
        self.assertEqual(result["failure"]["phase"], "CreateVectorBucket")
        self.assertEqual(result["cleanup"], "unconfirmed")
        self.assertEqual(client.get_vector_bucket.call_count, 3)
        client.list_tags_for_resource.assert_not_called()
        client.tag_resource.assert_not_called()
        client.put_vector_bucket_policy.assert_not_called()
        client.delete_vector_bucket.assert_not_called()

    def test_delayed_create_after_first_404_is_cleaned_up_using_ownership_tag(self):
        client = add_bucket_operations(client_with_index())
        create = client.create_vector_bucket.side_effect
        get = client.get_vector_bucket.side_effect
        client.create_vector_bucket.side_effect = TimeoutError()

        def eventually_visible(vectorBucketName):
            if client.get_vector_bucket.call_count == 1:
                raise NotFoundException()
            if client.get_vector_bucket.call_count == 2:
                create(**client.create_vector_bucket.call_args.kwargs)
            return get(vectorBucketName=vectorBucketName)

        client.get_vector_bucket.side_effect = eventually_visible
        with patch("protocol.vectors.smoke.time.sleep"):
            result = run_bucket(client)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["cleanup"], "passed")
        self.assertEqual(result["ownership_tag"], client.create_vector_bucket.call_args.kwargs["tags"])
        client.delete_vector_bucket.assert_called_once_with(vectorBucketName=result["bucket"])

    def test_creation_conflict_never_deletes_the_existing_bucket(self):
        class Conflict(Exception):
            response = {"ResponseMetadata": {"HTTPStatusCode": 409}}

        client = add_bucket_operations(client_with_index())
        client.create_vector_bucket.side_effect = Conflict()
        result = run_bucket(client)
        self.assertEqual(result["cleanup"], "creation_conflict")
        client.get_vector_bucket.assert_not_called()
        client.delete_vector_bucket.assert_not_called()

    def test_classic_mode_must_be_rejected_without_changing_persisted_mode(self):
        for bucket in (True, False):
            for accepted in (True, False):
                with self.subTest(bucket=bucket, accepted=accepted):
                    client = add_bucket_operations(client_with_index())
                    setter = client.put_vector_bucket_default_index_mode if bucket else client.update_index_mode
                    reader = client.get_vector_bucket if bucket else client.get_index
                    set_mode, read = setter.side_effect, reader.side_effect
                    mode_field = "defaultIndexMode" if bucket else "indexMode"

                    def broken_set(**params):
                        if params[mode_field] == "CLASSIC":
                            if accepted:
                                return ok()
                            raise ValidationException()
                        return set_mode(**params)

                    def broken_read(**params):
                        result = read(**params)
                        if setter.call_count == 2 and not accepted:
                            result["vectorBucket" if bucket else "index"][mode_field] = "CLASSIC"
                        return result

                    setter.side_effect, reader.side_effect = broken_set, broken_read
                    result = run_bucket(client) if bucket else run_index(client, "test-bucket", "cosine")
                    self.assertEqual(result["cleanup"], "passed")
                    if accepted:
                        self.assertEqual(result["failure"]["expected_http_status"], 400)
                        self.assertEqual(result["failure"]["http_status"], 200)
                    else:
                        self.assertIn("after rejected CLASSIC", result["failure"]["phase"])

    def test_stored_deny_policy_must_affect_bucket_access(self):
        client = add_bucket_operations(client_with_index())
        get = client.get_vector_bucket.side_effect

        def ignores_deny(vectorBucketName):
            if client.put_vector_bucket_policy.called and not client.delete_vector_bucket.called:
                return ok(vectorBucket={"vectorBucketName": vectorBucketName})
            return get(vectorBucketName=vectorBucketName)

        client.get_vector_bucket.side_effect = ignores_deny
        result = run_bucket(client)
        self.assertEqual(result["failure"]["phase"], "GetVectorBucket with deny policy")
        self.assertEqual(result["failure"]["expected_http_status"], 403)
        self.assertEqual(result["failure"]["http_status"], 200)
        self.assertEqual(result["cleanup"], "passed")

    def test_policy_absence_requires_404_before_and_after_put(self):
        for absent_call, phase in [(1, "GetVectorBucketPolicy before put"), (3, "GetVectorBucketPolicy after delete")]:
            with self.subTest(phase=phase):
                client = add_bucket_operations(client_with_index())
                get_policy = client.get_vector_bucket_policy.side_effect

                def empty_success(**target):
                    if client.get_vector_bucket_policy.call_count == absent_call:
                        return ok()
                    return get_policy(**target)

                client.get_vector_bucket_policy.side_effect = empty_success
                result = run_bucket(client)
                self.assertEqual(result["failure"]["phase"], phase)
                self.assertEqual(result["failure"]["http_status"], 200)
                self.assertEqual(result["cleanup"], "passed")

    def test_untag_must_preserve_ownership_and_list_must_return_requested_index(self):
        client = add_bucket_operations(client_with_index())
        client.untag_resource.side_effect = lambda **params: ok()
        control = run_bucket(client)
        self.assertEqual(control["failure"]["phase"], "ListTagsForResource after untagging")
        self.assertEqual(control["cleanup"], "passed")
        client.list_indexes.side_effect = lambda **params: ok(indexes=[])
        index = run_index(client, "test-bucket", "cosine")
        self.assertEqual(index["failure"]["phase"], "ListIndexes")
        self.assertEqual(index["cleanup"], "passed")

    def test_incorrect_success_status_fails_even_with_correct_data(self):
        for operation, call_number, phase in [
            ("create_index", 1, "CreateIndex"), ("get_index", 1, "GetIndex"),
            ("update_index_mode", 1, "UpdateIndexMode"), ("get_index", 2, "GetIndex after UpdateIndexMode"),
            ("list_indexes", 1, "ListIndexes"),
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
        original = client.query_vectors.side_effect

        def stale_answer(**params):
            if client.query_vectors.call_count == 3:
                return query_result("cosine", ("near", 0), ("far", 0.29289322))
            return original(**params)

        client.query_vectors.side_effect = stale_answer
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
        client.get_index.side_effect = [ok(index={}), NotFoundException()]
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
