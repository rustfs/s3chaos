import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from protocol import cross_node as cross
from protocol.tables.smoke import SmokeFailure
from protocol.vectors.smoke import VectorMismatch
from protocol.vectors.test_smoke import client_with_vectors


ENDPOINTS = [f"http://node-{n}:9000" for n in range(1, 5)]


class CrossNodeTests(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / "fixtures.json"
        self.run_id = "d" * 32
        self.state = {
            "schema_version": 2, "run_id": self.run_id, **cross.fixtures(self.run_id), "endpoints": ENDPOINTS,
            "region": "us-east-1", "phase": "advanced", "warehouse": "warehouse", "vector_bucket": "vector-bucket",
            "resources": {}, "writes": [
                {"version_id": "one", "snapshot_id": 91, "writer_node": 1, "vector_keys_written": ["left", "right", "excluded"]},
                {"version_id": "two", "snapshot_id": 102, "writer_node": 2, "vector_keys_written": ["left"]},
            ],
        }

    def test_bucket_is_outside_native_ownership_and_old_state_can_be_read(self):
        self.assertFalse(self.state["bucket"].startswith("s3c"))
        self.state.update(schema_version=1, bucket=f"s3chaos-cross-{self.run_id}")
        cross.save(self.path, self.state)
        with patch.object(cross, "verify", return_value={}):
            self.assertEqual(cross.run("verify", self.path, nodes=[1])["status"], "passed")
        self.state["bucket"] = "unrelated"
        cross.save(self.path, self.state)
        with self.assertRaisesRegex(SmokeFailure, "invalid fixture state"):
            cross.run("verify", self.path, nodes=[1])

    def test_prepare_requires_distinct_origins_and_an_unused_journal(self):
        with patch.object(cross, "create") as create, patch.dict(os.environ, {
            "S3CHAOS_TABLE_WAREHOUSE": "warehouse", "S3CHAOS_VECTOR_BUCKET": "vectors",
        }):
            for endpoints in [ENDPOINTS[:3], ["http://first", "http://FIRST:80/", *ENDPOINTS[2:]],
                              ["http://user:password@first", *ENDPOINTS[1:]], ["http://first:0", *ENDPOINTS[1:]]]:
                with self.assertRaises(SmokeFailure):
                    cross.run("prepare", self.path, endpoints)
            self.assertFalse(self.path.exists())
            self.path.touch()
            with self.assertRaises(SmokeFailure):
                cross.run("prepare", self.path, ENDPOINTS)
            create.assert_not_called()

    def test_failed_write_keeps_receipts_and_blocks_further_writes_and_verification(self):
        self.state.update(phase="prepared", writes=self.state["writes"][:1])
        cross.save(self.path, self.state)

        def interrupted(path, state, node, stage):
            self.assertEqual((node, stage), (2, 1))
            self.assertEqual(json.loads(path.read_text())["phase"], "advancing")
            state["writes"].append({"writer_node": node, "version_id": "committed"})
            cross.save(path, state)
            raise RuntimeError

        with patch.object(cross, "write", side_effect=interrupted):
            with self.assertRaises(RuntimeError):
                cross.run("advance", self.path, nodes=[2])
        for action, nodes in (("advance", [2]), ("verify", [])):
            with self.assertRaises(SmokeFailure):
                cross.run(action, self.path, nodes=nodes)
        self.assertEqual(json.loads(self.path.read_text())["writes"][-1]["version_id"], "committed")

    def test_requested_nodes_use_their_recorded_s3_rest_and_vector_endpoints(self):
        cross.save(self.path, self.state)
        with patch.object(cross, "client") as client, patch.object(cross, "catalog_for") as catalog, \
             patch.object(cross, "table_for"), patch.object(cross, "verify_iceberg", return_value={}), \
             patch.object(cross, "verify_s3", return_value=[]), patch.object(cross, "verify_vectors", return_value={}):
            for requested in ([3, 1, 2], []):
                result = cross.run("verify", self.path, nodes=requested)
                nodes = requested or [1, 2, 3, 4]
                self.assertEqual([r["node"] for r in result["nodes"]], nodes)
                self.assertEqual([c.args[:2] for c in client.call_args_list],
                                 [(service, ENDPOINTS[n-1]) for n in nodes for service in ("s3", "s3vectors")])
                self.assertEqual([c.args[0] for c in catalog.call_args_list], [ENDPOINTS[n-1] for n in nodes])
                client.reset_mock()
                catalog.reset_mock()

    def test_stale_or_corrupt_current_and_historical_object_reads_fail(self):
        client = Mock()
        client.list_object_versions.return_value = {"Versions": [
            {"Key": cross.KEY, "VersionId": "two", "IsLatest": True},
            {"Key": cross.KEY, "VersionId": "one", "IsLatest": False}]}
        for corrupt in [False, "one", "two", None]:
            def get(Bucket, Key, VersionId=None):
                stage = 0 if VersionId == "one" else 1
                data = b"wrong" if corrupt == VersionId else cross.body(self.state, stage)
                return {"VersionId": VersionId or "two", "Body": io.BytesIO(data)}
            client.get_object.side_effect = get
            if corrupt is False:
                self.assertEqual(len(cross.verify_s3(client, self.state)), 3)
            else:
                with self.assertRaises(SmokeFailure):
                    cross.verify_s3(client, self.state)

    def test_historical_rows_and_parent_are_checked_independently(self):
        table = Mock()
        snapshots = [SimpleNamespace(snapshot_id=91, parent_snapshot_id=None),
                     SimpleNamespace(snapshot_id=102, parent_snapshot_id=91)]
        self.state["table_uuid"] = "example"
        table.metadata.table_uuid = "example"
        table.current_snapshot.return_value = snapshots[1]
        table.snapshots.return_value = snapshots
        table.scan.side_effect = lambda snapshot_id: Mock(to_arrow=lambda: Mock(to_pylist=lambda: cross.ROWS[:1]
                                                                               if snapshot_id == 91 else cross.ROWS))
        self.assertEqual(cross.verify_iceberg(table, self.state)["snapshot_ids"], [91, 102])
        table.scan.side_effect = lambda snapshot_id: Mock(to_arrow=lambda: Mock(to_pylist=lambda: cross.ROWS))
        with self.assertRaisesRegex(SmokeFailure, "row values"):
            cross.verify_iceberg(table, self.state)
        table.snapshots.return_value = [snapshots[0], SimpleNamespace(snapshot_id=102, parent_snapshot_id=42), snapshots[1]]
        with self.assertRaisesRegex(SmokeFailure, "duplicate"):
            cross.verify_iceberg(table, self.state)
        table.snapshots.return_value = snapshots
        snapshots[1].parent_snapshot_id = None
        with self.assertRaisesRegex(SmokeFailure, "ancestry"):
            cross.verify_iceberg(table, self.state)

    def test_stale_vector_mutation_and_incorrect_field_projection_fail(self):
        vectors = client_with_vectors()
        target = cross.vector_target(self.state)
        self.state["index_arn"] = vectors.create_index(**target, dataType="float32", dimension=2,
                                                        distanceMetric="cosine", tags={})["indexArn"]
        vectors.put_vectors(**target, vectors=cross.expected_vectors(0))
        with self.assertRaises(VectorMismatch):
            cross.verify_vectors(vectors, self.state)
        vectors.put_vectors(**target, vectors=cross.expected_vectors(1)[:1])
        result = cross.verify_vectors(vectors, self.state)
        self.assertEqual([r["key"] for r in result["ranking"]], ["right", "left"])
        get = vectors.get_vectors.side_effect
        vectors.get_vectors.side_effect = lambda **kwargs: get(**{**kwargs, "returnMetadata": True})
        with self.assertRaisesRegex(VectorMismatch, "unrequested metadata"):
            cross.verify_vectors(vectors, self.state)

    def test_cleanup_continues_other_resources_and_can_be_retried(self):
        cross.save(self.path, self.state)
        with patch.object(cross, "cleanup_vectors", side_effect=SmokeFailure("index ownership mismatch")), \
             patch.object(cross, "cleanup_table") as table, patch.object(cross, "cleanup_bucket") as bucket:
            with self.assertRaisesRegex(SmokeFailure, "ownership mismatch"):
                cross.run("cleanup", self.path, nodes=[3])
            self.assertEqual(table.call_args.args[2], ENDPOINTS[2])
            self.assertEqual(bucket.call_args.args[2], ENDPOINTS[2])
        self.assertEqual(json.loads(self.path.read_text())["phase"], "cleaning")
        with patch.object(cross, "cleanup_vectors"), patch.object(cross, "cleanup_table"), patch.object(cross, "cleanup_bucket"):
            self.assertEqual(cross.run("cleanup", self.path)["phase"], "cleaned")

    def test_foreign_vector_tag_prevents_cleanup(self):
        vectors = client_with_vectors()
        self.state["resources"]["vectors"] = "creating"
        target = cross.vector_target(self.state)
        vectors.create_index(**target, dataType="float32", dimension=2, distanceMetric="cosine", tags={cross.OWNER: "foreign"})
        with patch.object(cross, "client", return_value=vectors), self.assertRaisesRegex(SmokeFailure, "ownership"):
            cross.cleanup_vectors(self.path, self.state, ENDPOINTS[0])
        vectors.delete_index.assert_not_called()

    def test_cleanup_only_deletes_versions_in_the_generated_prefix(self):
        s3 = Mock()
        s3.list_object_versions.return_value = {"Versions": [{"Key": "foreign", "VersionId": "1"}]}
        with self.assertRaises(SmokeFailure):
            cross.empty_prefix(s3, "warehouse", self.state["data_prefix"])
        s3.delete_object.assert_not_called()

    def test_ambiguous_creates_remain_unresolved_on_404_for_each_resource(self):
        vectors = client_with_vectors()
        err = RuntimeError()
        err.response = {"ResponseMetadata": {"HTTPStatusCode": 404}}
        s3 = Mock()
        s3.head_bucket.side_effect = err
        catalog = Mock()
        catalog.namespace_exists.return_value = False
        for kind, operation, client in (
            ("vectors", cross.cleanup_vectors, vectors), ("s3", cross.cleanup_bucket, s3),
            ("namespace", cross.cleanup_table, None), ("table", cross.cleanup_table, None),
        ):
            with self.subTest(kind=kind), patch.object(cross, "client", return_value=client), \
                 patch.object(cross, "catalog_for", return_value=catalog):
                self.state["resources"] = {kind: "creating"}
                if kind == "table":
                    self.state["resources"]["namespace"] = "created"
                    catalog.namespace_exists.return_value = True
                    catalog.table_exists.return_value = False
                    catalog.load_namespace_properties.return_value = {cross.OWNER: self.run_id}
                with self.assertRaisesRegex(SmokeFailure, "absent without"):
                    operation(self.path, self.state, ENDPOINTS[0])
        catalog.drop_namespace.assert_not_called()
        s3.delete_bucket.assert_not_called()
        vectors.delete_index.assert_not_called()

    def test_recorded_table_uuid_must_match_even_when_owner_tag_matches(self):
        self.state.update(resources={"namespace": "created", "table": "created"}, table_uuid="expected")
        catalog = Mock()
        catalog.load_namespace_properties.return_value = {cross.OWNER: self.run_id}
        table = Mock()
        table.properties = {cross.OWNER: self.run_id}
        table.metadata.table_uuid = "other"
        table.location.return_value = f's3://warehouse/{self.state["data_prefix"]}'
        with patch.object(cross, "catalog_for", return_value=catalog), patch.object(cross, "check_table_target", return_value=table):
            with self.assertRaisesRegex(SmokeFailure, "ownership mismatch"):
                cross.cleanup_table(self.path, self.state, ENDPOINTS[0])
        catalog.drop_table.assert_not_called()

    def test_partial_receipts_cannot_certify_advanced_state(self):
        self.state["writes"].pop()
        cross.save(self.path, self.state)
        with patch.object(cross, "verify") as verify, self.assertRaisesRegex(SmokeFailure, "incomplete write history"):
            cross.run("verify", self.path)
        verify.assert_not_called()

    def test_each_requested_node_has_a_result_after_a_failed_read(self):
        cross.save(self.path, self.state)
        def verify(state, node):
            if node == 2:
                raise SmokeFailure("stale rows")
            return {"node": node, "endpoint": state["endpoints"][node - 1]}
        with patch.object(cross, "verify", side_effect=verify):
            report = cross.run("verify", self.path)
        self.assertEqual(report["status"], "failed")
        self.assertEqual([r["status"] for r in report["nodes"]], ["passed", "failed", "passed", "passed"])

    def test_writes_save_exact_receipts_from_each_selected_endpoint(self):
        self.state.update(writes=[], table_uuid="test")
        s3 = Mock()
        s3.put_object.side_effect = [{"VersionId": "first"}, {"VersionId": "second"}]
        vectors = client_with_vectors()
        vectors.create_index(**cross.vector_target(self.state), dataType="float32", dimension=2, distanceMetric="cosine", tags={})
        table = Mock()
        snapshots = [SimpleNamespace(snapshot_id=21, parent_snapshot_id=None),
                     SimpleNamespace(snapshot_id=33, parent_snapshot_id=21)]
        table.current_snapshot.side_effect = [None, snapshots[0], snapshots[0], snapshots[1]]
        with patch.dict("sys.modules", {"pyarrow": Mock()}), patch.object(cross, "table_for", return_value=table), \
             patch.object(cross, "catalog_for") as catalog, patch.object(cross, "client", side_effect=[s3, vectors, s3, vectors]) as client:
            cross.write(self.path, self.state, 1, 0)
            cross.write(self.path, self.state, 3, 1)
        writes = json.loads(self.path.read_text())["writes"]
        self.assertEqual(writes, [
            {"writer_node": 1, "version_id": "first", "snapshot_id": 21, "vector_keys_written": ["left", "right", "excluded"]},
            {"writer_node": 3, "version_id": "second", "snapshot_id": 33, "vector_keys_written": ["left"]},
        ])
        self.assertEqual([c.args[:2] for c in client.call_args_list],
                         [(s, ENDPOINTS[n]) for n in (0, 2) for s in ("s3", "s3vectors")])
        self.assertEqual([c.args[0] for c in catalog.call_args_list], [ENDPOINTS[0], ENDPOINTS[2]])

    def test_failed_append_preserves_other_receipts_and_reconciles_all_services(self):
        self.state["phase"] = "prepared"
        self.state["writes"].pop()
        cross.save(self.path, self.state)
        s3 = Mock()
        s3.put_object.return_value = {"VersionId": "received"}
        vectors = client_with_vectors()
        vectors.create_index(**cross.vector_target(self.state), dataType="float32", dimension=2, distanceMetric="cosine", tags={})
        table = Mock()
        table.current_snapshot.return_value.snapshot_id = 91
        table.append.side_effect = TimeoutError()
        with patch.dict("sys.modules", {"pyarrow": Mock()}), patch.object(cross, "table_for", return_value=table), \
             patch.object(cross, "catalog_for"), patch.object(cross, "client", side_effect=[s3, vectors]):
            with self.assertRaisesRegex(SmokeFailure, "TimeoutError"):
                cross.run("advance", self.path, nodes=[2])
        state = json.loads(self.path.read_text())
        self.assertEqual([op["outcome"] for op in state["operations"]], ["acknowledged", "unknown", "acknowledged"])
        self.assertEqual(state["writes"][-1]["version_id"], "received")
        self.assertEqual(state["writes"][-1]["vector_keys_written"], ["left"])
        with patch.object(cross, "inspect_service", side_effect=[[], SmokeFailure("stale"), [], [], [], []]) as inspect:
            report = cross.run("reconcile", self.path, nodes=[1, 2])
        self.assertEqual(inspect.call_count, 6)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["nodes"][0]["errors"]["iceberg"], "stale")
        self.assertIn("vectors", report["nodes"][0])

    def test_unknown_put_requires_exact_data_and_distinct_version(self):
        self.state["writes"][1].pop("version_id")
        self.state["operations"] = [{"service": "s3", "stage": 1, "outcome": "unknown"}]
        client = Mock()
        client.list_object_versions.return_value = {"Versions": [
            {"VersionId": "two", "Key": cross.KEY, "IsLatest": True},
            {"VersionId": "one", "Key": cross.KEY, "IsLatest": False}]}
        def read(Bucket, Key, VersionId="two"):
            return {"Body": io.BytesIO(cross.body(self.state, int(VersionId == "two"))), "VersionId": VersionId}
        client.get_object.side_effect = read
        with patch.object(cross, "client", return_value=client):
            result = cross.inspect_service(self.state, 1, "s3", partial=True)
            self.assertTrue(result["unknown_observed"])
            self.assertEqual(result["verified_writes"], 2)
            self.state["operations"][0]["outcome"] = "rejected"
            with self.assertRaisesRegex(SmokeFailure, "version listing"):
                cross.inspect_service(self.state, 1, "s3", partial=True)

    def test_untagged_bucket_is_preserved_after_an_interrupted_create(self):
        self.state["resources"] = {"s3": "creating"}
        s3 = Mock()
        err = RuntimeError()
        err.response = {"Error": {"Code": "NoSuchTagSet"}}
        s3.get_bucket_tagging.side_effect = err
        with patch.object(cross, "client", return_value=s3), self.assertRaisesRegex(SmokeFailure, "ownership mismatch"):
            cross.cleanup_bucket(self.path, self.state, ENDPOINTS[0])
        s3.delete_bucket.assert_not_called()
