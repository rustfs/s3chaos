"""Exercise the production controllers with Kubernetes, Catalog and KMS boundary fixtures."""

from base64 import b64encode
from copy import deepcopy
import json
import os
import socket
from subprocess import CalledProcessError
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from . import vector_kms, vector_pods, vector_probe
from .vector_catalog import Catalog
from .vector_controller import Controller
from .vector_volume import Volume, quota
from .vector_window import CoverageGap


BUCKET = "s3chaos-vf-"+"1"*32
KEY = "arn:aws:kms:us-east-1:123456789012:key/vector-test"
IMAGE = "example.org/rustfs@sha256:"+"b"*64
NODES = [f"http://pod-{i}.headless.lab.svc:9000" for i in range(4)]


def fixture():
    spec = dict(name="rustfs", image="rustfs:old", volumeMounts=[dict(mountPath="/data0")], env=[
        dict(name="RUSTFS_S3VECTORS_MAINTENANCE_ENABLE", value="on"),
        dict(name="RUSTFS_STORAGE_CLASS_STANDARD", value="EC:2"),
        dict(name="RUSTFS_CATALOG_WORKER_NODE_ID", valueFrom=dict(fieldRef=dict(fieldPath="metadata.uid")))])
    owner = dict(name="pool", kind="StatefulSet", controller=True, uid="sts")
    return [dict(metadata=dict(name=f"pod-{i}", uid=f"uid-{i}", ownerReferences=[owner]),
                 spec=dict(subdomain="headless", containers=[deepcopy(spec)]), status=dict(podIP=f"10.0.0.{i+1}",
                 containerStatuses=[dict(name="rustfs", imageID="sha256:abc", ready=True)],
                 conditions=[dict(type="Ready", status="True")])) for i in range(4)]


class PodControlTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, RUSTFS_FAULT_TEST_EXPECTED_CONTEXT="lab",
                                     RUSTFS_FAULT_TEST_NAMESPACE="lab", RUSTFS_FAULT_TEST_TENANT="tenant",
                                     S3CHAOS_VECTOR_DEST_NAMESPACE="dest", S3CHAOS_VECTOR_DEST_TENANT="tenant",
                                     S3CHAOS_VECTOR_KMS_KEY_ARN=KEY, S3CHAOS_VECTOR_UPGRADE_IMAGE=IMAGE,
                                     S3CHAOS_VECTOR_FAILED_DRIVES="1"))
        self.items = fixture()
        self.sts = dict(metadata=dict(uid="sts", resourceVersion="54"),
                        spec=dict(updateStrategy=dict(type="OnDelete"), replicas=4,
                                  template=dict(metadata=dict(labels={"rustfs.tenant": "tenant"}),
                                                spec=deepcopy(self.items[0]["spec"]))))
        self.manager, self.evictions, self.patches = "s3chaos", [], []
        self.io = None
        self.enterContext(patch.object(vector_pods, "kubectl", self.kubectl))
        self.controller = Controller()

    def kubectl(self, *args, body=None):
        if "namespace" in args:
            return dict(metadata=dict(labels={"app.kubernetes.io/managed-by": self.manager},
                                      annotations={"rustfs.com/fault-test-tenant": "tenant"}))
        if "pods" in args:
            if args[1] == "dest":
                others = fixture()
                for i, item in enumerate(others):
                    item["metadata"]["uid"] = "dest-"+str(i)
                return dict(items=others)
            return dict(items=self.items)
        if "tenant" in args:
            return dict(metadata=dict(uid="destination" if args[1] == "dest" else "source"))
        if "statefulset" in args:
            if "patch" in args:
                self.patches.append(json.loads(args[args.index("-p")+1]))
                self.sts["spec"]["template"]["spec"]["containers"][0]["image"] = self.patches[-1][-1]["value"]
            return self.sts
        if "exec" in args and body["action"] == "catalog":
            self.assertEqual(body["request"]["op"], "maintenance_open")
            return dict(runtime_token="private")
        if "iochaos.chaos-mesh.org" in args:
            return self.io
        if body and body["kind"] == "IOChaos":
            self.io = body
            self.io["metadata"]["uid"] = "fault"
            records = [dict(id=f"lab/{name}/rustfs", phase="Injected", injectedCount=1)
                       for name in body["spec"]["selector"]["pods"]["lab"]]
            self.io.update(status=dict(conditions=[dict(type=k, status=v) for k, v in
                                                   (("AllInjected", "True"), ("Selected", "True"), ("AllRecovered", "False"))],
                                       experiment=dict(desiredPhase="Run", containerRecords=records)))
            return self.io
        if "delete" in args:
            self.assertEqual(body["preconditions"], dict(uid="fault"))
            self.io = None
            return
        if body and body["kind"] == "Eviction":
            self.evictions.append(body)
            self.out = next(p for p in self.items if p["metadata"]["name"] == body["metadata"]["name"])
            self.items.remove(self.out)
            return
        self.fail(args)

    def request(self, action, case="vectors-pod-restart", member=0, **kwargs):
        req = dict(case=case, action=action, member=member, deployment="source", uid=f"uid-{member}",
                   bucket=BUCKET, nonce=uuid4().hex, endpoints=NODES)
        return self.controller(req | kwargs)["observation"]

    def restore(self, image=False):
        self.out["metadata"]["uid"] += "-new"
        if image:
            self.out["spec"]["containers"][0]["image"] = IMAGE
            self.out["status"]["containerStatuses"][0]["imageID"] = "sha256:b"
        self.items.append(self.out)

    def test_uid_bound_eviction_and_rejoin(self):
        self.assertEqual(len(self.request("describe")["pods"]), 4)
        self.assertTrue(self.request("begin")["active"])
        self.assertEqual(self.evictions[0]["deleteOptions"]["preconditions"], dict(uid="uid-0"))
        self.assertTrue(self.request("probe")["unavailable"])
        self.restore()
        self.assertFalse(self.request("probe")["unavailable"])
        self.assertEqual(self.request("end")["uid"], "uid-0-new")

    def test_no_eviction_for_client_disconnect(self):
        for case in ("vectors-commit-loss", "vectors-delete-loss"):
            self.request("describe", case)
            self.assertEqual(self.request("begin", case)["phase"], "request-path")
            self.assertFalse(self.request("end", case)["active"])
        self.assertFalse(self.evictions)

    def test_refuse_wrong_tenant_stale_uid_or_foreign_namespace(self):
        self.request("describe")
        for change in (dict(uid="stale"), dict(deployment="different")):
            with self.assertRaises(ValueError):
                self.request("begin", **change)
        self.manager = "other"
        with self.assertRaises(ValueError):
            self.request("begin")
        self.assertFalse(self.evictions)

    def test_missing_native_worker_is_reported_before_mutation(self):
        self.items[0]["spec"]["containers"][0]["env"].pop()
        with self.assertRaises(CoverageGap) as exc:
            self.request("describe", "vectors-publication")
        self.assertTrue(exc.exception.evidence["unsupported"])
        self.assertFalse(self.evictions)

    def test_read_probe_precedes_write_and_maintenance_uses_its_own_pod(self):
        case = "vectors-kms-outage"
        for item in self.items[1:]:
            item["spec"]["containers"][0]["env"][0]["value"] = "off"
        with patch("fault.vector_controller.drives", return_value={}), \
                patch.object(self.controller, "kms_pod", return_value="kms"):
            self.request("describe", case)
        fault = vector_kms.Fault()

        def kms(action, **options):
            return fault.control(dict(action=action, owner=BUCKET, key=KEY, **options))

        with patch.object(self.controller, "kms", kms), patch.object(Catalog, "call") as tick:
            self.request("begin", case, reason="unavailable")
            self.assertIsNone(fault.failure("10.0.0.2", "DescribeKey", dict(KeyId=KEY)))
            with self.assertRaises(CoverageGap):
                self.request("probe", case, requests=["read"])
            fault.failure("10.0.0.3", "DescribeKey", dict(KeyId=KEY))
            read = self.request("probe", case, requests=["read"])
            tick.assert_called_once_with("maintenance_tick")
            fault.failure("10.0.0.4", "GenerateDataKey", dict(KeyId=KEY))
            fault.failure("10.0.0.1", "Decrypt", dict(CiphertextBlob="unrelated"))
            fault.failure("10.0.0.1", "DescribeKey", dict(KeyId=KEY))
            probe = self.request("probe", case, requests=["read", "write"])
            self.assertEqual([e["operation"] for e in probe["calls"]], ["read", "write", "maintenance"])
            self.assertEqual(read["calls"], probe["calls"][:1])
            self.assertFalse(self.request("end", case)["active"])
            self.assertIsNone(fault.failure("10.0.0.4", "DescribeKey", dict(KeyId=KEY)))

    def test_rolling_requires_ondelete_and_pins_the_template(self):
        case = "vectors-rolling"
        self.request("describe", case)
        self.sts["spec"]["updateStrategy"]["type"] = "RollingUpdate"
        with self.assertRaises(ValueError):
            self.request("begin", case)
        with patch.object(self.controller.source, "rejoin") as rejoin:
            self.assertTrue(self.request("end", case)["ready"])
            rejoin.assert_not_called()
        self.assertFalse(self.evictions or self.patches)
        self.sts["spec"]["updateStrategy"]["type"] = "OnDelete"
        for i in range(4):
            self.assertTrue(self.request("begin", case, i)["unavailable"])
            self.restore(image=True)
            self.assertEqual(self.request("end", case, i)["image"], "sha256:b")
        patch_ops, = self.patches
        self.assertEqual([o["value"] for o in patch_ops], ["sts", "54", IMAGE])
        self.assertEqual(len(self.evictions), 4)

    def test_rejected_eviction_restores_only_the_owned_template(self):
        case = "vectors-rolling"
        self.request("describe", case)
        target = self.controller.source
        template = self.sts["spec"]["template"]

        def reject(*args, body=None):
            if body and body.get("kind") == "Eviction":
                raise RuntimeError("PDB 429")
            return self.kubectl(*args, body=body)

        with patch.object(vector_pods, "kubectl", reject), patch.object(target, "rejoin") as rejoin:
            with self.assertRaisesRegex(RuntimeError, "PDB 429"):
                self.request("begin", case)
            self.assertTrue(self.request("end", case)["ready"])
            rejoin.assert_not_called()
        self.assertEqual(vector_pods.container(template)["image"], IMAGE)
        self.sts["metadata"]["uid"] = "replacement"
        with self.assertRaises(ValueError):
            self.controller.rollback()
        self.sts["metadata"].update(uid="sts", resourceVersion="64")
        vector_pods.container(template)["image"] = "other:release"
        with self.assertRaises(ValueError):
            self.controller.rollback()
        vector_pods.container(template)["image"] = IMAGE
        self.controller.rollback()
        self.assertEqual(len(self.patches), 2)
        self.assertEqual([op["value"] for op in self.patches[-1]], ["sts", "64", "rustfs:old"])
        self.assertEqual(vector_pods.container(template)["image"], "rustfs:old")

    def test_accepted_eviction_rejoins_after_failed_outage_probe(self):
        self.request("describe")
        with patch.object(self.controller.source, "wait_unavailable", side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                self.request("begin")
        self.restore()
        self.assertEqual(self.request("end")["uid"], "uid-0-new")

    def test_restore_directs_inspection_to_the_second_tenant(self):
        case = "vectors-restore"
        with self.assertRaises(ValueError):
            self.request("describe", case)
        endpoints = NODES[:2]+[ep.replace(".lab.", ".dest.") for ep in NODES[2:]]
        info = self.request("describe", case, endpoints=endpoints)
        self.assertEqual(info["destination"], "destination")
        with patch.object(Catalog, "versions", return_value={"records": 7}), \
                patch.object(Catalog, "customer_files", return_value=4):
            self.assertEqual(self.request("identify", case)["destination"], "destination")
            with self.assertRaises(ValueError):
                self.request("verify", case, 3)
            self.assertEqual(self.request("verify", case, 3, uid="dest-3", deployment="destination")["key"], KEY)

    def test_iochaos_activation_and_cleanup_with_and_without_quorum(self):
        target = vector_pods.Target(NODES)
        for count, error, code in ((1, "EIO", 5), (2, "ENOSPC", 28)):
            with patch.dict(os.environ, S3CHAOS_VECTOR_FAILED_DRIVES=str(count)):
                volume = Volume(target, dict.fromkeys(range(4), "/data0"), BUCKET)
            target.agent = lambda member, *a, **kw: error if self.io and member < count else "ok"
            before = volume.begin(dict(errno=error, body_sha256="b"*64))
            self.assertEqual(before["writable"], 4-count)
            self.assertEqual(self.io["spec"]["errno"], code)
            self.assertEqual(volume.probe()["errors"], count)
            self.io["status"]["experiment"]["containerRecords"][0]["id"] = "lab/other/rustfs"
            with self.assertRaises(CoverageGap):
                volume.probe()
            self.io["metadata"]["uid"] = "another-run"
            with self.assertRaises(ValueError):
                volume.end()
            self.io["metadata"]["uid"] = "fault"
            self.assertEqual(volume.end()["writable"], 4)
            self.assertIsNone(self.io)

    def test_iochaos_expiry_during_delete_still_requires_recovery(self):
        target = vector_pods.Target(NODES)
        volume = Volume(target, dict.fromkeys(range(4), "/data0"), BUCKET)
        target.agent = lambda member, *a, **kw: "EIO" if self.io and member == 0 else "ok"
        volume.begin(dict(errno="EIO", body_sha256="b"*64))

        def expire(*args, body=None):
            if "delete" in args:
                self.assertEqual(body["preconditions"], dict(uid="fault"))
                if reason == "NotFound":
                    self.io = None
                raise CalledProcessError(1, "kubectl", stderr=f"Error from server ({reason}): IOChaos")
            return self.kubectl(*args, body=body)

        with patch.object(vector_pods, "kubectl", expire), patch.object(target, "ready") as ready:
            reason = "Forbidden"
            with self.assertRaises(CalledProcessError):
                volume.end()
            reason = "NotFound"
            with patch.object(volume, "canaries", side_effect=[["EIO"]*4, ["ok"]*4]) as probes, \
                    patch("fault.vector_volume.time.sleep"):
                self.assertEqual(volume.end()["writable"], 4)
            self.assertEqual(probes.call_count, 2)
            ready.assert_called_once()

    def test_retirement_requires_pending_records_and_old_data_on_disk(self):
        from .vector_catalog import retirement
        target = Mock()
        target.agent.return_value = dict(pending=True, objects=False)
        with self.assertRaises(CoverageGap):
            retirement(target, dict.fromkeys(range(4), "drive"), "physical", pending=True)
        target.agent.return_value = dict(pending=True, objects=True)
        retirement(target, dict.fromkeys(range(4), "drive"), "physical", pending=True)
        target.agent.return_value = dict(pending=False, objects=False)
        retirement(target, dict.fromkeys(range(4), "drive"), "physical", pending=False)


def encoded(resource, version, building):
    search = dict(fields=dict(body=None, title=None))
    if building:
        search.update(build=dict(id="checkpoint", fields=["body"], completed_batches=1))
    binding = dict(bucket_incarnation=resource["bucket"]["bucket_incarnation"],
                   table_id=resource["table_id"], search=search)
    raw = json.dumps(dict(manifest_version=version, binding=binding)).encode()
    return dict(payload_base64=b64encode(raw).decode())


class NativeEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.resource = dict(name="records", table_id=str(uuid4()), bucket=dict(public_name=BUCKET,
                             storage_bucket_id="rustfs-v-"+"c"*48, bucket_incarnation=str(uuid4())))
        self.head = dict(bucket=self.resource["bucket"], descriptor=encoded(self.resource, 7, True))
        self.job = dict(kind="TEXT_BUILD", state="SUCCEEDED", resource=self.resource)
        self.replies = dict(maintenance_open=dict(runtime_token="private"), vector_resolve=self.resource,
                            vector_inspect=dict(resource=self.resource, instance_id="store",
                                                current=dict(binding=self.head), jobs=[dict(job=self.job)], next_cursor=None,
                                                history=[dict(descriptor=self.head["descriptor"])]))
        target = SimpleNamespace(agent=lambda i, action, request: self.replies[request["op"]])
        self.catalog = Catalog(target, 0, BUCKET).inspect()

    def test_build_identity_and_completed_batches(self):
        before = self.catalog.build(False)
        self.head["descriptor"] = encoded(self.resource, 9, False)
        after = self.catalog.inspect().build(True)
        self.assertEqual(before["job"], after["job"])
        self.assertGreater(after["processed"], before["processed"])
        self.job["state"] = "RETRY_SCHEDULED"
        with self.assertRaises(CoverageGap):
            self.catalog.inspect().build(True)

    def test_sdk_publication_gate_correlation(self):
        self.replies["m4_fault_arm"] = dict(fault_token="ticket", observation=dict(instance_id="store"))
        self.catalog.arm()
        candidate = dict(operation="put-vectors", observation_token="observation", request_digest_sha256="a"*64,
                         commit_id="commit", references=["manifest"], descriptor=encoded(self.resource, 8, False))
        failure = dict(candidate, source="InjectedBeforeCatalog", http_request_id="http-id")
        gate = dict(point="SdkCandidatePrepared", resource=self.resource, instance_id="store",
                    hits=1, arrivals=1, completions=1, injected_before_catalog=True,
                    sdk_request_failure_error=None, cancelled=False, timed_out=False,
                    observation_failed=False, overflow=False, released=False, handle_dropped=False,
                    observation=dict(sdk_candidate=candidate, sdk_request_failure=failure, manifest_version=8))
        self.replies["m4_fault_poll"] = gate
        self.assertEqual(self.catalog.publication()["request_id"], "http-id")
        failure["commit_id"] = "another"
        with self.assertRaises(ValueError):
            self.catalog.publication()

    def test_quota_cleanup_on_inconsistent_stats(self):
        replies = [dict(quota=None), dict(quota=64*1024**2, quota_type="HARD", reservation_protocol=2),
                   dict(current_usage=2, quota_limit=64*1024**2, remaining_quota=7), {}, dict(quota=None)]
        with patch("protocol.oidc.access.signed") as signed:
            response = signed.return_value.__enter__.return_value
            response.status_code = 200
            response.json.side_effect = [dict(r, bucket="physical") for r in replies]
            with self.assertRaises(ValueError):
                quota(NODES[0], "us-east-1", "physical")
            self.assertEqual([c.args[2] for c in signed.call_args_list], ["GET", "PUT", "GET", "DELETE", "GET"])

    def test_streaming_shard_lengths_account_for_checksum_and_partial_stripes(self):
        geometry = dict(EcM=2, EcBSize=1024, CSumAlgo=1)
        self.assertEqual(vector_probe.shard_length(geometry, 0), 0)
        self.assertEqual(vector_probe.shard_length(geometry, 1024), 512+32)
        self.assertEqual(vector_probe.shard_length(geometry, 1027), 512+32+2+32)
        with self.assertRaises(ValueError):
            vector_probe.shard_length(dict(geometry, EcM=0), 1)

    def test_no_foreign_worker_execution(self):
        with patch.dict(os.environ, RUSTFS_CATALOG_WORKER_NODE_ID="old"):
            with self.assertRaises(ValueError):
                vector_probe.run(dict(action="catalog", uid="other"))

    def test_kms_restart_replaces_stale_link_and_rejects_malformed_requests(self):
        with TemporaryDirectory() as root, patch.object(vector_kms, "SOCKET", root+"/kms/control"):
            link = os.path.dirname(vector_kms.SOCKET)
            os.symlink(root+"/previous", link)
            fault = vector_kms.Fault()
            with vector_kms.control_server(fault):
                for line in (b'{"action":\n', b"null\n", b"{}\n", b'{"action":"begin"}', b"x"*4096):
                    with socket.socket(socket.AF_UNIX) as client:
                        client.settimeout(2)
                        client.connect(vector_kms.SOCKET)
                        client.sendall(line)
                        client.shutdown(socket.SHUT_WR)
                        with client.makefile("rb") as reply:
                            self.assertEqual(json.loads(reply.readline()), {"error": "Invalid KMS control request"})
                self.assertIsNone(fault.owner)
                cmd = dict(action="begin", key=KEY, owner=BUCKET, reason="denied", sources={"pod": "read"})
                self.assertTrue(vector_kms.control(cmd)["active"])
                with self.assertRaises(ValueError):
                    vector_kms.control(dict(cmd, action="unknown"))
                self.assertTrue(vector_kms.control(dict(cmd, action="probe"))["active"])
            self.assertFalse(os.path.lexists(link))

    def test_test_key_matching_expiry_and_recovery(self):
        for reason in ("denied", "unavailable"):
            fault = vector_kms.Fault()
            cmd = dict(owner=BUCKET, key=KEY, reason=reason, sources={"pod": "read"})
            fault.record("Encrypt", dict(KeyId=KEY, CiphertextBlob="test-envelope"))
            fault.control(dict(cmd, action="begin"))
            self.assertIsNone(fault.failure("pod", "DescribeKey", dict(KeyId="other")))
            self.assertIsNone(fault.failure("pod", "Decrypt", dict(CiphertextBlob="other")))
            self.assertEqual(fault.failure("pod", "Decrypt", dict(CiphertextBlob="test-envelope"))[0], reason)
            call, = fault.control(dict(cmd, action="probe"))["calls"]
            self.assertEqual(call["method"], "Decrypt")
            with self.assertRaises(ValueError):
                fault.control(dict(cmd, action="end", owner="other"))
            self.assertFalse(fault.control(dict(cmd, action="end"))["active"])
            self.assertIsNone(fault.failure("pod", "DescribeKey", dict(KeyId=KEY)))
            fault.control(dict(cmd, action="begin"))
            fault.until = 0
            self.assertIsNone(fault.failure("pod", "DescribeKey", dict(KeyId=KEY)))
