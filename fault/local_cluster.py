"""Exercise write quorum on four loopback RustFS processes sharing one erasure set."""

from contextlib import ExitStack, closing
from dataclasses import dataclass
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import time
from urllib.error import URLError
from urllib.request import urlopen
from uuid import uuid4

from botocore.exceptions import ClientError

from fault import service_quorum
from fault.recovery_data import BUCKET, WAREHOUSE, VECTOR_INDEX, REGION, make_catalog, check_fixtures, client, expect_error, require, write_fixtures
from protocol.tables.smoke import http_observation


@dataclass
class Node:
    index: int
    root: Path
    address: str
    process: subprocess.Popen | None = None

    @property
    def endpoint(self):
        return "http://" + self.address


def start_node(node, binary, volumes, *, directory_index=False, settings=None):
    env = {"HOME": str(node.root), "PATH": os.defpath,
           "RUSTFS_ADDRESS": node.address, "RUSTFS_ACCESS_KEY": os.environ["AWS_ACCESS_KEY_ID"],
           "RUSTFS_SECRET_KEY": os.environ["AWS_SECRET_ACCESS_KEY"], "RUSTFS_CONSOLE_ENABLE": "false",
           "RUSTFS_TABLE_CATALOG_BACKING": "object", "RUSTFS_UNSAFE_BYPASS_DISK_CHECK": "true",
           "RUSTFS_OBS_LOG_DIRECTORY": str(node.root / "logs"), "RUSTFS_RUNTIME_WORKER_THREADS": "2"}
    if settings:
        allowed = {"RUSTFS_WEBSITE_DOMAINS", "RUSTFS_SCANNER_ENABLED", "RUSTFS_SCANNER_CYCLE",
                   "RUSTFS_SCANNER_START_DELAY_SECS", "RUSTFS_ILM_DEBUG_DAY_SECS", "RUSTFS_ILM_PROCESS_TIME",
                   "RUSTFS_API_STALE_UPLOADS_CLEANUP_INTERVAL"}
        require(set(settings) <= allowed, "Unexpected private cluster settings")
        env.update(settings)
    if directory_index:
        env.update(RUSTFS_TABLE_CATALOG_DIRECTORY_INDEX="true", RUSTFS_TABLE_CATALOG_DIRECTORY_INDEX_FLEET_CONFIRMED="true")
    node.process = subprocess.Popen([binary, "server", *volumes], cwd=node.root, env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_ready(nodes):
    deadline = time.monotonic() + 60
    pending = list(nodes)
    while pending and time.monotonic() < deadline:
        for node in list(pending):
            require(node.process.poll() is None, f"node {node.index} exited before readiness")
            try:
                with urlopen(node.endpoint + "/health/ready", timeout=1) as response:
                    if response.status == 200:
                        pending.remove(node)
            except (URLError, TimeoutError):
                pass
        if pending:
            time.sleep(0.2)
    require(not pending, f"readiness deadline expired for nodes {[node.index for node in pending]}")


def erasure_set(nodes):
    formats = [json.loads((node.root / "disk/.rustfs.sys/format.json").read_text()) for node in nodes]
    members = [entry["xl"]["this"] for entry in formats]
    deployment = formats[0]["id"]
    require(deployment and len(set(members)) == 4, "missing deployment ID or four distinct disk IDs")
    disk_sets = formats[0]["xl"]["sets"]
    require(len(disk_sets) == 1 and len(disk_sets[0]) == 4 and set(disk_sets[0]) == set(members),
            "expected exactly one set containing the four local disk IDs")
    for entry in formats:
        require(entry["format"] == "xl" and entry["id"] == deployment and entry["xl"]["sets"] == disk_sets,
                "disk formats disagree about the deployment or ordered erasure set")
    return {"deployment": deployment, "disks_in_node_order": members, "erasure_set": disk_sets[0]}


def put_quorum_object(node, key, body):
    with closing(client("s3", node.endpoint)) as s3:
        result = s3.put_object(Bucket=BUCKET, Key=key, Body=body, IfNoneMatch="*")
    version = result.get("VersionId")
    require(result["ResponseMetadata"]["HTTPStatusCode"] == 200 and version and version != "null",
            f"PUT through node {node.index} did not acknowledge a new version for {key}")
    return {"node": node.index, "key": key, "version": version, "http": http_observation(result)}


def verify_quorum_writes(endpoint, key, body, version, rejected_keys):
    with closing(client("s3", endpoint)) as s3:
        response = s3.get_object(Bucket=BUCKET, Key=key)
        with response["Body"] as stream:
            require(response["VersionId"] == version and stream.read() == body, "acknowledged quorum write changed")
        for rejected in rejected_keys:
            expect_error(s3.get_object, "NoSuchKey", 404, Bucket=BUCKET, Key=rejected)
            history = s3.list_object_versions(Bucket=BUCKET, Prefix=rejected)
            require(not history["IsTruncated"] and not history.get("Versions") and not history.get("DeleteMarkers"),
                    f"rejected write left a version or marker for {rejected}")
        return http_observation(response)


def trial(binary, root, record, checkpoint):
    nodes = []
    with ExitStack() as reservations:
        for index in range(4):
            sock = reservations.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            path = root / f"node-{index}"
            (path / "disk").mkdir(parents=True)
            nodes.append(Node(index, path, f"127.0.0.1:{sock.getsockname()[1]}"))
    volumes = [f"{node.endpoint}{node.root}/disk" for node in nodes]
    record.update(phase="start", nodes=[{"index": n.index, "endpoint": n.endpoint} for n in nodes],
                  phases=[], acknowledged={"discarded_replies": {}}, two_node_writes=[], verified=[])
    checkpoint()

    def phase(name, active):
        alive = [n.index for n in nodes if n.process is not None and n.process.poll() is None]
        require(alive == active, f"{name} expected active nodes {active}, observed {alive}")
        record.update(phase=name)
        record["phases"].append({"phase": name, "active_nodes": alive})
        checkpoint()

    def stop(node):
        require(node.process.poll() is None, f"node {node.index} exited before fault")
        node.process.kill()
        require(node.process.wait(timeout=10) == -signal.SIGKILL, f"node {node.index} did not receive SIGKILL")
        record["nodes"][node.index]["killed_pid"] = node.process.pid

    run_id = uuid4().hex
    key = f"quorum/{run_id}/accepted"
    body = f"accepted with three nodes: {run_id}".encode()
    rejected_keys = []
    failures = []
    probes = record["services"] = {}
    recovery_attempted = False

    def recover():
        nonlocal recovery_attempted
        recovery_attempted = True
        for node in nodes:
            if node.process is not None and node.process.poll() is not None:
                try:
                    start_node(node, binary, volumes)
                    record["nodes"][node.index]["restarted_pid"] = node.process.pid
                except Exception as exc:
                    failures.append(f"restart {node.index}: {type(exc).__name__}")
        try:
            wait_ready(nodes)
            require(erasure_set(nodes) == record["erasure_set"], "erasure set identity changed after restart")
            phase("restored-write", [0, 1, 2, 3])
        except Exception as exc:
            failures.append(f"restoring cluster: {type(exc).__name__}")
        for node in nodes:
            checks = [("fixtures", lambda: check_fixtures(node.endpoint, record["acknowledged"], release_hold=False))]
            if probes.get("namespace"):
                checks.append(("services", lambda: service_quorum.inspect(node.endpoint, probes, checkpoint)))
            if "quorum_write" in record:
                checks.append(("versions", lambda: verify_quorum_writes(
                    node.endpoint, key, body, record["quorum_write"]["version"], rejected_keys)))
            for label, check in checks:
                try:
                    check()
                    record["verified"].append({"node": node.index, "phase": "restored-read", "checks": [label]})
                except Exception as exc:
                    failures.append(f"{label} on {node.index}: {type(exc).__name__}")
                checkpoint()
        record["failures"] = failures
        checkpoint()

    try:
        for node in nodes:
            start_node(node, binary, volumes)
            record["nodes"][node.index]["pid"] = node.process.pid
        checkpoint()
        wait_ready(nodes)
        record["erasure_set"] = erasure_set(nodes)
        phase("healthy-write", [0, 1, 2, 3])
        write_fixtures(nodes[0].endpoint, record["acknowledged"], False, checkpoint)
        service_quorum.stage(nodes[0].endpoint, WAREHOUSE, VECTOR_INDEX["vectorBucketName"], probes, checkpoint)
        catalog = reservations.enter_context(closing(make_catalog(nodes[0].endpoint, WAREHOUSE, REGION)))
        vectors = reservations.enter_context(closing(client("s3vectors", nodes[0].endpoint, read_timeout=35)))
        checkpoint()

        stop(nodes[3])
        phase("three-node-write", [0, 1, 2])
        record["quorum_write"] = put_quorum_object(nodes[1], key, body)
        version = record["quorum_write"]["version"]
        checkpoint()
        verify_quorum_writes(nodes[2].endpoint, key, body, version, [])
        check_fixtures(nodes[2].endpoint, record["acknowledged"], release_hold=False)
        record["verified"].append({"node": 2, "phase": "three-node-write",
                                   "checks": ["acknowledged bytes and version", "S3", "Tables", "Vectors"]})
        checkpoint()

        stop(nodes[2])
        phase("two-node-write", [0, 1])
        for node in nodes[:2]:
            rejected = f"quorum/{run_id}/rejected-{node.index}"
            attempt = {"node": node.index, "key": rejected}
            record["two_node_writes"].append(attempt)
            checkpoint()
            try:
                with closing(client("s3", node.endpoint, read_timeout=35)) as s3:
                    try:
                        reply = s3.put_object(Bucket=BUCKET, Key=rejected, Body=b"must not be stored", IfNoneMatch="*")
                    except ClientError as exc:
                        reply = exc.response
                    attempt["http"] = http_observation(reply)
                    checkpoint()
                    status = reply["ResponseMetadata"]["HTTPStatusCode"]
                    code = reply.get("Error", {}).get("Code")
                    require(status == 503 and code == "ServiceUnavailable",
                            f"two-node write did not receive a quorum rejection: {http_observation(reply)}")
            except Exception as exc:
                attempt["error"] = type(exc).__name__
                failures.append(f"S3 PUT on {node.index}: {type(exc).__name__}")
            rejected_keys.append(rejected)

        try:
            service_quorum.writers(catalog, vectors, probes, nodes[0].endpoint, checkpoint)
            phase("two-node-finish", [0, 1])
        except Exception as exc:
            failures.append(f"service probes: {type(exc).__name__}")
        recover()
        restored_key = f"quorum/{run_id}/restored"
        restored_body = f"accepted after both restarts: {run_id}".encode()
        restored = record["restored_write"] = put_quorum_object(nodes[3], restored_key, restored_body)
        checkpoint()
        read_http = verify_quorum_writes(nodes[0].endpoint, restored_key, restored_body, restored["version"], [])
        record["verified"].append({"node": 0, "phase": "restored-write", "key": restored_key,
                                   "version": restored["version"], "http": read_http, "checks": ["exact bytes and version"]})
        record["failures"] = failures
        service_quorum.validate(probes, [node.endpoint for node in nodes])
        require(not failures, " / ".join(failures))
        phase("complete", [0, 1, 2, 3])
        record["status"] = "passed"
    except (Exception, KeyboardInterrupt) as exc:
        if record["acknowledged"].get("object_versions") and not recovery_attempted:
            record["failed_phase"] = record["phase"]
            record["initial_failure"] = type(exc).__name__
            try:
                recover()
            except Exception as secondary:
                record["recovery_failure"] = type(secondary).__name__
        raise
    finally:
        reservations.close()
        for node in nodes:
            if node.process is not None and node.process.poll() is None:
                node.process.kill()
        for node in nodes:
            if node.process is not None:
                node.process.wait(timeout=10)
