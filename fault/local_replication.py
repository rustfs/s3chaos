"""Exercise version and delete-marker replication across a private destination outage."""

from contextlib import ExitStack, closing
import http.client
import json
import os
import secrets
import signal
import socket
import time
from uuid import uuid4

import boto3
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from fault.local_process_recovery import server
from fault.recovery_data import REGION, client, expect_error, require
from protocol.tables.smoke import http_observation


EVENT = "replicated/event"
AFTER = "replicated/after-recovery"
CONTROL = "source-only"
SOURCE_SETTINGS = {"RUSTFS_REPLICATION_ALLOW_LOOPBACK_TARGET": "true",
                   "RUSTFS_REPL_HEALTH_CHECK_INTERVAL_MS": "200", "RUSTFS_REPL_MRF_FLUSH_INTERVAL_MS": "100",
                   "RUSTFS_REPL_RESYNC_POLL_MAX_MS": "250", "RUSTFS_SCANNER_CYCLE": "1",
                   "RUSTFS_SCANNER_START_DELAY_SECS": "0"}


def configure(source, address, bucket, target_address, target_bucket, target_key, target_secret):
    path = "/rustfs/admin/v3/set-remote-target?bucket=" + bucket
    body = json.dumps({"endpoint": target_address, "targetbucket": target_bucket, "secure": False,
                       "type": "replication", "credentials": {"accessKey": target_key, "secretKey": target_secret}}).encode()
    request = AWSRequest(method="PUT", url="http://" + address + path, data=body,
                         headers={"Content-Type": "application/json"})
    credentials = Credentials(os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"])
    S3SigV4Auth(credentials, "s3", REGION).add_auth(request)
    with closing(http.client.HTTPConnection(address, timeout=10)) as connection:
        connection.request("PUT", path, body=body, headers=dict(request.headers))
        with connection.getresponse() as response:
            require(response.status == 200, f"set-remote-target returned HTTP {response.status}")
            arn = json.loads(response.read())
    require(isinstance(arn, str) and arn.startswith("arn:"), "set-remote-target did not return an ARN")
    source.put_bucket_replication(Bucket=bucket, ReplicationConfiguration={
        "Role": "", "Rules": [{"ID": "replicate-events", "Priority": 1, "Status": "Enabled",
                               "Filter": {"Prefix": "replicated/"}, "DeleteMarkerReplication": {"Status": "Enabled"},
                               "Destination": {"Bucket": arn}}]})
    rules = source.get_bucket_replication(Bucket=bucket)["ReplicationConfiguration"]["Rules"]
    require(len(rules) == 1 and rules[0]["Status"] == "Enabled" and rules[0]["Destination"]["Bucket"] == arn
            and rules[0]["Filter"]["Prefix"] == "replicated/" and rules[0]["DeleteMarkerReplication"]["Status"] == "Enabled",
            "source returned a different replication rule")
    return arn


def list_history(s3, bucket):
    listing = s3.list_object_versions(Bucket=bucket)
    require(listing["IsTruncated"] is False, "unexpected truncated version history")
    return [(v["Key"], v["VersionId"], marker, v["IsLatest"])
            for field, marker in (("Versions", False), ("DeleteMarkers", True)) for v in listing.get(field, [])]


def check_history(s3, bucket, history, *, replica=False, deleted=False, timeout=0):
    # ListObjectVersions separates markers from data. Both arrays order each key newest first.
    ordered = sorted(reversed(history), key=lambda entry: (entry["marker"], entry["key"]))
    expected = [(v["key"], v["version"], v["marker"], v["latest"]) for v in ordered]
    deadline = time.monotonic() + timeout
    while (actual := list_history(s3, bucket)) != expected:
        require(time.monotonic() < deadline, f"{bucket} version history differs: expected {expected!r}, observed {actual!r}")
        time.sleep(0.4)
    for entry in history:
        if not entry["marker"]:
            result = s3.get_object(Bucket=bucket, Key=entry["key"], VersionId=entry["version"])
            with result["Body"] as stream:
                require(result["VersionId"] == entry["version"] and stream.read() == entry["body"].encode(),
                        f"historical version bytes differ for {entry['key']}")
            if entry["latest"]:
                latest = s3.get_object(Bucket=bucket, Key=entry["key"])
                with latest["Body"] as stream:
                    require(latest["VersionId"] == entry["version"] and stream.read() == entry["body"].encode(),
                            f"current version differs for {entry['key']}")
            if replica:
                status = s3.head_object(Bucket=bucket, Key=entry["key"], VersionId=entry["version"]).get("ReplicationStatus")
                require(status == "REPLICA", f"{entry['key']} had destination replication status {status!r}")
    if replica:
        expect_error(s3.get_object, "NoSuchKey", 404, Bucket=bucket, Key=CONTROL)
    if deleted:
        expect_error(s3.get_object, "NoSuchKey", 404, Bucket=bucket, Key=EVENT)
    return [{"key": key, "version": version, "delete_marker": marker, "latest": latest}
            for key, version, marker, latest in actual]


def add_version(s3, bucket, history, key, body=None):
    if body is None:
        response = s3.delete_object(Bucket=bucket, Key=key)
        require(response.get("DeleteMarker") is True, "source DELETE did not create a marker")
    else:
        response = s3.put_object(Bucket=bucket, Key=key, Body=body.encode())
    version = response.get("VersionId")
    require(version and version != "null" and all(v["version"] != version for v in history), "missing unique version ID")
    for entry in history:
        if entry["key"] == key:
            entry["latest"] = False
    history.append({"key": key, "body": body, "marker": body is None, "version": version, "latest": True,
                    "http": http_observation(response)})
    return version


def trial(binary, root, record, checkpoint):
    with ExitStack() as reservations:
        addresses = []
        for _ in range(2):
            sock = reservations.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            addresses.append(f"127.0.0.1:{sock.getsockname()[1]}")
    source_address, target_address = addresses
    directories = [root / "source", root / "destination"]
    volumes = [[path / f"disk{i}" for i in range(4)] for path in directories]
    for disks in volumes:
        for disk in disks:
            disk.mkdir(parents=True)
    run_id = uuid4().hex
    source_bucket, target_bucket = (f"s3c-repl-{name}-{run_id}" for name in ("src", "dst"))
    target_key, target_secret = secrets.token_hex(10), secrets.token_hex(24)
    target_settings = {"RUSTFS_ACCESS_KEY": target_key, "RUSTFS_SECRET_KEY": target_secret}
    history = []
    record.update(phase="start", source=source_address, destination=target_address, source_bucket=source_bucket,
                  destination_bucket=target_bucket, versions=history, verified={})
    checkpoint()

    def destination_server():
        return server(binary, directories[1], target_address, volumes[1], target_settings)

    def phase(name):
        record["phase"] = name
        checkpoint()

    with server(binary, directories[0], source_address, volumes[0], SOURCE_SETTINGS) as origin, \
            closing(client("s3", "http://" + source_address)) as source, \
            closing(boto3.client("s3", endpoint_url="http://" + target_address, region_name=REGION,
                                 aws_access_key_id=target_key, aws_secret_access_key=target_secret,
                                 config=source.meta.config)) as destination:
        record["source_pid"] = origin.pid
        with destination_server() as target:
            record["destination_pid"] = target.pid
            phase("configure")
            for s3, bucket in ((source, source_bucket), (destination, target_bucket)):
                s3.create_bucket(Bucket=bucket)
                s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
            record["target_arn"] = configure(source, source_address, source_bucket, target_address, target_bucket,
                                             target_key, target_secret)
            phase("healthy-replication")
            add_version(source, source_bucket, history, CONTROL, "outside replication rule")
            add_version(source, source_bucket, history, EVENT, "before target outage")
            record["verified"]["healthy_object"] = check_history(destination, target_bucket, [history[-1]],
                                                                 replica=True, timeout=45)
            add_version(source, source_bucket, history, EVENT)
            check_history(source, source_bucket, history, deleted=True)
            record["verified"]["healthy_delete_marker"] = check_history(
                destination, target_bucket, [v for v in history if v["key"] != CONTROL], replica=True, deleted=True, timeout=45)
            checkpoint()
            require(target.poll() is None, "destination exited before the requested outage")
            target.kill()
            record["destination_stop"] = target.wait(timeout=10)
            require(record["destination_stop"] == -signal.SIGKILL, "destination did not stop on SIGKILL")

        phase("destination-offline")
        version = add_version(source, source_bucket, history, EVENT, "written while destination offline")
        add_version(source, source_bucket, history, EVENT)
        status = source.head_object(Bucket=source_bucket, Key=EVENT, VersionId=version).get("ReplicationStatus")
        require(status in ("PENDING", "FAILED"), f"offline write had unexpected replication status {status!r}")
        record["offline_replication_status"] = status
        record["verified"]["offline_source"] = check_history(source, source_bucket, history, deleted=True)
        phase("recovery")
        with destination_server() as recovered:
            record["restarted_destination_pid"] = recovered.pid
            checkpoint()
            replicated = [v for v in history if v["key"] != CONTROL]
            record["verified"]["outage_replay"] = check_history(destination, target_bucket, replicated,
                                                               replica=True, deleted=True, timeout=85)
            phase("post-recovery-write")
            add_version(source, source_bucket, history, AFTER, "written after destination recovery")
            record["verified"]["final_source"] = check_history(source, source_bucket, history, deleted=True)
            record["verified"]["final_destination"] = check_history(
                destination, target_bucket, [v for v in history if v["key"] != CONTROL], replica=True, deleted=True, timeout=45)
            require(origin.poll() is None and recovered.poll() is None, "a replication site exited during verification")
    record.update(phase="complete", status="passed")
