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
    path = f"/rustfs/admin/v5/buckets/{bucket}/replicationTargets"
    body = json.dumps({"source": {"provider": "S3", "endpoint": "http://" + target_address, "bucket": target_bucket},
                       "credentials": {"accessKey": target_key, "secretKey": target_secret}}).encode()
    request = AWSRequest(method="POST", url="http://" + address + path, data=body,
                         headers={"Content-Type": "application/json"})
    credentials = Credentials(os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"])
    S3SigV4Auth(credentials, "s3", REGION).add_auth(request)
    with closing(http.client.HTTPConnection(address, timeout=10)) as connection:
        connection.request("POST", path, body=body, headers=dict(request.headers))
        with connection.getresponse() as response:
            require(response.status == 200, f"CreateReplicationTarget returned HTTP {response.status}")
            target = json.loads(response.read())
            arn = target.get("arn") if isinstance(target, dict) else None
    require(isinstance(arn, str) and arn.startswith("arn:"), "CreateReplicationTarget did not return an ARN")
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


def ordered_history(history):
    # ListObjectVersions separates markers from data. Both arrays order each key newest first.
    return sorted(reversed(history), key=lambda entry: (entry["marker"], entry["key"]))


def check_version(s3, bucket, entry, replica):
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


def check_history(s3, bucket, history, *, replica=False, deleted=False, timeout=0):
    ordered = ordered_history(history)
    expected = [(v["key"], v["version"], v["marker"], v["latest"]) for v in ordered]
    deadline = time.monotonic() + timeout
    while (actual := list_history(s3, bucket)) != expected:
        require(time.monotonic() < deadline, f"{bucket} version history differs: expected {expected!r}, observed {actual!r}")
        time.sleep(0.4)
    for entry in history:
        if not entry["marker"]:
            check_version(s3, bucket, entry, replica)
    if replica:
        expect_error(s3.get_object, "NoSuchKey", 404, Bucket=bucket, Key=CONTROL)
    if deleted:
        expect_error(s3.get_object, "NoSuchKey", 404, Bucket=bucket, Key=EVENT)
    return [{"key": key, "version": version, "delete_marker": marker, "latest": latest}
            for key, version, marker, latest in actual]


def append_version(history, key, body, version, http):
    require(version and version != "null" and all(v["version"] != version for v in history), "missing unique version ID")
    for entry in history:
        if entry["key"] == key:
            entry["latest"] = False
    history.append({"key": key, "body": body, "marker": body is None, "version": version, "latest": True, "http": http})


def add_version(s3, record, checkpoint, key, body=None):
    bucket = record["source_bucket"]
    pending = record["pending"] = dict(key=key, body=body, outcome="unknown", started_ns=time.time_ns())
    checkpoint()
    try:
        if body is None:
            response = s3.delete_object(Bucket=bucket, Key=key)
            require(response.get("DeleteMarker") is True, "source DELETE did not create a marker")
        else:
            response = s3.put_object(Bucket=bucket, Key=key, Body=body.encode())
        append_version(record["versions"], key, body, response.get("VersionId"), http_observation(response))
    except Exception as exc:
        response = getattr(exc, "response", None)
        pending["http"] = http_observation(response)
        if isinstance(response, dict):
            status = response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            if type(status) is int and 400 <= status < 500 and status != 408:
                pending["outcome"] = "rejected"
        pending["finished_ns"] = time.time_ns()
        raise
    del record["pending"]
    checkpoint()
    return response["VersionId"]


def reconcile(source, record, history):
    """Use the isolated source's exact version delta. Never promote an unacknowledged reply."""
    pending = record["pending"]
    observed = list_history(source, record["source_bucket"])
    known = {row["version"] for row in history}
    added = [row for row in observed if row[1] not in known]
    if not added:
        pending["readback"] = "not_observed"
        return
    require(len(added) == 1 and added[0][0] == pending["key"] and added[0][2] is (pending["body"] is None)
            and added[0][3] is True, "unexpected version after an unconfirmed write")
    append_version(history, pending["key"], pending["body"], added[0][1], None)
    pending.update(readback="observed", version=added[0][1])
    if pending["outcome"] == "rejected":
        pending["unexpected_effect"] = True


def check_after_failure(source, destination, record, checkpoint):
    history = [item.copy() for item in record["versions"]]
    checks = record["partial_readback"] = {}
    if "pending" in record:
        try:
            reconcile(source, record, history)
        except Exception as exc:
            record["pending"]["readback_error"] = type(exc).__name__
    deleted = any(r["key"] == EVENT and r["latest"] and r["marker"] for r in history)
    for site, s3 in (("source", source), ("destination", destination)):
        replica = site == "destination"
        rows = [r for r in history if not replica or r["key"] != CONTROL]
        try:
            versions = check_history(s3, record[site + "_bucket"], rows, replica=replica, deleted=deleted,
                                     timeout=85 if replica else 0)
            checks[site] = dict(status="passed", versions=versions)
        except Exception as exc:
            # Listing and default reads can fail even when other version IDs are still readable.
            readback = {}
            checks[site] = dict(status="failed", error=type(exc).__name__, versions=readback)
            for row in rows:
                if not row["marker"]:
                    try:
                        check_version(s3, record[site + "_bucket"], row, replica)
                        readback[row["version"]] = "passed"
                    except Exception as error:
                        readback[row["version"]] = type(error).__name__
        try:
            checkpoint()
        except OSError as exc:
            checks[site]["checkpoint_error"] = type(exc).__name__


def trial(binary, root, record, checkpoint):
    with ExitStack() as reservations:
        addresses = []
        for _ in range(4):
            sock = reservations.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            addresses.append(f"127.0.0.1:{sock.getsockname()[1]}")
    source_address, target_address, source_admin, target_admin = addresses
    directories = [root / "source", root / "destination"]
    volumes = [[path / f"disk{i}" for i in range(4)] for path in directories]
    for disks in volumes:
        for disk in disks:
            disk.mkdir(parents=True)
    run_id = uuid4().hex
    source_bucket, target_bucket = (f"s3c-repl-{name}-{run_id}" for name in ("src", "dst"))
    target_key, target_secret = secrets.token_hex(10), secrets.token_hex(24)
    source_settings = {**SOURCE_SETTINGS, "RUSTFS_CONSOLE_ADDRESS": source_admin, "RUSTFS_ADMIN_LEGACY_ON_S3": "false"}
    target_settings = {"RUSTFS_ACCESS_KEY": target_key, "RUSTFS_SECRET_KEY": target_secret,
                       "RUSTFS_CONSOLE_ADDRESS": target_admin, "RUSTFS_ADMIN_LEGACY_ON_S3": "false"}
    history = []
    record.update(phase="start", source=source_address, destination=target_address, source_bucket=source_bucket,
                  destination_bucket=target_bucket, versions=history, verified={})
    checkpoint()

    def destination_server():
        return server(binary, directories[1], target_address, volumes[1], target_settings)

    def phase(name):
        record["phase"] = name
        checkpoint()

    def verify_recovery(recovered):
        checkpoint()
        replicated = [v for v in history if v["key"] != CONTROL]
        record["verified"]["outage_replay"] = check_history(
            destination, target_bucket, replicated, replica=True, deleted=True, timeout=85)
        phase("post-recovery-write")
        add_version(source, record, checkpoint, AFTER, "written after destination recovery")
        record["verified"]["final_source"] = check_history(source, source_bucket, history, deleted=True)
        record["verified"]["final_destination"] = check_history(
            destination, target_bucket, [v for v in history if v["key"] != CONTROL],
            replica=True, deleted=True, timeout=45)
        require(origin.poll() is None and recovered.poll() is None,
                "a replication site exited during verification")

    with server(binary, directories[0], source_address, volumes[0], source_settings) as origin, \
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
            record["target_arn"] = configure(source, source_admin, source_bucket, target_address, target_bucket,
                                             target_key, target_secret)
            try:
                phase("healthy-replication")
                add_version(source, record, checkpoint, CONTROL, "outside replication rule")
                add_version(source, record, checkpoint, EVENT, "before target outage")
                record["verified"]["healthy_object"] = check_history(destination, target_bucket, [history[-1]],
                                                                     replica=True, timeout=45)
                add_version(source, record, checkpoint, EVENT)
                check_history(source, source_bucket, history, deleted=True)
                record["verified"]["healthy_delete_marker"] = check_history(
                    destination, target_bucket, [v for v in history if v["key"] != CONTROL], replica=True, deleted=True, timeout=45)
                checkpoint()
                require(target.poll() is None, "destination exited before the requested outage")
            except Exception:
                record["failed_phase"] = record["phase"]
                check_after_failure(source, destination, record, checkpoint)
                raise
            target.kill()
            record["destination_stop"] = target.wait(timeout=10)
            require(record["destination_stop"] == -signal.SIGKILL, "destination did not stop on SIGKILL")

        failure = None
        try:
            phase("destination-offline")
            version = add_version(source, record, checkpoint, EVENT, "written while destination offline")
            add_version(source, record, checkpoint, EVENT)
            status = source.head_object(Bucket=source_bucket, Key=EVENT, VersionId=version).get("ReplicationStatus")
            record["offline_replication_status"] = status
            require(status in ("PENDING", "FAILED"), f"offline write had unexpected replication status {status!r}")
            record["verified"]["offline_source"] = check_history(source, source_bucket, history, deleted=True)
        except Exception as exc:
            failure = exc
            record["failed_phase"] = record["phase"]

        record["phase"] = "recovery"
        try:
            with destination_server() as recovered:
                record["restarted_destination_pid"] = recovered.pid
                try:
                    if failure is None:
                        verify_recovery(recovered)
                except Exception as exc:
                    failure = exc
                    record["failed_phase"] = record["phase"]
                if failure is not None:
                    check_after_failure(source, destination, record, checkpoint)
        except Exception as exc:
            record["recovery_error"] = type(exc).__name__
            if "partial_readback" not in record:
                check_after_failure(source, destination, record, checkpoint)
            if failure is None:
                raise
        if failure is not None:
            raise failure
    record.update(phase="complete", status="passed")
