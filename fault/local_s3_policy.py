"""Verify version-specific KMS encryption and real lifecycle expiration in a private server."""

import base64
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import secrets
import time

from botocore.exceptions import ClientError

from fault.recovery_data import client, require


BUCKET = "s3chaos-local-kms"
EXPIRATION_BUCKET = "s3chaos-local-expiration"
KEYS = ("local-test-primary", "local-test-secondary")
PAYLOAD = b"encrypted object before restart"


def config(root):
    directory = root / "local-keys"
    directory.mkdir(mode=0o700)
    for key in KEYS:
        path = directory / f"{key}.key"
        document = {
            "key_id": key, "version": 1, "algorithm": "AES_256", "usage": "EncryptDecrypt", "status": "Active",
            "metadata": {}, "created_at": "2026-01-01T00:00:00+00:00[UTC]", "rotated_at": None,
            "created_by": "s3chaos", "encrypted_key_material": base64.b64encode(secrets.token_bytes(32)).decode(),
            "nonce": [], "at_rest_protection": "plaintext-dev-only",
        }
        path.touch(mode=0o600)
        path.write_text(json.dumps(document))
    return {"RUSTFS_KMS_ALLOW_INSECURE_DEV_DEFAULTS": "true", "RUSTFS_KMS_ENABLE": "true",
            "RUSTFS_KMS_BACKEND": "local", "RUSTFS_KMS_KEY_DIR": str(directory), "RUSTFS_KMS_DEFAULT_KEY_ID": KEYS[0],
            "RUSTFS_SCANNER_ENABLED": "true", "RUSTFS_SCANNER_CYCLE": "2", "RUSTFS_SCANNER_START_DELAY_SECS": "0"}


def verify_lifecycle_controls(s3):
    for key in ("expire/object", "retain/object"):
        with s3.get_object(Bucket=EXPIRATION_BUCKET, Key=key)["Body"] as stream:
            require(stream.read() == key.encode(), "missing lifecycle control before enabling the rule")


def write(endpoint, record):
    with closing(client("s3", endpoint)) as s3:
        s3.create_bucket(Bucket=BUCKET)
        s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
        primary = s3.put_object(Bucket=BUCKET, Key="item", Body=PAYLOAD,
                                ServerSideEncryption="aws:kms", SSEKMSKeyId=KEYS[0])
        secondary = s3.copy_object(Bucket=BUCKET, Key="item",
                                   CopySource={"Bucket": BUCKET, "Key": "item", "VersionId": primary["VersionId"]},
                                   ServerSideEncryption="aws:kms", SSEKMSKeyId=KEYS[1], MetadataDirective="REPLACE",
                                   Metadata={"source": "copy"})
        versions = [primary["VersionId"], secondary["VersionId"]]
        require(len(set(versions)) == 2 and all(v and v != "null" for v in versions), "KMS copy lost version identity")
        record["encrypted_versions"] = versions
        s3.create_bucket(Bucket=EXPIRATION_BUCKET)
        for key in ("expire/object", "retain/object"):
            s3.put_object(Bucket=EXPIRATION_BUCKET, Key=key, Body=key.encode())
        verify_lifecycle_controls(s3)


def verify_missing_key(endpoint, record):
    with closing(client("s3", endpoint)) as s3:
        first, second = record["encrypted_versions"]
        with s3.get_object(Bucket=BUCKET, Key="item", VersionId=first)["Body"] as stream:
            require(stream.read() == PAYLOAD, "the available primary key cannot decrypt its version")
        try:
            response = s3.get_object(Bucket=BUCKET, Key="item", VersionId=second)
        except ClientError as exc:
            error = exc.response
            status = error["ResponseMetadata"]["HTTPStatusCode"]
            code = error["Error"]["Code"]
            record["missing_key_response"] = {"status": status, "code": code}
            require(code == "KMS.NotFoundException" and 400 <= status < 500,
                    f"missing key returned {status} {code}")
        else:
            response["Body"].close()
            require(False, "retrieved the second version while its KMS key was unavailable")


def verify(endpoint, record, checkpoint):
    with closing(client("s3", endpoint)) as s3:
        for i, (version, kms_key) in enumerate(zip(record["encrypted_versions"], KEYS, strict=True)):
            args = {"Bucket": BUCKET, "Key": "item", "VersionId": version}
            header = s3.head_object(**args)
            require(header.get("ServerSideEncryption") == "aws:kms" and header.get("SSEKMSKeyId") == kms_key
                    and header.get("VersionId") == version and header.get("Metadata") == ({"source": "copy"} if i else {}),
                    "recovered version selected incorrect KMS key or metadata")
            with s3.get_object(**args)["Body"] as stream:
                require(stream.read() == PAYLOAD, "decrypted bytes changed after restart")
        record["verified_kms_keys"] = list(KEYS)
        bucket = EXPIRATION_BUCKET
        verify_lifecycle_controls(s3)
        record["pre_rule_controls_read_after_restart"] = True
        expired_at = (datetime.now(timezone.utc) - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [{
            "ID": "expire-selected-prefix", "Status": "Enabled", "Filter": {"Prefix": "expire/"},
            "Expiration": {"Date": expired_at},
        }]})
        record.update(phase="observe-expiration", expiration_date=expired_at.isoformat())
        checkpoint()
        started = time.monotonic()
        while time.monotonic() - started < 90:
            try:
                s3.head_object(Bucket=bucket, Key="expire/object")
            except ClientError as exc:
                if exc.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
                    raise
                keys = s3.list_objects_v2(Bucket=bucket)
                if not keys.get("IsTruncated") and [obj["Key"] for obj in keys.get("Contents", [])] == ["retain/object"]:
                    with s3.get_object(Bucket=bucket, Key="retain/object")["Body"] as stream:
                        require(stream.read() == b"retain/object", "lifecycle removed or altered the retained control")
                    record["expired_after_seconds"] = round(time.monotonic() - started, 3)
                    return
            time.sleep(1)
        require(False, "lifecycle did not remove the expired prefix while retaining its control within 90 seconds")
