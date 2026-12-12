#!/usr/bin/env python3
"""Verify RustFS S3 Tables bucket management using the standard AWS SDK."""

import argparse
from datetime import datetime
import json
import os
import re
import sys
from uuid import uuid4

if __package__:
    from .smoke import SmokeFailure, step
else:
    from smoke import SmokeFailure, step


def check_status(response, expected, operation):
    if response.get('ResponseMetadata', {}).get('HTTPStatusCode') != expected:
        raise SmokeFailure(f'{operation} did not return HTTP {expected}')


def run(client):
    name = f'sdk-tables-{uuid4().hex}'
    print(f'S3 Tables bucket: {name}', file=sys.stderr, flush=True)
    with step('CreateTableBucket'):
        created = client.create_table_bucket(name=name)
        arn = created.get('arn')
        pattern = rf'arn:aws[-a-z0-9]*:s3tables:{re.escape(client.meta.region_name)}:([0-9]{{12}}):bucket/{name}'
        match = re.fullmatch(pattern, arn) if isinstance(arn, str) else None
        if not match:
            raise SmokeFailure('CreateTableBucket returned an ARN outside the generated bucket name or region')

    failures = []
    try:
        check_status(created, 200, 'CreateTableBucket')
        with step('GetTableBucket'):
            got = client.get_table_bucket(tableBucketARN=arn)
            check_status(got, 200, 'GetTableBucket')
            if (got.get('arn'), got.get('name'), got.get('ownerAccountId')) != (arn, name, match[1]):
                raise SmokeFailure('GetTableBucket returned a different bucket identity')
            if not isinstance(got.get('createdAt'), datetime):
                raise SmokeFailure('GetTableBucket returned no valid creation time')
        with step('ListTableBuckets'):
            pages = client.get_paginator('list_table_buckets').paginate(prefix=name)
            entries = []
            for index, page in enumerate(pages):
                if index >= 32:
                    raise SmokeFailure('ListTableBuckets exceeded the 32-page smoke test budget')
                check_status(page, 200, 'ListTableBuckets')
                for bucket in page['tableBuckets']:
                    if not bucket['name'].startswith(name):
                        raise SmokeFailure('ListTableBuckets returned a name outside the requested prefix')
                    if bucket['name'] == name:
                        entries.append(bucket)
            fields = ('arn', 'name', 'ownerAccountId', 'createdAt')
            if len(entries) != 1 or any(entries[0].get(k) != got[k] for k in fields):
                raise SmokeFailure('ListTableBuckets did not contain the created bucket exactly once with matching fields')
    except SmokeFailure as exc:
        failures.append(str(exc))
    finally:
        try:
            with step('DeleteTableBucket'):
                check_status(client.delete_table_bucket(tableBucketARN=arn), 204, 'DeleteTableBucket')
            with step('GetTableBucket after deletion'):
                try:
                    client.get_table_bucket(tableBucketARN=arn)
                except client.exceptions.NotFoundException as exc:
                    check_status(exc.response, 404, 'GetTableBucket after deletion')
                    if exc.response.get('Error', {}).get('Code') != 'NotFoundException':
                        raise SmokeFailure('GetTableBucket after deletion returned an unexpected error code')
                else:
                    raise SmokeFailure('GetTableBucket still found the deleted bucket')
        except SmokeFailure as exc:
            failures.append(str(exc))
    if failures:
        raise SmokeFailure(' / '.join(failures))
    return {'case': 'table-bucket-lifecycle', 'status': 'passed', 'bucket': name, 'arn': arn}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', default=os.environ.get('S3CHAOS_ENDPOINT'))
    parser.add_argument('--region', default=os.environ.get('AWS_DEFAULT_REGION', 'us-east-1'))
    args = parser.parse_args()
    if not args.endpoint:
        parser.error('an explicit RustFS endpoint is required')
    try:
        with step('configure S3 Tables client'):
            import boto3
            from botocore.config import Config

            client = boto3.client(
                's3tables', endpoint_url=args.endpoint, region_name=args.region,
                config=Config(connect_timeout=5, read_timeout=30, retries={'total_max_attempts': 1}),
            )
        result = run(client)
    except SmokeFailure as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    sys.exit(main())
