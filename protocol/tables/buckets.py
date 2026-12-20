#!/usr/bin/env python3
"""Verify RustFS S3 Tables bucket management using the standard AWS SDK."""

import argparse
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime
import json
import os
import sys
from uuid import uuid4

if __package__:
    from .smoke import SmokeFailure, http_observation, step
else:
    from smoke import SmokeFailure, http_observation, step


# RustFS publishes one deployment-wide account for all S3 Tables ARNs.
# crates/s3tables-protocol/src/s3tables.rs, TABLE_BUCKET_ACCOUNT_ID.
TABLE_BUCKET_ACCOUNT_ID = '123456789012'
_mutating = ContextVar('tables_mutating', default=None)


def defer_mutation_interrupt():
    if _mutating.get() is None:
        return False
    _mutating.set(True)
    return True


@contextmanager
def finish_mutation():
    """Finish recording ownership or removing a fixture before delivering cancellation."""
    token = _mutating.set(False)
    try:
        yield
    finally:
        pending = _mutating.get()
        _mutating.reset(token)
    if pending:
        raise KeyboardInterrupt


def bucket_arn(client, name):
    return f'arn:aws:s3tables:{client.meta.region_name}:{TABLE_BUCKET_ACCOUNT_ID}:bucket/{name}'


def check_status(response, expected, operation):
    if response.get('ResponseMetadata', {}).get('HTTPStatusCode') != expected:
        observed = http_observation(response) or 'no response metadata'
        raise SmokeFailure(f'{operation} did not return HTTP {expected} (observed {observed})')


def check_listing(client, prefix, expected):
    seen = set()
    tokens = set()
    listed_arns_by_page = []
    params = {'prefix': prefix, 'maxBuckets': 1}
    fields = ('arn', 'name', 'ownerAccountId', 'createdAt')
    for _ in range(32):
        page = client.list_table_buckets(**params)
        check_status(page, 200, 'ListTableBuckets')
        buckets = page['tableBuckets']
        if len(buckets) > 1:
            raise SmokeFailure('ListTableBuckets exceeded maxBuckets=1')
        for bucket in buckets:
            name = bucket.get('name')
            if name not in expected or name in seen:
                raise SmokeFailure('ListTableBuckets returned an unexpected or duplicate bucket')
            if any(bucket.get(field) != expected[name][field] for field in fields):
                raise SmokeFailure('ListTableBuckets returned fields that differ from GetTableBucket')
            seen.add(name)
        listed_arns_by_page.append([bucket['arn'] for bucket in buckets])
        token = page.get('continuationToken')
        if token is None:
            if seen != expected.keys():
                raise SmokeFailure('ListTableBuckets omitted a created bucket')
            return listed_arns_by_page
        if not isinstance(token, str) or not token or token in tokens:
            raise SmokeFailure('ListTableBuckets returned an invalid or repeated continuationToken')
        tokens.add(token)
        params['continuationToken'] = token
    raise SmokeFailure('ListTableBuckets exceeded the 32-page smoke test budget')


def delete_bucket(client, arn):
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


def run(client, *, progress=None):
    prefix = f'sdk-tables-{uuid4().hex}'
    names = [f'{prefix}-a', f'{prefix}-b']
    owned = {}
    expected = {}
    failures = []
    print(f'S3 Tables buckets: {", ".join(names)}', file=sys.stderr, flush=True)
    try:
        for name in names:
            with finish_mutation(), step(f'CreateTableBucket {name}'):
                created = client.create_table_bucket(name=name)
                arn = created.get('arn')
                if arn != bucket_arn(client, name):
                    raise SmokeFailure('CreateTableBucket returned an ARN outside the generated bucket name, region or account')
                owned[name] = arn
                check_status(created, 200, 'CreateTableBucket')
            with step(f'GetTableBucket {name}'):
                got = client.get_table_bucket(tableBucketARN=arn)
                check_status(got, 200, 'GetTableBucket')
                if (got.get('arn'), got.get('name'), got.get('ownerAccountId')) != (arn, name, TABLE_BUCKET_ACCOUNT_ID):
                    raise SmokeFailure('GetTableBucket returned a different bucket identity')
                if not isinstance(got.get('createdAt'), datetime):
                    raise SmokeFailure('GetTableBucket returned no valid creation time')
                expected[name] = got
        with step('ListTableBuckets'):
            pages = check_listing(client, prefix, expected)
    except SmokeFailure as exc:
        failures.append(str(exc))
    except KeyboardInterrupt:
        if progress is not None:
            progress.update(status='interrupted', buckets=list(owned))
        raise
    finally:
        cleanup_failures = []
        if progress is not None:
            progress['cleanup'] = 'running'
        for arn in owned.values():
            try:
                delete_bucket(client, arn)
            except SmokeFailure as exc:
                cleanup_failures.append(f'{arn}: {exc}')
        if progress is not None:
            progress['cleanup'] = 'passed' if owned else 'not_run'
            if cleanup_failures:
                progress.update(cleanup='failed', cleanup_failure=' / '.join(cleanup_failures))
        failures.extend(cleanup_failures)
    if failures:
        raise SmokeFailure(' / '.join(failures))
    return {'case': 'table-bucket-lifecycle', 'status': 'passed', 'bucket': names[0], 'arn': owned[names[0]],
            'list_pages': len(pages), 'listed_arns_by_page': pages, 'cleanup': 'passed'}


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
        print(json.dumps({'case': 'table-bucket-lifecycle', 'status': 'failed', 'failure': {'message': str(exc)}}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    sys.exit(main())
