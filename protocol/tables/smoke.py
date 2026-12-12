#!/usr/bin/env python3
"""Verify two native PyIceberg commits against a table-enabled RustFS warehouse."""

import argparse
from contextlib import contextmanager
import json
import os
import re
import sys
from urllib.parse import urlsplit
from uuid import uuid4


class SmokeFailure(Exception):
    pass


def http_observation(response):
    if isinstance(response, dict):
        meta = response.get('ResponseMetadata', {})
        status = meta.get('HTTPStatusCode')
        headers = meta.get('HTTPHeaders', {})
        request_id = meta.get('RequestId') or headers.get('x-amz-request-id')
        code = response.get('Error', {}).get('Code')
    else:
        status = getattr(response, 'status_code', None)
        request_id = getattr(response, 'headers', {}).get('x-amz-request-id')
        code = None
    fields = [f'HTTP {status}'] if type(status) is int else []
    for label, value in [('code', code), ('request_id', request_id)]:
        if isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9._:/+=-]{1,128}', value):
            fields.append(f'{label}={value}')
    return ', '.join(fields)


@contextmanager
def step(name):
    try:
        yield
    except SmokeFailure:
        raise
    except Exception as exc:
        # SDK exceptions can contain response bodies and signed request details.
        response = getattr(exc, "response", None)
        if response is None:
            response = getattr(exc.__cause__, "response", None)
        observed = http_observation(response)
        http = f", {observed}" if observed else ""
        raise SmokeFailure(f"{name} failed ({type(exc).__name__}{http})") from None


def verify_rows(table, expected, snapshot_id=None):
    rows = table.scan(snapshot_id=snapshot_id).to_arrow().to_pylist()
    if sorted(rows, key=lambda row: row['id']) != expected:
        raise SmokeFailure(f"row values differ for snapshot {snapshot_id or 'current'}")


def check_table_target(table, endpoint, warehouse):
    if table.io.properties.get('s3.endpoint', '').rstrip('/') != endpoint:
        raise SmokeFailure('table FileIO selected a different S3 endpoint')
    provider = table.location_provider()
    for location in (table.location(), table.metadata_location, provider.data_path, provider.metadata_path):
        address = urlsplit(location)
        if address.scheme != 's3' or address.netloc != warehouse:
            raise SmokeFailure('table location is outside the dedicated warehouse')
    return table


def run(catalog, arrow, endpoint, warehouse):
    if (catalog.uri.rstrip('/') != endpoint + '/iceberg'
            or catalog.properties.get('prefix') != warehouse
            or catalog.properties.get('warehouse') != warehouse
            or catalog.properties.get('s3.endpoint', '').rstrip('/') != endpoint):
        raise SmokeFailure('catalog selected a different endpoint or warehouse')
    run_id = uuid4().hex
    namespace = f"s3chaos_{run_id}"
    identifier = (namespace, 'events')
    owner = 's3chaos.run-id'
    rows = [{'id': 1, 'value': 'alpha'}, {'id': 2, 'value': 'beta'}]
    additional = [{'id': 3, 'value': 'gamma'}]
    schema = arrow.schema([('id', arrow.int64()), ('value', arrow.string())])
    failures = []
    created_namespace = False
    created_table = False
    print(f"Iceberg test namespace: {namespace}", file=sys.stderr, flush=True)

    try:
        with step('create namespace'):
            catalog.create_namespace(namespace, {owner: run_id})
            created_namespace = True
        with step('create table'):
            table = catalog.create_table(identifier, schema=schema)
            created_table = True
            check_table_target(table, endpoint, warehouse)
        with step('first append and reload'):
            table.append(arrow.Table.from_pylist(rows, schema=schema))
            table = check_table_target(catalog.load_table(identifier), endpoint, warehouse)
            first = table.current_snapshot()
            if first is None:
                raise SmokeFailure('first append produced no current snapshot')
            verify_rows(table, rows)
        with step('second append and reload'):
            table.append(arrow.Table.from_pylist(additional, schema=schema))
            table = check_table_target(catalog.load_table(identifier), endpoint, warehouse)
            second = table.current_snapshot()
            if second is None or second.snapshot_id == first.snapshot_id or second.parent_snapshot_id != first.snapshot_id:
                raise SmokeFailure('second append did not produce a child of the first snapshot')
        with step('conditional metadata commit'):
            from pyiceberg.exceptions import CommitFailedException
            from pyiceberg.table.update import AssertRefSnapshotId, SetPropertiesUpdate

            marker = 's3chaos.snapshot-check'
            catalog.commit_table(table, (AssertRefSnapshotId(ref='main', snapshot_id=second.snapshot_id),),
                                 (SetPropertiesUpdate(updates={marker: 'current'}),))
            try:
                catalog.commit_table(table, (AssertRefSnapshotId(ref='main', snapshot_id=first.snapshot_id),),
                                     (SetPropertiesUpdate(updates={marker: 'stale'}),))
            except CommitFailedException as exc:
                response = getattr(exc.__cause__, 'response', None)
                if getattr(response, 'status_code', None) != 409:
                    raise SmokeFailure('stale snapshot conflict has no HTTP 409 evidence') from None
            else:
                raise SmokeFailure('catalog accepted the stale snapshot requirement')
            table = check_table_target(catalog.load_table(identifier), endpoint, warehouse)
            if table.properties.get(marker) != 'current' or table.current_snapshot() != second:
                raise SmokeFailure('catalog state changed after the stale snapshot conflict')
        with step('current and historical scans'):
            verify_rows(table, rows + additional)
            verify_rows(table, rows, first.snapshot_id)
    except SmokeFailure as exc:
        failures.append(str(exc))
    finally:
        try:
            with step('catalog cleanup'):
                if created_namespace or catalog.namespace_exists(namespace):
                    if catalog.load_namespace_properties(namespace).get(owner) != run_id:
                        raise SmokeFailure('namespace ownership could not be verified during cleanup')
                    if created_table or catalog.table_exists(identifier):
                        catalog.drop_table(identifier)
                        if catalog.table_exists(identifier):
                            raise SmokeFailure('table remains after catalog cleanup')
                    catalog.drop_namespace(namespace)
                    if catalog.namespace_exists(namespace):
                        raise SmokeFailure('namespace remains after catalog cleanup')
        except SmokeFailure as exc:
            failures.append(str(exc))
    if failures:
        raise SmokeFailure(' / '.join(failures))
    return {'case': 'iceberg-two-snapshot-readback', 'status': 'passed', 'namespace': namespace,
            'snapshot_ids': [first.snapshot_id, second.snapshot_id], 'current_rows': len(rows + additional),
            'historical_rows': len(rows), 'stale_commit_http_status': 409}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', default=os.environ.get('S3CHAOS_ENDPOINT'), help='RustFS S3 endpoint URL')
    parser.add_argument('--warehouse', default=os.environ.get('S3CHAOS_TABLE_WAREHOUSE'), help='dedicated table-enabled bucket')
    parser.add_argument('--region', default=os.environ.get('AWS_DEFAULT_REGION', 'us-east-1'))
    args = parser.parse_args()
    if not args.endpoint or not args.warehouse:
        parser.error('endpoint and warehouse are required')
    try:
        with step('load PyIceberg and PyArrow'):
            import pyarrow as arrow
            from pyiceberg.catalog import load_catalog
        with step('configure catalog'):
            endpoint = args.endpoint.rstrip('/')
            props = {
                'type': 'rest', 'uri': endpoint + '/iceberg', 'warehouse': args.warehouse, 'prefix': args.warehouse,
                'rest.sigv4-enabled': 'true', 'rest.signing-name': 's3', 'rest.signing-region': args.region,
                's3.endpoint': endpoint, 's3.region': args.region, 's3.path-style-access': 'true',
                's3.access-key-id': os.environ['AWS_ACCESS_KEY_ID'], 's3.secret-access-key': os.environ['AWS_SECRET_ACCESS_KEY'],
                'py-io-impl': 'pyiceberg.io.pyarrow.PyArrowFileIO',
            }
            if token := os.environ.get('AWS_SESSION_TOKEN'):
                props['s3.session-token'] = token
            catalog = load_catalog('s3chaos', **props)
        result = run(catalog, arrow, endpoint, args.warehouse)
    except SmokeFailure as exc:
        print(str(exc), file=sys.stderr)
        print(json.dumps({'case': 'iceberg-two-snapshot-readback', 'status': 'failed', 'failure': {'message': str(exc)}}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    sys.exit(main())
