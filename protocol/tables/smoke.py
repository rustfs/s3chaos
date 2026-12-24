#!/usr/bin/env python3
"""Verify sequential and concurrent PyIceberg commits against a RustFS warehouse."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext
import json
import os
import re
import sys
from threading import Barrier
from time import monotonic_ns
from urllib.parse import urlsplit
from uuid import uuid4


class SmokeFailure(Exception):
    def __init__(self, message, evidence=None):
        super().__init__(message)
        self.evidence = evidence or {}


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


def io_observation(exc):
    """Report recognized file operations and service codes without exposing SDK exception text."""
    if not isinstance(exc, OSError):
        return ''
    message = str(exc)
    fields = []
    if isinstance(exc.errno, int):
        fields.append(f'errno={exc.errno}')
    for pattern in [r'\b(HeadObject|GetObject|PutObject|DeleteObject|ListObjectsV2|GetBucketLocation)\b',
                    r'\b(ACCESS_DENIED|AccessDenied|RESOURCE_NOT_FOUND|NO_SUCH_KEY|NoSuchKey|NETWORK_CONNECTION|'
                    r'SERVICE_UNAVAILABLE|SLOW_DOWN|INTERNAL_FAILURE|INTERNAL_ERROR|REQUEST_TIMEOUT|'
                    r'INVALID_ACCESS_KEY_ID|SIGNATURE_DOES_NOT_MATCH|CONNECTION_CLOSED|UNKNOWN)\b',
                    r'\b(?:HTTP(?: status)?|status code)[: =]+([1-5][0-9]{2})\b']:
        if m := re.search(pattern, message):
            fields.append(m.group(1))
    if code := re.search(r'\bcurlCode:\s*(\d{1,3})\b', message):
        fields.append(f'curlCode={code.group(1)}')
    if elapsed := re.search(r'\btimed out after (\d{1,9}) milliseconds\b', message):
        fields.append(f'timeout_ms={elapsed.group(1)}')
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
        observed = ', '.join(v for v in (http_observation(response), io_observation(exc)) if v)
        http = f", {observed}" if observed else ""
        raise SmokeFailure(f"{name} failed ({type(exc).__name__}{http})") from None


def verify_rows(table, expected, snapshot_id=None):
    rows = table.scan(snapshot_id=snapshot_id).to_arrow().to_pylist()
    if sorted(rows, key=lambda row: row['id']) != expected:
        raise SmokeFailure(f"row values differ for snapshot {snapshot_id or 'current'}")


def verify_snapshots(table, table_uuid, parents, current):
    """Compare the entire history, including duplicates hidden by a map keyed by ID."""
    if str(table.metadata.table_uuid) != table_uuid:
        raise SmokeFailure('Iceberg table UUID changed')
    snapshots = list(table.snapshots())
    ids = [s.snapshot_id for s in snapshots]
    if any(type(i) is not int or i <= 0 for i in ids) or len(set(ids)) != len(ids):
        raise SmokeFailure('invalid or duplicate Iceberg snapshot ID')
    if {s.snapshot_id: s.parent_snapshot_id for s in snapshots} != parents:
        raise SmokeFailure('unexpected Iceberg snapshot inventory or ancestry')
    head = table.current_snapshot()
    if head is None or head.snapshot_id != current or current not in parents or head.parent_snapshot_id != parents[current]:
        raise SmokeFailure('unexpected Iceberg current snapshot')


def check_table_target(table, endpoint, warehouse):
    if table.io.properties.get('s3.endpoint', '').rstrip('/') != endpoint:
        raise SmokeFailure('table FileIO selected a different S3 endpoint')
    provider = table.location_provider()
    for location in (table.location(), table.metadata_location, provider.data_path, provider.metadata_path):
        address = urlsplit(location)
        if address.scheme != 's3' or address.netloc != warehouse:
            raise SmokeFailure('table location is outside the dedicated warehouse')
    return table


def check_catalog_target(catalog, endpoint, warehouse):
    if (catalog.uri.rstrip('/') != endpoint + '/iceberg'
            or catalog.properties.get('prefix') != warehouse
            or catalog.properties.get('warehouse') != warehouse
            or catalog.properties.get('s3.endpoint', '').rstrip('/') != endpoint):
        raise SmokeFailure('catalog selected a different endpoint or warehouse')


def catalog_properties(endpoint, warehouse, region):
    endpoint = endpoint.rstrip('/')
    props = {
        'type': 'rest', 'uri': endpoint + '/iceberg', 'warehouse': warehouse, 'prefix': warehouse,
        'rest.sigv4-enabled': 'true', 'rest.sigv4.max-retries': '0', 'rest.signing-name': 's3', 'rest.signing-region': region,
        's3.endpoint': endpoint, 's3.region': region, 's3.path-style-access': 'true',
        's3.access-key-id': os.environ['AWS_ACCESS_KEY_ID'], 's3.secret-access-key': os.environ['AWS_SECRET_ACCESS_KEY'],
        'py-io-impl': 'pyiceberg.io.pyarrow.PyArrowFileIO',
    }
    if token := os.environ.get('AWS_SESSION_TOKEN'):
        props['s3.session-token'] = token
    return props


def make_catalog(endpoint, warehouse, region):
    from pyiceberg.catalog import load_catalog

    endpoint = endpoint.rstrip('/')
    catalog = load_catalog('s3chaos', **catalog_properties(endpoint, warehouse, region))
    try:
        check_catalog_target(catalog, endpoint, warehouse)
    except SmokeFailure:
        catalog.close()
        raise
    return catalog


def race_commits(transactions, rows):
    from pyiceberg.exceptions import CommitFailedException

    ready = Barrier(2, timeout=15)

    def commit(transaction, row):
        ready.wait()
        start = monotonic_ns()
        try:
            transaction.commit_transaction()
            outcome = {'outcome': 'acknowledged'}
        except CommitFailedException as exc:
            response = getattr(exc.__cause__, 'response', None)
            if getattr(response, 'status_code', None) != 409:
                raise SmokeFailure('concurrent commit conflict has no HTTP 409 evidence') from None
            outcome = {'outcome': 'conflict', 'http_status': 409}
        return dict(outcome, row_id=row['id'], start_ns=start, end_ns=monotonic_ns())

    with ThreadPoolExecutor(max_workers=2) as pool:
        commits = list(pool.map(commit, transactions, rows))
    overlap = min(entry['end_ns'] for entry in commits) - max(entry['start_ns'] for entry in commits)
    if overlap <= 0:
        raise SmokeFailure('concurrent commit calls did not overlap')
    if sorted(entry['outcome'] for entry in commits) != ['acknowledged', 'conflict']:
        raise SmokeFailure('expected one acknowledged commit and one HTTP 409 conflict from the same base')
    return commits, overlap


def concurrent_appends(catalogs, reload_table, arrow, schema, rows, history):
    base, base_rows = history[-1]
    batches = [arrow.Table.from_pylist([row], schema=schema) for row in rows]
    transactions = []
    for catalog, batch in zip(catalogs, batches):
        table = reload_table(catalog)
        if table.current_snapshot() != base or table.properties.get('commit.retry.num-retries') != '0':
            raise SmokeFailure('writers must start at the same snapshot with automatic commit retries disabled')
        transaction = table.transaction()
        transaction.append(batch)
        transactions.append(transaction)

    commits, overlap = race_commits(transactions, rows)
    winner = next(i for i, entry in enumerate(commits) if entry['outcome'] == 'acknowledged')
    loser = 1 - winner
    table = reload_table(catalogs[loser])
    intermediate = table.current_snapshot()
    if intermediate is None or intermediate.snapshot_id == base.snapshot_id or intermediate.parent_snapshot_id != base.snapshot_id:
        raise SmokeFailure('acknowledged append did not produce a child of the shared base')
    winning_rows = base_rows + [rows[winner]]
    verify_rows(table, winning_rows)
    table.append(batches[loser])
    final = table.current_snapshot()
    if final is None or final.snapshot_id == intermediate.snapshot_id or final.parent_snapshot_id != intermediate.snapshot_id:
        raise SmokeFailure('retried append did not produce a child of the acknowledged append')

    for catalog in catalogs:
        table = reload_table(catalog)
        if table.current_snapshot() != final:
            raise SmokeFailure('writers observed different snapshots after the retry')
        for snapshot, expected in [*history, (intermediate, winning_rows)]:
            verify_rows(table, expected, snapshot.snapshot_id)
        verify_rows(table, base_rows + rows)
    return {'base_snapshot_id': base.snapshot_id, 'commits': commits, 'overlap_ns': overlap,
            'acknowledged_snapshot_id': intermediate.snapshot_id, 'retried_row_id': rows[loser]['id'],
            'retry_snapshot_id': final.snapshot_id, 'current_rows': len(base_rows + rows)}


def schema_evolution(reload_table, arrow, base_id, base_rows):
    from pyiceberg.types import StringType

    table = reload_table()
    original = table.schema()
    if table.current_snapshot().snapshot_id != base_id:
        raise SmokeFailure('schema evolution started at an unexpected snapshot')
    tag = 'before_schema_change'
    table.manage_snapshots().create_tag(base_id, tag).commit()
    table.update_schema().add_column('source', StringType(), required=False).commit()
    table = reload_table()
    added = table.schema()
    source = added.find_field('source')
    if source.required or source.field_type != StringType() or added.fields != (*original.fields, source):
        raise SmokeFailure('adding the optional string field changed the existing schema')
    before = {'id': 6, 'value': 'before-rename', 'source': 'import'}
    table.append(arrow.Table.from_pylist([before], schema=added.as_arrow()))
    prior = table.current_snapshot()
    if prior is None or prior.parent_snapshot_id != base_id or prior.schema_id != added.schema_id:
        raise SmokeFailure('append before rename used an unexpected schema or parent snapshot')

    table.update_schema().rename_column('source', 'origin').commit()
    table = reload_table()
    renamed = table.schema()
    origin = renamed.find_field('origin')
    if (origin.field_id != source.field_id or origin.required or origin.field_type != source.field_type
            or renamed.fields != (*original.fields, origin)):
        raise SmokeFailure('renaming the field changed field IDs, types or optionality')
    after = {'id': 7, 'value': 'after-rename', 'origin': 'stream'}
    table.append(arrow.Table.from_pylist([after], schema=renamed.as_arrow()))

    table = reload_table()
    current = table.current_snapshot()
    if current is None or current.parent_snapshot_id != prior.snapshot_id or current.schema_id != renamed.schema_id:
        raise SmokeFailure('append after rename used an unexpected schema or parent snapshot')
    schemas = table.schemas()
    schema_ids = [schema.schema_id for schema in (original, added, renamed)]
    if len(set(schema_ids)) != 3 or any(schemas.get(schema.schema_id) != schema for schema in (original, added, renamed)):
        raise SmokeFailure('catalog did not preserve all three schema versions')
    ref = table.refs().get(tag)
    if ref is None or ref.snapshot_ref_type != 'tag' or ref.snapshot_id != base_id:
        raise SmokeFailure('snapshot tag did not preserve its original snapshot')
    renamed_row = {'id': before['id'], 'value': before['value'], 'origin': before['source']}
    scans = [(ref.snapshot_id, base_rows), (prior.snapshot_id, [dict(row, source=None) for row in base_rows] + [before]),
             (None, [dict(row, origin=None) for row in base_rows] + [renamed_row, after])]
    for snapshot_id, expected in scans:
        verify_rows(table, expected, snapshot_id)
    return ({'schema_ids': schema_ids, 'renamed_field_id': origin.field_id, 'tag': tag, 'tagged_snapshot_id': base_id,
             'before_rename_snapshot_id': prior.snapshot_id, 'after_rename_snapshot_id': current.snapshot_id,
             'current_rows': len(base_rows) + 2}, scans)


def run(catalog, arrow, endpoint, warehouse, region='us-east-1', *, cross_engine=None, cleanup_guard=nullcontext):
    check_catalog_target(catalog, endpoint, warehouse)
    run_id = uuid4().hex
    namespace = f"s3chaos_{run_id}"
    identifier = (namespace, 'events')
    owner = 's3chaos.run-id'
    rows = [{'id': 1, 'value': 'alpha'}, {'id': 2, 'value': 'beta'}]
    additional = [{'id': 3, 'value': 'gamma'}]
    writer_rows = [{'id': 4, 'value': 'writer-a'}, {'id': 5, 'value': 'writer-b'}]
    schema = arrow.schema([('id', arrow.int64()), ('value', arrow.string())])
    evidence = {'namespace': namespace}
    failures = []
    created_namespace = False
    created_table = False
    print(f"Iceberg test namespace: {namespace}", file=sys.stderr, flush=True)

    def reload_table(client=catalog):
        return check_table_target(client.load_table(identifier), endpoint, warehouse)

    try:
        with step('create namespace'):
            catalog.create_namespace(namespace, {owner: run_id})
            created_namespace = True
        with step('create table'):
            table = catalog.create_table(identifier, schema=schema, properties={'commit.retry.num-retries': '0'})
            created_table = True
            check_table_target(table, endpoint, warehouse)
            evidence['table_uuid'] = str(table.metadata.table_uuid)
        with step('first append and reload'):
            table.append(arrow.Table.from_pylist(rows, schema=schema))
            table = reload_table()
            first = table.current_snapshot()
            if first is None:
                raise SmokeFailure('first append produced no current snapshot')
            verify_rows(table, rows)
        with step('second append and reload'):
            table.append(arrow.Table.from_pylist(additional, schema=schema))
            table = reload_table()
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
            table = reload_table()
            if table.properties.get(marker) != 'current' or table.current_snapshot() != second:
                raise SmokeFailure('catalog state changed after the stale snapshot conflict')
        with step('current and historical scans'):
            verify_rows(table, rows + additional)
            verify_rows(table, rows, first.snapshot_id)
            evidence.update(snapshot_ids=[first.snapshot_id, second.snapshot_id], current_rows=len(rows + additional),
                            historical_rows=len(rows), stale_commit_http_status=409)
        with step('concurrent appends and retry'):
            with closing(make_catalog(endpoint, warehouse, region)) as peer:
                concurrent = concurrent_appends((catalog, peer), reload_table, arrow, schema, writer_rows,
                                                [(first, rows), (second, rows + additional)])
                evidence['concurrent_appends'] = concurrent
        with step('schema evolution and tagged snapshot'):
            evolution, scans = schema_evolution(reload_table, arrow, concurrent['retry_snapshot_id'], rows + additional + writer_rows)
            evidence['schema_evolution'] = evolution
            history = [first.snapshot_id, second.snapshot_id, concurrent['acknowledged_snapshot_id'],
                       concurrent['retry_snapshot_id'], evolution['before_rename_snapshot_id'], evolution['after_rename_snapshot_id']]
            if len(set(history)) != len(history):
                raise SmokeFailure('duplicate acknowledged Iceberg snapshot ID')
            verify_snapshots(reload_table(), evidence['table_uuid'],
                             dict(zip(history, [None, *history[:-1]], strict=True)), history[-1])
        if cross_engine is not None:
            with step('cross-engine Iceberg checks'):
                evidence['cross_engine'] = cross_engine(reload_table, identifier, endpoint, warehouse, region, scans)
    except SmokeFailure as exc:
        evidence.update(exc.evidence)
        failures.append(str(exc))
    finally:
        try:
            with cleanup_guard(), step('catalog cleanup'):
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
        raise SmokeFailure(' / '.join(failures), evidence)
    return {'case': 'iceberg-two-snapshot-readback', 'status': 'passed', 'cleanup': 'passed', **evidence}


def parse_args(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('--endpoint', default=os.environ.get('S3CHAOS_ENDPOINT'), help='RustFS S3 endpoint URL')
    parser.add_argument('--warehouse', default=os.environ.get('S3CHAOS_TABLE_WAREHOUSE'), help='dedicated table-enabled bucket')
    parser.add_argument('--region', default=os.environ.get('AWS_DEFAULT_REGION', 'us-east-1'))
    args = parser.parse_args()
    if not args.endpoint or not args.warehouse:
        parser.error('endpoint and warehouse are required')
    return args


def main(*, args=None, cross_engine=None, case='iceberg-two-snapshot-readback', cleanup_guard=nullcontext):
    if args is None:
        args = parse_args(__doc__)
    try:
        with step('load PyIceberg and PyArrow'):
            import pyarrow as arrow
        with step('configure catalog'):
            endpoint = args.endpoint.rstrip('/')
            catalog = make_catalog(endpoint, args.warehouse, args.region)
        with closing(catalog):
            result = run(catalog, arrow, endpoint, args.warehouse, args.region, cross_engine=cross_engine, cleanup_guard=cleanup_guard)
            result['case'] = case
    except SmokeFailure as exc:
        print(str(exc), file=sys.stderr)
        print(json.dumps({'case': case, 'status': 'failed',
                          'failure': {'message': str(exc)}, **exc.evidence}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    sys.exit(main())
