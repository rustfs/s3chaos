"""Stage valid Iceberg and Vector requests while healthy and audit each effect after quorum loss."""

from contextlib import closing
from hashlib import sha256
import json
import re
from time import time_ns
from uuid import uuid4

from botocore.exceptions import ClientError

from fault.recovery_data import client, make_catalog, REGION, require, VECTORS
from protocol.tables.commits import prepare
from protocol.tables.smoke import verify_rows, verify_snapshots
from protocol.vectors.smoke import check_absent, check_contents, check_status
from protocol.vectors.text_search import ADD, field_status


def stage(endpoint, warehouse, bucket, record, checkpoint):
    import pyarrow as arrow

    name = 'q' + uuid4().hex[:15]
    record.update(owner={'s3chaos-owner': uuid4().hex}, namespace=name, warehouse=warehouse, bucket=bucket, operations=[], observations=[])
    checkpoint()
    with closing(make_catalog(endpoint, warehouse, REGION)) as catalog:
        record["namespace_requested"] = True
        checkpoint()
        catalog.create_namespace(name, properties=record["owner"])
        record["owns_namespace"] = True
        checkpoint()
        schema = arrow.schema([('id', arrow.int64()), ('value', arrow.string())])
        for key in ('append', 'metadata', 'drop'):
            table = catalog.create_table((name, key), schema=schema, properties=record["owner"])
            record[key] = dict(uuid=str(table.metadata.table_uuid))
            checkpoint()
            table.append(arrow.Table.from_pylist([{'id': 1, 'value': key}], schema=schema))
            table = catalog.load_table((name, key))
            record[key] = dict(uuid=str(table.metadata.table_uuid), snapshot=table.current_snapshot().snapshot_id,
                               location=table.metadata_location)
            checkpoint()
            if key == 'append':
                record['commit'] = prepare(table, 'append', 2)
    with closing(client('s3vectors', endpoint)) as vectors:
        for key in ('data', 'config', 'drop'):
            reply = check_status(vectors.create_index(**index(record, key), tags=record['owner'], dimension=2, dataType='float32',
                                                    distanceMetric='cosine',
                                                    metadataConfiguration={'nonFilterableMetadataKeys': ['body']}))
            record['arn_' + key] = reply['indexArn']
            checkpoint()
            check_status(vectors.put_vectors(**index(record, key), vectors=VECTORS))
    checkpoint()


def index(record, key):
    return dict(vectorBucketName=record['bucket'], indexName=record['namespace'] + '-' + key)


def observe(operation, status, code):
    if status == 503:
        return 'unavailable'
    if status in (200, 201, 204):
        # RustFS validates an existing descriptor for ENHANCED without persisting an update.
        return 'unchanged-mode' if operation == 'UpdateIndexMode' else 'acknowledged'
    if status is not None and 400 <= status < 500 and status != 408:
        return 'rejected'
    return 'unknown'


def attempt(record, checkpoint, endpoint, name, params, send):
    item = dict(id=uuid4().hex, operation=name, endpoint=endpoint, started_ns=time_ns(), outcome='unknown',
                sha256=sha256(json.dumps(params, sort_keys=True).encode()).hexdigest(), attempts=1)
    record['operations'].append(item)
    checkpoint()
    try:
        try:
            response = send()
        except ClientError as exc:
            response = exc.response
        if isinstance(response, dict):
            metadata = response['ResponseMetadata']
            item.update(status=metadata['HTTPStatusCode'], code=response.get('Error', {}).get('Code'),
                        request_id=metadata.get('RequestId'), retries=metadata.get('RetryAttempts'))
        else:
            with response:
                item.update(status=response.status_code, request_id=response.headers.get('x-amz-request-id'),
                            code=None, retries=len(response.history))
        item['outcome'] = observe(name, item['status'], item['code'])
    except Exception as exc:
        item['exception'] = type(exc).__name__
    finally:
        item['finished_ns'] = time_ns()
        checkpoint()


def writers(catalog, vectors, record, endpoint, checkpoint):
    ns = record['namespace']
    root = f'{catalog.uri.rstrip("/")}/v1/{catalog.properties["prefix"]}/namespaces/{ns}/tables'
    base = record['metadata']
    commit = record['commit']
    for op, method, suffix, body, key in (
        ('IcebergCommit', 'POST', '/append', commit['payload'], commit['key']),
        ('TableMetadata', 'POST', '/metadata',
         {'requirements': [{'type': 'assert-table-uuid', 'uuid': base['uuid']}],
          'updates': [{'action': 'set-properties', 'updates': {'quorum': ns}}]}, None),
        ('CreateTable', 'POST', '', {'name': 'created', 'properties': record['owner'], 'schema': {
            'type': 'struct', 'schema-id': 0, 'fields': [{'id': 1, 'name': 'id', 'required': False, 'type': 'long'}]}}, None),
        ('DeleteTable', 'DELETE', '/drop', None, None),
    ):
        headers = {'Idempotency-Key': key} if key else {}
        attempt(record, checkpoint, endpoint, op, [method, root + suffix, body],
                lambda: catalog._session.request(method, root + suffix, json=body, headers=headers,
                                                  allow_redirects=False, timeout=(5, 35)))
    data = index(record, 'data')
    config = index(record, 'config')
    for op, send, params in (
        ('PutVectors', vectors.put_vectors, dict(**data, vectors=[dict(VECTORS[0], key='unexpected')])),
        ('DeleteVectors', vectors.delete_vectors, dict(**data, keys=['near'])),
        ('CreateIndex', vectors.create_index, dict(**index(record, 'created'), tags=record['owner'], dataType='float32',
                                                   dimension=2, distanceMetric='cosine')),
        ('DeleteIndex', vectors.delete_index, index(record, 'drop')),
        ('UpdateIndexMode', vectors.update_index_mode, dict(**config, indexMode='ENHANCED')),
        ('UpdateMetadataConfiguration', vectors.update_metadata_configuration, dict(**config, add=ADD)),
    ):
        attempt(record, checkpoint, endpoint, op, params, lambda: send(**params))


def inspect(endpoint, record, checkpoint):
    ns = record['namespace']
    row = {'endpoint': endpoint, 'checks': [], 'errors': {}}
    record['observations'].append(row)

    def check(label, operation):
        try:
            operation()
            row['checks'].append(label)
        except Exception as exc:
            row['errors'][label] = type(exc).__name__ + (': ' + str(exc) if isinstance(exc, AssertionError) else '')
        checkpoint()

    def table_check(key):
        with closing(make_catalog(endpoint, record['warehouse'], REGION)) as catalog:
            if key == 'created':
                if catalog.table_exists((ns, key)) or (ns, key) in catalog.list_tables(ns):
                    table = catalog.load_table((ns, key))
                    row['created'] = {'uuid': str(table.metadata.table_uuid)}
                    raise AssertionError('unexpected created table')
                return
            table = catalog.load_table((ns, key))
            base = record[key]
            row[key] = dict(uuid=str(table.metadata.table_uuid), location=table.metadata_location,
                            snapshots=[s.snapshot_id for s in table.metadata.snapshots])
            verify_snapshots(table, base['uuid'], {base['snapshot']: None}, base['snapshot'])
            verify_rows(table, [{'id': 1, 'value': key}])
            require(base['location'] == table.metadata_location and 'quorum' not in table.properties,
                    'unexpected metadata update')

    def vector_check(key):
        with closing(client('s3vectors', endpoint)) as reader:
            target = index(record, key)
            if key == 'created':
                try:
                    row['index_created'] = check_status(reader.get_index(**target))['index']['indexArn']
                except ClientError as exc:
                    require(exc.response['ResponseMetadata']['HTTPStatusCode'] == 404
                            and exc.response['Error']['Code'] == 'NotFoundException', 'unexpected GetIndex response')
                    return
                raise AssertionError('unexpected created index')
            info = check_status(reader.get_index(**target))['index']
            row['index_' + key] = {'arn': info['indexArn'], 'mode': info.get('indexMode')}
            require(info['indexArn'] == record['arn_' + key] and info.get('indexMode') == 'ENHANCED', 'index changed')
            require(field_status(reader, info['indexArn']) is None, 'text configuration changed')
            check_contents(reader, target, {v['key']: v for v in VECTORS})
            check_absent(reader, target, ['unexpected'])

    for key in ('append', 'metadata', 'created', 'drop'):
        check('table-' + key, lambda: table_check(key))
    for key in ('data', 'config', 'created', 'drop'):
        check('index-' + key, lambda: vector_check(key))
    row['finished_ns'] = time_ns()
    checkpoint()


def validate(record, endpoints):
    expected = ['IcebergCommit', 'TableMetadata', 'CreateTable', 'DeleteTable', 'PutVectors', 'DeleteVectors',
                'CreateIndex', 'DeleteIndex', 'UpdateIndexMode', 'UpdateMetadataConfiguration']
    ops = record['operations']
    require([op['operation'] for op in ops] == expected, 'incomplete quorum trial')
    require(len({op['id'] for op in ops}) == len(expected)
            and all(op['endpoint'] == endpoints[0] and op['attempts'] == 1
                    and re.fullmatch('[a-f0-9]{64}', op.get('sha256', ''))
                    and 0 < op['started_ns'] < op['finished_ns'] for op in ops)
            and all(a['finished_ns'] <= b['started_ns'] for a, b in zip(ops, ops[1:])),
            'missing or inconsistent quorum request history')
    for op in ops:
        require(op['outcome'] in ('unavailable', 'unchanged-mode') and op.get('retries') == 0
                and op['outcome'] == observe(op['operation'], op.get('status'), op.get('code')),
                f"unexpected or unconfirmed quorum result: {op['operation']} {op['outcome']}")
    checks = {'table-append', 'table-metadata', 'table-created', 'table-drop',
              'index-data', 'index-config', 'index-created', 'index-drop'}
    rows = record['observations']
    require(len(rows) == len(endpoints) and {row['endpoint'] for row in rows} == set(endpoints)
            and all(not row['errors'] and set(row['checks']) == checks and len(row['checks']) == 8
                    and not {'created', 'index_created'} & row.keys()
                    and row.get('finished_ns', 0) > ops[-1]['finished_ns'] for row in rows),
            'incomplete quorum recovery or changed state')
    for row in rows:
        for key in ('append', 'metadata', 'drop'):
            expected = record[key]
            require(expected['uuid'] and expected['location'] and expected['snapshot']
                    and row.get(key) == dict(uuid=expected['uuid'], location=expected['location'],
                                             snapshots=[expected['snapshot']]),
                    'missing or inconsistent recovered table identity')
        for key in ('data', 'config', 'drop'):
            arn = record['arn_' + key]
            require(arn and row.get('index_' + key) == dict(arn=arn, mode='ENHANCED'),
                    'missing or inconsistent recovered index identity')
