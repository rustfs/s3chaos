"""Verify independent warehouse backups, failed restores and non-destructive replay."""

from base64 import b64encode
from contextlib import closing
from hashlib import sha256
import json
import re
from uuid import UUID

from protocol.cross_node import OWNER, client, require
from . import catalog, commits, discovery, heartbeat, operators
from .buckets import check_status, finish_mutation
from .catalog import rest
from .evidence import seeded_table_complete
from .smoke import SmokeFailure, step
from .warehouse_trace import WarehouseTrace


def identity(record):
    return {'backup-id': record['backup_id']}


def restore_request(state, label):
    return {**identity(state['archives'][label]), 'restore-id': state['run_id'] + '-' + label,
            'allow-replace': False}


def export(node, record):
    return rest(node, 'backup/export', 'POST', identity(record), warehouse=True, raw=True)


def capture(nodes, state, label):
    with finish_mutation():
        created = rest(nodes[0], 'backup', 'POST', {}, warehouse=True)
    body = export(nodes[1], created)
    artifact = json.loads(body)
    refs = artifact['references']
    require(created['status'] in (('CREATED', 'ALREADY_PRESENT') if label == 'empty' else ('CREATED',))
            and created['table_bucket'] == artifact['table_bucket'] == state['warehouse']
            and created['backup_id'] == artifact['backup_id'] and created['source_snapshot_version'] == artifact['version'] == 2
            and created['catalog_fingerprint'] == artifact['source_catalog_etag'] == created['source_snapshot_etag']
            and created['object_count'] == len(artifact['objects']) > 0
            and created['verified_object_count'] == len(refs) and created['verified_bytes'] == sum(r['size_bytes'] for r in refs),
            'exported backup inventory differs from its creation receipt')
    for obj in artifact['objects']:
        require(len(obj['data']) == obj['size_bytes'] and sha256(bytes(obj['data'])).hexdigest() == obj['sha256'],
                'backup contains an invalid catalog object')
    record = {k: created[k] for k in ('backup_id', 'catalog_fingerprint', 'object_count', 'verified_object_count',
                                      'verified_bytes', 'maintenance_object_count')}
    state.setdefault('archives', {})[label] = dict(record, artifact_sha256=sha256(body).hexdigest())
    return created, artifact, body


def empty(nodes, state):
    operators.preflight(nodes)
    with step('verify the empty warehouse backup'):
        created, artifact, body = capture(nodes, state, 'empty')
        require(not artifact['references'] and not created['maintenance_object_count']
                and export(nodes[2], created) == body, 'empty warehouse contains unexpected data dependencies')
        request = restore_request(state, 'empty')
        with finish_mutation():
            imported = rest(nodes[3], 'backup/import', 'POST', body, warehouse=True)
            require(imported == dict(created, status='ALREADY_PRESENT'), 'empty catalog import changed its backup')
            state['empty_restore'] = rest(nodes[1], 'restore', 'POST', request, warehouse=True)
        validate_empty(state)
        operators.preflight(nodes)


def validate_empty(data):
    archive = data['archives']['empty']
    require(data['empty_restore'] == dict(status='RESTORED', table_bucket=data['warehouse'],
            backup_id=archive['backup_id'], previous_snapshot_etag=archive['catalog_fingerprint'],
            restored_snapshot_etag=archive['catalog_fingerprint'], object_count=archive['object_count'],
            maintenance_object_count=0) and archive['object_count'] > 0
            and archive['verified_object_count'] == archive['verified_bytes'] == archive['maintenance_object_count'] == 0,
            'empty restore changed catalog identity or introduced data')


def reject(node, route, request):
    response = rest(node, route, 'POST', request, warehouse=True, status=409)
    require(response['error']['type'] == 'CommitFailedException', 'wrong conflict on ' + route)


def repair(nodes, state, ref, created, body, witness, mutate):
    """Only change the first generated, independently verified Parquet file of this run."""
    uri, = state['history'][0]['files']
    bucket, key = state['warehouse'], ref['object']
    require(re.fullmatch(re.escape(state['location']) + r'/data/[\w.-]+\.parquet', uri)
            and uri == f's3://{bucket}/{key}' and ref['kind'] == 'DATA_FILE' and ref['bucket'] == bucket,
            'unsafe backup repair target')
    target = {'Bucket': bucket, 'Key': key}
    receipts = state['objects'] = []

    def record(reply, operation, status):
        check_status(reply, status, operation)
        request = reply['ResponseMetadata']['RequestId']
        require(request, 'missing S3 receipt')
        receipts.append(dict(operation=operation, status=status, request_id=request))

    def read():
        reply = s3.get_object(**target)
        with closing(reply['Body']) as stream:
            chunk = stream.read()
        record(reply, 'GetObject', 200)
        receipts[-1]['sha256'] = sha256(chunk).hexdigest()
        return chunk

    def missing():
        from botocore.exceptions import ClientError
        try:
            s3.head_object(**target)
        except ClientError as exc:
            record(exc.response, 'HeadObject', 404)
            return
        raise SmokeFailure('missing Parquet was recreated before preparation')

    with closing(client('s3', state['endpoints'][0], state)) as s3:
        original = read()
        require(len(original) == ref['size_bytes'] and sha256(original).hexdigest() == ref['sha256'],
                'the repair file changed after backup')
        payload = {**identity(created), 'object': key, 'data-base64': b64encode(original).decode('ascii')}
        altered = bytes([original[0] ^ 1]) + original[1:]
        state['repair'] = dict(object=key, size=ref['size_bytes'], sha256=ref['sha256'],
                               altered_sha256=sha256(altered).hexdigest(), prepare_sha256=heartbeat.digest(payload))
        record(mutate(s3.put_object, **target, Body=altered), 'PutObject', 200)
        require(read() == altered, 'test file corruption was not visible')
        mutate(reject, nodes[1], 'backup/prepare', payload)
        require(read() == altered, 'file preparation replaced a conflicting file')
        mutate(reject, nodes[2], 'restore', restore_request(state, 'full'))
        require(not nodes[3].namespace_exists(witness) and read() == altered, 'failed restore published changes')
        record(mutate(s3.delete_object, **target), 'DeleteObject', 204)
        missing()
        imported = mutate(rest, nodes[1], 'backup/import', 'POST', body, warehouse=True)
        require(imported == dict(created, status='ALREADY_PRESENT'), 'import changed an existing backup')
        missing()
        require(not nodes[2].namespace_exists(witness), 'backup import published the catalog')
        prepared = mutate(rest, nodes[3], 'backup/prepare', 'POST', payload, warehouse=True)
        require(prepared['status'] == 'PREPARED' and prepared['backup_id'] == created['backup_id']
                and all(prepared[k] == ref[k] for k in ('object', 'sha256', 'size_bytes'))
                and read() == original and not nodes[1].namespace_exists(witness), 'incorrect prepared bytes or catalog')


def run(nodes, state):
    first, second, third, fourth = nodes
    ns = state['namespace']
    table_path = ns + '/tables/events/'
    witness = ns + '_backup'
    props = {OWNER: state['run_id'], 'stage': 'before'}
    with step('capture table history and references'):
        catalog.seed(first, state, capture_revision=operators.capture_revision)
        with commits.loaded(first, state) as table:
            refs = table.manage_snapshots().create_tag(state['history'][0]['id'], 'retained')
            refs.create_branch(state['history'][1]['id'], 'audit').commit()
            operators.capture_revision(table, state)
        base, data, base_body = capture(nodes, state, 'table')
        with commits.loaded(first, state) as table:
            inventory = operators.backup_inventory(data, base, table, state)

    def drop():
        require(first.load_namespace_properties(witness).get(OWNER) == state['run_id'], 'foreign witness namespace')
        first.drop_namespace(witness)
        require(not first.namespace_exists(witness), 'witness still exists')

    def cleanup():
        if first.namespace_exists(witness):
            drop()

    with operators.managed_resource(state, 'witness', cleanup) as mutate:
        with step('check separate backup inventories and reject a stale restore'):
            mutate(first.create_namespace, witness, props)
            view = mutate(discovery.create_view, first, state)
            state['view_uuid'] = view['view-uuid']
            job = mutate(rest, second, table_path + 'maintenance/metadata', 'POST', {})
            state['saved_job'] = heartbeat.completion(job)
            created, full, body = capture(nodes, state, 'full')
            extra, = [r for r in full['references'] if r['kind'] == 'VIEW_METADATA']
            require(extra['bucket'] == state['warehouse'] and f'/{ns}/views/view_a/' in extra['object']
                    and [r for r in full['references'] if r != extra] == data['references'],
                    'full backup lost table data or did not include the generated view')
            state['view_reference'] = {k: extra[k] for k in ('object', 'size_bytes', 'sha256')}
            require(export(fourth, base) == base_body and sha256(export(third, state['archives']['empty'])).hexdigest()
                    == state['archives']['empty']['artifact_sha256'], 'new backup changed a previous export')
            mutate(reject, third, 'restore', restore_request(state, 'table'))
            require(fourth.load_namespace_properties(witness) == props and rest(fourth, ns + '/views/view_a')['metadata'] == view,
                    'stale restore changed newly created catalog resources')
            commits.readback(nodes, state)
        with step('reject conflicting file preparation and restore'):
            mutate(drop)
            uri, = state['history'][0]['files']
            repair(nodes, state, inventory[uri], created, body, witness, mutate)
        with step('restore a missing namespace and retain later edits on replay'):
            request = restore_request(state, 'full')
            result = mutate(rest, second, 'restore', 'POST', request, warehouse=True)
            require(result['status'] == 'RESTORED' and result['restored_snapshot_etag'] == created['catalog_fingerprint']
                    and result['previous_snapshot_etag'] != result['restored_snapshot_etag']
                    and all(result[k] == created[k] for k in ('backup_id', 'table_bucket', 'object_count',
                                                               'maintenance_object_count')), 'unexpected restore receipt')
            state['restore'] = {k: result[k] for k in ('restored_snapshot_etag', 'previous_snapshot_etag', 'backup_id')}
            for node in nodes:
                require(node.load_namespace_properties(witness) == props
                        and rest(node, ns + '/views/view_a')['metadata'] == view
                        and rest(node, table_path + 'maintenance/jobs/' + state['saved_job']['job']) == job,
                        'restore lost the saved namespace, view or maintenance receipt')
                refs = rest(node, table_path + 'refs')['refs']
                require(refs['audit']['snapshot-id'] == state['history'][1]['id']
                        and refs['retained']['snapshot-id'] == state['history'][0]['id'], 'restored refs changed')
            mutate(rest, second, witness + '/properties', 'POST', {'updates': {'stage': 'later'}})
            replay = mutate(rest, third, 'restore', 'POST', request, warehouse=True)
            require(replay == dict(result, status='ALREADY_RESTORED') and export(first, created) == body,
                    'duplicate restore changed its backup or receipt')
            for node in nodes:
                require(node.load_namespace_properties(witness) == dict(props, stage='later'),
                        'restore replay overwrote a later update')
            commits.readback(nodes, state)


def validate(data):
    validate_empty(data)
    empty, table, full = (data['archives'][key] for key in ('empty', 'table', 'full'))
    for key in ('artifact_sha256', 'catalog_fingerprint', 'backup_id'):
        values = {item[key] for item in (empty, table, full)}
        require(len(values) == 3 and all(re.fullmatch('[0-9a-f]{64}', value) for value in values),
                'backup IDs and checksums must be distinct')
    revisions = data['metadata_revisions']
    ref, repaired = data['view_reference'], data['repair']
    uri, = data['history'][0]['files']
    require('s3://' + data['warehouse'] + '/' + repaired['object'] == uri and repaired['size'] > 0
            and len(revisions) == 4 and all(r['size_bytes'] > 0 and re.fullmatch('[0-9a-f]{64}', r['sha256'])
                                              for r in revisions.values())
            and len({repaired[k] for k in ('sha256', 'altered_sha256', 'prepare_sha256')}) == 3
            and all(re.fullmatch('[0-9a-f]{64}', repaired[k]) for k in ('sha256', 'altered_sha256', 'prepare_sha256')),
            'wrong file or missing checksum')
    require(str(UUID(data['view_uuid'])) == data['view_uuid'] and ref['size_bytes'] > 0
            and re.fullmatch('[0-9a-f]{64}', ref['sha256']) and '/' + data['namespace'] + '/views/view_a/' in ref['object']
            and 0 < empty['object_count'] < table['object_count'] < full['object_count']
            and table['verified_object_count'] >= 10 and full['verified_object_count'] == table['verified_object_count'] + 1
            and table['verified_bytes'] > sum(r['size_bytes'] for r in revisions.values()) + repaired['size']
            and full['verified_bytes'] == table['verified_bytes'] + ref['size_bytes']
            and full['maintenance_object_count'] > table['maintenance_object_count'] == 0,
            'incomplete metadata, data, view or maintenance backup')
    restore = data['restore']
    require(restore['restored_snapshot_etag'] == full['catalog_fingerprint'] != restore['previous_snapshot_etag']
            and restore['backup_id'] == full['backup_id'], 'restore selected the wrong catalog')
    heartbeat.validate_completion(data['saved_job'])
    reads = data['objects']
    require(len({r['request_id'] for r in reads if r['request_id']}) == len(reads)
            and [(r['operation'], r['status']) for r in reads] == [
                ('GetObject', 200), ('PutObject', 200), ('GetObject', 200), ('GetObject', 200),
                ('GetObject', 200), ('DeleteObject', 204), ('HeadObject', 404), ('HeadObject', 404), ('GetObject', 200)]
            and [r['sha256'] for r in reads if r['operation'] == 'GetObject'] ==
            [repaired['sha256'], *([repaired['altered_sha256']] * 3), repaired['sha256']], 'missing file integrity proof')


def complete(data, requests):
    try:
        if (not seeded_table_complete(data, requests, 'backup-integrity', 2) or data['requests'] != requests
                or data['operator_cleanup'] != {'witness': 'passed'}):
            return False
        validate(data)
        trace = WarehouseTrace(data, requests)
        call, admin, witness = trace.call, trace.admin, trace.ns + '_backup'

        def capture(label):
            call(0, 'POST', admin + 'backup', body={})
            call(1, 'POST', admin + 'backup/export', body=identity(data['archives'][label]))

        def drop():
            call(0, 'GET', witness)
            call(0, 'DELETE', witness, 204)
            call(0, 'HEAD', witness, 404)

        trace.preflight()
        capture('empty')
        call(2, 'POST', admin + 'backup/export', body=identity(data['archives']['empty']))
        call(3, 'POST', admin + 'backup/import', checksum=data['archives']['empty']['artifact_sha256'])
        call(1, 'POST', admin + 'restore', body=restore_request(data, 'empty'))
        trace.preflight()
        trace.seed()
        call(0, 'GET', trace.table)
        call(0, 'POST', trace.table)
        capture('table')
        call(0, 'GET', trace.table)
        call(0, 'POST', trace.root)
        call(0, 'POST', trace.views)
        call(0, 'GET', trace.view)
        call(1, 'POST', trace.table + '/maintenance/metadata', body={})
        capture('full')
        call(3, 'POST', admin + 'backup/export', body=identity(data['archives']['table']))
        call(2, 'POST', admin + 'backup/export', body=identity(data['archives']['empty']))
        call(2, 'POST', admin + 'restore', 409, body=restore_request(data, 'table'))
        call(3, 'GET', witness)
        call(3, 'GET', trace.view)
        trace.readback()
        drop()
        request = restore_request(data, 'full')
        full = data['archives']['full']
        call(1, 'POST', admin + 'backup/prepare', 409, checksum=data['repair']['prepare_sha256'])
        call(2, 'POST', admin + 'restore', 409, body=request)
        call(3, 'HEAD', witness, 404)
        call(1, 'POST', admin + 'backup/import', checksum=full['artifact_sha256'])
        call(2, 'HEAD', witness, 404)
        call(3, 'POST', admin + 'backup/prepare', checksum=data['repair']['prepare_sha256'])
        call(1, 'HEAD', witness, 404)
        call(1, 'POST', admin + 'restore', body=request)
        for i in range(4):
            call(i, 'GET', witness)
            call(i, 'GET', trace.view)
            call(i, 'GET', trace.table + '/maintenance/jobs/' + data['saved_job']['job'])
            call(i, 'GET', trace.table + '/refs')
        call(1, 'POST', witness + '/properties', body={'updates': {'stage': 'later'}})
        call(2, 'POST', admin + 'restore', body=request)
        call(0, 'POST', admin + 'backup/export', body=identity(full))
        for i in range(4):
            call(i, 'GET', witness)
        trace.readback()
        call(0, 'HEAD', witness, 204)
        drop()
        trace.cleanup(view=True)
        return trace.at == len(requests)
    except (IndexError, TypeError, KeyError, ValueError, AttributeError, SmokeFailure):
        return False
