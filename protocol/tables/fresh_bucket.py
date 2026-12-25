"""Account for catalog-owned files separately from the disposable client prefix."""

from contextlib import closing
import re
from urllib.parse import urlsplit

from protocol.cross_node import OWNER, require
from . import catalog, commits, operators
from .buckets import check_status, delete_bucket, finish_mutation
from .smoke import make_catalog


def watch(node, state):
    """Retain only metadata pointers from the generated views before their registrations are dropped."""
    path = f"/iceberg/v1/{state['warehouse']}/namespaces/{state['namespace']}/views/"
    views = state['view_metadata'] = {}

    def observe(reply, **kwargs):
        uri = urlsplit(reply.request.url).path
        if reply.request.method == 'GET' and reply.status_code == 200 and uri in (path + 'view_a', path + 'view_b'):
            result = reply.json()
            view = result['metadata']
            require(view['properties'][OWNER] == state['run_id'], 'unowned view')
            views.setdefault(uri.removeprefix(path), []).append(dict(pointer=result['metadata-location'],
                version=view['current-version-id'], request_id=catalog.response_receipt(reply)['request_id']))

    node._session.hooks.get('response').append(observe)


def capture(node, state):
    with commits.loaded(node, state) as table:
        operators.capture_revision(table, state)
        metadata = [m.metadata_file for m in table.metadata.metadata_log] + [table.metadata_location]
        catalog.check_history(table, state)
        state['retirement'] = dict(metadata=metadata, snapshots=[s.snapshot_id for s in table.snapshots()])
    identifier = state['maintenance_job']['job']
    report = catalog.rest(node, state['namespace'] + '/tables/events/maintenance/jobs/' + identifier)
    job = report['job']
    state['retirement']['job'] = {k: job[k] for k in ('job_id', 'namespace', 'table', 'table_bucket', 'operation', 'status',
                                                     'deleted_metadata_file_count', 'deleted_object_count')}
    verify_inventory(state)


def verify_inventory(data):
    run, ns, bucket = data['run_id'], data['namespace'], data['warehouse']
    root = f's3://{bucket}/.rustfs-table/warehouses/default/namespaces/{ns}/'
    retained = data['retirement']
    table = retained['metadata']
    require(bucket == 'table-test-' + run and ns == 's3chaos_' + run and re.fullmatch('[0-9a-f]{32}', run)
            and data['location'] == f's3://{bucket}/test-{run}/events'
            and len(table) == len(set(table)) and all(re.fullmatch(
                re.escape(root) + r'tables/events/metadata/[0-9a-f-]+\.metadata\.json', p) for p in table)
            and data['table_import']['metadata_location'] in table
            and table[-1] == data['metadata_publication']['revisions'][-1]['location']
            and set(data['metadata_revisions']) == {table[-1]}
            and retained['snapshots'] == [s['id'] for s in data['history']]
            and retained['job'] == dict(job_id=data['maintenance_job']['job'], namespace=ns, table='events',
                                        table_bucket=bucket, operation='DRY_RUN', status='SUCCESSFUL',
                                        deleted_metadata_file_count=0, deleted_object_count=0),
            'incomplete protected table inventory or outstanding maintenance job')
    views = data['view_metadata']
    require(set(views) == {'view_a', 'view_b'}, 'missing protected view')
    for name, records in views.items():
        require([r['version'] for r in records] == [1, 2] and records[0]['pointer'] != records[1]['pointer']
                and all(re.fullmatch(re.escape(root + 'views/' + name) + r'/metadata/[0-9a-f-]+\.metadata\.json',
                                    r['pointer']) and r['request_id'] for r in records), 'wrong view history')


def protected_deletes(tables, state):
    from botocore.exceptions import ClientError

    def remove():
        try:
            reply = tables.delete_table_bucket(tableBucketARN=state['arn'])
        except ClientError as exc:
            reply = exc.response
        meta = reply['ResponseMetadata']
        error = reply.get('Error', {})
        if meta['HTTPStatusCode'] == 204:
            state['bucket_owned'] = False
        return dict(status=meta['HTTPStatusCode'], request_id=meta.get('RequestId'), error_code=error.get('Code'),
                    nonempty='not empty' in error.get('Message', '').lower(), retries=meta['RetryAttempts'])

    with finish_mutation():
        conflicts = state['protected_delete_race'] = commits.overlap([remove, remove], collect_errors=True)
    require(all(r.get('status') == 409 and r['error_code'] == 'ConflictException' and r['nonempty']
                and not r['retries'] and not r.get('error') for r in conflicts), 'unprotected metadata or unrelated refusal')
    reply = tables.get_table_bucket(tableBucketARN=state['arn'])
    check_status(reply, 200, 'GetTableBucket after blocked deletes')
    state['retirement']['retained_arn'] = reply['arn']
    require(reply['arn'] == state['arn'] and reply['name'] == state['warehouse'], 'protected bucket changed')


def cleanup_reason(reply):
    """Record only a recognized catalog guard, never arbitrary server error text."""
    try:
        message = reply.json()['error']['message']
    except (ValueError, TypeError, KeyError):
        return 'unclassified'
    guards = ('empty table bucket cleanup requires publication fences on every cluster node',
              'cleanup requires the default table warehouse location',
              'empty table cleanup requires the default tables/<table-id> warehouse location',
              'cleanup metadata must use the default table metadata directory',
              'empty table cleanup requires metadata field snapshots to be empty',
              'table bucket contains namespaces or retained catalog resources',
              'table bucket contains a queued or running maintenance job')
    return next((text for text in guards if isinstance(message, str) and text in message), 'unclassified')


def bucket_state(reply, name):
    try:
        body = reply.json()
        if body['warehouse'] == body['table-bucket'] == name and type(body['enabled']) is bool:
            return body['enabled']
    except (ValueError, TypeError, KeyError):
        return None


def retire(state):
    """Let the catalog evaluate protected files after the last registration is gone."""
    name = state['warehouse']
    evidence = state['retirement']
    verify_inventory(state)
    require(state['bucket_owned'] and evidence['retained_arn'] == state['arn']
            and state['arn'].endswith('/' + name), 'lost ownership of the generated table bucket')
    with closing(make_catalog(state['endpoints'][0], name, state['region'])) as node:
        receipts = evidence['catalog_cleanup'] = []
        catalog.instrument(node, receipts)
        require(not node.list_namespaces(), 'cannot retire a nonempty catalog')
        url = node.uri.rstrip('/') + '/v1/buckets/' + name
        with finish_mutation():
            with node._session.delete(url, params={'cleanup': 'true'}, allow_redirects=False, timeout=(5, 60)) as reply:
                receipts[-1]['cleanup_requested'] = urlsplit(reply.request.url).query == 'cleanup=true'
                if reply.status_code in (400, 409):
                    # The native deletion still has to pass. Never bypass protected files via S3.
                    receipts[-1]['reason'] = cleanup_reason(reply)
                    return
                require(reply.status_code == 200, 'unexpected catalog cleanup response')
                receipts[-1]['enabled'] = bucket_state(reply, name)
            with node._session.put(url, allow_redirects=False, timeout=(5, 60)) as enabled:
                require(enabled.status_code == 200, 'failed to re-enable the empty table bucket')
                receipts[-1]['enabled'] = bucket_state(enabled, name)


def verify_retirement(data):
    calls = data['retirement']['catalog_cleanup']
    path = '/iceberg/v1/buckets/' + data['warehouse']
    require([(r['method'], r['path'], r['status']) for r in calls] == [
        ('GET', '/iceberg/v1/' + data['warehouse'] + '/namespaces', 200),
        ('DELETE', path, 200), ('PUT', path, 200)]
        and calls[1].get('cleanup_requested') is True and calls[1].get('enabled') is False
        and calls[2].get('enabled') is True
        and len({r['request_id'] for r in calls if r['request_id']}) == 3, 'invalid catalog retirement receipts')


def cleanup(tables, state):
    if state['cleanup'] != 'failed' and state['retirement'].get('retained_arn'):
        retire(state)
    receipts = state['retirement']['final_cleanup'] = []

    def observe(model, http_response, parsed, **kwargs):
        headers = http_response.headers
        identifier = (headers.get('x-amz-request-id') or headers.get('x-amzn-requestid')
                      or headers.get('x-request-id') or parsed.get('ResponseMetadata', {}).get('RequestId'))
        receipts.append(dict(operation=model.name, status=http_response.status_code, request_id=identifier,
                             error_code=parsed.get('Error', {}).get('Code')))

    tables.meta.events.register('after-call.s3tables', observe)
    try:
        delete_bucket(tables, state['arn'])
    finally:
        tables.meta.events.unregister('after-call.s3tables', observe)
    verify_cleanup(receipts)


def verify_cleanup(receipts):
    require([(r['operation'], r['status'], r['error_code']) for r in receipts] ==
            [('DeleteTableBucket', 204, None), ('GetTableBucket', 404, 'NotFoundException')]
            and receipts[0]['request_id'], 'missing final table bucket deletion or absence receipt')


def complete(data, history):
    """Confirm both controls and final resource cleanup on the dedicated catalog path."""
    from .smoke import SmokeFailure

    def race(records, outcomes):
        return (len(records) == 2 and sorted((r['status'], r['error_code']) for r in records) == outcomes
                and max(r['start_ns'] for r in records) < min(r['end_ns'] for r in records)
                and all(not r.get('error') for r in records))

    try:
        verify_inventory(data)
        verify_retirement(data)
        verify_cleanup(data['retirement']['final_cleanup'])
        empty = data['empty_bucket']
        conflicts = data['protected_delete_race']
        root = f"/iceberg/v1/{data['warehouse']}/namespaces/{data['namespace']}/"
        for name, records in data['view_metadata'].items():
            observed = [r['request_id'] for r in history
                        if r['path'] == root + 'views/' + name and r['method'] == 'GET' and r['status'] == 200]
            require([r['request_id'] for r in records] == observed, 'wrong view read receipts')
        job = root + 'tables/events/maintenance/jobs/' + data['maintenance_job']['job']
        return (data['case'] == 'catalog' and data['status'] == data['cleanup'] == empty['cleanup'] == 'passed'
                and data['phase'] == 'finished' and data['requests'] == history
                and not any(data.get(k) for k in ('primary_failure', 'failure', 'cleanup_failure', 'bucket_cleanup_failure'))
                and not data['bucket_owned'] and not empty['bucket_owned']
                and data['retirement']['retained_arn'] == data['arn'] and data['arn'].endswith('/' + data['warehouse'])
                and empty['warehouse'] == 'table-empty-' + data['run_id'] and empty['arn'].endswith('/' + empty['warehouse'])
                and race(empty['create_race'], [(200, None), (409, 'ConflictException')])
                and race(empty['delete_race'], [(204, None), (404, 'NotFoundException')])
                and race(conflicts, [(409, 'ConflictException')] * 2)
                and max(r['end_ns'] for r in empty['delete_race']) < min(r['start_ns'] for r in conflicts)
                and all(r['nonempty'] is True and not r['retries'] for r in conflicts)
                and sum(r['method'] == 'GET' and r['path'] == job and r['status'] == 200 for r in history) >= 3)
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, SmokeFailure):
        return False
