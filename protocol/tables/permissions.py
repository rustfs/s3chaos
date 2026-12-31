"""Exercise IAM-scoped catalog access and real credential expiry on an isolated RustFS server."""

from contextlib import closing, ExitStack
from hashlib import sha256
import re
import secrets
import time
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import OWNER, require
from protocol.s3 import accounts, restart as private_server
from protocol.s3.cycles import Flow
from . import catalog, commits, discovery, restart, scope
from .evidence import http_receipts, two_snapshot_history
from .smoke import SmokeFailure

TTL = 60
SETTINGS = {'RUSTFS_TABLE_CATALOG_CREDENTIAL_VENDING': 'true',
            'RUSTFS_TABLE_CATALOG_CREDENTIAL_TTL_SECONDS': str(TTL)}


def prepare(state, endpoint, region):
    run_id = uuid4().hex
    name = 'permissions-' + run_id
    fixture = dict(warehouse=name, namespace='s3chaos_' + run_id, run_id=run_id, region=region,
                   prefix=f'test-{run_id}/', location=f's3://{name}/test-{run_id}/events',
                   endpoints=[endpoint], history=[])
    state['fixtures'].append(fixture)
    restart.bucket(fixture, True)
    with closing(discovery.connect(endpoint, fixture, state['requests'])) as node:
        ns = fixture['namespace']
        node.create_namespace(ns, {OWNER: run_id})
        table = catalog.create(node, fixture)
        original = discovery.create_view(node, fixture)
        for i, row in enumerate(catalog.seed_rows(fixture), 1):
            catalog.remember(fixture, catalog.append(table, row), catalog.seed_rows(fixture)[:i])
        current = catalog.rest(node, ns + '/views/view_a')['metadata']
        require(current == original, 'Appending data changed the view definition or history')
        fixture['view'] = [restart.checksum(record) for record in (original, current)]
        table = catalog.load(node, fixture)
        fixture['metadata_location'] = table.metadata_location
        scope.capture(table, fixture)
        commits.readback([node], fixture)


def policy(bucket, credentials):
    rights = ['admin:GetTable', 'admin:GetTableNamespace', 'admin:GetTableMetadata']
    if credentials:
        rights.append('admin:GetTableCredentials')
    arn = 'arn:aws:s3:::' + bucket
    return {'Version': '2012-10-17', 'Statement': [
        dict(Effect='Allow', Action=rights, Resource=[arn, arn + '/*']),
        dict(Effect='Allow', Action=['s3:GetObject'], Resource=arn + '/*')]}


def query(flow, actor, fixture, suffix, status, *, register=None, update=None, resource=None):
    from protocol.oidc.access import signed

    account, secret = actor
    path = '/iceberg/v1/' + fixture['warehouse'] + '/namespaces' + suffix
    method = 'PUT' if update else ('POST' if register else 'GET')
    payload = register or update
    expected = dict(user=sha256(account.encode()).hexdigest(), path=path, status=status, method=method)
    if payload:
        expected['payload'] = restart.checksum(payload)
    credentials = None
    if flow.nodes:
        identity = dict(aws_access_key_id=account, aws_secret_access_key=secret, aws_session_token=None)
        item = dict(expected, sent_ns=time.monotonic_ns())
        flow.row['catalog_calls'].append(item)
        with signed(flow.endpoints[0], flow.region, method, path, actor=identity, payload=payload) as response:
            item.update(finished_ns=time.monotonic_ns(), status=response.status_code,
                        request_id=catalog.response_receipt(response)['request_id'],
                        signed=('Credential=' + account + '/') in response.request.headers['Authorization'])
            require(item['status'] == status, f'{suffix or "list namespaces"} expected {status}, received {item["status"]}')
            body = response.json()
            if status == 403:
                item['error'] = body['error']['type']
            elif resource == 'table':
                item['metadata'] = body['metadata-location']
                item['uuid'] = body['metadata']['table-uuid']
                item['credentials'] = bool(body.get('storage-credentials'))
            elif resource == 'namespace':
                item['properties'] = body['properties']
            elif resource == 'config':
                item['config'] = body
            elif suffix.endswith('/credentials'):
                entries = body['storage-credentials']
                item['prefixes'] = sorted(e['prefix'] for e in entries)
                settings = next(e['config'] for e in entries if e['prefix'] == fixture['location'] + '/')
                credentials = tuple(settings[k] for k in ('s3.access-key-id', 's3.secret-access-key', 's3.session-token'))
                require(all(credentials), 'Vended credentials incomplete')
                item.update(expires=int(settings['rustfs.credential-expiration-unix-seconds']), issued=time.time(),
                            session=sha256(credentials[0].encode()).hexdigest())
            else:
                require(not body.get('next-page-token'), 'Unexpected catalog continuation')
                item['visible'] = body['identifiers' if suffix else 'namespaces']
    else:
        item = next(flow.catalog)
    require(all(item[k] == value for k, value in expected.items()) and item['signed'] is True and item['request_id']
            and flow.previous <= item['sent_ns'] < item['finished_ns'], 'Invalid scoped catalog receipt')
    flow.previous = item['finished_ns']
    if status == 403:
        require(item['error'] == 'ForbiddenException' and not any(k in item for k in ('session', 'visible', 'prefixes')),
                'Wrong catalog rejection')
    elif resource == 'namespace':
        require(item['properties'] == {OWNER: fixture['run_id']}, 'Namespace properties changed')
    elif resource == 'config':
        require(type(item['config']['worker-paused']) is bool, 'Invalid worker configuration')
    elif resource == 'table':
        require(item['metadata'] == fixture['metadata_location'] and item['uuid'] == fixture['table_uuid']
                and item['credentials'] is False, 'Read-only load returned unexpected metadata or credentials')
    elif suffix.endswith('/credentials'):
        require(TTL - 5 <= item['expires'] - item['issued'] <= TTL + 1
                and re.fullmatch('[a-f0-9]{64}', item['session'])
                and item['prefixes'] == sorted([fixture['metadata_location'], fixture['location'] + '/']),
                'Incorrect session lifetime or scope')
    else:
        ns = fixture['namespace']
        expected = [[ns]] if not suffix else [dict(namespace=[ns], name='view_a' if suffix.endswith('/views') else 'events')]
        require(item['visible'] == expected, 'Unexpected names, tables or views')
    return item, credentials


def access(flow, session, fixtures, expired=False):
    import boto3
    from botocore.config import Config
    from botocore.exceptions import ClientError

    issue, credentials = session
    with ExitStack() as stack:
        if flow.nodes:
            client = stack.enter_context(closing(boto3.client(
                's3', endpoint_url=flow.endpoints[0], region_name=flow.region, aws_access_key_id=credentials[0],
                aws_secret_access_key=credentials[1], aws_session_token=credentials[2],
                config=Config(s3={'addressing_style': 'path'}, retries={'total_max_attempts': 1}))))
        for owner, fixture in enumerate(fixtures):
            for uri in scope.file_locations(fixture):
                if flow.nodes:
                    row = dict(session=issue['session'], uri=uri, at=time.time(), sent_ns=time.monotonic_ns())
                    flow.row['reads'].append(row)
                    try:
                        result = client.get_object(Bucket=fixture['warehouse'], Key=urlsplit(uri).path[1:])
                    except ClientError as exc:
                        result = exc.response
                        row['error'] = result['Error']['Code']
                    else:
                        with closing(result['Body']) as stream:
                            content = stream.read()
                        row.update(sha256=sha256(content).hexdigest(), size_bytes=len(content))
                    meta = result['ResponseMetadata']
                    row.update(status=meta['HTTPStatusCode'], request_id=meta.get('RequestId'), retries=meta['RetryAttempts'],
                               finished_ns=time.monotonic_ns())
                else:
                    row = next(flow.reads)
                require(row['session'] == issue['session'] and row['uri'] == uri and row['request_id']
                        and row['retries'] == 0 and flow.previous <= row['sent_ns'] < row['finished_ns']
                        and issue['issued'] <= row['at'] and (row['at'] > issue['expires']) == expired,
                        'Invalid credential read evidence')
                flow.previous = row['finished_ns']
                if expired or owner:
                    expected = (400, 'ExpiredToken') if expired else (403, 'AccessDenied')
                    require((row['status'], row['error']) == expected and 'sha256' not in row,
                            'Unexpected response for an expired or out-of-scope read')
                else:
                    scope.verify_read(fixture, uri, row)


def read_only(flow, actor, fixture):
    from protocol.oidc.access import signed

    ns = '/' + fixture['namespace']
    table = ns + '/tables/events'
    config = table + '/maintenance/config'
    account, secret = actor
    scoped = policy(fixture['warehouse'], False)
    scoped['Statement'].pop()
    scoped['Statement'][0]['Action'].append('admin:GetTableLifecycle')
    accounts.admin(flow, 'update-policy', account, policy=scoped)
    query(flow, actor, fixture, ns, 200, resource='namespace')
    query(flow, actor, fixture, ns + '/properties', 403, register={'updates': {OWNER: 'modified'}, 'removals': []})
    query(flow, actor, fixture, ns, 200, resource='namespace')
    previous = query(flow, actor, fixture, config, 200, resource='config')[0]['config']
    query(flow, actor, fixture, config, 403, update={**previous, 'worker-paused': not previous['worker-paused']})
    require(query(flow, actor, fixture, config, 200, resource='config')[0]['config'] == previous, 'Policy changed')
    query(flow, actor, fixture, table, 200, resource='table')
    data, = fixture['history'][0]['files']
    for method, path in (('GET', urlsplit(data).path), ('PUT', urlsplit(fixture['location']).path + '/data/denied.parquet')):
        target = '/' + fixture['warehouse'] + path
        expected = dict(user=sha256(account.encode()).hexdigest(), path=target, method=method, status=403)
        if flow.nodes:
            identity = dict(aws_access_key_id=account, aws_secret_access_key=secret, aws_session_token=None)
            receipt = dict(expected, sent_ns=time.monotonic_ns())
            flow.row['catalog_calls'].append(receipt)
            with signed(flow.endpoints[0], flow.region, method, target, actor=identity) as response:
                receipt.update(finished_ns=time.monotonic_ns(), status=response.status_code,
                               request_id=response.headers.get('x-amz-request-id'),
                               signed=('Credential=' + account + '/') in response.request.headers['Authorization'])
        else:
            receipt = next(flow.catalog)
        require(all(receipt[k] == v for k, v in expected.items()) and receipt['signed'] and receipt['request_id']
                and flow.previous <= receipt['sent_ns'] < receipt['finished_ns'], 'Metadata-only file access not denied')
        flow.previous = receipt['finished_ns']


def exercise(flow):
    fixtures = flow.row['fixtures']
    actors = [('reader' + f['run_id'][:16], secrets.token_hex(24) if flow.nodes else None) for f in fixtures]
    with ExitStack() as stack:
        for actor, fixture in zip(actors, fixtures, strict=True):
            user, secret = actor
            accounts.admin(flow, 'add-canned-policy', user, policy=policy(fixture['warehouse'], True))
            stack.callback(accounts.admin, flow, 'remove-canned-policy', user)
            accounts.admin(flow, 'add-user', user, secret=secret)
            # Both readers receive STS credentials. Their parent accounts live
            # until private disk removal, which complete() requires independently.
            if flow.calls is not None and 'iam_admin' not in flow.row:
                stack.callback(accounts.admin, flow, 'remove-user', user)
            accounts.admin(flow, 'idp/builtin/policy/attach', user)
            stack.callback(accounts.admin, flow, 'detach', user)
        for i, actor in enumerate(actors):
            for j, fixture in enumerate(fixtures):
                for suffix in ('', '/' + fixture['namespace'] + '/tables', '/' + fixture['namespace'] + '/views'):
                    query(flow, actor, fixture, suffix, 200 if i == j else 403)
        owner, other = fixtures
        path = '/' + scope.route(owner) + '/credentials'
        query(flow, actors[1], owner, path, 403)
        query(flow, actors[1], owner, '/' + owner['namespace'] + '/register', 403,
              register={'name': 'unauthorized', 'metadata-location': owner['metadata_location']})
        query(flow, actors[0], owner, '/' + owner['namespace'] + '/tables', 200)
        read_only(flow, actors[0], owner)
        accounts.admin(flow, 'update-policy', actors[0][0], policy=policy(owner['warehouse'], True))
        original = query(flow, actors[0], owner, path, 200)
        access(flow, original, fixtures)
        if flow.nodes:
            delay = original[0]['expires'] + 2 - time.time()
            require(0 < delay <= TTL + 3, 'Unexpected remaining session lifetime')
            time.sleep(delay)
        access(flow, original, [owner], expired=True)
        renewed = query(flow, actors[0], owner, path, 200)
        require(original[0]['session'] != renewed[0]['session'] and renewed[0]['issued'] > original[0]['expires'],
                'Renewal reused the expired session')
        access(flow, renewed, fixtures)
        accounts.admin(flow, 'update-policy', actors[0][0], policy=policy(owner['warehouse'], False))
        query(flow, actors[0], owner, path, 403)
        query(flow, actors[0], owner, '/' + owner['namespace'] + '/tables', 200)
        query(flow, actors[1], other, '/' + scope.route(other) + '/credentials', 200)


def run(args, state):
    require(not args.endpoint and not args.warehouse, 'Use an isolated server')
    local = dict(requests=0)
    state.update(status='running', phase='permissions', cleanup='pending', fixtures=[],
                 requests=restart.Exchanges(), catalog_calls=[], reads=[])
    try:
        with private_server.private(args, local, SETTINGS, management=True) as host:
            state.update(endpoints=local['endpoints'], region=local['region'])
            for _ in range(2):
                prepare(state, state['endpoints'][0], state['region'])
            flow = Flow(state['endpoints'], state['fixtures'][0]['warehouse'], state, nodes=[host])
            flow.host, flow.region = host, state['region']
            exercise(flow)
    finally:
        state.update({k: local[k] for k in ('processes', 'binary_sha256', 'private_disks_removed') if k in local})
        state['cleanup'] = 'passed' if local.get('private_disks_removed') is True else 'failed'
    state.update(status='passed', phase='finished')


def complete(data, history):
    try:
        server, = data['processes']
        endpoint, = data['endpoints']
        if (data['case'] != 'permissions' or data['status'] != data['cleanup'] or data['status'] != 'passed'
                or data['phase'] != 'finished' or data.get('failure') or data.get('error')
                or data['requests'] != history or not http_receipts(history)
                or data['private_disks_removed'] is not True or not re.fullmatch('http://127[.]0[.]0[.]1:[0-9]+', endpoint)
                or not re.fullmatch('[a-f0-9]{64}', data['binary_sha256']) or server['returncode'] != 0
                or not 0 < server['start_ns'] < server['ready_ns'] < history[0]['monotonic_end_ns']
                or len({f['warehouse'] for f in data['fixtures']}) != 2):
            return False
        expected_paths = []
        for fixture in data['fixtures']:
            if (not two_snapshot_history(fixture, [endpoint], 1)
                    or fixture['warehouse'] != 'permissions-' + fixture['run_id']
                    or fixture['endpoints'] != [endpoint] or len(fixture['view']) != 2
                    or not re.fullmatch('[a-f0-9]{64}', fixture['view'][0]) or fixture['view'][0] != fixture['view'][1]
                    or set(scope.file_locations(fixture)) != set(fixture['expected_files'])):
                return False
            root = '/iceberg/v1/' + fixture['warehouse'] + '/namespaces'
            ns = root + '/' + fixture['namespace']
            expected_paths += [('GET', '/iceberg/v1/config'), ('POST', root), ('POST', ns + '/tables'),
                               ('GET', ns + '/tables/events'), ('POST', ns + '/views'), ('GET', ns + '/views/view_a'),
                               ('POST', ns + '/tables/events'), ('POST', ns + '/tables/events'),
                               ('GET', ns + '/views/view_a'), ('GET', ns + '/tables/events'), ('GET', ns + '/tables/events')]
        if ([(r['method'], r['path']) for r in history] != expected_paths
                or not all(r['status'] == 200 and r['request_id'] for r in history)):
            return False
        flow = Flow([endpoint], data['fixtures'][0]['warehouse'], data, calls=[])
        flow.catalog, flow.reads = iter(data['catalog_calls']), iter(data['reads'])
        flow.previous = history[-1]['monotonic_end_ns']
        exercise(flow)
        return flow.previous < server['stopped_ns'] and not any(
            next(records, None) for records in (flow.probes, flow.reads, flow.catalog))
    except (KeyError, IndexError, ValueError, TypeError, AttributeError, StopIteration, SmokeFailure):
        return False
