"""Use live table-scoped credentials to check isolation of catalog and data access."""

from contextlib import closing
from hashlib import sha256
import json
import re
from time import time_ns
from urllib.parse import urlsplit
from uuid import UUID

from protocol.cross_node import OWNER, client, require
from . import catalog, commits, discovery, operators
from .catalog import rest
from .evidence import seeded_table_complete
from .smoke import SmokeFailure
from .warehouse_trace import WarehouseTrace, run_pair


def route(fixture):
    return fixture['namespace'] + '/tables/events'


def controls(fixtures):
    main, sibling, peer = fixtures
    ns = main['namespace']
    root = f"/iceberg/v1/{main['warehouse']}/namespaces/"
    remote = f"/iceberg/v1/{peer['warehouse']}/namespaces/"
    return [('GET', root + sibling['namespace'], None),
            ('HEAD', remote + ns, None),
            ('GET', root + route(sibling), None),
            ('GET', remote + route(peer), None),
            ('GET', root + route(sibling) + '/credentials', None),
            ('POST', root + ns + '/properties', {'updates': {'unauthorized': 'yes'}}),
            ('PUT', root + route(main) + '/maintenance/config', main['policy_probe']),
            ('DELETE', root + ns + '/views/view_a', None)]


def deny_controls(fixtures, credentials, mutate):
    import requests
    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    main = fixtures[0]
    signer = S3SigV4Auth(Credentials(*credentials), 's3', main['region'])
    receipts = main['denials'] = []
    with requests.Session() as session:
        session.trust_env = False
        def send(i, method, path, body):
            endpoint = main['endpoints'][i % 4]
            data = json.dumps(body).encode() if body is not None else b''
            req = AWSRequest(method=method, url=endpoint + path, data=data, headers={'Content-Type': 'application/json'})
            signer.add_auth(req)
            with session.request(method, req.url, data=data, headers=dict(req.headers),
                                 timeout=(5, 20), allow_redirects=False) as response:
                rec = dict(method=method, path=path, node=urlsplit(endpoint).netloc, status=response.status_code,
                           request_sha256=sha256(data).hexdigest(), request_id=response.headers.get('x-amz-request-id'))
                receipts.append(rec)
                require(response.status_code == 403, f'{method} {path} with scoped credentials returned HTTP {response.status_code}')
                if method != 'HEAD':
                    error = response.json()['error']
                    require(error['type'] == 'ForbiddenException' and error['code'] == 403
                            and 'signature' not in error['message'].lower(), 'wrong Iceberg authorization rejection')
                    rec['error_type'] = error['type']
        for i, (method, path, body) in enumerate(controls(fixtures)):
            mutate(send, i, method, path, body)


def issue(node, fixture):
    table = catalog.load(node, fixture)
    fixture['metadata_location'] = table.metadata_location
    result = rest(node, route(fixture) + '/credentials')
    entries = result['storage-credentials']
    scope = fixture['location'] + '/'
    require(len(entries) == 2 and {e['prefix'] for e in entries} == {scope, table.metadata_location}
            and result['config']['rustfs.credential-scope-prefix'] == scope, 'unexpected credential scopes')
    cfg = next(e['config'] for e in entries if e['prefix'] == scope)
    credentials = tuple(cfg[k] for k in ('s3.access-key-id', 's3.secret-access-key', 's3.session-token'))
    require(int(cfg['rustfs.credential-expiration-unix-seconds']) > time_ns() // 1_000_000_000 and all(credentials),
            'credential missing or expired')
    return credentials


def file_locations(fixture):
    return [*sorted(fixture['history'][-1]['files']), fixture['metadata_location']]


def capture(table, fixture):
    if len(fixture['history']) != 2:
        return
    bucket = fixture['warehouse']
    files = {t.file.file_path: t.file.file_size_in_bytes for t in table.scan().plan_files()}
    metadata = table.metadata_location
    require(len(files) == 2 and all(re.fullmatch(re.escape(fixture['location']) + r'/data/[\w.-]+\.parquet', path)
            for path in files) and metadata.startswith(f's3://{bucket}/')
            and f"/{fixture['namespace']}/tables/events/metadata/" in metadata and '..' not in metadata,
            'unexpected generated object location')
    expected = fixture['expected_files'] = {}
    with closing(client('s3', fixture['endpoints'][0], fixture)) as s3:
        for uri in (*files, metadata):
            reply = s3.get_object(Bucket=bucket, Key=urlsplit(uri).path[1:])
            with closing(reply['Body']) as stream:
                body = stream.read()
            require(reply['ResponseMetadata']['HTTPStatusCode'] == 200 and reply['ResponseMetadata']['RequestId']
                    and len(body) == reply['ContentLength'] == files.get(uri, len(body)) and len(body) > 8,
                    'incomplete generated file')
            if uri == metadata:
                require(json.loads(body)['table-uuid'] == fixture['table_uuid'], 'wrong source metadata')
            expected[uri] = dict(size_bytes=len(body), sha256=sha256(body).hexdigest(),
                                 request_id=reply['ResponseMetadata']['RequestId'])


def verify_read(owner, uri, record):
    original = owner['expected_files'][uri]
    require(record['status'] == 200 and record['request_id'] and original['request_id']
            and record['request_id'] != original['request_id']
            and record['size_bytes'] == original['size_bytes'] > 8
            and record['sha256'] == original['sha256'] and re.fullmatch('[a-f0-9]{64}', record['sha256']),
            'scoped read differs from the generated file')


def files(fixtures, index, credentials):
    import boto3
    from botocore.config import Config
    from botocore.exceptions import ClientError

    owner = fixtures[index]
    key, secret, token = credentials
    endpoint = owner['endpoints'][(index + 1) % 4]
    receipts = owner['access'] = []
    with closing(boto3.client('s3', endpoint_url=endpoint, region_name=owner['region'],
                              aws_access_key_id=key, aws_secret_access_key=secret, aws_session_token=token,
                              config=Config(s3={'addressing_style': 'path'}, retries={'total_max_attempts': 1},
                                            connect_timeout=5, read_timeout=20))) as s3:
        for i, fixture in enumerate(fixtures):
            for uri in file_locations(fixture):
                rec = {'uri': uri, 'node': urlsplit(endpoint).netloc}
                receipts.append(rec)
                try:
                    reply = s3.get_object(Bucket=fixture['warehouse'], Key=urlsplit(uri).path[1:])
                except ClientError as exc:
                    rec.update(status=exc.response['ResponseMetadata']['HTTPStatusCode'], error=exc.response['Error']['Code'])
                    require(i != index and rec['status'] == 403 and rec['error'] == 'AccessDenied',
                            'unexpected S3 table credential rejection')
                else:
                    with closing(reply['Body']) as stream:
                        require(i == index, 'credential read a different table')
                        body = stream.read()
                    rec.update(status=reply['ResponseMetadata']['HTTPStatusCode'], request_id=reply['ResponseMetadata']['RequestId'],
                               size_bytes=len(body), sha256=sha256(body).hexdigest())
                    require(rec['status'] == 200 and rec['request_id'] and len(body) == reply['ContentLength'],
                            'incomplete S3 table data')
                    verify_read(owner, uri, rec)
                    if uri != fixture['metadata_location']:
                        require(body.startswith(b'PAR1') and body.endswith(b'PAR1'), 'credential did not read a Parquet file')
                    else:
                        metadata = json.loads(body)
                        require(metadata['table-uuid'] == owner['table_uuid']
                                and metadata['current-snapshot-id'] == owner['history'][-1]['id'], 'stale scoped metadata')


def exercise(nodes, peer_nodes, main, peer):
    sibling = main['sibling'] = {k: main[k] for k in ('warehouse', 'region', 'endpoints', 'run_id')}
    sibling.update(case='scope', namespace=main['namespace'] + '_sibling', location=main['location'] + '-sibling', history=[])
    ns = sibling['namespace']
    fixtures = main, sibling, peer
    view = main['namespace'] + '/views/view_a'
    policy = route(main) + '/maintenance/config'

    def release():
        if not nodes[0].namespace_exists(ns):
            return
        require(nodes[0].load_namespace_properties(ns) == {OWNER: main['run_id']}, 'foreign sibling namespace')
        if nodes[0].table_exists((ns, 'events')):
            catalog.load(nodes[0], sibling)
            nodes[0].drop_table((ns, 'events'))
            require(not nodes[0].table_exists((ns, 'events')), 'sibling table remains registered')
        nodes[0].drop_namespace(ns)
        require(not nodes[0].namespace_exists(ns), 'sibling namespace remains visible')

    with operators.managed_resource(main, 'sibling', release) as mutate:
        mutate(nodes[0].create_namespace, ns, {OWNER: main['run_id']})
        mutate(catalog.seed, nodes[0], sibling, capture_revision=capture)
        saved = mutate(discovery.create_view, nodes[0], main)
        config = rest(nodes[1], policy)
        main['policy_probe'] = dict(config, **{'worker-paused': not config['worker-paused'],
                                               'delete-enabled': False, 'background-enabled': False})
        sessions = [issue(node, f) for node, f in zip((nodes[0], nodes[1], peer_nodes[2]), fixtures, strict=True)]
        require(len({c[0] for c in sessions}) == 3, 'credential issuance reused a table session')
        for index, session in enumerate(sessions):
            files(fixtures, index, session)
        deny_controls(fixtures, sessions[0], mutate)
        require(nodes[2].load_namespace_properties(main['namespace']) == {OWNER: main['run_id']}
                and rest(nodes[2], policy) == config and rest(nodes[3], view)['metadata'] == saved,
                'forbidden operation changed catalog state')
        catalog.check_history(catalog.load(nodes[3], sibling), sibling)
        for group, fixture in ((nodes, main), (peer_nodes, peer)):
            commits.readback(group, fixture)


def run(state, peer, cleanup):
    run_pair(state, peer, cleanup, exercise, capture_revision=capture)


def validate(fixtures):
    main, sibling, peer = fixtures
    require(sibling['namespace'] == main['namespace'] + '_sibling' and sibling['location'] == main['location'] + '-sibling'
            and sibling['warehouse'] == main['warehouse'] != peer['warehouse']
            and len({str(UUID(f['table_uuid'])) for f in fixtures}) == 3, 'wrong credential fixture identities')
    rows = catalog.seed_rows(sibling)
    require(sibling['case'] == 'scope' and len(sibling['history']) == 2
            and [s['rows'] for s in sibling['history']] == [rows[:1], rows]
            and sibling['history'][1]['parent'] == sibling['history'][0]['id']
            and all(uri.startswith(sibling['location'] + '/data/') for s in sibling['history'] for uri in s['files']),
            'incomplete sibling table history')
    require(len({record['sha256'] for f in fixtures for record in f['expected_files'].values()}) == 9,
            'table fixtures do not contain distinct file contents')
    for index, owner in enumerate(fixtures):
        require(len(owner['expected_files']) == 3 and set(file_locations(owner)) == set(owner['expected_files']),
                'generated data and metadata inventory differs')
        require(owner['endpoints'] == main['endpoints'] and owner['metadata_location'].startswith(
                's3://' + owner['warehouse'] + '/') and '/' + owner['namespace'] + '/tables/events/metadata/' in
                owner['metadata_location'], 'foreign metadata location')
        targets = [(i, uri) for i, f in enumerate(fixtures) for uri in file_locations(f)]
        for (i, uri), rec in zip(targets, owner['access'], strict=True):
            require(rec['uri'] == uri and rec['node'] == urlsplit(main['endpoints'][(index + 1) % 4]).netloc,
                    'missing table access observation')
            if i == index:
                verify_read(owner, uri, rec)
            else:
                require(rec['status'] == 403 and rec['error'] == 'AccessDenied', 'missing cross-table denial')
    for i, ((method, path, payload), rec) in enumerate(zip(controls(fixtures), main['denials'], strict=True)):
        body = json.dumps(payload).encode() if payload is not None else b''
        require(rec['node'] == urlsplit(main['endpoints'][i % 4]).netloc and rec['path'] == path and rec['method'] == method
                and rec['request_sha256'] == sha256(body).hexdigest() and rec['status'] == 403
                and (method == 'HEAD' or rec['error_type'] == 'ForbiddenException'), 'incomplete catalog denial')


def complete(data, requests):
    try:
        main, peer = data['warehouses']
        if (data['case'] != 'scope' or data['status'] != 'passed' or data['phase'] != 'finished'
                or data['cleanup'] != 'passed' or data['requests'] != requests or main['warehouse'] != data['warehouse']
                or data['peer_warehouse'] != peer['warehouse'] or main['operator_cleanup'] != {'sibling': 'passed'}
                or any(data.get(k) for k in ('failure', 'primary_failure', 'cleanup_failure', 'error'))):
            return False
        validate((main, main['sibling'], peer))
        t = WarehouseTrace(data, requests)
        call = t.call
        for f in (main, peer):
            if (any(f[k] != data[k] for k in ('endpoints', 'case', 'prefix', 'run_id', 'namespace', 'region'))
                    or not seeded_table_complete(dict(f, status='passed', phase='finished'), requests, 'scope', 1)):
                return False
            t.select(f)
            t.preflight()
            t.seed()
        t.select(main)
        ns = t.ns + '_sibling'
        table = ns + '/tables/events'
        call(0, 'POST', t.root)
        call(0, 'POST', ns + '/tables')
        for m in ('GET', 'POST', 'POST', 'GET'):
            call(0, m, table)
        call(0, 'POST', t.views)
        call(0, 'GET', t.view)
        call(1, 'GET', t.table + '/maintenance/config')
        primary = t.table
        t.select(peer)
        for i, path in enumerate((primary, table, t.table)):
            call(i, 'GET', path)
            call(i, 'GET', path + '/credentials')
        t.select(main)
        call(2, 'GET', t.ns)
        call(2, 'GET', t.table + '/maintenance/config')
        call(3, 'GET', t.view)
        call(3, 'GET', table)
        t.readback()
        t.select(peer)
        t.readback()
        call(0, 'HEAD', ns, 204)
        call(0, 'GET', ns)
        call(0, 'HEAD', table, 204)
        call(0, 'GET', table)
        for item in (table, ns):
            call(0, 'DELETE', item, 204)
            call(0, 'HEAD', item, 404)
        for f in (peer, main):
            t.select(f)
            t.cleanup(view=(f is main))
        return t.at == len(requests)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure):
        return False
