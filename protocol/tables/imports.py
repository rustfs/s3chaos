"""Protect identities and file contents across conflicting and interrupted catalog imports."""

from contextlib import closing
from hashlib import sha256
import json
import re
from urllib.parse import urlsplit

from protocol.cross_node import OWNER, client, require
from protocol.s3 import restart as private_server
from . import catalog, permissions, records, restart
from .buckets import finish_mutation
from .evidence import http_receipts, two_snapshot_history
from .smoke import SmokeFailure


def restart_with(process, data, pointer, restore=False):
    key = urlsplit(pointer)
    value = data['fixtures'][0]
    require(key.netloc == value['warehouse'] and key.scheme == 's3' and pointer == value['metadata_location']
            and f"/{value['namespace']}/tables/events/metadata/" in key.path, 'Unexpected metadata owner')
    process.result['requests'] = len(data['requests'])
    with finish_mutation():
        process.stop(abrupt=True)
        try:
            data['moves'].append(records.move(process, key.netloc + key.path, 'metadata', restore=restore))
        finally:
            process.start()


def load(node, fixture):
    table = catalog.load(node, fixture)
    require(catalog.owned_metadata(table, fixture) == fixture['metadata_location'], 'Imported pointer changed')
    catalog.check_history(table, fixture)
    return table


def attempt(node, state, label, path, payload, expected):
    url = f'{node.uri.rstrip("/")}/v1/{node.properties["prefix"]}/namespaces/{path}'
    with node._session.post(url, json=payload, timeout=(5, 30), allow_redirects=False) as response:
        row = dict(offset=len(state['requests']) - 1, **catalog.response_receipt(response))
        state['attempts'][label] = row
        require(response.status_code in expected and row['request_id'], f'{label} returned {response.status_code}')
        return response.json()


def interrupted_import(node, process, state, path, payload):
    """Send a real signed entity except its last byte, then interrupt the private process."""
    import socket
    import os
    from time import monotonic_ns
    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    raw = json.dumps(payload).encode()
    url = urlsplit(node.uri)
    require(url.hostname == '127.0.0.1' and url.netloc == process.address, 'Unexpected private endpoint')
    route = f'/iceberg/v1/{node.properties["prefix"]}/namespaces/{path}'
    request = AWSRequest(method='POST', url=state['endpoints'][0] + route, data=raw,
                         headers={'Content-Type': 'application/json', 'Host': url.netloc,
                                  'Content-Length': str(len(raw)), 'Expect': '100-continue'})
    creds = Credentials(os.environ['AWS_ACCESS_KEY_ID'], os.environ['AWS_SECRET_ACCESS_KEY'])
    S3SigV4Auth(creds, 's3', state['region']).add_auth(request)
    headers = ''.join(f'{k}: {v}\r\n' for k, v in request.headers.items())
    with socket.create_connection((url.hostname, url.port), timeout=5) as stream:
        stream.sendall(f'POST {route} HTTP/1.1\r\n{headers}\r\n'.encode())
        require(stream.recv(1024).startswith(b'HTTP/1.1 100 Continue'), 'Import body was not requested')
        stream.sendall(raw[:-1])
        state['interruption'] = dict(path=route, body_sha256=sha256(raw).hexdigest(), sent=len(raw)-1,
                                     expected=len(raw), interim=100, sent_ns=monotonic_ns())
        process.result['requests'] = len(state['requests'])
        process.restart()


def exercise(node, process, state):
    import pyarrow

    primary, other = state['fixtures']
    ns, original = primary['namespace'], primary['metadata_location']
    table = ns + '/tables/events/'
    path = table + 'catalog/import'
    payload = {'metadata-location': original, 'properties': {OWNER: primary['run_id']}}
    target = (ns, 'events')
    load(node, primary)
    pointer = catalog.rest(node, table + 'metadata-location')
    attempt(node, state, 'duplicate-location', ns + '/register',
            {'name': 'alias', 'metadata-location': original}, (400, 409))
    require(node.list_tables(ns) == [target], 'Duplicate registration became visible')
    foreign = dict(payload, **{'metadata-location': other['metadata_location']})
    attempt(node, state, 'occupied', path, foreign, (400, 409))
    require(catalog.rest(node, table + 'metadata-location') == pointer, 'Conflicting import changed the table')
    load(node, primary)
    node.drop_table(target)
    attempt(node, state, 'foreign', path, foreign, (400, 403, 409))
    require(node.list_tables(ns) == [], 'Imported another warehouse location')
    restart_with(process, state, original)
    attempt(node, state, 'missing', path, payload, (400, 404))
    require(node.list_tables(ns) == [], 'Published missing metadata')
    restart_with(process, state, original, restore=True)
    interrupted_import(node, process, state, path, payload)
    require(node.list_tables(ns) == [], 'Published a partial import')
    outcome = attempt(node, state, 'retry', path, payload, (200,))
    require(outcome['metadata-location'] == original and node.list_tables(ns) == [target], 'Retry changed inventory')
    load(node, primary)
    info = catalog.rest(node, table + 'catalog/export')['table']
    require(info['table_uuid'] == primary['table_uuid'] and info['table_bucket'] == primary['warehouse'],
            'Exported a different identity')
    state['export'] = {k: info[k] for k in ('table_uuid', 'table_bucket', 'table', 'namespace', 'version_token')}
    node.drop_table(target)
    uri, = primary['history'][0]['files']
    key = urlsplit(uri).path[1:]
    require(re.fullmatch(re.escape(primary['location']) + r'/data/[\w.-]+\.parquet', uri), 'Unexpected test file')
    with closing(client('s3', state['endpoints'][0], primary)) as s3:
        args = dict(Bucket=primary['warehouse'], Key=key)
        reply = s3.get_object(**args)
        with closing(reply['Body']) as source:
            body = source.read()
        digest = primary['expected_files'][uri]['sha256']
        require(sha256(body).hexdigest() == digest and body.endswith(b'PAR1'), 'Wrong source data')
        bad = body[:-4] + b'BAD!'
        try:
            changed = s3.put_object(**args, Body=bad)
            result = attempt(node, state, 'corrupt', path, payload, (200, 400, 409))
            probe = state['corruption'] = dict(file=uri, original=digest, modified=sha256(bad).hexdigest(),
                                              put=changed['ResponseMetadata']['RequestId'])
            if state['attempts']['corrupt']['status'] == 200:
                require(result['metadata-location'] == original, 'Incorrect imported location')
                try:
                    catalog.load(node, primary).scan().to_arrow()
                except (pyarrow.ArrowInvalid, OSError, ValueError) as error:
                    require('parquet' in str(error).lower() or 'magic' in str(error).lower(),
                            'Read failed for a reason unrelated to Parquet corruption')
                    probe['read'] = 'invalid-parquet'
                else:
                    require(False, 'Read succeeded with a corrupt Parquet footer')
            else:
                probe['read'] = 'import-rejected'
                require(node.list_tables(ns) == [], 'Rejected import became visible')
        finally:
            restored = s3.put_object(**args, Body=body)
        probe['restore'] = restored['ResponseMetadata']['RequestId']
    catalog.rest(node, path, 'POST', payload)
    load(node, primary)
    require(node.list_tables(ns) == [target], 'Final import inventory differs')


def run(args, state):
    from . import discovery
    require(not args.endpoint and not args.warehouse, 'Use an isolated instance')
    local = dict(requests=0)
    state.update(status='running', phase='imports', requests=restart.Exchanges(), attempts={},
                 fixtures=[], moves=[], cleanup='pending')
    try:
        with private_server.private(args, local) as process:
            state.update(region=local['region'], endpoints=local['endpoints'])
            endpoint = state['endpoints'][0]
            for _ in range(2):
                permissions.prepare(state, endpoint, state['region'])
            with closing(discovery.connect(endpoint, state['fixtures'][0], state['requests'])) as node:
                exercise(node, process, state)
            with closing(discovery.connect(endpoint, state['fixtures'][1], state['requests'])) as peer:
                load(peer, state['fixtures'][1])
    finally:
        state.update({k: v for k, v in local.items() if k != 'requests'})
        state['cleanup'] = 'passed' if local.get('private_disks_removed') else 'failed'
    state.update(status='passed', phase='finished')


def complete(data, history):
    try:
        primary, peer = data['fixtures']
        endpoint, = data['endpoints']
        pointer = primary['metadata_location']
        target = '/iceberg/v1/' + primary['warehouse'] + '/namespaces/' + primary['namespace']
        route = target + '/tables/events/catalog/import'
        processes = data['processes']
        if (data['case'] != 'imports' or data['status'] != data['cleanup'] or data['cleanup'] != 'passed'
                or data['phase'] != 'finished' or not data['private_disks_removed'] or data.get('failure')
                or not http_receipts(history) or history != data['requests'] or len(processes) != 4
                or not re.fullmatch('[0-9a-f]{64}', data['binary_sha256'])
                or primary['warehouse'] == peer['warehouse'] or not all(
                    two_snapshot_history(f, [endpoint], 1) for f in (primary, peer))):
            return False
        for i, process in enumerate(processes):
            if not (process['returncode'] == (0 if i == 3 else -9) and
                    process['start_ns'] < process['ready_ns'] < process['stopped_ns']):
                return False
            if i and processes[i-1]['stopped_ns'] >= process['start_ns']:
                return False
        for i, (move, action) in enumerate(zip(data['moves'], ('remove', 'restore'), strict=True)):
            if (move['key'] != pointer[5:] or move['drives'] != 4 or move['action'] != action
                    or not processes[i]['stopped_ns'] < move['at_ns'] < processes[i+1]['start_ns']):
                return False
        allowed = {'duplicate-location': (400, 409), 'occupied': (400, 409), 'foreign': (400, 403, 409),
                   'missing': (400, 404), 'retry': (200,), 'corrupt': (200, 400, 409)}
        previous = -1
        for name, statuses in allowed.items():
            row = data['attempts'][name]
            item = history[row['offset']]
            if (not previous < row['offset'] or item['method'] != 'POST' or item['status'] != row['status']
                    or row['status'] not in statuses or not row['request_id'] or row['request_id'] != item['request_id']
                    or item['path'] != (target + '/register' if name == 'duplicate-location' else route)):
                return False
            previous = row['offset']
        sent = data['interruption']
        export = data['export']
        corrupt = data['corruption']
        retry = history[data['attempts']['retry']['offset']]
        return (sent['path'] == route and sent['interim'] == 100 and sent['sent'] + 1 == sent['expected'] > 10
                and sent['body_sha256'] == retry['request_sha256'] and processes[2]['ready_ns'] < sent['sent_ns']
                < processes[2]['stopped_ns'] < processes[3]['ready_ns'] < retry['monotonic_end_ns']
                and export['table_uuid'] == primary['table_uuid'] and export['table_bucket'] == primary['warehouse']
                and export['namespace'] == primary['namespace'] and export['table'] == 'events' and export['version_token']
                and corrupt['file'] in primary['history'][0]['files'] and corrupt['put'] and corrupt['restore']
                and corrupt['original'] == primary['expected_files'][corrupt['file']]['sha256'] != corrupt['modified']
                and corrupt['read'] == ('invalid-parquet' if data['attempts']['corrupt']['status'] == 200 else 'import-rejected'))
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure):
        return False
