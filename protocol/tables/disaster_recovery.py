"""Move a warehouse and its external Iceberg files between independent private servers."""

from base64 import b64encode
from collections import Counter
from contextlib import closing
from hashlib import sha256
import json
import re
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, require
from protocol.s3 import restart as private_server
from . import backup_integrity as backup, catalog, commits, discovery, heartbeat, operators, restart, worker_recovery
from .buckets import finish_mutation
from .catalog import rest
from .evidence import http_receipts, two_snapshot_history
from .smoke import SmokeFailure, step


def references(node, fixture, payloads):
    ns = fixture['namespace']
    node.create_namespace(ns, {OWNER: fixture['run_id']})

    def collect(table, state):
        payloads[table.metadata_location] = operators.capture_revision(table, state)

    catalog.seed(node, fixture, capture_revision=collect)
    with commits.loaded(node, fixture) as table:
        refs = table.manage_snapshots().create_tag(fixture['history'][0]['id'], 'retained')
        refs.create_branch(fixture['history'][1]['id'], 'audit').commit()
        collect(table, fixture)
        files = operators.backup_files(table, fixture)
        for uri in files:
            if uri not in payloads:
                with table.io.new_input(uri).open() as stream:
                    payloads[uri] = stream.read()
        fixture['files'] = files
    fixture['view'] = discovery.create_view(node, fixture)


def verify(node, state):
    fixtures = state['tables']
    require(sorted(node.list_namespaces()) == sorted((f['namespace'],) for f in fixtures),
            'wrong set of recovered namespaces')
    for fixture in fixtures:
        ns = fixture['namespace']
        require(node.load_namespace_properties(ns) == {OWNER: fixture['run_id']}
                and node.list_tables(ns) == [(ns, 'events')]
                and rest(node, ns + '/views')['identifiers'] == [{'namespace': [ns], 'name': 'view_a'}]
                and rest(node, ns + '/views/view_a')['metadata'] == fixture['view'],
                'lost namespace, table or view')
        refs = rest(node, ns + '/tables/events/refs')['refs']
        for name, kind, snapshot in zip(('retained', 'audit'), ('tag', 'branch'), fixture['history'], strict=True):
            require(refs[name]['type'] == kind and refs[name]['snapshot-id'] == snapshot['id'],
                    'restored snapshot reference changed')
        commits.readback([node], fixture)
        fixture.setdefault('checks', []).append(dict(view=restart.checksum(fixture['view']),
                                                   retained=refs['retained']['snapshot-id'], audit=refs['audit']['snapshot-id']))


def source(node, state):
    bucket = state['warehouse']
    payloads = {}
    for _ in range(2):
        run = uuid4().hex
        fixture = dict(case=state['case'], region=state['region'], endpoints=state['endpoints'], warehouse=bucket,
                       namespace='s3chaos_' + run, run_id=run, prefix=f'test-{run}/',
                       location=f's3://{bucket}/test-{run}/events', history=[])
        state['tables'].append(fixture)
        references(node, fixture, payloads)
    created, artifact, body = backup.capture([node, node], state, 'full')
    url = f'{node.uri}/v1/{bucket}/catalog/backup/export'
    with node._session.post(url, json=backup.identity(created), stream=True, allow_redirects=False,
                            timeout=(5, 90)) as reply:
        require(reply.status_code == 200 and len(body) > 64 and reply.raw.read(64) == body[:64],
                'incomplete export did not start with the saved backup')
        state['partial_bytes'] = 64
    require(backup.export(node, created) == body, 'interrupted export changed the backup')
    refs = artifact['references']
    for fixture in state['tables']:
        view, = [r for r in refs if r['kind'] == 'VIEW_METADATA' and f"/{fixture['namespace']}/views/view_a/" in r['object']]
        uri = f"s3://{bucket}/{view['object']}"
        fixture['files'][uri] = 'VIEW_METADATA'
        payloads[uri] = json.dumps(fixture['view'], separators=(',', ':'), ensure_ascii=False).encode()
    files = {k: v for f in state['tables'] for k, v in f['files'].items()}
    require(len(files) == len(payloads) == len(refs) == 22, 'wrong number of external files')
    for ref in sorted(refs, key=lambda r: (r['kind'] != 'TABLE_METADATA', r['object'])):
        uri = f"s3://{ref['bucket']}/{ref['object']}"
        require(ref['bucket'] == bucket and files.pop(uri, None) == ref['kind']
                and len(payloads[uri]) == ref['size_bytes'] and sha256(payloads[uri]).hexdigest() == ref['sha256'],
                'source bytes do not match the saved ' + ref['kind'])
        state['inventory'].append({k: ref[k] for k in ('object', 'kind', 'size_bytes', 'sha256')})
    verify(node, state)
    return created, body, payloads


def restore_request(state):
    return {**backup.identity(state['archives']['full']), 'restore-id': state['run_id'], 'allow-replace': True}


def target(node, state, created, body, payloads):
    require(not node.list_namespaces(), 'destination warehouse is not empty')
    for status in ('CREATED', 'ALREADY_PRESENT'):
        imported = rest(node, 'backup/import', 'POST', body, warehouse=True)
        require(imported == dict(created, status=status) and backup.export(node, created) == body
                and not node.list_namespaces(), 'import published a catalog or changed backup bytes')
        state.setdefault('imports', []).append(imported['status'])
    request = restore_request(state)
    rejected = rest(node, 'restore', 'POST', request, warehouse=True, status=404)
    require(rejected['error']['type'] == 'NoSuchResourceException' and not node.list_namespaces(),
            'restore without external data published an incomplete catalog')
    for ref in state['inventory']:
        uri = f"s3://{state['warehouse']}/{ref['object']}"
        prepare = {**backup.identity(created), 'object': ref['object'], 'data-base64': b64encode(payloads[uri]).decode()}
        receipt = rest(node, 'backup/prepare', 'POST', prepare, warehouse=True)
        require(receipt['status'] == 'PREPARED' and receipt['backup_id'] == created['backup_id']
                and receipt['table_bucket'] == state['warehouse']
                and all(receipt[k] == ref[k] for k in ('object', 'sha256', 'size_bytes')),
                'preparation failed to restore the exact file')
        ref.update(prepare_sha256=heartbeat.digest(prepare), prepared_sha256=receipt['sha256'])
    require(not node.list_namespaces(), 'file preparation published the catalog')


def entry_paths(state):
    prefix = worker_recovery.root(state['warehouse']) + 'namespaces/'
    return [prefix + f['namespace'] + '/tables/events/table-entry.json/xl.meta' for f in state['tables']]


def progress(process, state):
    result = {}
    for path in entry_paths(state):
        copies = [disk / path for disk in process.disks]
        result[path] = [sha256(copy.read_bytes()).hexdigest() if copy.is_file() else None for copy in copies]
    return result


def check_progress(state):
    paths = entry_paths(state)
    trial = state['partial_restore']
    marker = trial['marker']
    require(marker in paths and trial['before'] == [None]*4 and len(trial['after']) == 4
            and all(len(pair) == 2 and min(pair) > 0 for pair in trial['after']), 'no first restored table')
    other, = set(paths) - {marker}
    before, after = trial['pending'], trial['completed']
    require(set(before) == set(after) == set(paths) and before[marker] == after[marker]
            and before[other] == [None]*4 and all(len(row) == 4 and all(re.fullmatch('[0-9a-f]{64}', v) for v in row)
            for row in after.values()), 'missing interrupted destination or rewritten restored entry')


def resume(process, node, state, created):
    request = restore_request(state)
    trial = state['partial_restore'] = {}
    candidates = []
    for path in entry_paths(state):
        proof = {}
        candidates.append((worker_recovery.publication_marker(process, proof, path, new=True), proof))

    def first_table():
        for changed, proof in candidates:
            if changed():
                trial.update(proof)
                return True
        return False

    route = f"/iceberg/v1/{state['warehouse']}/catalog/restore"
    worker_recovery.publish(process, state, route, request, first_table)
    trial['pending'] = progress(process, state)
    for f in state['tables']:
        reply = rest(node, f['namespace'] + '/tables/events', status=503)
        require(reply['error']['type'] == 'RESTException', 'partially restored catalog allowed reads')
    other = dict(request, **{'restore-id': state['run_id'] + '-other'})
    require(rest(node, 'restore', 'POST', other, warehouse=True, status=503)['error']['type'] == 'RESTException',
            'competing restore acquired the pending destination')
    receipt = rest(node, 'restore', 'POST', request, warehouse=True)
    trial['completed'] = progress(process, state)
    check_progress(state)
    require(receipt['status'] == 'RESTORED' and receipt['restored_snapshot_etag'] == created['catalog_fingerprint']
            and receipt['previous_snapshot_etag'] != receipt['restored_snapshot_etag']
            and all(receipt[k] == created[k] for k in ('backup_id', 'table_bucket', 'object_count',
                                                       'maintenance_object_count')), 'incorrect restore receipt')
    state['restore'] = {k: receipt[k] for k in ('restored_snapshot_etag', 'previous_snapshot_etag', 'backup_id')}
    verify(node, state)
    return receipt


def run(args, state):
    require(not args.endpoint and not args.warehouse, 'recovery requires independent private servers')
    run_id = uuid4().hex
    state.update(run_id=run_id, warehouse='recovery-' + run_id, tables=[], inventory=[], servers=[],
                 requests=restart.Exchanges(), status='running', phase='boot', cleanup='pending')
    try:
        for initial in (True, False):
            server = {'requests': len(state['requests'])}
            state['servers'].append(server)
            with private_server.private(args, server, {'RUSTFS_TABLE_CATALOG_PUBLICATION_FENCE_FLEET_CONFIRMED': 'true'}) as process:
                state.update(endpoints=server['endpoints'], region=server['region'])
                endpoint = state['endpoints'][0]
                restart.bucket(state, True)
                with closing(discovery.connect(endpoint, state, state['requests'])) as node:
                    if initial:
                        with step('export two complete Iceberg tables and views'):
                            created, body, payloads = source(node, state)
                        continue
                    with step('import and prepare missing external files in the empty destination'):
                        target(node, state, created, body, payloads)
                    with step('interrupt a partially applied restore, verify isolation and resume the same request'):
                        receipt = resume(process, node, state, created)
                with step('verify restore replay after an abrupt destination restart'):
                    server['requests'] = len(state['requests'])
                    with finish_mutation():
                        process.restart()
                    restart.bucket(state, False)
                    with closing(discovery.connect(endpoint, state, state['requests'])) as node:
                        replay = rest(node, 'restore', 'POST', restore_request(state), warehouse=True)
                        require(replay == dict(receipt, status='ALREADY_RESTORED') and backup.export(node, created) == body,
                                'restore replay changed a published catalog or its export')
                        state['replay'] = replay['status']
                        verify(node, state)
    finally:
        state['cleanup'] = 'passed' if all(s.get('private_disks_removed') for s in state['servers']) else 'failed'
    state.update(status='passed', phase='finished')


def check_inventory(data):
    source_server, target_server = data['servers']
    full, restore = data['archives']['full'], data['restore']
    files = data['inventory']
    sha = r'[0-9a-f]{64}'
    require(len(files) == full['verified_object_count'] == 22 and len({item['object'] for item in files}) == 22
            and full['verified_bytes'] == sum(item['size_bytes'] for item in files)
            and full['object_count'] > 2 and full['maintenance_object_count'] == 0
            and len({r['prepare_sha256'] for r in files}) == len(files)
            and len({full[k] for k in ('backup_id', 'catalog_fingerprint', 'artifact_sha256')}) == 3
            and all(re.fullmatch(sha, full[k]) for k in ('backup_id', 'catalog_fingerprint', 'artifact_sha256'))
            and restore['backup_id'] == full['backup_id'] and restore['restored_snapshot_etag'] == full['catalog_fingerprint']
            and restore['previous_snapshot_etag'] != restore['restored_snapshot_etag']
            and data['imports'] == ['CREATED', 'ALREADY_PRESENT'] and data['replay'] == 'ALREADY_RESTORED'
            and data['partial_bytes'] == 64, 'missing inventory, import or restore receipt')
    root = 's3://' + data['warehouse'] + '/'
    inventory = {root + item['object']: item for item in files}
    require(len(data['tables']) == 2 and len({f['table_uuid'] for f in data['tables']}) == 2
            and len({f['view']['view-uuid'] for f in data['tables']}) == 2
            and len({f['namespace'] for f in data['tables']}) == 2, 'warehouse has duplicate entries')
    for f in data['tables']:
        view = f['view']
        ns = f['namespace']
        source_read, *restored = f['readbacks']
        require(f['case'] == data['case'] and f['warehouse'] == data['warehouse'] and not f.get('failed_readbacks')
                and f['endpoints'] == source_server['endpoints'] and f['region'] == 'us-east-1'
                and two_snapshot_history(dict(f, readbacks=[source_read]), source_server['endpoints'], 1)
                and two_snapshot_history(dict(f, readbacks=restored), target_server['endpoints'], 2)
                and f['checks'] == [dict(view=restart.checksum(view), retained=f['history'][0]['id'],
                                         audit=f['history'][1]['id'])] * 3
                and str(UUID(view['view-uuid'])) == view['view-uuid'] and view['properties'][OWNER] == f['run_id']
                and view['current-version-id'] == 1
                and view['versions'][0]['representations'] == discovery.view_version(ns, 1)['representations'],
                'wrong source or destination readback')
        require(Counter(f['files'].values()) == dict(TABLE_METADATA=4, MANIFEST_LIST=2, MANIFEST_FILE=2,
                                                       DATA_FILE=2, VIEW_METADATA=1)
                and len(f['metadata_revisions']) == 4 and all(f['files'][uri] == 'DATA_FILE'
                for uri in f['history'][-1]['files']), 'incomplete recovered file graph')
        for uri, kind in f['files'].items():
            ref = inventory.pop(uri)
            require(ref['kind'] == kind and not any(s in uri for s in ('..', '%', '?', '#', '\\'))
                    and ref['size_bytes'] > 0 and re.fullmatch(sha, ref['sha256'])
                    and re.fullmatch(sha, ref['prepare_sha256']) and ref['prepared_sha256'] == ref['sha256'],
                    'incorrect file preparation')
            if kind == 'TABLE_METADATA':
                require('/' + ns + '/tables/events/metadata/' in uri and f['metadata_revisions'][uri]
                        == {k: ref[k] for k in ('sha256', 'size_bytes')}, 'incorrect metadata revision')
            elif kind == 'VIEW_METADATA':
                require('/' + ns + '/views/view_a/' in uri, 'foreign view')
            else:
                require(uri.startswith(f['location'] + '/'), 'foreign table file')
    require(not inventory, 'unaccounted file in backup')


def complete(data, history):
    try:
        bucket = data['warehouse']
        source_server, target_server = data['servers']
        native = data['bucket_requests']
        arn = 'arn:aws:s3tables:us-east-1:123456789012:bucket/' + bucket
        ids = [r['request_id'] for r in [*history, *native]]
        if (data['case'] != 'disaster-recovery' or data['status'] != 'passed' or data['phase'] != 'finished'
                or data['cleanup'] != 'passed' or history != data['requests'] or not http_receipts(history)
                or any(data.get(k) for k in ('error', 'failure', 'cleanup_failure'))
                or not all(ids) or len(set(ids)) != len(ids) or not re.fullmatch('[0-9a-f]{32}', data['run_id'])
                or bucket != 'recovery-' + data['run_id'] or data['endpoints'] != target_server['endpoints']
                or data['region'] != 'us-east-1' or source_server['binary_sha256'] != target_server['binary_sha256']
                or not re.fullmatch('[0-9a-f]{64}', source_server['binary_sha256'])
                or [(r['arn'], r['operation'], r['status']) for r in native] !=
                [(arn, 'create', 200), (arn, 'create', 200), (arn, 'get', 200)]):
            return False
        check_inventory(data)
        check_progress(data)
        root = '/iceberg/v1/' + bucket
        admin, namespaces = root + '/catalog/', root + '/namespaces'
        full = data['archives']['full']
        export = backup.identity(full)
        cursor, previous, pids = 0, 0, set()

        def call(method, route, status=200, checksum=None):
            nonlocal cursor, previous
            r = history[cursor]
            cursor += 1
            require((r['node'], r['method'], r['path'], r['status']) == (netloc, method, route, status)
                    and (checksum is None or r['request_sha256'] == checksum)
                    and (status != 404 or r.get('error_type') == 'NoSuchResourceException')
                    and previous < r['monotonic_end_ns'] < process['stopped_ns'], 'wrong recovery exchange')
            previous = r['monotonic_end_ns']
            return r

        def post(route, body, status=200):
            call('POST', admin + route, status, heartbeat.digest(body))

        def listing():
            call('GET', namespaces)
            for f in data['tables']:
                ns = namespaces + '/' + f['namespace']
                table = ns + '/tables/events'
                for path in (ns, ns + '/tables', ns + '/views', ns + '/views/view_a', table + '/refs', table):
                    call('GET', path)

        for server, codes in ((source_server, (0,)), (target_server, (-9, -9, 0))):
            endpoint, = server['endpoints']
            require(server['region'] == 'us-east-1' and server['private_disks_removed'] is True
                    and re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', endpoint), 'invalid private server')
            netloc = urlsplit(endpoint).netloc
            for local, (process, code) in enumerate(zip(server['processes'], codes, strict=True)):
                require(process['returncode'] == code and process['pid'] > 0 and process['pid'] not in pids
                        and previous < process['start_ns'] < process['ready_ns'] < process['stopped_ns']
                        and process['request_start'] == cursor, 'incorrect private process lifetime')
                pids.add(process['pid'])
                previous = process['ready_ns']
                if server is source_server or local != 1:
                    require(call('GET', '/iceberg/v1/config')['config'] == dict(warehouse=bucket, prefix=bucket,
                            base=discovery.ROOT, endpoints=discovery.ADVERTISED), 'incorrect discovery')
                if server is source_server:
                    for f in data['tables']:
                        ns = namespaces + '/' + f['namespace']
                        call('POST', namespaces)
                        call('POST', ns + '/tables')
                        for method in ('GET', 'POST', 'POST', 'GET', 'GET', 'POST'):
                            call(method, ns + '/tables/events')
                        call('POST', ns + '/views')
                        call('GET', ns + '/views/view_a')
                    post('backup', {})
                    for _ in range(3):
                        post('backup/export', export)
                elif not local:
                    call('GET', namespaces)
                    for _ in range(2):
                        call('POST', admin + 'backup/import', checksum=full['artifact_sha256'])
                        post('backup/export', export)
                        call('GET', namespaces)
                    post('restore', restore_request(data), 404)
                    call('GET', namespaces)
                    for r in data['inventory']:
                        call('POST', admin + 'backup/prepare', checksum=r['prepare_sha256'])
                    call('GET', namespaces)
                    start = server['processes'][0]['request_start']
                    processes = [dict(p, request_start=p['request_start'] - start) for p in server['processes']]
                    worker_recovery.verify_interruption(dict(data, processes=processes), history[start:],
                                                        admin + 'restore', restore_request(data))
                    previous = process['stopped_ns']
                    continue
                elif local == 1:
                    for fixture in data['tables']:
                        route = namespaces + '/' + fixture['namespace'] + '/tables/events'
                        require(call('GET', route, 503)['error_type'] == 'RESTException', 'restore read missing')
                    other = dict(restore_request(data), **{'restore-id': data['run_id'] + '-other'})
                    require(call('POST', admin + 'restore', 503, heartbeat.digest(other))['error_type'] == 'RESTException',
                            'competing restore was not fenced')
                    post('restore', restore_request(data))
                else:
                    post('restore', restore_request(data))
                    post('backup/export', export)
                listing()
                previous = process['stopped_ns']
        return cursor == len(history)
    except (KeyError, TypeError, IndexError, ValueError, AttributeError, SmokeFailure):
        return False
