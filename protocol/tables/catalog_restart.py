"""Recover interrupted namespace and table creation and a cross-namespace rename."""

from contextlib import closing
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, require
from protocol.s3 import restart as private_server
from . import catalog, commits, discovery, namespace_races, restart, worker_recovery
from .evidence import two_snapshot_history
from .publication import PublicationTrace
from .smoke import SmokeFailure, step


def stages(data):
    ns, bucket = data['namespace'], data['warehouse']
    owner = {OWNER: data['run_id'], 'generation': 'original'}
    root = f'/iceberg/v1/{bucket}/'
    records = worker_recovery.root(bucket) + 'namespaces/' + ns
    table = dict(namespace_races.table_body(data, 'events', 'original'), location=data['location'])
    return [
        ('namespace', root + 'namespaces', {'namespace': [ns], 'properties': owner},
         records + '/namespace-entry.json/xl.meta'),
        ('table', root + 'namespaces/' + ns + '/tables', table, records + '/tables/events/table-entry.json/xl.meta'),
        ('rename', root + 'tables/rename', {'source': {'namespace': [ns], 'name': 'events'},
          'destination': {'namespace': [ns + '_peer'], 'name': 'events'}}, records + '_peer/tables/events/table-entry.json/xl.meta'),
    ]


def replay(node, trial):
    url = node.uri.removesuffix('/iceberg') + trial['interrupted']['path']
    with node._session.post(url, json=trial['payload'], allow_redirects=False, timeout=(5, 90)) as reply:
        receipt = catalog.response_receipt(reply)
        trial['replay'] = receipt
        require_replay(trial)


def require_replay(trial):
    receipt = trial['replay']
    expected = [(409, 'AlreadyExistsException')]
    if trial['phase'] == 'rename':
        # A startup scan may already have recovered the rename before this retry.
        expected = [(204, None), (404, 'NoSuchTableException')]
    require((receipt['status'], receipt.get('error_type')) in expected, 'unexpected catalog replay result')


def populate(node, data):
    ns = data['namespace']
    require(node.list_tables(ns) == [(ns, 'events')], 'interrupted table is missing or duplicated')
    table = node.load_table((ns, 'events'))
    data['table_uuid'] = str(table.metadata.table_uuid)
    catalog.owned_metadata(table, data)
    require(not table.snapshots() and table.properties['source'] == 'original', 'interrupted creation inherited data')
    replay(node, data['trials'][1])
    with commits.loaded(node, data) as table:
        rows = catalog.seed_rows(data)
        for index, row in enumerate(rows, 1):
            catalog.remember(data, catalog.append(table, row), rows[:index])
        data['metadata'] = catalog.owned_metadata(table, data)
    replay(node, data['trials'][0])
    data['original'] = node.load_namespace_properties(ns)
    require(data['original'] == data['trials'][0]['payload']['properties'], 'duplicate creation replaced the namespace')
    commits.readback([node], data)
    node.create_namespace(ns + '_peer', {OWNER: data['run_id']})


def reuse(node, data):
    ns = data['namespace']
    peer = ns + '_peer'
    target = (peer, 'events')
    moved = dict(data, namespace=peer)
    replay(node, data['trials'][2])
    require(not node.table_exists((ns, 'events')) and node.table_exists(target)
            and not node.list_tables(ns) and node.list_tables(peer) == [target], 'ambiguous rename after restart')
    data['moved_metadata'] = catalog.load(node, moved).metadata_location
    require(data['moved_metadata'] == data['metadata'], 'rename moved the current metadata')
    commits.readback([node], moved)
    node.drop_namespace(ns)
    require(not node.namespace_exists(ns), 'old namespace is still visible')
    properties = {OWNER: data['run_id'], 'generation': 'replacement'}
    node.create_namespace(ns, properties)
    data['replacement'] = node.load_namespace_properties(ns)
    require(data['replacement'] == properties and not node.list_tables(ns), 'namespace reused previous resources')
    fresh = dict(data, location=data['location'] + '-replacement', history=[])
    with commits.loaded(node, fresh, new=True) as table:
        require(not table.snapshots() and fresh['table_uuid'] != data['table_uuid'], 'table inherited prior snapshots')
        row = {'id': 7, 'value': 'replacement'}
        catalog.remember(fresh, catalog.append(table, row), [row])
    with commits.loaded(node, fresh) as table:
        catalog.check_history(table, fresh)
    data.update(replacement_uuid=fresh['table_uuid'], replacement_history=fresh['history'])
    commits.readback([node], moved)
    node.drop_table((ns, 'events'))
    node.drop_namespace(ns)
    commits.readback([node], moved)
    node.drop_table(target)
    node.drop_namespace(peer)
    require(not node.list_namespaces(), 'private catalog still has namespaces')


def run(args, data):
    require(not args.endpoint and not args.warehouse, 'catalog-restart requires a private process')
    run = uuid4().hex
    bucket = 'catalog-' + run
    data.update(run_id=run, warehouse=bucket, namespace='s3chaos_' + run, prefix=f'test-{run}/',
                location=f's3://{bucket}/test-{run}/events', history=[], trials=[], requests=restart.Exchanges(),
                status='running', phase='boot', cleanup='pending')
    host = {'requests': 0}
    try:
        with private_server.private(args, host, {'RUSTFS_TABLE_CATALOG_PUBLICATION_FENCE_FLEET_CONFIRMED': 'true'}) as process:
            data.update(endpoints=host['endpoints'], region=host['region'])
            endpoint, = data['endpoints']
            restart.bucket(data, True)
            with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                require(not node.list_namespaces(), 'private catalog is not empty')
            for phase, route, payload, marker in stages(data):
                data['phase'] = phase
                trial = dict(phase=phase, payload=payload)
                data['trials'].append(trial)
                with step('interrupt ' + phase):
                    changed = worker_recovery.publication_marker(process, trial, marker, new=True)
                    worker_recovery.publish(process, data, route, payload, changed)
                    trial['interrupted'] = data.pop('interrupted')
                with step('recover ' + phase):
                    restart.bucket(data, False)
                    with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                        if phase == 'namespace':
                            ns = data['namespace']
                            replay(node, trial)
                            require(node.list_namespaces() == [(ns,)] and not node.list_tables(ns)
                                    and node.load_namespace_properties(ns) == payload['properties'],
                                    'interrupted namespace is missing, changed or still contains a table')
                        elif phase == 'table':
                            populate(node, data)
                        else:
                            reuse(node, data)
    finally:
        data.update({k: host[k] for k in ('processes', 'private_disks_removed', 'binary_sha256') if k in host})
        data['cleanup'] = 'passed' if host.get('private_disks_removed') else 'failed'
    data.update(status='passed', phase='finished')


def check_identities(data):
    require(two_snapshot_history(data, data['endpoints'], 4)
            and data['original'] == stages(data)[0][2]['properties']
            and data['replacement'] == {OWNER: data['run_id'], 'generation': 'replacement'}
            and str(UUID(data['replacement_uuid'])) == data['replacement_uuid'] != data['table_uuid'],
            'recreated name inherited the original identity')
    pointer = data['metadata']
    require(pointer == data['moved_metadata'] and pointer.startswith('s3://' + data['warehouse'] + '/')
            and '/' + data['namespace'] + '/tables/events/metadata/' in pointer and '..' not in pointer
            and pointer.endswith('.metadata.json'), 'metadata changed during recovery')
    snap, = data['replacement_history']
    (file, rows), = snap['files'].items()
    require(snap['parent'] is None and type(snap['id']) is int and snap['id'] > 0
            and snap['id'] not in [s['id'] for s in data['history']] and snap['rows'] == [{'id': 7, 'value': 'replacement'}]
            and rows == 1 and file.startswith(data['location'] + '-replacement/data/')
            and '..' not in file and file.endswith('.parquet'), 'replacement content is not independent')


def complete(data, history):
    try:
        trace = PublicationTrace(data, history, 'catalog-restart', 'catalog-', 3)
        check_identities(data)
        call, ts, t = trace.call, trace.tables, trace.table
        root, ns = trace.namespaces, trace.ns
        peer = ns + '_peer'
        moved = peer + '/tables/events'
        trace.discover()
        call('GET', root)
        namespace, table, rename = data['trials']
        for i, (phase, route, payload, marker) in enumerate(stages(data)):
            trial = data['trials'][i]
            require(trial['phase'] == phase and trial['payload'] == payload, 'wrong interrupted catalog request')
            trace.interruption(trial, i, route, marker, True)
            if phase == 'namespace':
                call('POST', root, 409, namespace['payload'], error='AlreadyExistsException')
                for path in (root, ts, ns):
                    call('GET', path)
            elif phase == 'table':
                call('GET', ts)
                call('GET', t)
                require_replay(table)
                require(call('POST', ts, 409, table['payload'], error='AlreadyExistsException')['request_id']
                        == table['replay']['request_id'], 'wrong table replay receipt')
                for method in ('GET', 'POST', 'POST'):
                    call(method, t)
                require_replay(namespace)
                require(call('POST', root, 409, namespace['payload'], error='AlreadyExistsException')['request_id']
                        == namespace['replay']['request_id'], 'wrong namespace replay receipt')
                call('GET', ns)
                call('GET', t)
                call('POST', root)
            else:
                require_replay(rename)
                receipt = rename['replay']
                request = call('POST', route, receipt['status'], rename['payload'])
                require(request['request_id'] == receipt['request_id'] and request.get('error_type') == receipt.get('error_type'),
                        'wrong rename recovery receipt')
                call('HEAD', t, 404)
                call('HEAD', moved, 204)
                for path in (ts, peer + '/tables', moved, moved):
                    call('GET', path)
                call('DELETE', ns, 204)
                call('HEAD', ns, 404)
                call('POST', root)
                call('GET', ns)
                call('GET', ts)
                call('POST', ts)
                for method in ('GET', 'POST', 'GET'):
                    call(method, t)
                call('GET', moved)
                call('DELETE', t, 204)
                call('DELETE', ns, 204)
                call('GET', moved)
                call('DELETE', moved, 204)
                call('DELETE', peer, 204)
                call('GET', root)
        return trace.at == len(history)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure):
        return False
