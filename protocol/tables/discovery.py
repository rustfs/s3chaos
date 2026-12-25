"""Discover Iceberg REST routes on four nodes and exercise them in two test warehouses."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from hashlib import sha256
import json
import re
from time import time_ns
from urllib.parse import parse_qsl, urlsplit
from uuid import UUID

from protocol.cross_node import OWNER, require
from . import catalog, commits
from .buckets import finish_mutation
from .catalog import rest
from .smoke import SmokeFailure, catalog_properties, check_catalog_target, step


ROOT = '/iceberg/v1'
OPERATIONS = {
    '/namespaces': 'GET POST',
    '/namespaces/{namespace}': 'GET HEAD DELETE',
    '/namespaces/{namespace}/properties': 'POST',
    '/namespaces/{namespace}/tables': 'GET POST',
    '/namespaces/{namespace}/register': 'POST',
    '/namespaces/{namespace}/tables/{table}': 'GET HEAD POST DELETE',
    '/namespaces/{namespace}/tables/{table}/credentials': 'GET',
    '/tables/rename': 'POST',
    '/namespaces/{namespace}/views': 'GET POST',
    '/namespaces/{namespace}/views/{view}': 'GET HEAD POST DELETE',
}
ADVERTISED = sorted(method + ' /v1/{prefix}' + path for path, methods in OPERATIONS.items() for method in methods.split())


def config_summary(response, endpoint, warehouse):
    request = response.request
    uri = urlsplit(request.url)
    require(response.status_code == 200 and request.method == 'GET'
            and request.url.split('?')[0] == endpoint + ROOT + '/config'
            and parse_qsl(uri.query, keep_blank_values=True) == [('warehouse', warehouse)],
            'GetConfig did not use the selected node and warehouse')
    result = response.json()
    defaults = result['defaults']
    require(defaults['prefix'] == warehouse and defaults['rustfs.catalog-endpoint-prefix'] == ROOT
            and sorted(result['endpoints']) == ADVERTISED
            and not {'uri', 'prefix', 'warehouse', 's3.endpoint'}.intersection(result['overrides']),
            'wrong catalog prefix, unexpected override or advertised operations')
    return {'warehouse': warehouse, 'prefix': defaults['prefix'], 'base': ROOT, 'endpoints': sorted(result['endpoints'])}


def connect(endpoint, fixture, requests):
    from pyiceberg.catalog.rest import RestCatalog

    warehouse = fixture['warehouse']
    props = catalog_properties(endpoint, warehouse, fixture['region'])
    del props['prefix']  # The client must obtain its routing prefix from GetConfig.

    def capture(response, **kwargs):
        requests[-1]['config'] = config_summary(response, endpoint, warehouse)

    class ObservedCatalog(RestCatalog):
        def _create_session(self):
            session = super()._create_session()
            catalog.instrument_session(session, requests)
            if len(requests) == start:
                session.hooks['response'].append(capture)
            return session

    start = len(requests)
    connection = ObservedCatalog('s3chaos', **props)
    try:
        check_catalog_target(connection, endpoint, warehouse)
        require(len(requests) == start + 1 and 'config' in requests[start], 'client discovery receipt missing')
    except BaseException:
        connection.close()
        raise
    return connection


def view_version(ns, number):
    return {'version-id': number, 'schema-id': 0, 'timestamp-ms': time_ns() // 1_000_000,
            'summary': {'operation': 'replace'}, 'default-namespace': [ns],
            'representations': [{'type': 'sql', 'dialect': 'spark', 'sql': f'SELECT id FROM events WHERE id >= {number}'}]}


def create_view(node, fixture):
    ns = fixture['namespace']
    request = {'name': 'view_a', 'schema': {'schema-id': 0, 'type': 'struct',
               'fields': [{'id': 1, 'name': 'id', 'type': 'long', 'required': True}]},
               'properties': {OWNER: fixture['run_id']}, 'view-version': view_version(ns, 1)}
    rest(node, ns + '/views', 'POST', request)
    created = rest(node, ns + '/views/view_a')['metadata']
    require(created['properties'][OWNER] == fixture['run_id'] and created['current-version-id'] == 1
            and created['versions'][0]['representations'] == request['view-version']['representations'],
            'view creation changed the SQL definition or owner')
    return created


def inventory(nodes, fixture, expected):
    ns = fixture['namespace']
    result = []
    for index, node in enumerate(nodes):
        props = node.load_namespace_properties(ns)
        require(props == {OWNER: fixture['run_id'], 'warehouse': fixture['warehouse'], 'stage': 'created'}
                and node.namespace_exists(ns) and (ns,) in node.list_namespaces(),
                'namespace identity or properties changed during discovery')
        require(node.list_tables(ns) == [(ns, 'events')] and node.table_exists((ns, 'events')),
                'namespace table inventory differs')
        views = ns + '/views'
        require(rest(node, views)['identifiers'] == [{'namespace': [ns], 'name': 'view_a'}],
                'view inventory differs from the generated view')
        rest(node, views + '/view_a', 'HEAD', status=204)
        rest(node, views + '/events', 'HEAD', status=404)
        require(not node.table_exists((ns, 'view_a')), 'view was exposed as a table')
        saved = rest(node, views + '/view_a')['metadata']
        require(saved == expected, 'another session selected a different view version')
        result.append({'node': index, 'warehouse': props['warehouse'], 'view_uuid': saved['view-uuid'],
                       'version': saved['current-version-id']})
    fixture['inventory'] = result
    commits.readback(nodes, fixture)


def lifecycle(nodes, fixture):
    ns = fixture['namespace']
    target = (ns, 'events')
    views = ns + '/views'
    view = views + '/view_a'
    table_path = ns + '/tables/events'
    original = create_view(nodes[0], fixture)
    require(rest(nodes[1], ns, 'DELETE', status=409)['error']['type'] == 'NamespaceNotEmptyException',
            'nonempty namespace deletion was not rejected')
    changed = rest(nodes[2], ns + '/properties', 'POST', {'updates': {'stage': 'created'}})
    require(changed['updated'] == ['stage'], 'namespace update was not acknowledged')
    require(rest(nodes[3], view)['metadata'] == original, 'namespace update changed the view')
    updated = view_version(ns, 2)
    rest(nodes[1], view, 'POST', {'updates': [{'action': 'add-view-version', 'view-version': updated},
                                             {'action': 'set-current-view-version', 'view-version-id': 2}]})
    saved = rest(nodes[2], view)['metadata']
    require(saved['view-uuid'] == original['view-uuid'] and saved['current-version-id'] == 2
            and saved['versions'] == original['versions'] + [updated], 'view replacement changed version history')
    fixture['view_uuid'] = saved['view-uuid']
    inventory(nodes, fixture, saved)
    credentials = rest(nodes[1], table_path + '/credentials')
    target_metadata = catalog.owned_metadata(catalog.load(nodes[0], fixture), fixture)
    require(not credentials['storage-credentials'] and credentials['config']['rustfs.credential-vending'] == 'unsupported'
            or {c['prefix'] for c in credentials['storage-credentials']} ==
            {fixture['location'] + '/', target_metadata},
            'credential response selected an unexpected warehouse')
    rest(nodes[2], view, 'DELETE', status=204)
    rest(nodes[3], view, 'HEAD', status=404)
    rest(nodes[0], view, status=404)
    require(not rest(nodes[1], views)['identifiers'], 'dropped view is still listed')
    recreated = create_view(nodes[3], fixture)
    require(recreated['view-uuid'] != saved['view-uuid'] and rest(nodes[0], view)['metadata'] == recreated,
            'recreated view kept stale metadata')
    fixture['recreated_view_uuid'] = recreated['view-uuid']
    before = catalog.load(nodes[0], fixture)
    catalog.check_history(before, fixture)
    metadata = catalog.owned_metadata(before, fixture)
    nodes[0].drop_table(target)
    require(not nodes[1].table_exists(target) and not nodes[2].list_tables(ns), 'dropped table is still visible')
    nodes[3].register_table(target, metadata)
    registered = catalog.load(nodes[1], fixture)
    require(registered.metadata_location == metadata, 'registration changed the metadata pointer')
    catalog.check_history(registered, fixture)
    renamed = (ns, 'renamed')
    nodes[1].rename_table(target, renamed)
    for node in nodes:
        require(not node.table_exists(target) and node.table_exists(renamed)
                and node.list_tables(ns) == [renamed], 'rename did not publish exactly one name')
    moved = catalog.load(nodes[3], fixture, 'renamed')
    require(moved.metadata_location == metadata, 'rename changed the metadata pointer')
    catalog.check_history(moved, fixture)
    nodes[2].rename_table(renamed, target)
    commits.readback(nodes, fixture)
    fixture['metadata_location'] = metadata


# Twenty-one historical snapshots and one current snapshot at registration.
SNAPSHOTS = 22
CHANGES = {3: 'label', 4: 'category', 5: None}


def projected_rows(count):
    rows = [dict(id=i, value=f'event_{i}') for i in range(1, count + 1)]
    field = CHANGES.get(count)
    if field:
        for r in rows:
            r[field] = f"group-{r['id']}" if r['id'] > 2 else None
    return rows


def evolve(table, count):
    from pyiceberg.types import StringType

    if count == 3:
        table.update_schema().add_column('label', StringType()).commit()
    elif count == 4:
        table.update_schema().rename_column('label', 'category').commit()
    elif count == 5:
        table.update_schema().delete_column('category').commit()
    return catalog.append(table, projected_rows(count)[-1])


def evolution_fields(count):
    fields = [[1, 'id', 'long', False], [2, 'value', 'string', False]]
    if CHANGES.get(count):
        fields.append([3, CHANGES[count], 'string', False])
    return fields


def read_evolution(table, ids, fixture):
    """Validate file locations before opening each layer of the Iceberg snapshot."""
    from pyiceberg.manifest import ManifestContent

    catalog.owned_metadata(table, fixture)
    location = fixture['location']
    metadata = table.metadata_location.rsplit('/', 1)[0]
    manifest_path = re.compile(rf"({re.escape(location + '/metadata')}|{re.escape(metadata)})/[\w.-]+\.avro")
    data_path = re.compile(re.escape(location) + r'/data/[\w.-]+\.parquet')

    def fields(schema, count):
        actual = [[f.field_id, f.name, str(f.field_type), f.required] for f in schema.fields]
        require(actual == evolution_fields(count), 'unexpected schema fields')
        return actual

    def read(scan, count):
        files = []
        for task in scan.plan_files():
            require(not task.delete_files and data_path.fullmatch(task.file.file_path)
                    and task.file.record_count == 1, 'unexpected data or delete file in append-only history')
            files.append(task.file.file_path)
        require(len(set(files)) == len(files) == count, 'duplicate or missing historical file')
        rows = sorted(scan.to_arrow().to_pylist(), key=lambda r: r['id'])
        require(rows == projected_rows(count), 'unexpected historical row values')
        return rows, sorted(files)

    def snapshot(pair):
        count, sid = pair
        snap = table.snapshot_by_id(sid)
        require(snap and snap.schema_id is not None and snap.parent_snapshot_id == (ids[count - 2] if count > 1 else None),
                'unexpected historical snapshot or parent')
        require(snap.manifest_list and manifest_path.fullmatch(snap.manifest_list), 'foreign manifest list')
        manifests = snap.manifests(table.io)
        require(manifests and all(m.content == ManifestContent.DATA and manifest_path.fullmatch(m.manifest_path)
                                  for m in manifests), 'foreign manifest or unexpected delete manifest')
        scan = table.scan(snapshot_id=sid)
        schema = scan.projection()
        require(schema.schema_id == snap.schema_id, 'historical scan used another schema')
        columns = fields(schema, count)
        rows, files = read(scan, count)
        return dict(id=sid, parent=snap.parent_snapshot_id, schema_id=schema.schema_id,
                    fields=columns, rows=rows, files=files)

    actual = [s.snapshot_id for s in table.snapshots()]
    require(sorted(actual) == sorted(ids) and table.current_snapshot().snapshot_id == ids[-1],
            'registration changed snapshot inventory')
    with ThreadPoolExecutor(max_workers=3) as pool:
        snapshots = list(pool.map(snapshot, enumerate(ids, 1)))
    rows, files = read(table.scan(), len(ids))
    require(files == snapshots[-1]['files'], 'current files differ from the latest snapshot')
    return dict(table_uuid=str(table.metadata.table_uuid), current=table.current_snapshot().snapshot_id,
                schema_id=table.schema().schema_id, fields=fields(table.schema(), len(ids)), snapshots=snapshots, rows=rows)


def check_evolution(fixture):
    result = fixture['evolution']
    ids = result['ids']
    require(len(ids) == len(set(ids)) == SNAPSHOTS and all(type(i) is int and i > 0 for i in ids)
            and ids[:2] == [s['id'] for s in fixture['history']], 'wrong snapshot identity or count')
    metadata = result['metadata_location']
    root = re.escape(f"s3://{fixture['warehouse']}/.rustfs-table/warehouses/")
    path = re.escape(f"/namespaces/{fixture['namespace']}/tables/events/metadata/")
    require(metadata != fixture['metadata_location'] and result['registered_location'] == metadata
            and re.fullmatch(root + r'[\w-][\w.-]*' + path + r'[\w-]+\.metadata\.json', metadata),
            'registration used stale or foreign metadata')
    previous = []
    schemas = {}
    for observed, count in zip(result['reads'], (*CHANGES, SNAPSHOTS, SNAPSHOTS), strict=True):
        history = observed['snapshots']
        require(observed['table_uuid'] == fixture['table_uuid'] and observed['current'] == ids[count - 1]
                and len(history) == count and history[:len(previous)] == previous
                and observed['schema_id'] == history[-1]['schema_id'] and observed['fields'] == history[-1]['fields']
                and observed['rows'] == projected_rows(count), 'current table or retained history changed')
        for i in range(len(previous) + 1, count + 1):
            item = history[i - 1]
            fields = evolution_fields(i)
            schema_id = item['schema_id']
            require(type(schema_id) is int and schema_id >= 0 and item['fields'] == fields
                    and schemas.setdefault(schema_id, fields) == fields, 'field identity or historical schema changed')
            require(item['id'] == ids[i - 1] and item['parent'] == (ids[i - 2] if i > 1 else None)
                    and item['rows'] == projected_rows(i), 'wrong historical ancestry or projected values')
            files = item['files']
            require(len(files) == len(set(files)) == i
                    and all(re.fullmatch(re.escape(fixture['location']) + r'/data/[\w.-]+\.parquet', path) for path in files)
                    and (i == 1 or set(history[i - 2]['files']) < set(files))
                    and (i > 2 or set(files) == set(fixture['history'][i - 1]['files'])),
                    'historical files changed during schema evolution')
        previous = history


def register_history(nodes, fixture):
    target = (fixture['namespace'], 'events')
    result = fixture['evolution'] = dict(ids=[s['id'] for s in fixture['history']], reads=[])
    with commits.loaded(nodes[0], fixture) as writer:
        for i in range(3, SNAPSHOTS + 1):
            result['ids'].append(evolve(writer, i))
            if i in CHANGES:
                with commits.loaded(nodes[i - 2], fixture) as reader:
                    result['reads'].append(read_evolution(reader, result['ids'], fixture))
    with commits.loaded(nodes[2], fixture) as before:
        metadata = result['metadata_location'] = catalog.owned_metadata(before, fixture)
        result['reads'].append(read_evolution(before, result['ids'], fixture))
    nodes[0].drop_table(target)
    require(not nodes[1].table_exists(target) and not nodes[2].list_tables(target[0]),
            'table remained visible before re-registering long history')
    nodes[3].register_table(target, metadata)
    with commits.loaded(nodes[1], fixture) as registered:
        result['registered_location'] = catalog.owned_metadata(registered, fixture)
        result['reads'].append(read_evolution(registered, result['ids'], fixture))
    check_evolution(fixture)


def run(state, peer, cleanup):
    require(peer and re.fullmatch('[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', peer) and peer != state['warehouse'],
            'discovery requires a distinct second table bucket')
    state['peer_warehouse'] = peer
    fixtures = state['warehouses'] = []
    groups = []

    def release(node, fixture):
        from pyiceberg.exceptions import NoSuchNamespaceError

        with finish_mutation(), step('remove owned discovery resources'):
            state['cleanup'] = 'running'
            confirmed = fixture['cleanup'] == 'pending'
            fixture['cleanup'] = 'failed'
            try:
                properties = node.load_namespace_properties(fixture['namespace'])
            except NoSuchNamespaceError:
                if confirmed:
                    raise
                fixture['cleanup'] = 'not_run'
                return
            require(properties.get(OWNER) == fixture['run_id'] and properties.get('warehouse') == fixture['warehouse'],
                    'cannot confirm discovery namespace owner and warehouse')
            cleanup(node, fixture)
            fixture['cleanup'] = 'passed'

    try:
        with ExitStack() as stack:
            for name in (state['warehouse'], peer):
                fixture = {k: state[k] for k in ('case', 'endpoints', 'region', 'namespace', 'run_id', 'prefix')}
                fixture.update(warehouse=name, location=f"s3://{name}/{state['prefix']}events", history=[], cleanup='not_run')
                fixtures.append(fixture)
                with step('discover and seed a warehouse'):
                    first = stack.enter_context(closing(connect(state['endpoints'][0], fixture, state['requests'])))
                    with finish_mutation():
                        stack.callback(release, first, fixture)
                        first.create_namespace(state['namespace'], {OWNER: state['run_id'], 'warehouse': name})
                        fixture['cleanup'] = 'pending'
                    with finish_mutation():
                        catalog.seed(first, fixture)
                    nodes = [first] + [stack.enter_context(closing(connect(e, fixture, state['requests'])))
                                       for e in state['endpoints'][1:]]
                    groups.append(nodes)
            require(fixtures[0]['table_uuid'] != fixtures[1]['table_uuid'], 'two warehouses share a table identity')
            for nodes, fixture in zip(groups, fixtures):
                with step('check discovered table, view and namespace routes'):
                    lifecycle(nodes, fixture)
            require(fixtures[0]['view_uuid'] != fixtures[1]['view_uuid'], 'two warehouses share a view identity')
            with step('evolve the primary table and register its full snapshot history'):
                register_history(groups[0], fixtures[0])
    finally:
        state['cleanup'] = 'failed' if any(f['cleanup'] == 'failed' for f in fixtures) else (
            'passed' if fixtures and all(f['cleanup'] == 'passed' for f in fixtures) else 'pending')


def evolution_trace(fixture, call):
    ns = fixture['namespace']
    tables = ns + '/tables'
    table = tables + '/events'
    check_evolution(fixture)
    call(0, 'GET', table)
    payloads = set()
    for i in range(3, SNAPSHOTS + 1):
        # A schema change and its following append must have distinct commit bodies.
        for _ in range(2 if i in CHANGES else 1):
            digest = call(0, 'POST', table)['request_sha256']
            require(digest not in payloads and digest != sha256(b'').hexdigest(), 'missing or repeated commit body')
            payloads.add(digest)
        if i in CHANGES:
            call(i - 2, 'GET', table)
    call(2, 'GET', table)
    call(0, 'DELETE', table, 204)
    call(1, 'HEAD', table, 404)
    call(2, 'GET', tables)
    registered = call(3, 'POST', ns + '/register')
    body = {'name': 'events', 'metadata-location': fixture['evolution']['metadata_location'], 'overwrite': False}
    require(registered['request_sha256'] == sha256(json.dumps(body, separators=(',', ':')).encode()).hexdigest(),
            'registration did not submit the evolved metadata location')
    call(1, 'GET', table)


def verify_trace(data, requests, endpoints):
    """Require the advertised routes, node-specific checks and both sets of cleanup receipts."""
    cursor = 0
    hosts = [urlsplit(e).netloc for e in endpoints]
    fixtures = data['warehouses']
    ns = data['namespace']
    tables, views = ns + '/tables', ns + '/views'
    table, view = tables + '/events', views + '/view_a'
    renamed = tables + '/renamed'

    def call(i, method, path, status=200):
        nonlocal cursor
        item = requests[cursor]
        cursor += 1
        if path == 'config':
            expected = {'warehouse': bucket, 'prefix': bucket, 'base': ROOT, 'endpoints': ADVERTISED}
            require(item['config'] == expected, 'wrong discovery response')
            url = ROOT + '/config'
        elif path == 'rename':
            url = ROOT + '/' + bucket + '/tables/rename'
        else:
            url = ROOT + '/' + bucket + '/namespaces' + ('/' + path if path else '')
        require((item['node'], item['method'], item['path'], item['status']) ==
                (hosts[i], method, url, status), 'missing discovery exchange')
        if status == 409:
            require(item['error_type'] == 'NamespaceNotEmptyException', 'wrong namespace rejection')
        return item

    def readback():
        require(sorted(r['node'] for r in requests[cursor:cursor + 4]) == sorted(hosts), 'missing table readback')
        for _ in hosts:
            call(hosts.index(requests[cursor]['node']), 'GET', table)

    def rename(index, destination):
        call(index, 'HEAD', ns, 204)
        call(index, 'HEAD', ns, 204)
        call(index, 'POST', 'rename', 204)
        call(index, 'GET', destination)

    for fixture in fixtures:
        bucket = fixture['warehouse']
        call(0, 'GET', 'config')
        call(0, 'POST', '')
        call(0, 'POST', tables)
        for method in ('GET', 'POST', 'POST', 'GET'):
            call(0, method, table)
        for i in (1, 2, 3):
            call(i, 'GET', 'config')
    for fixture in fixtures:
        bucket = fixture['warehouse']
        call(0, 'POST', views)
        call(0, 'GET', view)
        call(1, 'DELETE', ns, 409)
        call(2, 'POST', ns + '/properties')
        call(3, 'GET', view)
        call(1, 'POST', view)
        call(2, 'GET', view)
        for i in range(4):
            call(i, 'GET', ns)
            call(i, 'HEAD', ns, 204)
            call(i, 'GET', '')
            call(i, 'GET', tables)
            call(i, 'HEAD', table, 204)
            call(i, 'GET', views)
            call(i, 'HEAD', view, 204)
            call(i, 'HEAD', views + '/events', 404)
            call(i, 'HEAD', tables + '/view_a', 404)
            call(i, 'GET', view)
        readback()
        call(1, 'GET', table + '/credentials')
        call(0, 'GET', table)
        call(2, 'DELETE', view, 204)
        call(3, 'HEAD', view, 404)
        call(0, 'GET', view, 404)
        call(1, 'GET', views)
        call(3, 'POST', views)
        call(3, 'GET', view)
        call(0, 'GET', view)
        call(0, 'GET', table)
        call(0, 'DELETE', table, 204)
        call(1, 'HEAD', table, 404)
        call(2, 'GET', tables)
        call(3, 'POST', ns + '/register')
        call(1, 'GET', table)
        rename(1, renamed)
        for i in range(4):
            call(i, 'HEAD', table, 404)
            call(i, 'HEAD', renamed, 204)
            call(i, 'GET', tables)
        call(3, 'GET', renamed)
        rename(2, table)
        readback()
    fixture = fixtures[0]
    bucket = fixture['warehouse']
    evolution_trace(fixture, call)
    for fixture in reversed(fixtures):
        bucket = fixture['warehouse']
        for target in (ns, ns, views, view):
            call(0, 'GET', target)
        call(0, 'DELETE', view, 204)
        call(0, 'GET', tables)
        call(0, 'GET', table)
        for target in (table, ns):
            call(0, 'DELETE', target, 204)
            call(0, 'HEAD', target, 404)
    return cursor == len(requests)


def complete(data, requests):
    from .evidence import seeded_table_complete

    try:
        if (data['case'] != 'discovery' or data['status'] != 'passed' or data['phase'] != 'finished'
                or data['cleanup'] != 'passed' or requests != data['requests'] or any(
                    data.get(k) for k in ('failure', 'primary_failure', 'cleanup_failure', 'error'))):
            return False
        endpoints = catalog.operator_endpoints(data['endpoints'])
        main, peer = data['warehouses']
        if (main['warehouse'] != data['warehouse'] or peer['warehouse'] != data['peer_warehouse']
                or main['warehouse'] == peer['warehouse'] or main['table_uuid'] == peer['table_uuid']
                or main['location'] != data['location'] or main['prefix'] != data['prefix']):
            return False
        views = set()
        for fixture in (main, peer):
            ns, warehouse = data['namespace'], fixture['warehouse']
            if (fixture['endpoints'] != endpoints or fixture['namespace'] != ns or fixture['run_id'] != data['run_id']
                    or not seeded_table_complete(dict(fixture, status=data['status'], phase=data['phase']),
                                                 requests, 'discovery', 2)):
                return False
            views.update(str(UUID(fixture[key])) for key in ('view_uuid', 'recreated_view_uuid'))
            if (not fixture['metadata_location'].startswith(f's3://{warehouse}/')
                    or f'/{ns}/tables/events/metadata/' not in fixture['metadata_location']
                    or fixture['inventory'] != [dict(node=i, warehouse=warehouse, view_uuid=fixture['view_uuid'],
                                                     version=2) for i in range(4)]):
                return False
        return len(views) == 4 and verify_trace(data, requests, endpoints)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure):
        return False
