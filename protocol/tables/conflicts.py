"""Concurrent Iceberg creates, namespace changes, protected references and name reuse."""

from contextlib import closing, contextmanager
from hashlib import sha256
import json
from urllib.parse import urlsplit
from uuid import UUID

from protocol.cross_node import OWNER, require
from . import catalog, commits, operators
from .buckets import finish_mutation
from .catalog import rest
from .discovery import view_version
from .smoke import SmokeFailure, step
from .warehouse_trace import require_http_overlap


def summary(requests):
    return sha256(json.dumps(requests, sort_keys=True).encode()).hexdigest()


@contextmanager
def section(state, name):
    with step(name):
        start = len(state['requests'])
        yield
        records = state['requests'][start:]
        state['sections'].append(dict(name=name, count=len(records), digest=summary(records)))


def compete(nodes, route, payloads, state, name, statuses=(200, 409), method='POST'):
    def send(index):
        node = nodes[index]
        url = f'{node.uri.rstrip("/")}/v1/{state["warehouse"]}/{route}'
        with node._session.request(method, url, json=payloads[index], allow_redirects=False, timeout=(5, 90)) as reply:
            return dict(index=index, **catalog.response_receipt(reply))

    with finish_mutation():
        calls = commits.overlap([lambda: send(0), lambda: send(1)])
    state['contests'][name] = calls
    for receipt in calls:
        if receipt['status'] in (408, 504):
            raise SmokeFailure(f'{name} returned a timeout', {'status': receipt['status']})
    require(sorted(r['status'] for r in calls) == list(statuses), f'{name} returned unexpected concurrent outcomes')
    require_http_overlap(state['requests'][-2:])
    return next(r['index'] for r in calls if r['status'] == 200)


def peer_namespace(nodes, state, peer, mutate):
    owner = state['run_id']
    options = [{OWNER: owner, 'writer': str(i)} for i in (0, 1)]
    winner = mutate(compete, nodes, 'namespaces', [{'namespace': [peer], 'properties': props} for props in options],
                            state, 'namespace')
    require(nodes[2].load_namespace_properties(peer) == options[winner], 'losing namespace creation changed properties')
    from pyiceberg.exceptions import NamespaceAlreadyExistsError
    try:
        nodes[3].create_namespace(peer, {OWNER: owner, 'writer': 'duplicate'})
    except NamespaceAlreadyExistsError:
        require(nodes[0].load_namespace_properties(peer) == options[winner], 'duplicate creation replaced the namespace')
    else:
        raise SmokeFailure('duplicate namespace creation succeeded')
    mutate(nodes[0].drop_namespace, peer)
    require(not nodes[1].namespace_exists(peer), 'deleted namespace still exists')
    fresh = {OWNER: owner, 'generation': 'new'}
    mutate(nodes[2].create_namespace, peer, fresh)
    require(nodes[3].load_namespace_properties(peer) == fresh, 'new namespace inherited the previous owner properties')
    names = []
    params = {'pageSize': 1}
    for page in range(256):
        node = nodes[page % 4]
        url = node.uri.rstrip('/') + '/v1/' + state['warehouse'] + '/namespaces'
        with node._session.get(url, params=params, allow_redirects=False, timeout=(5, 90)) as reply:
            require(reply.status_code == 200, 'namespace pagination failed')
            result = reply.json()
        require(len(result['namespaces']) <= 1, 'namespace page exceeded requested size')
        names.extend(tuple(parts) for parts in result['namespaces'])
        token = result.get('next-page-token')
        if not token:
            break
        params['pageToken'] = token
    else:
        raise SmokeFailure('namespace pagination did not finish')
    require(len(set(names)) == len(names) and (peer,) in names and (state['namespace'],) in names,
            'namespace pagination missed or duplicated names')
    state['namespace_pages'] = page + 1


def view_race(nodes, state):
    ns = state['namespace']
    path = ns + '/views'
    view = path + '/view_a'
    candidates = [{'name': 'view_a', 'schema': {'schema-id': 0, 'type': 'struct',
                   'fields': [{'id': 1, 'name': 'id', 'type': 'long', 'required': True}]},
                   'properties': {OWNER: state['run_id'], 'writer': str(i)}, 'view-version': view_version(ns, 1)}
                  for i in (0, 1)]
    winner = compete(nodes, 'namespaces/' + path, candidates, state, 'view')
    saved = rest(nodes[2], view)['metadata']
    require(saved['properties'] == candidates[winner]['properties'] and saved['current-version-id'] == 1,
            'concurrent view creation published the rejected definition')
    rest(nodes[1], path, 'POST', dict(candidates[0], name='events'), status=409)
    require(rest(nodes[3], view)['metadata'] == saved and nodes[3].table_exists((ns, 'events')),
            'view name collision changed another resource')
    updates = [{'updates': {f'field{i}': str(i)}} for i in (0, 1)]
    compete(nodes, 'namespaces/' + ns + '/properties', updates, state, 'properties', (200, 200))
    expected = {OWNER: state['run_id'], 'initial': 'yes', 'field0': '0', 'field1': '1'}
    require(nodes[3].load_namespace_properties(ns) == expected and rest(nodes[2], view)['metadata'] == saved,
            'concurrent namespace updates lost a property or changed a view')
    state['view_uuid'] = saved['view-uuid']
    catalog.check_history(catalog.load(nodes[1], state), state)


def references(nodes, state):
    ns = state['namespace']
    path = ns + '/tables/events/'
    ref = path + 'refs'
    early, head = [s['id'] for s in state['history']]
    for i, (key, kind, sid) in enumerate((('audit', 'branch', early), ('retain', 'tag', early),
                                          ('copy', 'tag', early), ('review', 'branch', head))):
        payload = {'snapshot-id': sid, 'type': kind}
        if key == 'retain':
            payload['max-ref-age-ms'] = 86_400_000
        rest(nodes[i], ref + '/' + key, 'PUT', payload)
    before = rest(nodes[0], ref)
    update = {'type': 'branch', 'snapshot-id': head, 'expected-snapshot-id': early}
    compete(nodes, 'namespaces/' + ref + '/audit', [update, update], state, 'reference', method='PUT')
    after = rest(nodes[2], ref)
    require(before['refs']['audit']['snapshot-id'] == early and after['refs']['audit']['snapshot-id'] == head
            and before['current-snapshot-id'] == after['current-snapshot-id'] == head,
            'advancing a branch changed main or did not publish the new target')
    pointer = rest(nodes[2], path + 'metadata-location')
    rest(nodes[3], ref + '/audit', 'PUT', {'type': 'branch', 'snapshot-id': early,
                                         'expected-snapshot-id': early}, status=409)
    for key in ('main', 'retain'):
        rest(nodes[3], ref + '/' + key, 'DELETE', status=400)
    require(rest(nodes[0], ref) == after and rest(nodes[1], path + 'metadata-location') == pointer,
            'a rejected reference mutation changed the catalog')
    rest(nodes[1], ref + '/copy', 'DELETE', {'expected-snapshot-id': early})
    expected = dict(after['refs'])
    del expected['copy']
    plan = rest(nodes[2], path + 'maintenance/metadata', 'POST',
                {'snapshot-expiration': {'min-snapshots-to-keep': 1, 'max-snapshot-age-ms': 1}})
    require(not plan['snapshot-expiration']['expired_snapshot_ids'] and plan['job']['status'] == 'SUCCESSFUL',
            'maintenance would expire a referenced snapshot')
    for node in nodes:
        saved = rest(node, ref)
        require(saved['refs'] == expected and saved['current-snapshot-id'] == head, 'reference set differs by node')
    state['references'] = {key: item['snapshot-id'] for key, item in expected.items()}
    catalog.check_history(catalog.load(nodes[0], state), state)


def move_and_reuse(nodes, state, peer):
    from pyiceberg.exceptions import TableAlreadyExistsError
    ns = state['namespace']
    source, destination = (ns, 'events'), (peer, 'events')
    moved = dict(state, namespace=peer)
    replacement = dict(state, table_uuid=None, location=state['location'] + '-replacement', history=[])
    original = catalog.load(nodes[0], state)
    metadata = catalog.owned_metadata(original, state)
    pointer = rest(nodes[0], ns + '/tables/events/metadata-location')
    try:
        nodes[3].register_table(source, metadata)
    except TableAlreadyExistsError:
        require(catalog.load(nodes[1], state).metadata_location == metadata, 'duplicate register changed the table')
    else:
        raise SmokeFailure('duplicate table registration succeeded')
    nodes[1].rename_table(source, destination)
    for node in nodes:
        require(not node.table_exists(source) and node.table_exists(destination), 'rename left an extra table identity')
    require(rest(nodes[2], peer + '/tables/events/metadata-location')['metadata-location'] == pointer['metadata-location'],
            'rename changed the metadata location')
    catalog.check_history(catalog.load(nodes[2], moved), moved)

    def remove_replacement():
        if nodes[0].table_exists(source):
            catalog.verify_empty_child(nodes[0], replacement, state['table_uuid'])
            nodes[0].drop_table(source)
            require(not nodes[2].table_exists(source), 'replacement table is still registered')

    with operators.managed_resource(state, 'replacement', remove_replacement) as mutate:
        fresh = mutate(catalog.create, nodes[0], replacement)
        require(not fresh.snapshots() and replacement['table_uuid'] != state['table_uuid'],
                'reused name exposed the original table history')
        state['replacement_uuid'] = replacement['table_uuid']
        try:
            nodes[3].rename_table(destination, source)
        except TableAlreadyExistsError:
            pass
        else:
            raise SmokeFailure('rename overwrote an existing table')
        for node in nodes:
            require(node.list_tables(ns) == [source] and node.list_tables(peer) == [destination],
                    'same-name tables leaked across namespaces')
        require(not catalog.load(nodes[3], replacement).snapshots(), 'destination changed after a rejected rename')
        catalog.check_history(catalog.load(nodes[1], moved), moved)
    catalog.check_history(catalog.load(nodes[0], moved), moved)
    nodes[2].rename_table(destination, source)
    require(not nodes[3].list_tables(peer) and nodes[0].list_tables(ns) == [source], 'rename back changed the inventory')


def post(node, warehouse, route, body):
    url = f'{node.uri.rstrip("/")}/v1/{warehouse}/{route}'
    with node._session.post(url, json=body, allow_redirects=False, timeout=(5, 90)) as reply:
        result = catalog.response_receipt(reply)
        result['digest'] = sha256(json.dumps(body).encode()).hexdigest()
        if reply.status_code == 200:
            result['snapshot'] = reply.json()['metadata']['current-snapshot-id']
        return result


def rename_body(source, target):
    return {k: dict(namespace=[v], name='events') for k, v in [('source', source), ('destination', target)]}


def verify_sibling(state, name, *, live):
    """Check the same data object as owner and anonymous reader before and after dropping the replacement."""
    from protocol.s3.cycles import Flow
    from protocol.s3.fixture import Node

    checks = state['write_move']
    records = checks[name]
    endpoint = state['endpoints'][3]
    path, = state['history'][0]['files']
    key = urlsplit(path).path[1:]
    require(path.startswith(state['location'] + '/data/'), 'unexpected sibling file')

    def log(event):
        if 'event' not in event:
            records.append(event)

    node = Node(endpoint, state['warehouse'], state['region'], log) if live else None
    try:
        flow = Flow([endpoint], state['warehouse'], state, nodes=[node] if live else None,
                    calls=None if live else records)
        flow.call(0, 'get_object', Key=key, anonymous=True, error=(403, 'AccessDenied'))
        body = flow.call(0, 'get_object', Key=key)
        require(body['body_sha256'] and body['ContentLength'] > 0 and len(records) == 2
                and all(r['request_id'] for r in records), 'missing signed data access')
        if name == 'after':
            both = checks['before'] + records
            require(checks['before'][1]['response'] == records[1]['response']
                    and all(len({r[key] for r in both if r[key]}) == 4 for key in ('operation_id', 'request_id'))
                    and checks['before'][1]['finished_ns'] <= records[0]['sent_ns'],
                    'retained data, access or read sequence changed')
    finally:
        if live:
            node.client.close()


def write_move(nodes, state, peer):
    ns, bucket = state['namespace'], state['warehouse']
    table = catalog.load(nodes[0], state)
    writer = commits.prepare(table, 'append', 31)
    stale = commits.prepare(table, 'append', 32)
    path = f'namespaces/{ns}/tables/events'
    record = state['write_move'] = dict(before=[], after=[])
    with finish_mutation():
        record['race'] = commits.overlap([lambda: post(nodes[0], bucket, path, writer['payload']),
            lambda: post(nodes[1], bucket, 'tables/rename', rename_body(ns, peer))])
    require_http_overlap(state['requests'][-2:])
    written, renamed = record['race']
    require(written['status'] in (200, 404, 409) and renamed['status'] in (204, 409), 'unexpected write/rename outcome')
    if renamed['status'] == 409:
        record['rename_retry'] = post(nodes[1], bucket, 'tables/rename', rename_body(ns, peer))
        require(record['rename_retry']['status'] == 204, 'rename could not be retried')
    moved = dict(state, namespace=peer, history=list(state['history']))
    if written['status'] != 200:
        table = catalog.load(nodes[2], moved)
        catalog.check_history(table, moved)
        writer = commits.prepare(table, 'append', 31)
        written = record['append_retry'] = post(nodes[2], bucket, f'namespaces/{peer}/tables/events', writer['payload'])
    require(written['status'] == 200, 'missing confirmed append')
    commits.apply(moved, writer)
    require(moved['history'][-1]['id'] == written['snapshot'], 'acknowledgement did not match the staged snapshot')
    record['history'] = moved['history']
    source = ns, 'events'
    fresh = dict(state, table_uuid=None, location=state['location'] + '-reused', history=[])

    def cleanup():
        if nodes[0].table_exists(source):
            catalog.verify_empty_child(nodes[0], fresh, state['table_uuid'])
            nodes[0].drop_table(source)
            require(not nodes[2].table_exists(source), 'reused name still registered')

    with operators.managed_resource(state, 'reused', cleanup) as mutate:
        replacement = mutate(catalog.create, nodes[0], fresh)
        record['replacement'] = fresh['table_uuid']
        require(not replacement.snapshots() and fresh['table_uuid'] != state['table_uuid'], 'name inherited old data')
        record['stale'] = post(nodes[3], bucket, path, stale['payload'])
        require(record['stale']['status'] in (409, 422) and not catalog.load(nodes[3], fresh).snapshots(),
                'stale append reached the replacement')
        before = catalog.load(nodes[1], moved)
        catalog.check_history(before, moved)
        record['pointer'] = before.metadata_location
        verify_sibling(state, 'before', live=True)
    after = catalog.load(nodes[2], moved)
    catalog.check_history(after, moved)
    record['retained'] = after.metadata_location
    require(after.metadata == before.metadata and record['retained'] == record['pointer'], 'sibling metadata changed')
    verify_sibling(state, 'after', live=True)
    nodes[2].rename_table((peer, 'events'), source)
    catalog.check_history(catalog.load(nodes[3], moved | {'namespace': ns}), moved)


def run(nodes, state):
    ns = state['namespace']
    peer = ns + '_peer'
    state.update(sections=[], contests={})

    def remove_peer():
        node = nodes[0]
        if not node.namespace_exists(peer):
            return
        require(node.load_namespace_properties(peer).get(OWNER) == state['run_id'], 'peer namespace ownership changed')
        for target in node.list_tables(peer):
            require(target == (peer, 'events'), 'unrecognized table in peer namespace')
            catalog.load(node, dict(state, namespace=peer))
            node.drop_table(target)
        node.drop_namespace(peer)
        require(not node.namespace_exists(peer), 'peer namespace remained after cleanup')

    def observe(table, data):
        if len(data['history']) == 1:
            first = data['history'][0]['id']
            table.manage_snapshots().create_tag(first, 'original').commit()
        if data['history']:
            info = rest(nodes[3], ns + '/tables/events/refs')
            observed = {key: item['snapshot-id'] for key, item in info['refs'].items()}
            require(info['current-snapshot-id'] == data['history'][-1]['id']
                    and observed == {'main': data['history'][-1]['id'], 'original': data['history'][0]['id']},
                    'A main-branch commit moved the protected tag or remained invisible')
            data.setdefault('observed_refs', []).append(observed)

    with section(state, 'seed'):
        catalog.seed(nodes[0], state, capture_revision=observe)
        rest(nodes[3], ns + '/tables/events/refs/original', 'DELETE',
             {'expected-snapshot-id': state['history'][0]['id']})
    with operators.managed_resource(state, 'peer', remove_peer) as mutate:
        with section(state, 'namespace'):
            peer_namespace(nodes, state, peer, mutate)
        with section(state, 'view'):
            view_race(nodes, state)
        with section(state, 'references'):
            references(nodes, state)
        with section(state, 'rename'):
            move_and_reuse(nodes, state, peer)
        with section(state, 'readback'):
            commits.readback(nodes, state)
        with section(state, 'write-move'):
            write_move(nodes, state, peer)


def complete(data, requests):
    from .evidence import seeded_table_complete
    try:
        if (not seeded_table_complete(data, requests, 'catalog-conflicts', 1) or requests != data['requests']
                or data['operator_cleanup'] != {'peer': 'passed', 'replacement': 'passed', 'reused': 'passed'}
                or data.get('operator_cleanup_failure') or data['namespace_pages'] < 2
                or str(UUID(data['replacement_uuid'])) != data['replacement_uuid']
                or data['replacement_uuid'] == data['table_uuid'] or str(UUID(data['view_uuid'])) != data['view_uuid']):
            return False
        ns, bucket = data['namespace'], data['warehouse']
        root = f'/iceberg/v1/{bucket}/namespaces'
        namespace, peer = root + '/' + ns, root + '/' + ns + '_peer'
        table, sibling = namespace + '/tables/events', peer + '/tables/events'
        view = namespace + '/views/view_a'
        early, head = [s['id'] for s in data['history']]
        if data['references'] != {'main': head, 'audit': head, 'review': head, 'retain': early}:
            return False
        hosts = [urlsplit(e).netloc for e in data['endpoints']]
        cursor = 0

        def call(index, method, route, status=200):
            nonlocal cursor
            r = requests[cursor]
            cursor += 1
            require((r['node'], r['method'], r['path'], r['status']) == (hosts[index], method, route, status),
                    'missing catalog conflict receipt')

        def race(name, path, statuses, method='POST'):
            records = data['contests'][name]
            require_http_overlap(requests[cursor:cursor + 2])
            require([r['index'] for r in records] == [0, 1] and sorted(r['status'] for r in records) == statuses
                    and 0 < max(r['start_ns'] for r in records) < min(r['end_ns'] for r in records),
                    'concurrent calls did not overlap or returned unexpected statuses')
            require({r['request_id'] for r in requests[cursor:cursor + 2]} == {r['request_id'] for r in records},
                    'concurrent requests lack matching receipts')
            for _ in records:
                index = hosts.index(requests[cursor]['node'])
                require(requests[cursor]['request_id'] == records[index]['request_id'], 'wrong concurrent caller')
                call(index, method, path, records[index]['status'])

        def block(label):
            record = next(s for s in data['sections'] if s['name'] == label)
            require(summary(requests[cursor:cursor + record['count']]) == record['digest'],
                    'catalog section receipt digest differs')
            return cursor + record['count']

        if [r['name'] for r in data['sections']] != ['seed', 'namespace', 'view', 'references', 'rename', 'readback', 'write-move']:
            return False
        call(0, 'POST', root)
        call(0, 'GET', namespace)
        end = block('seed')
        call(0, 'POST', namespace + '/tables')
        call(0, 'GET', table)
        call(0, 'POST', table)
        call(0, 'POST', table)
        call(3, 'GET', table + '/refs')
        call(0, 'POST', table)
        call(3, 'GET', table + '/refs')
        call(0, 'GET', table)
        call(3, 'DELETE', table + '/refs/original')
        if cursor != end or data['observed_refs'] != [dict(main=sid, original=early) for sid in (early, head)]:
            return False
        end = block('namespace')
        race('namespace', root, [200, 409])
        call(2, 'GET', peer)
        call(3, 'POST', root, 409)
        call(0, 'GET', peer)
        call(0, 'DELETE', peer, 204)
        call(1, 'HEAD', peer, 404)
        call(2, 'POST', root)
        call(3, 'GET', peer)
        for page in range(data['namespace_pages']):
            call(page % 4, 'GET', root)
        if cursor != end:
            return False
        end = block('view')
        race('view', namespace + '/views', [200, 409])
        call(2, 'GET', view)
        call(1, 'POST', namespace + '/views', 409)
        call(3, 'GET', view)
        call(3, 'HEAD', table, 204)
        race('properties', namespace + '/properties', [200, 200])
        call(3, 'GET', namespace)
        call(2, 'GET', view)
        call(1, 'GET', table)
        if cursor != end:
            return False
        end = block('references')
        ref = table + '/refs'
        for i, key in enumerate(('audit', 'retain', 'copy', 'review')):
            call(i, 'PUT', ref + '/' + key)
        call(0, 'GET', ref)
        update = {'type': 'branch', 'snapshot-id': head, 'expected-snapshot-id': early}
        if any(r['request_sha256'] != sha256(json.dumps(update).encode()).hexdigest() for r in requests[cursor:cursor+2]):
            return False
        race('reference', ref + '/audit', [200, 409], method='PUT')
        call(2, 'GET', ref)
        call(2, 'GET', table + '/metadata-location')
        call(3, 'PUT', ref + '/audit', 409)
        for name in ('main', 'retain'):
            call(3, 'DELETE', ref + '/' + name, 400)
        call(0, 'GET', ref)
        call(1, 'GET', table + '/metadata-location')
        call(1, 'DELETE', ref + '/copy')
        call(2, 'POST', table + '/maintenance/metadata')
        for i in range(4):
            call(i, 'GET', ref)
        call(0, 'GET', table)
        if cursor != end:
            return False
        end = block('rename')
        call(0, 'GET', table)
        call(0, 'GET', table + '/metadata-location')
        call(3, 'POST', namespace + '/register', 409)
        call(1, 'GET', table)
        rename = f'/iceberg/v1/{bucket}/tables/rename'
        call(1, 'HEAD', namespace, 204)
        call(1, 'HEAD', peer, 204)
        call(1, 'POST', rename, 204)
        call(1, 'GET', sibling)
        for i in range(4):
            call(i, 'HEAD', table, 404)
            call(i, 'HEAD', sibling, 204)
        call(2, 'GET', sibling + '/metadata-location')
        call(2, 'GET', sibling)
        call(0, 'POST', namespace + '/tables')
        call(0, 'GET', table)
        call(3, 'HEAD', peer, 204)
        call(3, 'HEAD', namespace, 204)
        call(3, 'POST', rename, 409)
        for i in range(4):
            call(i, 'GET', namespace + '/tables')
            call(i, 'GET', peer + '/tables')
        call(3, 'GET', table)
        call(1, 'GET', sibling)
        call(0, 'HEAD', table, 204)
        call(0, 'GET', table)
        call(0, 'DELETE', table, 204)
        call(2, 'HEAD', table, 404)
        call(0, 'GET', sibling)
        call(2, 'HEAD', peer, 204)
        call(2, 'HEAD', namespace, 204)
        call(2, 'POST', rename, 204)
        call(2, 'GET', table)
        call(3, 'GET', peer + '/tables')
        call(0, 'GET', namespace + '/tables')
        if cursor != end:
            return False
        end = block('readback')
        if sorted(r['node'] for r in requests[cursor:cursor + 4]) != sorted(hosts):
            return False
        for _ in range(4):
            call(hosts.index(requests[cursor]['node']), 'GET', table)
        if cursor != end:
            return False
        end = block('write-move')
        call(0, 'GET', table)
        outcome = data['write_move']
        written, renamed = outcome['race']
        require_http_overlap(requests[cursor:cursor+2])

        def posted(index, route, result):
            r = requests[cursor]
            require(r['request_id'] == result['request_id'] and r['request_sha256'] == result['digest'],
                    'mismatched concurrent receipt')
            call(index, 'POST', route, result['status'])

        for _ in range(2):
            index = hosts.index(requests[cursor]['node'])
            posted(index, (table, rename)[index], outcome['race'][index])
        require(written['status'] in (200, 404, 409) and renamed['status'] in (204, 409)
                and renamed['digest'] == sha256(json.dumps(rename_body(ns, ns + '_peer')).encode()).hexdigest(),
                'wrong rename request')
        if renamed['status'] == 409:
            require(outcome['rename_retry']['status'] == 204 and outcome['rename_retry']['digest'] == renamed['digest'],
                    'wrong retry target')
            posted(1, rename, outcome['rename_retry'])
        if written['status'] != 200:
            call(2, 'GET', sibling)
            written = outcome['append_retry']
            posted(2, sibling, written)
        a, b, c = outcome['history']
        require([a, b] == data['history'] and written['status'] == 200 and c['id'] == written['snapshot']
                and c['parent'] == head and c['id'] not in (early, head)
                and c['rows'] == b['rows'] + [dict(id=31, value='writer-31')]
                and len(c['files']) == 3 and b['files'].items() <= c['files'].items()
                and all(u.startswith(data['location'] + '/data/') and n == 1 for u, n in c['files'].items())
                and outcome['pointer'] == outcome['retained'] and outcome['pointer'].startswith('s3://' + bucket + '/')
                and str(UUID(outcome['replacement'])) == outcome['replacement'] != data['table_uuid']
                and outcome['stale']['status'] in (409, 422), 'incorrect rename and append history')
        call(0, 'POST', namespace + '/tables')
        call(0, 'GET', table)
        posted(3, table, outcome['stale'])
        call(3, 'GET', table)
        call(1, 'GET', sibling)
        verify_sibling(data, 'before', live=False)
        call(0, 'HEAD', table, 204)
        call(0, 'GET', table)
        call(0, 'DELETE', table, 204)
        call(2, 'HEAD', table, 404)
        call(2, 'GET', sibling)
        verify_sibling(data, 'after', live=False)
        call(2, 'HEAD', peer, 204)
        call(2, 'HEAD', namespace, 204)
        call(2, 'POST', rename, 204)
        call(2, 'GET', table)
        call(3, 'GET', table)
        if cursor != end:
            return False
        call(0, 'HEAD', peer, 204)
        call(0, 'GET', peer)
        call(0, 'GET', peer + '/tables')
        call(0, 'DELETE', peer, 204)
        call(0, 'HEAD', peer, 404)
        for route in (namespace, namespace + '/views', view):
            call(0, 'GET', route)
        call(0, 'DELETE', view, 204)
        call(0, 'GET', namespace + '/tables')
        call(0, 'GET', table)
        for route in (table, namespace):
            call(0, 'DELETE', route, 204)
            call(0, 'HEAD', route, 404)
        return cursor == len(requests)
    except (AttributeError, IndexError, KeyError, StopIteration, TypeError, ValueError, SmokeFailure):
        return False
