"""Exercise staged and concurrent creation, name reuse, listing and view races."""

from uuid import UUID

from protocol.cross_node import OWNER, require
from . import catalog, commits, discovery, operators
from .catalog import rest
from .evidence import seeded_table_complete
from .smoke import SmokeFailure
from .warehouse_trace import WarehouseTrace, require_http_overlap


EXTRA = tuple(f'item_{i}' for i in range(6))


def table_body(data, name, suffix, *, staged=False):
    return {'name': name, 'stage-create': staged, 'location': data['location'] + '-' + suffix,
            'schema': {'type': 'struct', 'schema-id': 0, 'fields': [
                {'id': 1, 'name': 'id', 'required': False, 'type': 'long'},
                {'id': 2, 'name': 'value', 'required': False, 'type': 'string'}]},
            'properties': {OWNER: data['run_id'], 'source': suffix}}


def replace(ns, saved, version, client):
    value = discovery.view_version(ns, version)
    value['representations'][0]['sql'] += ' AND id <> ' + str(client)
    return {'expected-metadata-location': saved['metadata-location'],
            'requirements': [{'type': 'assert-view-uuid', 'uuid': saved['metadata']['view-uuid']}],
            'updates': [{'action': 'add-view-version', 'view-version': value},
                        {'action': 'set-current-view-version', 'view-version-id': version}]}


def race(nodes, data, path, label, operations):
    def submit(i):
        method, body = operations[i]
        node = nodes[i]
        url = f"{node.uri.rstrip('/')}/v1/{data['warehouse']}/namespaces/{path}"
        with node._session.request(method, url, json=body, allow_redirects=False, timeout=(5, 90)) as response:
            return dict(method=method, **catalog.response_receipt(response))

    calls = commits.overlap([lambda i=i: submit(i) for i in range(len(operations))])
    require_http_overlap(data['requests'][-len(calls):])
    data['races'][label] = calls
    return [c['status'] for c in calls]


def paginate(nodes, data, kind, expected):
    seen = []
    ns = data['namespace']
    params = {'pageSize': 2}
    for index in range(len(expected)):
        result = rest(nodes[index % 4], ns + '/' + kind, params=params)
        entries = result['identifiers']
        require(0 < len(entries) <= 2 and all(e['namespace'] == [ns] for e in entries), 'invalid catalog page')
        seen.extend(e['name'] for e in entries)
        if not result.get('next-page-token'):
            break
        params['pageToken'] = result['next-page-token']
    else:
        raise SmokeFailure('catalog page cursor never finished')
    require(sorted(seen) == sorted(expected), 'catalog pagination missed, duplicated or leaked a name')
    data['pages'][kind] = {'count': index + 1, 'names': seen}


def run(nodes, data):
    ns = data['namespace']
    tables = ns + '/tables'
    views = ns + '/views'
    view = views + '/view_a'
    candidate = tables + '/candidate'
    target = (ns, 'candidate')
    first, second, third, fourth = nodes
    catalog.seed(first, data)
    data.update(races={}, pages={}, removed_tables=[], removed_views=[])

    def cleanup():
        active = first.list_tables(ns)
        require((ns, 'events') in active, 'seed table disappeared')
        for name in sorted(item[1] for item in active if item != (ns, 'events')):
            require(name in ('candidate', *EXTRA), 'unrelated table in namespace')
            obj = first.load_table((ns, name))
            require(obj.properties.get(OWNER) == data['run_id'] and obj.location().startswith(data['location'] + '-'),
                    'foreign table in cleanup')
            first.drop_table((ns, name))
            require(not second.table_exists((ns, name)), 'removed table remained visible')
            data['removed_tables'].append(name)
        for entry in sorted(rest(first, views)['identifiers'], key=lambda v: v['name']):
            name = entry['name']
            require(entry['namespace'] == [ns] and name in ('view_a', *('v_' + n for n in EXTRA)),
                    'unrelated view in namespace')
            resource = views + '/' + name
            require(rest(first, resource)['metadata']['properties'][OWNER] == data['run_id'], 'foreign view in cleanup')
            rest(first, resource, 'DELETE', status=204)
            rest(second, resource, 'HEAD', status=404)
            data['removed_views'].append(name)

    with operators.managed_resource(data, 'auxiliary', cleanup) as mutate:
        staged = mutate(rest, first, tables, 'POST', table_body(data, 'candidate', 'staged', staged=True))
        require(staged['metadata']['properties'][OWNER] == data['run_id'], 'staged table lacks its owner')
        data['staged_uuid'] = staged['metadata']['table-uuid']
        for node in nodes:
            require(not node.table_exists(target) and node.list_tables(ns) == [(ns, 'events')],
                    'uncommitted table visible in the catalog')
        bodies = [table_body(data, 'candidate', 'writer' + str(i)) for i in range(2)]
        creation = mutate(race, nodes, data, tables, 'create', [('POST', b) for b in bodies])
        require(sorted(creation) == [200, 409], 'same-name creation failed to produce one winner')
        winner = bodies[creation.index(200)]
        table = third.load_table(target)
        require(table.location() == winner['location'] and all(table.properties[k] == v for k, v in winner['properties'].items())
                and not table.snapshots(), 'losing or staged table became visible')
        data['winner_uuid'] = str(table.metadata.table_uuid)
        row = {'id': 7, 'value': 'winner'}
        saved = dict(data, history=[], table_uuid=data['winner_uuid'], location=table.location())
        catalog.remember(saved, mutate(catalog.append, table, row), [row])
        catalog.check_history(catalog.load(fourth, saved, 'candidate'), saved)
        data['winning_snapshot'] = saved['history'][0]['id']
        occupied = dict(table_body(data, 'occupied', 'probe'), location=data['location'])
        mutate(rest, second, tables, 'POST', occupied, status=409)
        require(not third.table_exists((ns, 'occupied')), 'conflicting table location was registered')
        seed = catalog.load(first, data)
        metadata = catalog.owned_metadata(seed, data)
        pointer_path = candidate + '/metadata-location'
        pointer = rest(second, pointer_path)
        mutate(rest, third, pointer_path, 'PUT',
               {'metadata-location': metadata, 'version-token': pointer['version-token']}, status=400)
        missing = metadata.rsplit('/', 1)[0] + '/missing-' + data['run_id'] + '.metadata.json'
        mutate(rest, first, ns + '/register', 'POST',
               {'name': 'missing', 'metadata-location': missing}, status=400)
        require(not second.table_exists((ns, 'missing')) and rest(third, pointer_path) == pointer,
                'failed registration or pointer change modified a live table')
        catalog.check_history(catalog.load(first, saved, 'candidate'), saved)
        mutate(second.drop_table, target)
        require(not third.table_exists(target), 'candidate still visible after removal')
        mutate(rest, fourth, tables, 'POST', table_body(data, 'candidate', 'replacement'))
        fresh = first.load_table(target)
        data['replacement_uuid'] = str(fresh.metadata.table_uuid)
        require(len({data[k] for k in ('table_uuid', 'staged_uuid', 'winner_uuid', 'replacement_uuid')}) == 4
                and not fresh.snapshots() and fresh.location() == data['location'] + '-replacement',
                'new table reused a previous catalog identity or data')
        for i, name in enumerate(EXTRA):
            mutate(rest, nodes[i % 4], tables, 'POST', table_body(data, name, name))
            body = {'name': 'v_' + name, 'schema': {'schema-id': 0, 'type': 'struct',
                    'fields': [{'id': 1, 'name': 'id', 'type': 'long', 'required': True}]},
                    'properties': {OWNER: data['run_id']}, 'view-version': discovery.view_version(ns, 1)}
            mutate(rest, nodes[i % 4], views, 'POST', body)
        mutate(discovery.create_view, first, data)
        paginate(nodes, data, 'tables', ('events', 'candidate', *EXTRA))
        paginate(nodes, data, 'views', ('view_a', *('v_' + n for n in EXTRA)))
        original = rest(second, view)
        updates = [replace(ns, original, 2, i) for i in (0, 1)]
        statuses = mutate(race, nodes, data, view, 'replace', [('POST', b) for b in updates] + [('HEAD', None)])
        require(sorted(statuses[:2]) == [200, 409] and statuses[2] == 204, 'view replacement was not exclusive')
        after = rest(fourth, view)
        expected = updates[statuses.index(200)]['updates'][0]['view-version']
        require(after['metadata']['current-version-id'] == 2 and after['metadata']['versions'] ==
                original['metadata']['versions'] + [expected] and after['metadata']['view-uuid'] ==
                original['metadata']['view-uuid'], 'concurrent replacements published an incorrect view history')
        data['view_uuid'] = after['metadata']['view-uuid']
        data['winning_sql'] = expected['representations'][0]['sql']
        outcomes = mutate(race, nodes, data, view, 'remove', [('DELETE', None), ('POST', replace(ns, after, 3, 0))])
        require(outcomes[0] == 204 and outcomes[1] in (200, 404, 409), 'unexpected delete and replace result')
        rest(third, view, 'HEAD', status=404)
        rest(fourth, view, status=404)
        require('view_a' not in [v['name'] for v in rest(first, views)['identifiers']], 'deleted view was republished')
        commits.readback(nodes, data)
    validate(data)


def validate(data):
    require(len({str(UUID(data[k])) for k in ('table_uuid', 'staged_uuid', 'winner_uuid', 'replacement_uuid', 'view_uuid')})
            == 5 and data['winning_snapshot'] > 0, 'reused identity or missing write')
    for label, methods in [('create', ['POST', 'POST']), ('replace', ['POST', 'POST', 'HEAD']),
                           ('remove', ['DELETE', 'POST'])]:
        calls = data['races'][label]
        statuses = [r['status'] for r in calls]
        require([r['method'] for r in calls] == methods
                and 0 < max(r['start_ns'] for r in calls) < min(r['end_ns'] for r in calls), 'calls did not overlap')
        if label == 'remove':
            require(statuses[0] == 204 and statuses[1] in (200, 404, 409), 'view removal was not acknowledged')
        else:
            require(sorted(statuses[:2]) == [200, 409] and statuses[2:] == ([204] if label == 'replace' else []),
                    'concurrent writers did not produce one visible resource')
    winner = next(i for i, r in enumerate(data['races']['replace']) if r['status'] == 200)
    require(data['winning_sql'] == f'SELECT id FROM events WHERE id >= 2 AND id <> {winner}', 'wrong view definition')
    for kind, expected, removed in (('tables', ['candidate', 'events', *EXTRA], ['candidate', *EXTRA]),
                                   ('views', ['view_a', *('v_' + n for n in EXTRA)], ['v_' + n for n in EXTRA])):
        pages = data['pages'][kind]
        require(len(expected) <= 2 * pages['count'] <= 2 * len(expected) and sorted(pages['names']) == sorted(expected)
                and data['removed_' + kind] == removed, 'incomplete pagination or cleanup')


def complete(data, requests):
    try:
        if (not seeded_table_complete(data, requests, 'namespace-races', 1) or data['requests'] != requests
                or data['operator_cleanup'] != {'auxiliary': 'passed'}):
            return False
        validate(data)
        trace = WarehouseTrace(data, requests)
        call = trace.call
        table, view = trace.tables + '/candidate', trace.view

        def contest(key, route):
            calls = data['races'][key]
            for i in trace.group(range(len(calls))):
                rec = calls[i]
                require(requests[trace.at]['request_id'] == rec['request_id'], 'missing contest receipt')
                error = 'AlreadyExistsException' if key == 'create' and rec['status'] == 409 else None
                payload = table_body(data, 'candidate', 'writer' + str(i)) if key == 'create' else None
                call(i, rec['method'], route, rec['status'], body=payload, error_type=error)

        trace.seed()
        call(0, 'POST', trace.tables, body=table_body(data, 'candidate', 'staged', staged=True))
        for i in range(4):
            call(i, 'HEAD', table, 404)
            call(i, 'GET', trace.tables)
        contest('create', trace.tables)
        call(2, 'GET', table)
        call(2, 'POST', table)
        call(3, 'GET', table)
        call(1, 'POST', trace.tables, 409, error_type='AlreadyExistsException')
        call(2, 'HEAD', trace.tables + '/occupied', 404)
        call(0, 'GET', trace.table)
        call(1, 'GET', table + '/metadata-location')
        call(2, 'PUT', table + '/metadata-location', 400)
        call(0, 'POST', trace.ns + '/register', 400)
        call(1, 'HEAD', trace.tables + '/missing', 404)
        call(2, 'GET', table + '/metadata-location')
        call(0, 'GET', table)
        call(1, 'DELETE', table, 204)
        call(2, 'HEAD', table, 404)
        call(3, 'POST', trace.tables, body=table_body(data, 'candidate', 'replacement'))
        call(0, 'GET', table)
        for i, name in enumerate(EXTRA):
            call(i % 4, 'POST', trace.tables, body=table_body(data, name, name))
            call(i % 4, 'POST', trace.views)
        call(0, 'POST', trace.views)
        call(0, 'GET', view)
        for kind in ('tables', 'views'):
            for i in range(data['pages'][kind]['count']):
                call(i % 4, 'GET', trace.ns + '/' + kind)
        call(1, 'GET', view)
        contest('replace', view)
        call(3, 'GET', view)
        contest('remove', view)
        call(2, 'HEAD', view, 404)
        call(3, 'GET', view, 404)
        call(0, 'GET', trace.views)
        trace.readback()
        for kind in ('tables', 'views'):
            call(0, 'GET', trace.ns + '/' + kind)
            for name in data['removed_' + kind]:
                path = trace.ns + '/' + kind + '/' + name
                call(0, 'GET', path)
                call(0, 'DELETE', path, 204)
                call(1, 'HEAD', path, 404)
        trace.cleanup()
        return trace.at == len(requests)
    except (IndexError, TypeError, AttributeError, KeyError, StopIteration, ValueError, SmokeFailure):
        return False
