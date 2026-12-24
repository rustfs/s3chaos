"""Read namespace pages across nodes while creating, dropping and populating namespaces."""

from uuid import UUID

from protocol.cross_node import OWNER, require
from . import catalog, commits, namespace_races, operators
from .evidence import seeded_table_complete
from .smoke import SmokeFailure
from .warehouse_trace import WarehouseTrace, require_http_overlap


def names(data):
    base = data['namespace']
    return [base + suffix for suffix in ('', '_a', '_b', '_c', '_z')]


def creation(data, name):
    return {'namespace': [name], 'properties': {OWNER: data['run_id'], 'marker': name}}


def operations(data, contest):
    _, stable, parent, old, new = names(data)
    if contest == 'drop':
        path = '/' + stable + '/tables/events'
        return [('DELETE', path, None), ('POST', path, data['intent']['payload']), ('HEAD', path, None)]
    if contest == 'membership':
        return [('POST', '', creation(data, new)), ('DELETE', '/' + old, None),
                ('HEAD', '/' + new, None), ('HEAD', '/' + old, None)]
    return [('DELETE', '/' + parent, None), ('POST', '/' + parent + '/tables',
            namespace_races.table_body(data, 'candidate', 'child'))]


def url(node, data):
    return f"{node.uri.rstrip('/')}/v1/{data['warehouse']}/namespaces"


def outcome(contest, calls):
    statuses = [c['status'] for c in calls]
    require(min(c['start_ns'] for c in calls) > 0 and max(c['start_ns'] for c in calls) < min(c['end_ns'] for c in calls),
            'namespace operations were serial')
    if contest == 'membership':
        require(len(calls) == 4 and statuses[:2] == [200, 204] and set(statuses[2:]) <= {204, 404},
                'unexpected namespace change or concurrent existence response')
        return
    if contest == 'drop':
        require(len(calls) == 3 and statuses[0] == 204 and statuses[2] in (204, 404)
                and (statuses[1], calls[1].get('error_type')) in ((200, None), (404, 'NoSuchTableException'),
                  (404, 'NoSuchResourceException'), (409, 'CommitFailedException')), 'unexpected drop and commit result')
        return statuses[1] == 200
    if statuses == [204, 404]:
        require(calls[1]['error_type'] in ('NoSuchNamespaceException', 'NoSuchResourceException'),
                'table creation was not rejected for a missing namespace')
        return False
    require(statuses == [409, 200] and calls[0]['error_type'] == 'NamespaceNotEmptyException',
            'table creation and parent removal were not mutually exclusive')
    return True


def compete(nodes, data, contest):
    def send(index, method, path, payload):
        node = nodes[index]
        with node._session.request(method, url(node, data) + path, json=payload,
                                   allow_redirects=False, timeout=(5, 90)) as reply:
            receipt = catalog.response_receipt(reply)
            if contest == 'drop' and method == 'POST' and reply.status_code == 200:
                result = reply.json()['metadata']
                receipt.update(snapshot=result['current-snapshot-id'], table_uuid=result['table-uuid'])
            return receipt

    jobs = operations(data, contest)
    calls = commits.overlap([lambda i=i, job=job: send(i, *job) for i, job in enumerate(jobs)])
    data[contest] = calls
    require_http_overlap(data['requests'][-len(jobs):])
    return outcome(contest, calls)


def check_pages(data, key):
    nameset = names(data)
    pages = data[key]
    observed = [p for p in pages if p is not None]
    require(0 < len(pages) <= 256 and len(set(observed)) == len(observed) and set(observed) <= set(nameset),
            'duplicated or unrelated namespace in recorded pages')
    if key == 'during_churn':
        require(set(nameset[:3]) <= set(observed) and 0 < data['boundary'] < len(pages)
                and pages[data['boundary'] - 1] == nameset[0] and nameset[-1] not in pages[:data['boundary']],
                'the live scan skipped a stable namespace or did not span concurrent changes')
    else:
        require(sorted(observed) == nameset[:3] + nameset[-1:], 'fresh scan returned stale namespace membership')


def pages(nodes, data, key, mutate):
    members = names(data)
    observed = data[key] = []
    params = {'pageSize': 1}
    for i in range(256):
        node = nodes[i % 4]
        with node._session.get(url(node, data), params=params, allow_redirects=False, timeout=(5, 90)) as reply:
            require(reply.status_code == 200, 'namespace page failed')
            page = reply.json()
        entries = page['namespaces']
        require(len(entries) <= 1, 'namespace page exceeded the requested size')
        name = entries[0][0] if entries and len(entries[0]) == 1 else None
        observed.append(name if name in members else None)
        token = page.get('next-page-token')
        if key == 'during_churn' and name == members[0]:
            require(token and 'boundary' not in data, 'missing continuation before the namespace changes')
            data['boundary'] = len(observed)
            mutate(compete, nodes, data, 'membership')
        if not token:
            break
        params['pageToken'] = token
    else:
        raise SmokeFailure('namespace pagination did not finish')
    check_pages(data, key)


def child(node, data, ns):
    table = node.load_table((ns, 'candidate'))
    require(table.properties.get(OWNER) == data['run_id'] and table.properties.get('source') == 'child'
            and table.location() == data['location'] + '-child' and not table.snapshots(), 'unrelated child table')
    found = str(table.metadata.table_uuid)
    require(found != data['table_uuid'] and found == data.setdefault('child_id', found), 'child table identity changed')


def check_drop(data):
    ns = names(data)[1]
    original, fresh = data['old_table'], data['new_table']
    for entry, label, number in ((original, 'original', 1), (fresh, 'replacement', 2)):
        snap, = entry['history']
        (file, count), = snap['files'].items()
        require(entry['namespace'] == ns and entry['location'] == data['location'] + '-' + label
                and entry['run_id'] == data['run_id'] and entry['warehouse'] == data['warehouse']
                and str(UUID(entry['table_uuid'])) == entry['table_uuid'] and snap['id'] > 0 and snap['parent'] is None
                and snap['rows'] == [{'id': number, 'value': label}] and count == 1
                and file.startswith(entry['location'] + '/data/') and '..' not in file and file.endswith('.parquet'),
                'wrong original or replacement history')
    require(len({x['table_uuid'] for x in (data, original, fresh)}) == 3, 'table UUID reused after deletion')
    commits.validate_replay(dict(original, replay=data['intent'], phase='racing'))
    snapshot = data['intent']['payload']['updates'][0]['snapshot']['snapshot-id']
    require(len({original['history'][0]['id'], fresh['history'][0]['id'], snapshot}) == 3,
            'replacement inherited an old snapshot')
    if outcome('drop', data['drop']):
        reply = data['drop'][1]
        require(reply['snapshot'] == snapshot and reply['table_uuid'] == original['table_uuid'],
                'commit succeeded against the wrong identity')


def drop_during_commit(nodes, data, mutate):
    first, second, third, fourth = nodes
    ns = names(data)[1]
    target = ns, 'events'
    path = ns + '/tables/events'

    def create(node, key, label, number):
        case = data[key] = dict(namespace=ns, run_id=data['run_id'], warehouse=data['warehouse'],
                                location=data['location'] + '-' + label, history=[])
        table = mutate(catalog.create, node, case)
        require(not table.snapshots(), 'newly created table has snapshots')
        row = {'id': number, 'value': label}
        catalog.remember(case, mutate(catalog.append, table, row), [row])
        return case

    original = create(first, 'old_table', 'original', 1)
    with commits.loaded(second, original) as table:
        catalog.check_history(table, original)
        data['intent'] = mutate(commits.prepare, table, 'append', 70)
    require(fourth.table_exists(target), 'original table missing before concurrent delete')
    mutate(compete, nodes, data, 'drop')
    for node in nodes:
        require(not node.table_exists(target) and not node.list_tables(ns), 'removed table remained visible')
        catalog.rest(node, path, status=404)
    fresh = create(third, 'new_table', 'replacement', 2)
    reply = mutate(catalog.rest, fourth, path, 'POST', data['intent']['payload'], status=409)
    require(reply['error']['type'] == 'CommitFailedException', 'unexpected stale commit rejection')
    for node in nodes:
        with commits.loaded(node, fresh) as table:
            catalog.check_history(table, fresh)
    check_drop(data)


def run(nodes, data):
    first, second, third, fourth = nodes
    _, stable, parent, old, new = names(data)
    catalog.seed(first, data)

    def cleanup():
        for ns in (stable, parent, old, new):
            if not first.namespace_exists(ns):
                continue
            require(first.load_namespace_properties(ns) == creation(data, ns)['properties'], 'unrelated namespace')
            for target in first.list_tables(ns):
                if target == (stable, 'events'):
                    current = data['new_table'] if 'new_table' in data else data['old_table']
                    catalog.load(first, current)
                else:
                    require(target == (parent, 'candidate'), 'unrecognized child table')
                    child(first, data, parent)
                first.drop_table(target)
                require(not second.table_exists(target), 'child table remained after removal')
            first.drop_namespace(ns)
            require(not second.namespace_exists(ns), 'auxiliary namespace remained after removal')

    with operators.managed_resource(data, 'namespaces', cleanup) as mutate:
        for i, ns in enumerate((stable, parent, old)):
            mutate(nodes[i].create_namespace, ns, creation(data, ns)['properties'])
        require(third.namespace_exists(old) and not fourth.namespace_exists(new), 'wrong initial membership')
        pages(nodes, data, 'during_churn', mutate)
        pages(nodes, data, 'after', mutate)
        for node in nodes:
            require(node.namespace_exists(new) and not node.namespace_exists(old)
                    and node.load_namespace_properties(new) == creation(data, new)['properties'],
                    'membership and property readback disagree')
            catalog.rest(node, old, status=404)
        retained = mutate(compete, nodes, data, 'child')
        for node in nodes:
            require(node.namespace_exists(parent) == node.table_exists((parent, 'candidate')) == retained,
                    'child and parent have different visibility')
            if retained:
                require(node.list_tables(parent) == [(parent, 'candidate')], 'missing acknowledged table')
                child(node, data, parent)
            else:
                catalog.rest(node, parent + '/tables/candidate', status=404)
        drop_during_commit(nodes, data, mutate)
        commits.readback(nodes, data)


def check_contest(trace, data, key):
    calls = data[key]
    jobs = operations(data, key)
    retained = outcome(key, calls)
    for i in trace.group(range(len(jobs))):
        reply = calls[i]
        method, path, body = jobs[i]
        r = trace.requests[trace.at]
        require(r['request_id'] == reply['request_id'] and r.get('error_type') == reply.get('error_type'),
                'wrong competing namespace request')
        trace.call(i, method, trace.root + path, reply['status'], body=body, error_type=reply.get('error_type'))
    return retained


def complete(data, history):
    try:
        if (not seeded_table_complete(data, history, 'namespace-churn', 1) or data['requests'] != history
                or data['operator_cleanup'] != {'namespaces': 'passed'}):
            return False
        trace = WarehouseTrace(data, history)
        call, root = trace.call, trace.root
        trace.seed()
        _, stable, parent, old, new = [root + '/' + name for name in names(data)]
        candidate = parent + '/tables/candidate'
        for i, ns in enumerate(names(data)[1:4]):
            call(i, 'POST', root, body=creation(data, ns))
        call(2, 'HEAD', old, 204)
        call(3, 'HEAD', new, 404)
        for key in ('during_churn', 'after'):
            check_pages(data, key)
            for i in range(len(data[key])):
                call(i % 4, 'GET', root)
                if key == 'during_churn' and i + 1 == data['boundary']:
                    check_contest(trace, data, 'membership')
        for i in range(4):
            call(i, 'HEAD', new, 204)
            call(i, 'HEAD', old, 404)
            call(i, 'GET', new)
            call(i, 'GET', old, 404, error_type='NoSuchNamespaceException')
        retained = check_contest(trace, data, 'child')
        if retained:
            require(str(UUID(data['child_id'])) == data['child_id'] != data['table_uuid'], 'invalid retained child')
        else:
            require('child_id' not in data, 'parent and child both succeeded')
        for i in range(4):
            call(i, 'HEAD', parent, 204 if retained else 404)
            call(i, 'HEAD', candidate, 204 if retained else 404)
            if retained:
                call(i, 'GET', parent + '/tables')
                call(i, 'GET', candidate)
            else:
                call(i, 'GET', candidate, 404, error_type='NoSuchTableException')
        check_drop(data)
        events = stable + '/tables/events'
        call(0, 'POST', stable + '/tables')
        call(0, 'GET', events)
        call(0, 'POST', events)
        call(1, 'GET', events)
        call(3, 'HEAD', events, 204)
        check_contest(trace, data, 'drop')
        for i in range(4):
            call(i, 'HEAD', events, 404)
            call(i, 'GET', stable + '/tables')
            call(i, 'GET', events, 404, error_type='NoSuchTableException')
        call(2, 'POST', stable + '/tables')
        call(2, 'GET', events)
        call(2, 'POST', events)
        call(3, 'POST', events, 409, body=data['intent']['payload'])
        for i in range(4):
            call(i, 'GET', events)
        trace.readback()
        for path in (stable, parent, old, new):
            if path == old or (path == parent and not retained):
                call(0, 'HEAD', path, 404)
                continue
            call(0, 'HEAD', path, 204)
            call(0, 'GET', path)
            call(0, 'GET', path + '/tables')
            if path in (stable, parent):
                table = events if path == stable else candidate
                call(0, 'GET', table)
                call(0, 'DELETE', table, 204)
                call(1, 'HEAD', table, 404)
            call(0, 'DELETE', path, 204)
            call(1, 'HEAD', path, 404)
        trace.cleanup()
        return trace.at == len(history)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure):
        return False
