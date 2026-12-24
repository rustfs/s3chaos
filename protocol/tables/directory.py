"""Build two independent Iceberg table directories while changing their source inventories."""

from contextlib import contextmanager
import re
from time import time_ns
from uuid import UUID

from protocol.cross_node import OWNER, require
from . import catalog, commits, discovery, heartbeat, namespace_races, operators
from .buckets import finish_mutation
from .catalog import rest
from .evidence import checksum, seeded_table_complete
from .smoke import SmokeFailure
from .warehouse_trace import WarehouseTrace, require_http_overlap, run_pair


def status(node, phase):
    result = rest(node, 'directory', warehouse=True)
    require(result['phase'] == phase and result['scanned_objects'] == result['removed_candidates'] == 0,
            'a progress read changed directory state')


@contextmanager
def active(nodes, fixture, key):
    def stop():
        response = rest(nodes[3], 'directory', 'DELETE', warehouse=True)
        require(response['phase'] is None, 'directory remained active')
        status(nodes[0], None)
        status(nodes[2], None)

    with operators.managed_resource(fixture, key, stop) as mutate:
        started = mutate(rest, nodes[0], 'directory', 'POST', warehouse=True)
        require(started['phase'] == 'building' and started['scanned_objects'] == 0,
                'directory did not start an empty scan')
        status(nodes[1], 'building')
        yield mutate


def validate_progress(calls, *, large=False):
    require(0 < len(calls) <= 32 and any(c['phase'] == 'ready' for c in calls[-2:])
            and all(c['phase'] in ('building', 'ready') and type(c['scanned_objects']) is int
                    and 0 <= c['scanned_objects'] <= 128 and 0 <= c['removed_candidates'] <= c['scanned_objects']
                    for c in calls) and sum(c['scanned_objects'] for c in calls) > 0,
            'directory did not finish a bounded scan')
    if large:
        require(sum(c['phase'] == 'building' and c['scanned_objects'] == 128 for c in calls) >= 2
                and sum(c['scanned_objects'] for c in calls) >= 4 * PER_NAMESPACE * len(KINDS),
                'directory rebuild omitted full catalog pages')
    for pair in zip(calls[::2], calls[1::2], strict=True):
        require(max(c['start_ns'] for c in pair) < min(c['end_ns'] for c in pair),
                'directory advance requests did not overlap')


def advance(nodes, fixture, mutate, key):
    def advance_page(i):
        result = rest(nodes[i], 'directory', 'POST', warehouse=True)
        return {k: result[k] for k in ('phase', 'scanned_objects', 'removed_candidates')}

    calls = fixture[key] = []
    for _ in range(16):
        pair = mutate(commits.overlap, [lambda: advance_page(0), lambda: advance_page(1)])
        calls.extend(pair)
        if any(item['phase'] == 'ready' for item in pair):
            break
    validate_progress(calls, large=key == 'rebuild')
    status(nodes[2], 'ready')
    status(nodes[3], 'ready')


def inspect(nodes, fixture, name):
    ns = fixture['namespace']
    absent = 'renamed' if name == 'events' else 'events'
    for node in nodes:
        require(node.list_tables(ns) == [(ns, name)] and not node.table_exists((ns, absent)),
                'directory exposed an obsolete table name')
        catalog.check_history(catalog.load(node, fixture, name), fixture)


def transient(nodes, fixture):
    """A temporary table must not inherit the seeded table's maintenance policy or jobs."""
    ns = fixture['namespace'] + '_other'
    work = dict(fixture, table_uuid=None, namespace=ns, location=fixture['location'] + '-other', history=[])
    target = (ns, 'events')
    main = fixture['namespace'] + '/tables/events/maintenance/'
    other = ns + '/tables/events/maintenance/'

    def drop():
        if nodes[0].namespace_exists(ns):
            require(nodes[0].load_namespace_properties(ns).get(OWNER) == fixture['run_id'], 'foreign secondary namespace')
            if nodes[0].table_exists(target):
                catalog.verify_empty_child(nodes[0], work, fixture['table_uuid'])
                nodes[0].drop_table(target)
                require(not nodes[2].list_tables(ns), 'deleted table still listed while indexing')
            nodes[0].drop_namespace(ns)
            require(not nodes[3].namespace_exists(ns), 'secondary namespace remained after drop')

    with operators.managed_resource(fixture, 'other', drop) as mutate:
        mutate(nodes[1].create_namespace, ns, {OWNER: fixture['run_id']})
        mutate(catalog.create, nodes[1], work)
        require(work['table_uuid'] != fixture['table_uuid'] and nodes[3].list_tables(ns) == [target],
                'new table was missing or inherited another identity')
        fixture['other_uuid'] = work['table_uuid']
        default = rest(nodes[0], other + 'config')
        override = dict(default, **{'background-enabled': False, 'delete-enabled': False,
                                    'worker-paused': not default['worker-paused']})
        mutate(rest, nodes[2], main + 'config', 'PUT', override)
        require(rest(nodes[1], main + 'config') == override and rest(nodes[3], other + 'config') == default,
                'table policy leaked across namespaces')
        job = mutate(rest, nodes[0], main + 'metadata', 'POST', {})
        fixture['job'] = heartbeat.completion(job)
        route = 'jobs/' + fixture['job']['job']
        denied = rest(nodes[2], other + route, status=400)
        require(denied['error']['type'] == 'BadRequestException' and 'maintenance job not found' in denied['error']['message']
                and 'job' not in denied, 'cross-table lookup did not report a missing maintenance job')
        fixture['other_job'] = 'maintenance job not found'
        require(rest(nodes[3], main + route) == job, 'job lookup through another table changed the original')


def rename_body(ns, source, destination):
    return {key: {'namespace': [ns], 'name': name}
            for key, name in (('source', source), ('destination', destination))}


def rename(node, fixture, source, destination):
    path = f"{node.uri.rstrip('/')}/v1/{fixture['warehouse']}/tables/rename"
    body = rename_body(fixture['namespace'], source, destination)
    with node._session.post(path, json=body, allow_redirects=False, timeout=(5, 90)) as reply:
        require(reply.status_code == 204, 'table rename failed while changing the directory')
    return {}


# Two complete 128-object directory scans are required before the final page.
NAMESPACES = 16
PER_NAMESPACE = 34
KINDS = ('tables', 'views')
RENAMED = 'renamed_01'


def namespace(fixture, index):
    return fixture['namespace'] + f'_batch_{index:02}'


def members(kind, changed):
    result = [f'{kind[:-1]}_{n:02}' for n in range(PER_NAMESPACE)]
    if changed:
        result.pop(2)
        if kind == 'tables':
            result[1] = RENAMED
    return sorted(result)


def definition(fixture, ns, kind, name):
    if kind == 'tables':
        original = 'table_01' if name == RENAMED else name
        return namespace_races.table_body(fixture, original, ns + '_' + original)
    version = discovery.view_version(ns, 1)
    version['timestamp-ms'] = fixture['bulk']['timestamp']
    version['representations'][0]['sql'] = f"SELECT id FROM table_00 WHERE id >= {int(name[-2:])}"
    return {'name': name, 'schema': {'schema-id': 0, 'type': 'struct',
            'fields': [{'id': 1, 'name': 'id', 'required': False, 'type': 'long'}]},
            'properties': {OWNER: fixture['run_id'], 'source': ns + '_' + name}, 'view-version': version}


def original_path(ns, kind, name):
    return '/'.join((ns, kind, 'table_01' if name == RENAMED else name))


def identity(fixture, ns, kind, name, result):
    expected = definition(fixture, ns, kind, name)
    metadata = result['metadata']
    require(all(metadata['properties'].get(k) == v for k, v in expected['properties'].items()),
            'unrelated catalog entry or wrong namespace')
    if kind == 'tables':
        require(metadata['location'] == expected['location'] and not metadata.get('snapshots'),
                'table location changed or the generated empty table gained data')
    else:
        require(metadata['versions'] == [expected['view-version']] and metadata['current-version-id'] == 1,
                'the generated view lost its definition')
    identifier = metadata[kind[:-1] + '-uuid']
    require(str(UUID(identifier)) == identifier, 'invalid catalog identity')
    return identifier


def create_many(nodes, fixture, requests, mutate):
    batch = fixture['bulk']
    props = {OWNER: fixture['run_id']}
    for start in range(0, NAMESPACES, 4):
        def create(i):
            nodes[i].create_namespace(namespace(fixture, start + i), props)
            return {}
        mutate(commits.overlap, [lambda i=i: create(i) for i in range(4)])
        require_http_overlap(requests[-4:])
    for kind in KINDS:
        for name in members(kind, False):
            def add(i):
                ns = namespace(fixture, i)
                result = rest(nodes[i], ns + '/' + kind, 'POST', definition(fixture, ns, kind, name))
                return dict(path=original_path(ns, kind, name), uuid=identity(fixture, ns, kind, name, result))

            receipts = mutate(commits.overlap, [lambda i=i: add(i) for i in range(4)])
            require_http_overlap(requests[-4:])
            for receipt in receipts:
                batch['created'][receipt['path']] = receipt['uuid']


def page_members(nodes, fixture, group, label, start, ns=None, kind=None):
    pages = fixture['bulk']['pages'][label + '/' + group] = []
    params = {'pageSize': 8 if ns else 4}
    for i in range(64):
        node = nodes[(start + i) % 4]
        if ns:
            response = rest(node, group, params=params)
            entries = response['identifiers']
            require(all(e['namespace'] == [ns] for e in entries), 'page returned a different namespace')
            names = [e['name'] for e in entries]
        else:
            url = node.uri.rstrip('/') + '/v1/' + fixture['warehouse'] + '/namespaces'
            with node._session.get(url, params=params, allow_redirects=False, timeout=(5, 90)) as reply:
                require(reply.status_code == 200, 'namespace page failed')
                response = reply.json()
            require(all(len(n) == 1 for n in response['namespaces']), 'unexpected nested namespace')
            names = [n[0] for n in response['namespaces']]
        token = response.get('next-page-token')
        pages.append(dict(names=names, cursor=checksum(params.get('pageToken')), next=checksum(token or None)))
        if not token:
            break
        params['pageToken'] = token
    else:
        raise SmokeFailure('inventory cursor did not finish')
    return validate_pages(fixture, label, group, kind)


def validate_pages(fixture, label, group, kind):
    pages = fixture['bulk']['pages'][label + '/' + group]
    changed = label in ('deleted', 'again')
    if kind:
        expected = members(kind, changed)
    else:
        expected = [fixture['namespace']] + [namespace(fixture, i) for i in range(NAMESPACES - (4 if changed else 0))]
    cursor = checksum(None)
    seen, tokens = [], set()
    for page in pages:
        require(page['cursor'] == cursor and cursor not in tokens and re.fullmatch('[a-f0-9]{64}', page['next'])
                and 0 < len(page['names']) <= (8 if kind else 4), 'invalid or missing catalog page')
        tokens.add(cursor)
        cursor = page['next']
        seen.extend(page['names'])
    require(cursor == checksum(None) and sorted(seen) == expected, 'page leaked, repeated or omitted a generated name')
    return seen


def read_members(nodes, fixture, label, lane, kind, offset, *, load=False):
    ns = namespace(fixture, lane)
    group = ns + '/' + kind
    names = page_members(nodes, fixture, group, label, offset, ns, kind)
    if load:
        ids = fixture['bulk']['loads'][label + '/' + group] = []
        for i, name in enumerate(names):
            node = nodes[(offset + i + 1) % 4]
            result = rest(node, group + '/' + name)
            identifier = identity(fixture, ns, kind, name, result)
            require(identifier == fixture['bulk']['created'][original_path(ns, kind, name)],
                    'listing and individual load disagree')
            ids.append(identifier)


def observe(nodes, fixture, label):
    path = fixture['namespace'] + '/tables/events/maintenance/jobs/'
    node = nodes[0 if label == 'before' else 3]
    current = rest(node, path + 'current')
    require(heartbeat.completion(current) == fixture['job'] and rest(node, path + 'latest') == current
            and rest(node, path + fixture['job']['job']) == current, 'directory reads changed the maintenance job')
    fixture['bulk'][label] = checksum(current)


def probe(nodes, fixture, mutate):
    observe(nodes, fixture, 'before')
    for i in range(8):
        status(nodes[i % 4], 'ready')
    page_members(nodes, fixture, 'namespaces', 'indexed', 1)
    for i in range(4):
        for kind in KINDS:
            read_members(nodes, fixture, 'indexed', i, kind, i + 1, load=True)
    observe(nodes, fixture, 'after')
    require(fixture['bulk']['before'] == fixture['bulk']['after'], 'maintenance report changed after repeated queries')
    for i in range(4):
        ns = namespace(fixture, i)
        mutate(rename, nodes[i], dict(fixture, namespace=ns), 'table_01', RENAMED)
        rest(nodes[(i + 1) % 4], ns + '/tables/table_01', 'HEAD', status=404)
        for kind in KINDS:
            path = ns + '/' + kind + '/' + kind[:-1] + '_02'
            mutate(rest, nodes[i], path, 'DELETE', status=204)
            read_members(nodes, fixture, 'deleted', i, kind, i)
            rest(nodes[(i + 1) % 4], path, 'HEAD', status=404)
            rest(nodes[(i + 2) % 4], path, status=404)
            read_members(nodes, fixture, 'again', i, kind, i + 2, load=True)
    for i in range(4):
        ns = namespace(fixture, NAMESPACES - 4 + i)
        require(nodes[i].load_namespace_properties(ns) == {OWNER: fixture['run_id']}, 'unexpected namespace owner')
        mutate(nodes[i].drop_namespace, ns)
        require(not nodes[(i + 1) % 4].namespace_exists(ns), 'deleted namespace remained visible')
    page_members(nodes, fixture, 'namespaces', 'again', 2)


def remove_many(nodes, fixture):
    failures = []
    for i in range(NAMESPACES):
        try:
            remove_namespace(nodes, fixture, i)
        except Exception as exc:
            failures.append((i, type(exc).__name__))
    require(not failures, f'Bulk namespace cleanup failures: {failures}')


def remove_namespace(nodes, fixture, i):
    ns = namespace(fixture, i)
    node = nodes[i % 4]
    if not node.namespace_exists(ns):
        return
    require(node.load_namespace_properties(ns) == {OWNER: fixture['run_id']}, 'foreign bulk namespace')
    for kind in reversed(KINDS):
        group = ns + '/' + kind
        listing = rest(node, group, params={'pageSize': 100})
        require(not listing.get('next-page-token'), 'unexpected extra inventory during cleanup')
        for entry in sorted(listing['identifiers'], key=lambda item: item['name']):
            name = entry['name']
            require(i < 4 and entry['namespace'] == [ns]
                    and name in set(members(kind, False) + members(kind, True)), 'unrecognized catalog entry')
            path = group + '/' + name
            identifier = identity(fixture, ns, kind, name, rest(node, path))
            require(identifier == fixture['bulk']['created'].get(original_path(ns, kind, name), identifier),
                    'unexpected identity during cleanup')
            rest(node, path, 'DELETE', status=204)
    node.drop_namespace(ns)
    require(not nodes[(i + 1) % 4].namespace_exists(ns), 'bulk namespace remained after cleanup')


def exercise(first, peer, main, other, requests):
    def backfill():
        rest(first[0], 'warehouse-index/backfill', 'POST', warehouse=True, status=204)
        return {}

    with finish_mutation():
        backup = rest(first[0], 'backup', 'POST', {}, warehouse=True)
    main['backup_id'] = backup['backup_id']
    request = {'backup-id': main['backup_id']}
    rest(peer[1], 'backup/export', 'POST', request, warehouse=True, status=404)
    require(rest(first[2], 'backup/export', 'POST', request, warehouse=True)['backup_id'] == main['backup_id'],
            'peer export changed the saved backup')
    with active(peer, other, 'initial') as advance_peer:
        with active(first, main, 'initial') as mutate:
            transient(first, main)
            main['rename_and_backfill'] = mutate(commits.overlap, [
                backfill, lambda: rename(first[1], main, 'events', 'renamed')])
            advance(first, main, mutate, 'initial')
            inspect(first, main, 'renamed')
            status(peer[3], 'building')
        with finish_mutation():
            rename(first[1], main, 'renamed', 'events')
        status(peer[0], 'building')
        advance(peer, other, advance_peer, 'initial')
        inspect(peer, other, 'events')
        main['bulk'] = dict(created={}, pages={}, loads={}, timestamp=time_ns() // 1_000_000)
        with operators.managed_resource(main, 'bulk', lambda: remove_many(first, main)) as mutate:
            create_many(first, main, requests, mutate)
            check_roster(main)
            page_members(first, main, 'namespaces', 'seeded', 0)
            for i in range(4):
                for kind in KINDS:
                    read_members(first, main, 'seeded', i, kind, i)
            with active(first, main, 'rebuild') as rebuild:
                advance(first, main, rebuild, 'rebuild')
                inspect(first, main, 'events')
                status(peer[1], 'ready')
                probe(first, main, mutate)
        status(peer[2], 'ready')
    for nodes, fixture in ((first, main), (peer, other)):
        status(nodes[1], None)
        commits.readback(nodes, fixture)


def run(state, peer, cleanup):
    run_pair(state, peer, cleanup, lambda *args: exercise(*args, state['requests']))


def check_roster(fixture):
    batch = fixture['bulk']
    names = [original_path(namespace(fixture, i), kind, name)
             for i in range(4) for kind in KINDS for name in members(kind, False)]
    ids = list(batch['created'].values())
    require(type(batch['timestamp']) is int and batch['timestamp'] > 0
            and set(names) == set(batch['created']) and len(set(ids)) == len(names)
            and not set(ids).intersection((fixture['table_uuid'], fixture['other_uuid']))
            and all(str(UUID(value)) == value for value in ids), 'missing or duplicate table/view identity')


class InventoryTrace:
    def __init__(self, trace, fixture):
        self.trace, self.fixture = trace, fixture
        self.batch = fixture['bulk']
        self.page_keys, self.load_keys = set(), set()

    def scan(self, label, start, lane=None, kind=None, *, load=False):
        ns = namespace(self.fixture, lane) if kind else None
        group = ns + '/' + kind if kind else 'namespaces'
        key = label + '/' + group
        route = self.trace.root + ('/' + group if kind else '')
        names = validate_pages(self.fixture, label, group, kind)
        self.page_keys.add(key)
        for i in range(len(self.batch['pages'][key])):
            self.trace.call((start + i) % 4, 'GET', route)
        if load:
            self.load_keys.add(key)
            ids = [self.batch['created'][original_path(ns, kind, name)] for name in names]
            require(self.batch['loads'][key] == ids, 'unrelated table or view in paginated inventory')
            for i, name in enumerate(names):
                self.trace.call((start + i + 1) % 4, 'GET', route + '/' + name)

    def create(self):
        trace, fixture = self.trace, self.fixture
        trace.select(fixture)
        check_roster(fixture)
        for start in range(0, NAMESPACES, 4):
            for i in trace.group(range(4)):
                trace.call(i, 'POST', trace.root, body={'namespace': [namespace(fixture, start + i)],
                           'properties': {OWNER: fixture['run_id']}})
        for kind in KINDS:
            for name in members(kind, False):
                for i in trace.group(range(4)):
                    ns = namespace(fixture, i)
                    trace.call(i, 'POST', trace.root + '/' + ns + '/' + kind, body=definition(fixture, ns, kind, name))
        self.scan('seeded', 0)
        for i in range(4):
            for kind in KINDS:
                self.scan('seeded', i, i, kind)

    def probe(self, rename_route):
        trace, fixture = self.trace, self.fixture
        trace.select(fixture)

        def observe_job(i):
            for job in ('current', 'latest', fixture['job']['job']):
                trace.call(i, 'GET', trace.table + '/maintenance/jobs/' + job)

        observe_job(0)
        for i in range(8):
            trace.call(i % 4, 'GET', trace.admin + 'directory')
        self.scan('indexed', 1)
        for i in range(4):
            for kind in KINDS:
                self.scan('indexed', i + 1, i, kind, load=True)
        observe_job(3)
        require(self.batch['before'] == self.batch['after'] and re.fullmatch('[0-9a-f]{64}', self.batch['before']),
                'changed maintenance job evidence')
        for i in range(4):
            ns = namespace(fixture, i)
            root = trace.root + '/' + ns
            trace.call(i, 'POST', rename_route, 204, body=rename_body(ns, 'table_01', RENAMED))
            trace.call((i + 1) % 4, 'HEAD', root + '/tables/table_01', 404)
            for kind in KINDS:
                path = root + '/' + kind + '/' + kind[:-1] + '_02'
                trace.call(i, 'DELETE', path, 204)
                self.scan('deleted', i, i, kind)
                trace.call((i + 1) % 4, 'HEAD', path, 404)
                error = 'NoSuchTableException' if kind == 'tables' else 'NoSuchViewException'
                trace.call((i + 2) % 4, 'GET', path, 404, error_type=error)
                self.scan('again', i + 2, i, kind, load=True)
        for i in range(4):
            path = trace.root + '/' + namespace(fixture, NAMESPACES - 4 + i)
            trace.call(i, 'GET', path)
            trace.call(i, 'DELETE', path, 204)
            trace.call((i + 1) % 4, 'HEAD', path, 404)
        self.scan('again', 2)
        require(self.page_keys == set(self.batch['pages']) and self.load_keys == set(self.batch['loads']),
                'unexpected inventory evidence')

    def cleanup(self):
        trace = self.trace
        for i in range(NAMESPACES):
            node = i % 4
            path = trace.root + '/' + namespace(self.fixture, i)
            absent = i >= NAMESPACES - 4
            trace.call(node, 'HEAD', path, 404 if absent else 204)
            if absent:
                continue
            trace.call(node, 'GET', path)
            for kind in reversed(KINDS):
                group = path + '/' + kind
                trace.call(node, 'GET', group)
                if i < 4:
                    for name in members(kind, True):
                        trace.call(node, 'GET', group + '/' + name)
                        trace.call(node, 'DELETE', group + '/' + name, 204)
            trace.call(node, 'DELETE', path, 204)
            trace.call((i + 1) % 4, 'HEAD', path, 404)


def complete(data, requests):
    try:
        main, other = data['warehouses']
        if (data['case'] != 'directory' or data['requests'] != requests or data['cleanup'] != 'passed'
                or data['status'] != 'passed' or data['phase'] != 'finished'
                or any(data.get(k) for k in ('error', 'failure', 'primary_failure', 'cleanup_failure'))
                or main['warehouse'] != data['warehouse'] or other['warehouse'] != data['peer_warehouse']
                or main['warehouse'] == other['warehouse'] or main['location'] != data['location']
                or main['operator_cleanup'] != dict.fromkeys(('initial', 'other', 'bulk', 'rebuild'), 'passed')
                or other['operator_cleanup'] != {'initial': 'passed'}
                or len({main['table_uuid'], main['other_uuid'], other['table_uuid']}) != 3
                or str(UUID(main['other_uuid'])) != main['other_uuid']
                or not re.fullmatch('[0-9a-f]{64}', main['backup_id'])):
            return False
        trace = WarehouseTrace(data, requests)
        call = trace.call
        for f in (main, other):
            if (any(f[k] != data[k] for k in ('endpoints', 'case', 'prefix', 'run_id', 'namespace', 'region'))
                    or not seeded_table_complete(dict(f, status='passed', phase='finished'), requests, 'directory', 1)):
                return False
            trace.select(f)
            trace.preflight()
            trace.seed()

        def directory(f, i, method='GET'):
            trace.select(f)
            call(i, method, trace.admin + 'directory')

        def start(f):
            directory(f, 0, 'POST')
            directory(f, 1)

        def progress(f, key, name):
            validate_progress(f[key], large=key == 'rebuild')
            for _ in range(len(f[key]) // 2):
                for i in trace.group((0, 1)):
                    directory(f, i, 'POST')
            directory(f, 2)
            directory(f, 3)
            absent = 'renamed' if name == 'events' else 'events'
            for i in range(4):
                call(i, 'GET', trace.tables)
                call(i, 'HEAD', trace.tables + '/' + absent, 404)
                call(i, 'GET', trace.tables + '/' + name)

        def stop(f):
            directory(f, 3, 'DELETE')
            directory(f, 0)
            directory(f, 2)

        trace.select(main)
        call(0, 'POST', trace.admin + 'backup', body={})
        key = {'backup-id': main['backup_id']}
        trace.select(other)
        call(1, 'POST', trace.admin + 'backup/export', 404, body=key)
        trace.select(main)
        call(2, 'POST', trace.admin + 'backup/export', body=key)
        start(other)
        start(main)
        extra = trace.ns + '_other'
        second = extra + '/tables/events'
        job = '/maintenance/jobs/' + main['job']['job']
        heartbeat.validate_completion(main['job'])
        call(1, 'POST', trace.root)
        call(1, 'POST', extra + '/tables')
        call(1, 'GET', second)
        call(3, 'GET', extra + '/tables')
        call(0, 'GET', second + '/maintenance/config')
        call(2, 'PUT', trace.table + '/maintenance/config')
        call(1, 'GET', trace.table + '/maintenance/config')
        call(3, 'GET', second + '/maintenance/config')
        call(0, 'POST', trace.table + '/maintenance/metadata', body={})
        call(2, 'GET', second + job, 400)
        if main['other_job'] != 'maintenance job not found':
            return False
        call(3, 'GET', trace.table + job)
        call(0, 'HEAD', extra, 204)
        call(0, 'GET', extra)
        call(0, 'HEAD', second, 204)
        call(0, 'GET', second)
        call(0, 'DELETE', second, 204)
        call(2, 'GET', extra + '/tables')
        call(0, 'DELETE', extra, 204)
        call(3, 'HEAD', extra, 404)
        calls = main['rename_and_backfill']
        if len(calls) != 2 or max(c['start_ns'] for c in calls) >= min(c['end_ns'] for c in calls):
            return False
        rename_route = f"/iceberg/v1/{main['warehouse']}/tables/rename"
        for i in trace.group((0, 1)):
            if i == 0:
                call(0, 'POST', trace.admin + 'warehouse-index/backfill', 204)
            else:
                call(1, 'POST', rename_route, 204, body=rename_body(data['namespace'], 'events', 'renamed'))
        progress(main, 'initial', 'renamed')
        directory(other, 3)
        stop(main)
        call(1, 'POST', rename_route, 204, body=rename_body(data['namespace'], 'renamed', 'events'))
        directory(other, 0)
        progress(other, 'initial', 'events')
        inventory = InventoryTrace(trace, main)
        inventory.create()
        start(main)
        progress(main, 'rebuild', 'events')
        directory(other, 1)
        inventory.probe(rename_route)
        stop(main)
        inventory.cleanup()
        directory(other, 2)
        stop(other)
        for f in (main, other):
            directory(f, 1)
            trace.readback()
        for f in (other, main):
            trace.select(f)
            trace.cleanup()
        return trace.at == len(requests)
    except (KeyError, IndexError, AttributeError, TypeError, ValueError, SmokeFailure):
        return False
