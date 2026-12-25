"""Read a changing Iceberg table through independent clients before and after catalog import."""

from contextlib import ExitStack
from hashlib import sha256
import json
import re
from urllib.parse import urlsplit
from uuid import UUID

from protocol.cross_node import OWNER, require
from protocol.evidence import positive_int
from .buckets import finish_mutation
from .catalog import load, owned_metadata, rest, row_table, verify_empty_child
from .engines import engine
from .evidence import http_receipts
from .smoke import step, verify_rows, verify_snapshots


CLIENTS = ('duckdb', 'spark', 'trino')
INITIAL = [(1, 'alpha'), (2, 'beta')]
APPENDED = INITIAL + [(3, 'gamma')]
UPDATED = [(1, 'alpha'), (2, 'delta'), (3, 'gamma')]
STAGES = (('pyiceberg-append', INITIAL), ('trino-append', APPENDED), ('spark-update', UPDATED),
          ('trino-delete', UPDATED[:2]))


def read(name, client, expected, snapshot=None):
    execute, target = client
    suffix = ''
    if snapshot is not None:
        suffix = (' VERSION AS OF ' if name == 'spark' else ' FOR VERSION AS OF ') + str(snapshot)
    with step(f'{name} reading {"current rows" if snapshot is None else "snapshot"}'):
        rows = execute(f'SELECT id, label FROM {target}{suffix} ORDER BY id')
        require(rows == expected and all(type(i) is int for i, _ in rows), f'{name} returned different rows')
        return [list(row) for row in rows]


def arrow_rows(rows):
    return [dict(id=i, label=label) for i, label in rows]


def round_trip(catalog, state, table):
    """Export only the owned table and re-register its exact current metadata."""
    from pyiceberg.table.metadata import TableMetadataUtil

    namespace = state['namespace']
    target = namespace, 'events'
    route = namespace + '/tables/events/catalog/'
    pointer = owned_metadata(table, state)
    exported = rest(catalog, route + 'export')['table']
    require(exported['table_uuid'] == state['table_uuid'] and exported['table_bucket'] == state['warehouse']
            and (exported['namespace'], exported['table']) == target
            and exported['metadata_location'] == urlsplit(pointer).path.removeprefix('/'),
            'exported table differs from the active table')
    catalog.drop_table(target)
    require(not catalog.table_exists(target), 'old registration survived drop')
    payload = {'metadata-location': pointer, 'properties': {OWNER: state['run_id']}}
    reply = rest(catalog, route + 'import', 'POST', payload)
    imported = load(catalog, state)
    require(owned_metadata(imported, state) == reply['metadata-location'] == pointer
            and TableMetadataUtil.parse_obj(reply['metadata']) == table.metadata == imported.metadata,
            'import changed table metadata')
    state['reimport'] = dict(uuid=str(imported.metadata.table_uuid), pointer=pointer,
                             exported_key=exported['metadata_location'],
                             snapshot=imported.current_snapshot().snapshot_id)
    return imported


def run(catalog, state):
    import pyarrow as arrow

    with ExitStack() as stack:
        clients = {}
        state['engines'] = {}
        for name in CLIENTS:
            with step(f'configure {name}'):
                execute, prefix, version = engine(name, state, stack)
                clients[name] = (execute, f"{prefix}.{state['namespace']}.events")
                state['engines'][name] = dict(version=version, checks=[], historical=[])
        schema = arrow.schema([('id', arrow.int64()), ('label', arrow.string())])
        target = state['namespace'], 'events'
        with finish_mutation():
            try:
                table = catalog.create_table(target, schema=schema, location=state['location'],
                                             properties={OWNER: state['run_id']})
            except (OSError, KeyboardInterrupt):
                if catalog.table_exists(target):
                    verify_empty_child(catalog, state, original_uuid=None)
                raise
            state['table_uuid'] = str(table.metadata.table_uuid)
        table = load(catalog, state)
        parents = {}
        for action, expected in STAGES:
            with step(action):
                if action == 'pyiceberg-append':
                    table.append(row_table(table, arrow_rows(expected)))
                elif action == 'trino-append':
                    execute, target = clients['trino']
                    execute(f"INSERT INTO {target} VALUES (3, 'gamma')")
                elif action == 'spark-update':
                    execute, target = clients['spark']
                    execute(f"UPDATE {target} SET label = 'delta' WHERE id = 2")
                else:
                    execute, target = clients['trino']
                    execute(f'DELETE FROM {target} WHERE id = 3')
            table = load(catalog, state)
            current = table.current_snapshot().snapshot_id
            require(current not in parents, 'mutation failed to advance snapshot')
            parents[current] = next(reversed(parents), None)
            verify_snapshots(table, state['table_uuid'], parents, current)
            verify_rows(table, arrow_rows(expected))
            state['history'].append(dict(id=current, writer=action, rows=arrow_rows(expected)))
            for name, client in clients.items():
                state['engines'][name]['checks'].append(dict(snapshot=current, rows=read(name, client, expected)))
        with step('round-trip the current catalog entry'):
            imported = round_trip(catalog, state, table)
        verify_snapshots(imported, state['table_uuid'], parents, current)
        for snapshot, (_, expected) in zip(parents, STAGES, strict=True):
            verify_rows(imported, arrow_rows(expected), snapshot)
            for name in ('spark', 'trino'):
                rows = read(name, clients[name], expected, snapshot)
                state['engines'][name]['historical'].append(dict(snapshot=snapshot, rows=rows))
        for name, client in clients.items():
            state['engines'][name]['reloaded'] = read(name, client, STAGES[-1][1])


def complete(data, requests):
    try:
        engines = data['engines']
        snapshots = [h['id'] for h in data['history']]
        if (data['status'] != 'passed' or data['cleanup'] != 'passed' or data['phase'] != 'finished'
                or data.get('primary_failure') or data['location'] != f"s3://{data['warehouse']}/test-{data['run_id']}/events"
                or str(UUID(data['table_uuid'])) != data['table_uuid'] or set(engines) != set(CLIENTS)
                or len(snapshots) != len(STAGES) or len(set(snapshots)) != len(STAGES)
                or not all(map(positive_int, snapshots)) or len(data['endpoints']) != 1):
            return False
        checks = []
        for item, (action, expected) in zip(data['history'], STAGES):
            if item['writer'] != action or item['rows'] != arrow_rows(expected):
                return False
            checks.append(dict(snapshot=item['id'], rows=[list(row) for row in expected]))
        for name, result in engines.items():
            if (not result['version'] or result['checks'] != checks or result['reloaded'] != checks[-1]['rows']
                    or result['historical'] != ([] if name == 'duckdb' else checks)):
                return False
        info = data['reimport']
        pointer = urlsplit(info['pointer'])
        if (info['uuid'] != data['table_uuid'] or info['snapshot'] != snapshots[-1]
                or info['exported_key'] != pointer.path.removeprefix('/')
                or pointer.scheme != 's3' or pointer.netloc != data['warehouse']
                or not re.fullmatch('[0-9a-f]{32}', data['run_id']) or data['namespace'] != 's3chaos_' + data['run_id']
                or not re.fullmatch(r'/\.rustfs-table/warehouses/default/namespaces/'
                                    + data['namespace'] + r'/tables/events/metadata/[0-9a-f-]+\.metadata\.json', pointer.path)
                or pointer.query or pointer.fragment):
            return False
        root = f"/iceberg/v1/{data['warehouse']}/namespaces"
        namespace = root + '/' + data['namespace']
        tables = namespace + '/tables'
        events = tables + '/events'
        paths = [('POST', root, 200), ('GET', namespace, 200), ('POST', tables, 200),
                 ('GET', events, 200), ('POST', events, 200)]
        paths.extend([('GET', events, 200)] * len(STAGES))
        drop = [('DELETE', events, 204), ('HEAD', events, 404)]
        paths += [('GET', events + '/catalog/export', 200)] + drop
        paths += [('POST', events + '/catalog/import', 200), ('GET', events, 200),
                  ('GET', namespace, 200), ('GET', tables, 200), ('GET', events, 200)]
        paths += drop + [('DELETE', namespace, 204), ('HEAD', namespace, 404)]
        payload = {'metadata-location': info['pointer'], 'properties': {OWNER: data['run_id']}}
        times = [r['finished_ns'] for r in requests]
        return (all(map(positive_int, times)) and all(a < b for a, b in zip(times, times[1:]))
                and http_receipts(requests) and len({r['request_id'] for r in requests}) == len(requests)
                and all(r['node'] == urlsplit(data['endpoints'][0]).netloc and r['request_id'] for r in requests)
                and [(r['method'], r['path'], r['status']) for r in requests] == paths
                and requests[paths.index(('POST', events + '/catalog/import', 200))]['request_sha256']
                == sha256(json.dumps(payload).encode()).hexdigest())
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return False
