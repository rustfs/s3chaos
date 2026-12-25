"""Race four staged writers against a real compaction, then rebase the rejected operations."""

from contextlib import closing
import re
from uuid import UUID, uuid4

from protocol.cross_node import require
from . import catalog, commits, compaction
from .evidence import http_receipts
from .smoke import SmokeFailure, make_catalog, step
from .warehouse_trace import WarehouseTrace, require_http_overlap


KINDS = ('append', 'overwrite', 'delete', 'schema')
# A final append (including the append in overwrite) drops all-deleted manifest entries
# from the live file set. The original delete snapshot remains in the verified history.
REBASE = (2, 1, 3, 0)
SCHEMA_CONFLICT = 'compaction input parquet schemas must match'


def overlap(attempts):
    require(len(attempts) == 5 and all(r['status'] in (200, 409) and not r.get('error')
            and (r['status'] != 409 or r['error_type'] == 'CommitFailedException') for r in attempts)
            and 0 < max(r['start_ns'] for r in attempts) < min(r['end_ns'] for r in attempts),
            'expected five overlapping success or commit conflict responses')
    accepted = [i for i, record in enumerate(attempts[:4]) if record['status'] == 200]
    require(len(accepted) <= 1 and (accepted or attempts[4]['status'] == 200),
            'inconsistent acknowledgements at the shared base')
    return accepted


def rewrite(data, receipt, snapshot_id):
    last = data['history'][-1]
    require(receipt['status'] == 200 and receipt['committed'] and receipt['base'] == last['id']
            and receipt['files'] >= 2 and receipt['groups'] > 0, 'no committed rewrite of the current snapshot')
    catalog.remember(data, snapshot_id, last['rows'])


def parquet_rows(table, head):
    import pyarrow.parquet as pq

    files = {}
    for uri, count in head['files'].items():
        with table.io.new_input(uri).open() as stream:
            raw = pq.ParquetFile(stream).read()
        require(len(raw) == count, 'Parquet row count changed')
        files[uri] = dict(columns=raw.schema.names, rows=raw.to_pylist())
    require(sorted((row for f in files.values() for row in f['rows']), key=lambda row: row['id']) == head['rows'],
            'physical inputs differ from the acknowledged head')
    return files


def stage_refresh(table, old):
    from pyiceberg.expressions import In
    from pyiceberg.table import CommitTableRequest, TableIdentifier
    from pyiceberg.table.update import AssertTableUUID, AssertCurrentSchemaId

    txn = table.transaction()
    txn.overwrite(catalog.row_table(table, old), overwrite_filter=In('id', [r['id'] for r in old]))
    ns, name = table.name()
    requirements = (*txn._requirements, AssertTableUUID(uuid=table.metadata.table_uuid),
                    AssertCurrentSchemaId(current_schema_id=table.schema().schema_id))
    request = CommitTableRequest(identifier=TableIdentifier(namespace=[ns], name=name),
                                 requirements=requirements, updates=txn._updates)
    return dict(kind='refresh', key=str(uuid4()), payload=request.model_dump(mode='json', by_alias=True, exclude_none=True))


def refresh_rows(inputs):
    require({tuple(item['columns']) for item in inputs.values()} == {('id', 'value'), ('value', 'id')},
            'expected both physical column orders')
    return sorted((row for item in inputs.values() if item['columns'] == ['id', 'value']
                   for row in item['rows']), key=lambda row: row['id'])


def apply_refresh(state, evidence):
    head = state['history'][-1]
    body, receipt = evidence['intent']['payload'], evidence['receipt']
    updates = body['updates']
    require([u['action'] for u in updates] == ['add-snapshot', 'set-snapshot-ref'] * 2, 'incorrect schema refresh')
    delete, append = [updates[i]['snapshot'] for i in (0, 2)]
    rows = refresh_rows(evidence['before'])
    require(receipt['status'] == 200 and receipt['snapshot_id'] == append['snapshot-id']
            and delete['parent-snapshot-id'] == head['id'] and append['parent-snapshot-id'] == delete['snapshot-id']
            and delete['summary']['operation'] == 'delete' and append['summary']['operation'] == 'append'
            and int(delete['summary']['deleted-records']) == int(append['summary']['added-records']) == len(rows)
            and {'type': 'assert-ref-snapshot-id', 'ref': 'main', 'snapshot-id': head['id']} in body['requirements']
            and {'type': 'assert-current-schema-id', 'current-schema-id': 1} in body['requirements']
            and {'type': 'assert-table-uuid', 'uuid': state['table_uuid']} in body['requirements']
            and body['identifier'] == {'namespace': [state['namespace']], 'name': 'events'}
            and receipt['kind'] == evidence['intent']['kind'] == 'refresh'
            and str(UUID(receipt['idempotency_key'])) == evidence['intent']['key'], 'wrong refreshed publication')
    catalog.remember(state, delete['snapshot-id'], [r for r in head['rows'] if r not in rows])
    catalog.remember(state, append['snapshot-id'], head['rows'])


def refresh(nodes, state, path):
    # A schema-only commit can leave old and newly written files with different column orders.
    # Preserve the 400 and re-encode only the old rows in one atomic Iceberg overwrite.
    evidence = state['refresh'] = {}
    commits.readback(nodes, state)
    with commits.loaded(nodes[2], state) as table:
        inputs = evidence['before'] = parquet_rows(table, state['history'][-1])
        intent = evidence['intent'] = stage_refresh(table, refresh_rows(inputs))
    evidence['receipt'] = commits.submit(nodes[2], path, intent)
    apply_refresh(state, evidence)
    commits.readback(nodes, state)
    with commits.loaded(nodes[2], state) as table:
        outputs = evidence['after'] = parquet_rows(table, state['history'][-1])
        require(len(outputs) >= 2 and all(f['columns'] == ['value', 'id'] for f in outputs.values()),
                'rewrite inputs still have different schemas')


def known_files(outputs, retained, intermediate):
    return (len(outputs) > len(retained) > 0 and all(f['columns'] == ['value', 'id'] for f in outputs.values())
            and all(outputs.get(k) == v for k, v in retained.items())
            and intermediate == {k: len(v['rows']) for k, v in retained.items()})


def observe_rewrite(nodes, state, receipt):
    if receipt['status'] != 200:
        commits.readback(nodes, state)
        raise SmokeFailure(f"rewrite returned HTTP {receipt['status']}: {receipt.get('reason', receipt.get('error_type'))}")
    with commits.loaded(nodes[2], state) as table:
        snapshot = table.current_snapshot()
        receipt.update(snapshot_id=snapshot.snapshot_id, parent=snapshot.parent_snapshot_id,
                       metadata=table.metadata_location, manifest=snapshot.manifest_list)
        require(receipt['parent'] == state['history'][-1]['id'], 'rewrite skipped an acknowledged commit')
        rewrite(state, receipt, snapshot.snapshot_id)


def run(nodes, state):
    path = state['namespace'] + '/tables/events'
    with commits.loaded(nodes[0], state, new=True) as table:
        for i in range(1, 5):
            row = compaction.row(i)
            catalog.remember(state, catalog.append(table, row), [compaction.row(j) for j in range(1, i+1)])
    commits.readback(nodes, state)
    intents = state['intents'] = []
    state['retries'] = []
    for i, kind in enumerate(KINDS):
        with commits.loaded(nodes[i], state) as table:
            require(table.current_snapshot().snapshot_id == state['history'][-1]['id'], 'writers started at different snapshots')
            intents.append(commits.prepare(table, kind, 30+i))

    # An independent connection avoids sharing the first writer's session across threads.
    with closing(make_catalog(state['endpoints'][0], state['warehouse'], state['region'])) as maintenance:
        catalog.instrument(maintenance, state['requests'])
        calls = [lambda i=i: commits.submit(nodes[i], path, intents[i]) for i in range(4)]
        calls.append(lambda: compaction.compact(maintenance, path))
        start = len(state['requests'])
        attempts = state['attempts'] = commits.overlap(calls, collect_errors=True)
    try:
        accepted = overlap(attempts)
        require_http_overlap(state['requests'][start:])
    except SmokeFailure as exc:
        commits.record_divergence(nodes, state, state['history'], intents, attempts[:4], exc)
        raise
    for i in accepted:
        commits.apply(state, intents[i])
        require(attempts[i]['snapshot_id'] == state['history'][-1]['id'], 'writer acknowledged the wrong snapshot')
    if attempts[4]['status'] == 200:
        observe_rewrite(nodes, state, attempts[4])
    commits.readback(nodes, state)
    for i in REBASE:
        kind = KINDS[i]
        if i not in accepted:
            with step('rebase rejected ' + kind), commits.loaded(nodes[i], state) as table:
                require(table.current_snapshot().snapshot_id == state['history'][-1]['id'], 'stale retry base')
                intent = commits.prepare(table, kind, 30+i)
            entry = dict(intent=intent)
            state['retries'].append(entry)
            receipt = entry['receipt'] = commits.submit(nodes[i], path, intent)
            commits.confirm(nodes, state, [intent], [receipt])
    if attempts[4]['status'] == 409:
        retry = state['rewrite_retry'] = compaction.compact(nodes[0], path)
        if retry['status'] == 400 and retry.get('reason') == SCHEMA_CONFLICT:
            refresh(nodes, state, path)
            retry = state['rewrite_after_refresh'] = compaction.compact(nodes[0], path)
        observe_rewrite(nodes, state, retry)
        commits.readback(nodes, state)
    verify(state)


def verify(data):
    """Rebuild the ordered model from the submitted bodies and acknowledged snapshot IDs."""
    compaction.check_inputs(data)
    require(str(UUID(data['table_uuid'])) == data['table_uuid'] and data['reordered'] is True
            and not any(data.get(k) for k in ('failed_readbacks', 'primary_failure', 'reconciliation')),
            'incomplete mixed commit run')
    nodes = [url + '/iceberg' for url in catalog.operator_endpoints(data['endpoints'])]
    model, reads, keys, staged = dict(history=[], namespace=data['namespace'], table_uuid=data['table_uuid']), [], set(), set()
    observed = data['history']
    history = model['history']
    ids = {s['id'] for s in observed}

    def read():
        reads.append(dict(nodes=nodes, snapshot_count=len(history), current=history[-1]['id']))

    def writer(i, intent, receipt):
        key, kind, body, base = intent['key'], KINDS[i], intent['payload'], history[-1]['id']
        require(intent['kind'] == receipt['kind'] == kind and receipt['node'] == nodes[i]
                and intent['row'] == dict(compaction.row(30+i), id=1 if i == 1 else 30+i)
                and str(UUID(key)) == key == receipt['idempotency_key'] and key not in keys
                and body['identifier'] == {'namespace': [data['namespace']], 'name': 'events'}
                and {'type': 'assert-table-uuid', 'uuid': data['table_uuid']} in body['requirements']
                and {'type': 'assert-ref-snapshot-id', 'ref': 'main', 'snapshot-id': base} in body['requirements']
                and {'type': 'assert-current-schema-id', 'current-schema-id': int(model.get('reordered', False))}
                in body['requirements'], 'writer identity, base or row changed')
        keys.add(key)
        updates = body['updates']
        if kind == 'schema':
            require([u['action'] for u in updates] == ['add-schema', 'set-current-schema']
                    and [(f['name'], f['id']) for f in updates[0]['schema']['fields']] == [('value', 2), ('id', 1)]
                    and updates[0]['schema']['schema-id'] == 1 and updates[1]['schema-id'] == -1,
                    'incorrect schema update')
        else:
            require([u['action'] for u in updates] == ['add-snapshot', 'set-snapshot-ref'] * (2 if i == 1 else 1),
                    'unexpected data updates')
        snapshots = [u['snapshot'] for u in updates if u['action'] == 'add-snapshot']
        require(len(snapshots) == (1, 2, 1, 0)[i], 'wrong staged snapshot count')
        for j, snapshot in enumerate(snapshots):
            sid = snapshot['snapshot-id']
            ref = updates[2*j + 1]
            require(type(sid) is int and sid > 0 and sid not in staged and snapshot['parent-snapshot-id'] == base
                    and re.fullmatch(re.escape(data['location']) + rf'/metadata/snap-{sid}-[\w.-]+\.avro',
                                     snapshot['manifest-list'])
                    and ref['snapshot-id'] == sid and ref['ref-name'] == 'main' and ref['type'] == 'branch'
                    and (sid in ids) == (receipt['status'] == 200), 'staged history differs from publication')
            staged.add(sid)
            base = sid
        require((receipt['status'] == 200 and receipt['snapshot_id'] == base)
                or (receipt['status'] == 409 and 'snapshot_id' not in receipt), 'invalid acknowledgement')

    def rewritten(receipt):
        previous, current = observed[len(history)-1:len(history)+1]
        root = 's3://' + data['warehouse'] + '/'
        metadata = root + '.rustfs-table/warehouses/default/namespaces/' + data['namespace'] + '/tables/events/metadata/'
        require(receipt['parent'] == previous['id'] and len(current['files']) < len(previous['files'])
                and receipt['metadata'] == root + receipt['committed'].removeprefix(root)
                and re.fullmatch(re.escape(metadata) + r'[\w.-]+\.metadata\.json', receipt['metadata'])
                and catalog.manifest_file(receipt['manifest'], data['location'], (data['namespace'], 'events'),
                                          receipt['metadata']), 'unverified rewrite')
        rewrite(model, receipt, receipt['snapshot_id'])

    for i in range(4):
        catalog.remember(model, observed[i]['id'], [compaction.row(j+1) for j in range(i+1)])
        require(len(observed[i]['files']) == i+1, 'incorrect seed files')
    read()
    attempts = data['attempts']
    accepted = overlap(attempts)
    for i, (intent, receipt) in enumerate(zip(data['intents'], attempts[:4], strict=True)):
        writer(i, intent, receipt)
    for i in accepted:
        commits.apply(model, data['intents'][i])
    if attempts[4]['status'] == 200:
        require('rewrite_retry' not in data, 'retried an accepted rewrite')
        rewritten(attempts[4])
    read()
    losers = [i for i in REBASE if i not in accepted]
    for i, entry in zip(losers, data['retries'], strict=True):
        require(entry['receipt']['status'] == 200, 'unresolved writer conflict')
        writer(i, entry['intent'], entry['receipt'])
        commits.apply(model, entry['intent'])
        read()
    if attempts[4]['status'] == 409:
        retry = data['rewrite_retry']
        if retry['status'] == 400:
            change = data['refresh']
            require(retry['error_type'] == 'BadRequestException' and retry['reason'] == SCHEMA_CONFLICT
                    and change['receipt']['node'] == nodes[2] and change['intent']['key'] not in keys, 'wrong refresh trigger')
            read()
            before = len(history)-1
            apply_refresh(model, change)
            read()
            for key, idx in [('before', before), ('after', before+2)]:
                files = change[key]
                require({k: len(v['rows']) for k, v in files.items()} == observed[idx]['files']
                        and sorted((r for f in files.values() for r in f['rows']), key=lambda r: r['id']) == history[idx]['rows'],
                        'invalid refresh inputs or outputs')
            retained = {k: v for k, v in change['before'].items() if v['columns'] == ['value', 'id']}
            require(known_files(change['after'], retained, observed[before+1]['files']), 'incorrect physical column refresh')
            retry = data['rewrite_after_refresh']
        else:
            require('refresh' not in data and 'rewrite_after_refresh' not in data, 'unexpected refresh')
        rewritten(retry)
        read()
    for wanted, actual in zip(history, observed, strict=True):
        files = actual['files']
        require(actual == dict(wanted, files=files) and sum(files.values()) == len(wanted['rows'])
                and all(type(n) is int and n > 0 and re.fullmatch(re.escape(data['location']) + r'/data/[\w.-]+\.parquet', f)
                        for f, n in files.items()), 'historical inventory changed')
    require(data['readbacks'] == reads and history[-1]['rows'] == [dict(id=1, value='writer-31'),
            compaction.row(3), compaction.row(4), compaction.row(30)], 'missing acknowledgement or final row')


def complete(data, history):
    try:
        if (data['case'] != 'mixed-commits' or data['status'] != 'passed' or data['cleanup'] != 'passed'
                or data['phase'] != 'finished' or data.get('failure') or history != data['requests']
                or not http_receipts(history) or not all(r['request_id'] for r in history)
                or len({r['request_id'] for r in history}) != len(history)):
            return False
        verify(data)
        trace = WarehouseTrace(data, history)
        trace.call(0, 'POST', trace.root)
        trace.call(0, 'GET', trace.ns)
        trace.call(0, 'POST', trace.tables)
        trace.call(0, 'GET', trace.table)
        for _ in range(4):
            trace.call(0, 'POST', trace.table)
        trace.readback()
        for i in range(4):
            trace.call(i, 'GET', trace.table)

        def post(i, receipt, body):
            target = trace.table + ('/maintenance/metadata' if i == 4 else '')
            wire = history[trace.at]
            trace.call(i % 4, 'POST', target, receipt['status'], body=body)
            require(wire['request_id'] and wire['request_id'] == receipt['request_id'], 'wrong response identity')

        seen = set()
        for i in trace.group([0, 1, 2, 3, 0]):
            if history[trace.at]['path'] != trace.table:
                i = 4
            require(i not in seen, 'duplicate mixed commit request')
            seen.add(i)
            post(i, data['attempts'][i], catalog.COMPACTION_REQUEST if i == 4 else data['intents'][i]['payload'])
        if data['attempts'][4]['status'] == 200:
            trace.call(2, 'GET', trace.table)
        trace.readback()
        for retry in data['retries']:
            i = KINDS.index(retry['intent']['kind'])
            trace.call(i, 'GET', trace.table)
            post(i, retry['receipt'], retry['intent']['payload'])
            trace.readback()
        if 'rewrite_retry' in data:
            post(4, data['rewrite_retry'], catalog.COMPACTION_REQUEST)
            if 'refresh' in data:
                trace.readback()
                trace.call(2, 'GET', trace.table)
                change = data['refresh']
                post(2, change['receipt'], change['intent']['payload'])
                trace.readback()
                trace.call(2, 'GET', trace.table)
                post(4, data['rewrite_after_refresh'], catalog.COMPACTION_REQUEST)
            trace.call(2, 'GET', trace.table)
            trace.readback()
        trace.cleanup()
        return trace.at == len(history)
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, SmokeFailure):
        return False
