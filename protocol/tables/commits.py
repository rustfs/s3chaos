"""Prepared Iceberg commits at distinct catalog endpoints and lost-reply reconciliation."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from threading import Barrier
from time import monotonic_ns
from uuid import UUID, uuid4

from protocol.cross_node import require
from .catalog import COMPACTION, append, check_history, create, inventory, load, remember, response_receipt, rest, row_table
from .smoke import SmokeFailure, http_observation, step


@contextmanager
def loaded(catalog, state, *, new=False):
    """One REST load owns one PyArrowFileIO. Release its clients after all readers join."""
    with step('create table' if new else 'load committed table'):
        table = create(catalog, state) if new else load(catalog, state)
    try:
        yield table
    finally:
        # PyIceberg 0.12 caches a bound method, keeping S3 connections until cyclic GC.
        table.io.fs_by_scheme.cache_clear()


def prepare(table, kind, number):
    """Stage data and manifests before the barrier. Pin both writer preconditions."""
    from pyiceberg.expressions import EqualTo
    from pyiceberg.table import CommitTableRequest, TableIdentifier
    from pyiceberg.table.update import AssertCurrentSchemaId, AssertRefSnapshotId, AssertTableUUID

    txn = table.transaction()
    row = {'id': number, 'value': f'writer-{number}'}
    if kind == 'append':
        txn.append(row_table(table, [row]))
    elif kind == 'delete':
        txn.delete(EqualTo('id', 2))
    elif kind == 'overwrite':
        row['id'] = 1
        txn.overwrite(row_table(table, [row]), overwrite_filter=EqualTo('id', 1))
    elif kind == 'schema':
        txn.update_schema().move_first('value').commit()
    else:
        raise SmokeFailure('unknown writer operation')

    # PyIceberg's normal commit does not expose the exact POST body for replay.
    # Use its own wire model and preserve all generated requirements.
    requirements = list(txn._requirements)
    for condition in [AssertTableUUID(uuid=table.metadata.table_uuid),
                      AssertRefSnapshotId(ref='main', snapshot_id=table.current_snapshot().snapshot_id),
                      AssertCurrentSchemaId(current_schema_id=table.schema().schema_id)]:
        if condition not in requirements:
            requirements.append(condition)
    ns, name = table.name()
    request = CommitTableRequest(identifier=TableIdentifier(namespace=[ns], name=name),
                                 requirements=tuple(requirements), updates=txn._updates)
    payload = request.model_dump(mode='json', by_alias=True, exclude_none=True)
    return {'kind': kind, 'key': str(uuid4()), 'payload': payload, 'row': row}


def apply(state, intent):
    """Model the accepted update from its submitted snapshot IDs and expected rows."""
    history = state['history']
    rows = history[-1]['rows']
    snapshots = [u['snapshot'] for u in intent['payload']['updates'] if u['action'] == 'add-snapshot']
    kind = intent['kind']
    if kind == 'schema':
        require(not snapshots, 'schema update attempted a data commit')
        state['reordered'] = True
        return
    if kind in ('delete', 'overwrite'):
        removed = 2 if kind == 'delete' else 1
        rows = [r for r in rows if r['id'] != removed]
        require(len(rows) == len(history[-1]['rows']) - 1, 'wrong delete fixture')
        require(snapshots, 'delete has no staged snapshot')
        remember(state, snapshots.pop(0)['snapshot-id'], rows)
    if kind in ('append', 'overwrite'):
        require(len(snapshots) == 1, 'unexpected append snapshot count')
        remember(state, snapshots.pop()['snapshot-id'], rows + [intent['row']])
    require(not snapshots, 'unexpected delete snapshot count')


def readback(catalogs, state):
    def verify(catalog):
        try:
            with loaded(catalog, state) as table:
                history = deepcopy(state['history'])
                check_history(table, {**state, 'history': history})
                expected = [('id', 1), ('value', 2)]
                if state.get('reordered'):
                    expected.reverse()
                require([(f.name, f.field_id) for f in table.schema().fields] == expected, 'schema field order or IDs changed')
                return history
        except Exception as exc:
            reason = str(exc) if isinstance(exc, SmokeFailure) else type(exc).__name__
            return {'node': catalog.uri, 'error': reason,
                    'snapshot_id': exc.evidence.get('snapshot_id') if isinstance(exc, SmokeFailure) else None}

    with ThreadPoolExecutor(max_workers=len(catalogs)) as pool:
        results = list(pool.map(verify, catalogs))
    failures = [r for r in results if isinstance(r, dict)]
    if failures:
        state.setdefault('failed_readbacks', []).append({'nodes': [c.uri for c in catalogs], 'failures': failures,
                                                         'expected_current': state['history'][-1]['id']})
        raise SmokeFailure(' / '.join(f"{failure['node']}: {failure['error']}" for failure in failures))
    require(all(r == results[0] for r in results), 'data file inventory differs across nodes')
    state['history'] = results[0]
    state.setdefault('readbacks', []).append({'nodes': [c.uri for c in catalogs], 'snapshot_count': len(results[0]),
                                               'current': results[0][-1]['id']})


def overlap(operations, *, collect_errors=False):
    barrier = Barrier(len(operations), timeout=30)

    def call(operation):
        barrier.wait()
        start = monotonic_ns()
        try:
            outcome = operation()
        except Exception as exc:
            if not collect_errors:
                raise
            outcome = {'status': None, 'error': str(exc) if isinstance(exc, SmokeFailure) else type(exc).__name__}
            if isinstance(exc, SmokeFailure):
                outcome.update(exc.evidence)
        return dict(outcome, start_ns=start, end_ns=monotonic_ns())

    with ThreadPoolExecutor(max_workers=len(operations)) as pool:
        records = list(pool.map(call, operations))
    duration = min(r['end_ns'] for r in records) - max(r['start_ns'] for r in records)
    if duration <= 0:
        require(collect_errors, 'writer calls did not overlap')
        # Consumers need the original acknowledgements to reconcile before cleanup.
        records[0].setdefault('error', 'writer calls did not overlap')
    return records


def submit(catalog, path, intent):
    url = f'{catalog.uri.rstrip("/")}/v1/{catalog.properties["prefix"]}/namespaces/{path}'
    with catalog._session.post(url, json=intent['payload'], headers={'Idempotency-Key': intent['key']},
                               allow_redirects=False, timeout=(5, 90)) as response:
        status = response.status_code
        result = dict(node=catalog.uri, kind=intent['kind'], idempotency_key=intent['key'], **response_receipt(response))
        if status == 409:
            if result.get('error_type') != 'CommitFailedException':
                raise SmokeFailure('conflict was unrelated to commit requirements', result)
        elif status == 200:
            try:
                sid = response.json()['metadata']['current-snapshot-id']
            except (KeyError, ValueError, TypeError):
                sid = None
            if type(sid) is not int or sid <= 0:
                raise SmokeFailure('commit HTTP 200 missing a valid current snapshot', result)
            result['snapshot_id'] = sid
        else:
            raise SmokeFailure('unexpected commit response: ' + http_observation(response), result)
        return result


def inspect_divergence(catalogs, state, history, intents, records):
    """Compare each observed snapshot with its own staged branch, even when several writers won."""
    expected = {s['id']: s for s in history}
    required = set(expected)
    for intent, result in zip(intents, records, strict=True):
        branch = {'history': [history[-1]]}
        apply(branch, intent)
        for snapshot in branch['history'][1:]:
            expected[snapshot['id']] = snapshot
            if result.get('status') == 200:
                required.add(snapshot['id'])
        if result.get('status') == 200 and type(result.get('snapshot_id')) is int:
            required.add(result['snapshot_id'])

    def inspect(catalog):
        node = {'node': catalog.uri, 'snapshots': []}
        try:
            with loaded(catalog, state) as table:
                with step('load divergent snapshot history'):
                    current = table.current_snapshot()
                    node['head'] = current.snapshot_id if current else None
                    observed = list(table.snapshots())
                    node['missing'] = sorted(required.difference(s.snapshot_id for s in observed))
                    node['schema'] = [(f.name, f.field_id) for f in table.schema().fields]
                for actual in observed:
                    sid = actual.snapshot_id
                    check = {'id': sid, 'parent': actual.parent_snapshot_id}
                    node['snapshots'].append(check)
                    model = expected.get(sid)
                    check['ancestry_matches'] = model is not None and model['parent'] == actual.parent_snapshot_id
                    try:
                        with step(f'inspect snapshot {sid}'):
                            files = inventory(table, sid)
                            rows = table.scan(snapshot_id=sid).to_arrow().to_pylist()
                            check.update(row_count=len(rows), file_count=len(files),
                                         rows_match=model is not None and sorted(rows, key=lambda r: r['id']) == model['rows'],
                                         files_match=model is not None and files == model.get('files', files)
                                         and sum(files.values()) == len(model['rows']))
                    except SmokeFailure as exc:
                        check['error'] = str(exc)
        except SmokeFailure as exc:
            node['error'] = str(exc)
        return node

    with ThreadPoolExecutor(max_workers=len(catalogs)) as pool:
        return list(pool.map(inspect, catalogs))


def record_divergence(catalogs, state, history, intents, records, error):
    failure = {'status': 'failed', 'error': str(error) if isinstance(error, SmokeFailure) else type(error).__name__}
    state.setdefault('reconciliation', []).append(failure)
    try:
        failure['nodes'] = inspect_divergence(catalogs, state, history, intents, records)
    except Exception as exc:
        failure['inspection_error'] = str(exc) if isinstance(exc, SmokeFailure) else type(exc).__name__


def reconcile_failed_race(catalogs, state, intents, records):
    """Keep the original failure while checking every observable or acknowledged commit."""
    winners = [i for i, result in enumerate(records) if result.get('status') == 200]
    evidence = state.setdefault('reconciliation', [])
    history = list(state['history'])
    try:
        require(len(winners) <= 1, 'multiple acknowledged commits at the shared base')
        if len(winners) == 1:
            apply(state, intents[winners[0]])
        elif not winners:
            table = load(catalogs[0], state)
            current = table.current_snapshot().snapshot_id
            for intent in intents:
                ids = [u['snapshot']['snapshot-id'] for u in intent['payload']['updates'] if u['action'] == 'add-snapshot']
                if (ids and current == ids[-1]) or (intent['kind'] == 'schema' and table.schema().fields[0].name == 'value'):
                    apply(state, intent)
                    break
        readback(catalogs, state)
        if winners:
            require(records[winners[0]].get('snapshot_id') == state['history'][-1]['id'],
                    'acknowledged head differs from the staged snapshot')
        evidence.append({'status': 'verified', 'current': state['history'][-1]['id']})
    except Exception as exc:
        record_divergence(catalogs, state, history, intents, records, exc)


def confirm(catalogs, state, intents, records, *, plan=None):
    """Only advance the expected history after checking all writer and planner receipts."""
    try:
        failures = [r['error'] for r in records if 'error' in r]
        if plan is not None and 'error' in plan:
            failures.append(plan['error'])
        require(not failures, 'writer error: ' + ' / '.join(failures))
        require(sorted(r['status'] for r in records) == [200] + [409] * (len(intents) - 1),
                'expected exactly one accepted writer at the shared base')
        winner = next(i for i, r in enumerate(records) if r['status'] == 200)
        branch = {'history': list(state['history'])}
        apply(branch, intents[winner])
        head = branch['history'][-1]['id']
        require(records[winner]['snapshot_id'] == head, 'accepted response has the wrong snapshot')
        if plan is not None:
            require(plan['base'] in (state['history'][-1]['id'], head), 'maintenance read a stale snapshot')
    except Exception:
        reconcile_failed_race(catalogs, state, intents, records)
        raise
    previous = state['history']
    state.update(branch)
    try:
        readback(catalogs, state)
    except Exception as exc:
        record_divergence(catalogs, state, previous, intents, records, exc)
        raise


def race(catalogs, state, kinds, number):
    base = state['history'][-1]['id']
    path = state['namespace'] + '/tables/events'
    writers = catalogs[:len(kinds)]
    require(len(writers) == len(kinds) and len({c.uri for c in writers}) == len(kinds), 'distinct writers required')
    intents = []
    for i, (catalog, kind) in enumerate(zip(writers, kinds, strict=True)):
        with step(f'{catalog.uri} stage {kind} at snapshot {base}'), loaded(catalog, state) as table:
            require(table.current_snapshot().snapshot_id == base, 'writers observed different bases')
            intents.append(prepare(table, kind, number + i))
    trial = {'base': base, 'intents': intents, 'retries': [], 'retry_intents': []}
    state['races'].append(trial)
    operations = [lambda c=c, intent=intent: submit(c, path, intent)
                  for c, intent in zip(writers, intents, strict=True)]
    records = trial['attempts'] = overlap(operations, collect_errors=True)
    for record, writer, intent in zip(records, writers, intents, strict=True):
        if 'error' in record:
            record.update(node=writer.uri, kind=intent['kind'], idempotency_key=intent['key'])
    confirm(catalogs, state, intents, records)
    for i, record in enumerate(records):
        if record['status'] == 409:
            operation = f"{writers[i].uri} retry {kinds[i]} at snapshot {state['history'][-1]['id']}"
            with step(operation + ' preparation'), loaded(writers[i], state) as table:
                retry = prepare(table, kinds[i], number + i)
            trial['retry_intents'].append(retry)
            try:
                with step(operation + ' POST'):
                    result = submit(writers[i], path, retry)
            except SmokeFailure as exc:
                failed = {'error': str(exc), 'status': None, 'node': writers[i].uri, **exc.evidence}
                trial['retries'].append(failed)
                reconcile_failed_race(catalogs, state, [retry], [failed])
                raise
            trial['retries'].append(result)
            confirm(catalogs, state, [retry], [result])


def maintenance_race(catalogs, state):
    path = state['namespace'] + '/tables/events'
    with loaded(catalogs[0], state) as table:
        intent = state['maintenance_intent'] = prepare(table, 'append', 60)

    def plan():
        report = rest(catalogs[1], path + '/maintenance/metadata', 'POST', {'compaction': COMPACTION})['compaction']
        require(report['candidate_file_count'] >= 2 and report['rewrite_group_count'] >= 1,
                'maintenance found no rewrite candidates')
        return {'base': report['current_snapshot_id'], 'files': report['candidate_file_count']}

    records = overlap([lambda: submit(catalogs[0], path, intent), plan], collect_errors=True)
    state['maintenance_race'] = records
    confirm(catalogs, state, [intent], records[:1], plan=records[1])


def start(catalogs, state, save):
    with loaded(catalogs[0], state, new=True) as table:
        for i in [1, 2]:
            row = {'id': i, 'value': f'initial-{i}'}
            remember(state, append(table, row), (state['history'][-1]['rows'] if state['history'] else []) + [row])
    readback(catalogs, state)
    state['races'] = []
    conflicts = [['append', 'append'], ['append'] * len(catalogs), ['append', 'overwrite'],
                 ['append', 'delete'], ['append', 'schema']]
    for i, kinds in enumerate(conflicts if state.get('scenario') != 'replay' else [], 1):
        race(catalogs, state, kinds, i * 10)
        save()
    with loaded(catalogs[0], state) as table:
        intent = prepare(table, 'append', 70)
    state.update(replay=intent, phase='sending')
    save()

    class Dropped(Exception):
        pass

    def discard(response, **kwargs):
        require(response.request.method == 'POST' and response.status_code == 200,
                'cannot discard an unsuccessful Iceberg commit')
        state['dropped_reply'] = http_observation(response)
        response.close()
        raise Dropped

    hooks = catalogs[0]._session.hooks['response']
    hooks.append(discard)
    try:
        submit(catalogs[0], state['namespace'] + '/tables/events', intent)
    except Dropped:
        pass
    else:
        raise SmokeFailure('commit response was not discarded')
    finally:
        hooks.remove(discard)
    apply(state, intent)
    readback(catalogs, state)
    state.update(phase='prepared', pointer=load(catalogs[1], state).metadata_location)
    save()


def validate_replay(state):
    """Only replay a staged append to this fixture's main branch."""
    intent, ns = state['replay'], state['namespace']
    payload = intent['payload']
    require(intent['kind'] == 'append' and intent['row'] == {'id': 70, 'value': 'writer-70'}
            and str(UUID(intent['key'])) == intent['key']
            and payload['identifier'] == {'namespace': [ns], 'name': 'events'}, 'replay target mismatch')
    updates = payload['updates']
    require([u['action'] for u in updates] == ['add-snapshot', 'set-snapshot-ref'], 'unexpected replay updates')
    snapshot, ref = updates[0]['snapshot'], updates[1]
    require(snapshot['manifest-list'].startswith(state['location'] + '/metadata/snap-')
            and snapshot['summary']['operation'] == 'append' and snapshot['summary']['added-records'] == '1'
            and ref['ref-name'] == 'main' and ref['type'] == 'branch' and ref['snapshot-id'] == snapshot['snapshot-id'],
            'unexpected replay snapshot or reference')
    base = state['history'][-2 if state['phase'] == 'prepared' else -1]['id']
    require(snapshot['parent-snapshot-id'] == base
            and {'type': 'assert-ref-snapshot-id', 'ref': 'main', 'snapshot-id': base} in payload['requirements']
            and {'type': 'assert-table-uuid', 'uuid': state['table_uuid']} in payload['requirements'],
            'replay table UUID or base mismatch')
    if state['phase'] == 'prepared':
        require(state['history'][-1]['id'] == snapshot['snapshot-id'], 'replay receipt does not match snapshot')


def resume(catalogs, state):
    intent = state['replay']
    ns = state['namespace']
    require(intent['payload']['identifier'] == {'namespace': [ns], 'name': 'events'}, 'replay target mismatch')
    path = ns + '/tables/events'
    if state['phase'] == 'sending':
        # A process or node could stop before the caller observes a response.
        base_id = state['history'][-1]['id']
        current = load(catalogs[1], state).current_snapshot().snapshot_id
        state['unknown_result'] = 'absent' if current == base_id else 'committed'
        if current != base_id:
            apply(state, intent)
            state['pointer'] = load(catalogs[1], state).metadata_location
    readback(catalogs, state)
    replay = submit(catalogs[1], path, intent)
    if state.get('unknown_result') == 'absent':
        apply(state, intent)
        state['pointer'] = load(catalogs[1], state).metadata_location
    require(replay['status'] == 200 and replay['snapshot_id'] == state['history'][-1]['id'],
            'idempotent replay returned a different snapshot')
    state['replayed'] = replay
    different = dict(intent['payload'], updates=[{'action': 'set-properties', 'updates': {'invalid-replay': 'yes'}}])
    rejected = rest(catalogs[2], path, 'POST', different, status=422, key=intent['key'])
    require(rejected['error']['type'] == 'UnprocessableEntityException', 'unexpected key reuse error')
    state['key_reuse_http_status'] = 422
    readback(catalogs, state)
    for catalog in catalogs:
        table = load(catalog, state)
        require('invalid-replay' not in table.properties and table.metadata_location == state.get('pointer', table.metadata_location),
                'idempotent replay or refusal changed metadata')
    row = {'id': 80, 'value': 'after-replay'}
    with loaded(catalogs[2], state) as table:
        remember(state, append(table, row), state['history'][-1]['rows'] + [row])
    readback(catalogs, state)
    state['phase'] = 'verified'
