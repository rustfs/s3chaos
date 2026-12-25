"""Exercise commit recovery after losing selected objects on four private local drives."""

from contextlib import closing
from hashlib import sha256
import json
import re
from time import monotonic_ns
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, require
from protocol.s3 import restart as private_server
from . import backup_integrity as backup, catalog, commits, discovery, heartbeat, restart
from .buckets import finish_mutation
from .catalog import rest
from .evidence import http_receipts, two_snapshot_history
from .smoke import SmokeFailure, step


PHASES = ('healthy', 'index', 'log', 'metadata', 'parquet', 'conflict', 'restored')
STATUS = {'healthy': ('VALID', 'HEALTHY', []),
          'index': ('VALID', 'RECOVERABLE', ['RUN_COMMIT_RECOVERY']),
          'log': ('VALID', 'MANUAL_REVIEW_REQUIRED', ['REVIEW_COMMIT_LOG']),
          'metadata': ('MISSING_OBJECT', 'READ_ONLY_RECOMMENDED', ['RESTORE_CURRENT_METADATA_OBJECT'])}
FAILURES = {'index': 409, 'log': 409, 'metadata': 404, 'parquet': 400}
ERRORS = {400: 'BadRequestException', 404: 'NoSuchResourceException', 409: 'CommitFailedException', 500: 'RESTException'}


def fingerprint(value):
    return sha256(value.encode()).hexdigest()


def paths(data):
    """Derive exact keys from this table's published identities and snapshots."""
    bucket, ns = data['warehouse'], data['namespace']
    prefix = 's3://' + bucket + '/'
    root = '.rustfs.sys/s3tables/catalog/table-buckets/' + fingerprint(bucket)
    owner = fingerprint(data['table_id'])
    index = root + '/commit-idempotency/' + owner + '/' + data['index_hash'] + '.json'
    log = root + '/commits/' + owner + '/' + fingerprint(data['commit_id']) + '.json'
    first, = data['history'][0]['files']
    meta = data['pointer']['metadata-location']
    require(re.fullmatch('[a-f0-9]{32}', data['run_id']) and bucket == 'records-' + data['run_id']
            and ns == 's3chaos_' + data['run_id'] and re.fullmatch('[0-9a-f]{64}', data['index_hash'])
            and re.fullmatch(re.escape(prefix + '.rustfs-table/warehouses/default/namespaces/' + ns)
                             + r'/tables/events/metadata/[a-f0-9-]+\.metadata\.json', meta)
            and re.fullmatch(re.escape(prefix + 'test-' + data['run_id']) + r'/events/data/[\w.-]+\.parquet', first)
            and '..' not in first, 'fault target outside the generated table')
    return {'index': index, 'log': log, 'metadata': meta[5:], 'parquet': first[5:]}


def move(process, key, label, restore=False):
    """Move only whole object directories after this case's child has exited."""
    require(process.child.poll() is not None and len(process.disks) == 4
            and label in (*FAILURES, 'left', 'right') and key and not key.startswith('/')
            and all(p not in ('', '.', '..') and '\\' not in p for p in key.split('/')), 'unsafe record fault')
    work = []
    root = process.root.resolve(strict=True)
    for i, disk in enumerate(process.disks):
        source, target = disk / key, process.root / f'{label}-{i}'
        if restore:
            source, target = target, source
        require(disk == process.root / f'disk{i}' and source.resolve(strict=True) == root / source.relative_to(process.root)
                and target.resolve() == root / target.relative_to(process.root)
                and source.is_dir() and not target.exists() and not target.is_symlink(),
                'record outside its private drive or restoration would overwrite a new record')
        work.append((source, target))
    for source, target in work:
        source.rename(target)
    require(all(target.is_dir() and not source.exists() for source, target in work), 'incomplete record fault')
    return dict(key=key, action='restore' if restore else 'remove', drives=len(work), at_ns=monotonic_ns())


def warehouse_paths(data):
    prefix = '.rustfs.sys/s3tables/catalog/table-buckets/' + fingerprint(data['warehouse']) + '/warehouse-index/'
    keys = {}
    for name, item in (('left', data), ('right', data['control'])):
        require(re.fullmatch('[a-f0-9]{32}', item['run_id']) and item['warehouse'] == data['warehouse'],
                'invalid warehouse record owner')
        keys[name] = prefix + fingerprint('test-' + item['run_id'] + '/events/') + '.json'
    require(keys['left'] != keys['right'], 'warehouse indexes have identical keys')
    return keys


def index_bytes(process, keys):
    result = []
    for key in keys.values():
        copies = []
        for i, disk in enumerate(process.disks):
            path = disk / key / 'xl.meta'
            require(disk == process.root / f'disk{i}' and path.resolve(strict=True) ==
                    process.root.resolve(strict=True) / path.relative_to(process.root), 'foreign warehouse index')
            copies.append(sha256(path.read_bytes()).hexdigest())
        result.append(copies)
    return result


def swap_indexes(process, data, phase):
    keys = warehouse_paths(data)
    before = index_bytes(process, keys)
    for key, label, restoring in SWAP:
        data['moves'].append(move(process, keys[key], label, restore=restoring))
    after = index_bytes(process, keys)
    require(before[0] != before[1] and after == before[::-1], 'warehouse index swap was not exact')
    if phase == 'conflict':
        data['index_records'] = [before, after]
    else:
        require(data['index_records'] == [after, before], "backfill replaced another table's warehouse index")
        data['index_records'].extend((before, after))


SWAP = (('left', 'left', False), ('right', 'right', False), ('right', 'left', True), ('left', 'right', True))


def change(process, data, phase):
    keys = paths(data)
    previous = PHASES[PHASES.index(phase) - 1]
    process.result['requests'] = len(data['requests'])
    with finish_mutation():
        process.stop(abrupt=True)
        try:
            if previous in ('log', 'metadata', 'parquet'):
                data['moves'].append(move(process, keys[previous], previous, restore=True))
            if phase in ('conflict', 'restored'):
                swap_indexes(process, data, phase)
            if phase in keys:
                data['moves'].append(move(process, keys[phase], phase))
        finally:
            process.start()


def fixture(bucket, endpoint):
    run = uuid4().hex
    bucket = bucket or 'records-' + run
    return dict(case='records', run_id=run, warehouse=bucket, namespace='s3chaos_' + run, region='us-east-1',
                prefix=f'test-{run}/', endpoints=[endpoint], location=f's3://{bucket}/test-{run}/events', history=[])


def payload(data):
    return {'identifier': {'namespace': [data['namespace']], 'name': 'events'},
            'requirements': [{'type': 'assert-table-uuid', 'uuid': data['table_uuid']}],
            'updates': [{'action': 'set-properties', 'updates': {'s3chaos-record': data['run_id']}}]}


def setup(node, state):
    for case in (state, state['control']):
        node.create_namespace(case['namespace'], {OWNER: case['run_id']})
        catalog.seed(node, case)
    intent = dict(kind='properties', key=str(uuid4()), payload=payload(state))
    restart.submit(node, state, intent)
    path = state['namespace'] + '/tables/events/'
    state['pointer'] = rest(node, path + 'metadata-location')
    with commits.loaded(node, state) as table:
        require(catalog.owned_metadata(table, state) == state['pointer']['metadata-location']
                and table.properties.get('s3chaos-record') == state['run_id'], 'missing keyed commit')
    created, artifact, body = backup.capture([node, node], state, 'full')
    current = state['pointer']['version-token']
    logs = [json.loads(bytes(o['data'])) for o in artifact['objects'] if '/commits/' in o['object']]
    latest, = [log for log in logs if log['new_version_token'] == current]
    require(latest['idempotency_key'] == intent['key'] and latest['commit_id'] and latest['status'] == 'COMMITTED',
            'backup lacks the current keyed commit')
    state.update(commit_id=latest['commit_id'], table_id=latest['table_id'], index_hash=fingerprint(latest['idempotency_key']))
    expected = paths(state)
    saved = {o['bucket'] + '/' + o['object']: o for o in artifact['objects']}
    for label, key in warehouse_paths(state).items():
        expected_table = state if label == 'left' else state['control']
        record = json.loads(bytes(saved[key]['data']))
        require(record['namespace'] == expected_table['namespace'] and record['table'] == 'events'
                and record['warehouse_object_prefix'] == expected_table['prefix'] + 'events/',
                'warehouse index is not owned by the generated table')
    for label in ('index', 'log'):
        require(json.loads(bytes(saved[expected[label]]['data'])) == latest, 'backup commit pair differs')
    require(expected['metadata'] in saved and expected['parquet'] in
            {r['bucket'] + '/' + r['object'] for r in artifact['references'] if r['kind'] == 'DATA_FILE'},
            'backup does not own every fault target')
    return intent, created, body


def recovery(data, report, kind):
    pointer = data['pointer']
    entries = report['commits']
    target = [r for r in entries if r['commit_id'] == data['commit_id']]
    states = {r['commit_id']: r['recovery_state'] for r in entries}
    require(report['table_id'] == data['table_id'] and report['table_bucket'] == data['warehouse']
            and report['namespace'] == data['namespace'] and report['table'] == 'events'
            and report['current_version_token'] == pointer['version-token']
            and report['current_generation'] == pointer['generation']
            and report['current_metadata_location'] == pointer['metadata-location'].removeprefix(f"s3://{data['warehouse']}/"),
            'commit recovery changed table identity or the current metadata pointer')
    require(report['finalization_required_count'] == report['staged_before_table_update_count'] == 0
            and report['idempotency_repair_required_count'] == int(kind == 'index')
            and report['manual_review_count'] == (len(entries) if kind == 'log' else 0)
            and len(states) == len(entries) >= 2 and all(r['reason'] for r in entries), 'inconsistent commit recovery')
    if kind == 'log':
        require(not target and set(states.values()) == {'MANUAL_REVIEW'}, 'incomplete history was treated as repairable')
    else:
        entry, = target
        require(fingerprint(entry['idempotency_key']) == data['index_hash']
                and entry['new_version_token'] == pointer['version-token']
                and entry['idempotency_index_present'] is (kind != 'index')
                and entry['idempotency_index_status'] == ('MISSING' if kind == 'index' else 'MATCHES')
                and all(value == ('IDEMPOTENCY_INDEX_REPAIR_REQUIRED' if kind == 'index' and key == data['commit_id']
                                  else 'COMMITTED') for key, value in states.items()), 'wrong record classification')
    return dict(states=states, finalized=report['finalized_count'], generation=report['current_generation'],
                token=fingerprint(report['current_version_token']))


def diagnose(node, data, phase):
    path = data['namespace'] + '/tables/events/'
    reply = rest(node, path + 'catalog/diagnostics')
    current, status, actions = STATUS.get(phase, STATUS['healthy'])
    require(reply['current_metadata_status'] == current and reply['recovery_status'] == status
            and reply['recommended_actions'] == actions and reply['catalog']['table']['table_uuid'] == data['table_uuid'],
            'diagnostics reported the wrong table or repair action')
    result = recovery(data, reply['commit_recovery'], phase)
    require(result['finalized'] == 0, 'diagnostics performed a repair')
    data['diagnostics'].append(dict(phase=phase, metadata=current, status=status, actions=actions, **result))


def inspect(node, state, phase, intent):
    path = state['namespace'] + '/tables/events/'
    if phase == 'conflict':
        for _ in range(2):
            response = rest(node, 'warehouse-index/backfill', 'POST', warehouse=True, status=400)
            require(response['error']['type'] == ERRORS[400], 'backfill did not reject conflicting ownership')
        return
    if phase == 'metadata':
        response = rest(node, path.rstrip('/'), status=500)
        error = response['error']
        require(set(response) == {'error'} and error['type'] == ERRORS[500]
                and error['message'] == 'persisted table metadata is invalid' and error['code'] == 500,
                'a missing current metadata object leaked another table')
    if phase == 'parquet':
        missing = paths(state)['parquet']
        with commits.loaded(node, state) as table:
            require(table.current_snapshot().snapshot_id == state['history'][-1]['id'], 'missing file changed the snapshot')
            try:
                table.scan().to_arrow()
            except OSError as exc:
                require(missing in str(exc) and (isinstance(exc, FileNotFoundError) or '404' in str(exc)
                        or 'not found' in str(exc).lower()), 'unrelated scan error')
                state['failed_scan'] = dict(key=missing, snapshot=table.current_snapshot().snapshot_id, reason='not-found')
            else:
                raise SmokeFailure('scan returned success without a referenced data file')
    diagnose(node, state, phase)
    if phase in FAILURES:
        code = FAILURES[phase]
        rejected = rest(node, 'backup', 'POST', {}, warehouse=True, status=code)
        require(rejected['error']['type'] == ERRORS[code], 'unexpected incomplete backup outcome')
    if phase in ('index', 'log'):
        for expected in (int(phase == 'index'), 0):
            reply = rest(node, path + 'catalog/recovery', 'POST')
            result = recovery(state, reply, 'log' if phase == 'log' else 'healthy')
            require(result['finalized'] == expected, 'wrong count of finalized records')
            state['repairs'].append(result)
        diagnose(node, state, 'healthy' if phase == 'index' else 'log')
    if phase == 'index':
        restart.submit(node, state, intent)
    if phase != 'metadata':
        require(rest(node, path + 'metadata-location') == state['pointer'], 'recovery replaced the published pointer')
    if phase not in ('metadata', 'parquet'):
        commits.readback([node], state)
    commits.readback([node], state['control'])


def run(args, state):
    require(not args.endpoint and not args.warehouse, 'records requires a private process')
    host = {'requests': 0}
    state.update(requests=restart.Exchanges(), moves=[], repairs=[], diagnostics=[], cleanup='pending', status='running')
    try:
        with private_server.private(args, host, {'RUSTFS_TABLE_CATALOG_PUBLICATION_FENCE_FLEET_CONFIRMED': 'true'}) as process:
            endpoint = host['endpoints'][0]
            state.update(fixture(None, endpoint))
            state['control'] = fixture(state['warehouse'], endpoint)
            for phase in PHASES:
                state['phase'] = phase
                with step('verify records with fault ' + phase):
                    if phase != 'healthy':
                        change(process, state, phase)
                    restart.bucket(state, phase == 'healthy')
                    with closing(discovery.connect(endpoint, state, state['requests'])) as node:
                        if phase == 'healthy':
                            intent, created, body = setup(node, state)
                        inspect(node, state, phase, intent)
                        if phase == 'restored':
                            saved = rest(node, 'backup', 'POST', {}, warehouse=True)
                            require(saved == dict(created, status='ALREADY_PRESENT') and backup.export(node, created) == body,
                                    'repair changed the original backup inventory')
                            with commits.loaded(node, state) as active:
                                with active.transaction() as tx:
                                    tx.set_properties({'s3chaos-after-repair': state['run_id']})
                            with commits.loaded(node, state) as advanced:
                                require(advanced.properties.get('s3chaos-after-repair') == state['run_id']
                                        and advanced.properties.get('s3chaos-record') == state['run_id'],
                                        'new commit lost the repaired history')
                                next_pointer = rest(node, state['namespace'] + '/tables/events/metadata-location')
                                require(catalog.owned_metadata(advanced, state) == next_pointer['metadata-location']
                                        and next_pointer['generation'] == state['pointer']['generation'] + 1,
                                        'new commit did not advance exactly one generation')
                                state['after_repair'] = next_pointer
                            commits.readback([node], state)
    finally:
        state.update({k: host[k] for k in ('processes', 'private_disks_removed', 'binary_sha256') if k in host})
        state['cleanup'] = 'passed' if host.get('private_disks_removed') else 'failed'
    state.update(status='passed', phase='finished')


def validate(data):
    target = paths(data)
    pointer = data['pointer']
    final = data['after_repair']
    initial = data['diagnostics'][0]['states']
    identifier = data['commit_id']
    normal = dict(states=initial, token=fingerprint(pointer['version-token']), generation=pointer['generation'], finalized=0)
    missing = dict(normal, states={i: 'MANUAL_REVIEW' for i in initial if i != identifier})
    needs_index = dict(normal, states=initial | {identifier: 'IDEMPOTENCY_INDEX_REPAIR_REQUIRED'})
    require(len(initial) == 3 and identifier in initial and set(initial.values()) == {'COMMITTED'}
            and all(str(UUID(i)) == i for i in initial) and str(UUID(data['table_id'])) == data['table_id']
            and identifier + '.metadata.json' in target['metadata']
            and data['repairs'] == [dict(normal, finalized=1), normal, missing, missing],
            'wrong recovery, manual review or repeat counts')
    phases = ('healthy', 'index', 'healthy', 'log', 'log', 'metadata', 'parquet', 'restored')
    for phase, row in zip(phases, data['diagnostics'], strict=True):
        state = {'index': needs_index, 'log': missing}.get(phase, normal)
        current, status, actions = STATUS.get(phase, STATUS['healthy'])
        require(row == dict(state, phase=phase, metadata=current, status=status, actions=actions),
                'incorrect diagnostic classification')
    original, swapped, untouched, restored = data['index_records']
    require(original == restored and swapped == untouched == original[::-1] and len(original) == 2
            and original[0] != original[1] and all(len(row) == 4 and all(
                re.fullmatch('[a-f0-9]{64}', item) for item in row) for row in original)
            and data['failed_scan'] == dict(key=target['parquet'], snapshot=data['history'][-1]['id'], reason='not-found'),
            'wrong index preservation or missing-file scan')
    control, archive = data['control'], data['archives']['full']
    require(two_snapshot_history(data, data['endpoints'], 5) and two_snapshot_history(control, data['endpoints'], 6)
            and control['run_id'] != data['run_id'] and control['table_uuid'] != data['table_uuid']
            and control['warehouse'] == data['warehouse'] and control['case'] == 'records'
            and control['endpoints'] == data['endpoints'] and control['region'] == data['region']
            and not control.get('failed_readbacks')
            and archive['verified_object_count'] == 19 and archive['object_count'] >= 16 and archive['verified_bytes'] > 0
            and all(re.fullmatch(r'[a-f0-9]{64}', archive[k]) for k in ('backup_id', 'artifact_sha256', 'catalog_fingerprint')),
            'backup or control table changed')
    require(final['generation'] == pointer['generation'] + 1 == 5
            and final['warehouse-location'] == pointer['warehouse-location'] == data['location']
            and final['version-token'] and final['version-token'] != pointer['version-token']
            and final['metadata-location'] != pointer['metadata-location']
            and final['metadata-location'].rsplit('/', 1)[0] == pointer['metadata-location'].rsplit('/', 1)[0]
            and re.fullmatch('[a-f0-9-]+[.]metadata[.]json', final['metadata-location'].rsplit('/', 1)[-1]),
            'repair failed to permit a single subsequent commit')
    prior, replay = data['commits']
    key = prior['idempotency_key']
    require(key == str(UUID(key)) == replay['idempotency_key'] and fingerprint(key) == data['index_hash']
            and all(c['status'] == 200 and c['node'] == data['endpoints'][0] + '/iceberg'
                    and c['kind'] == 'properties' and c['snapshot_id'] == data['history'][-1]['id']
                    for c in (prior, replay)), 'commit replay differs')


def complete(data, history):
    try:
        endpoint, = data['endpoints']
        native, bucket = data['bucket_requests'], data['warehouse']
        ids = [r['request_id'] for r in [*native, *history]]
        arn = f'arn:aws:s3tables:us-east-1:123456789012:bucket/{bucket}'
        if (data['case'] != 'records' or data['status'] != 'passed' or data['phase'] != 'finished'
                or data['cleanup'] != 'passed' or data['requests'] != history or not http_receipts(history)
                or any(data.get(k) for k in ('error', 'failure', 'cleanup_failure', 'failed_readbacks'))
                or data['private_disks_removed'] is not True or not re.fullmatch('[0-9a-f]{64}', data['binary_sha256'])
                or not re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', endpoint) or data['region'] != 'us-east-1'
                or not all(ids) or len(set(ids)) != len(ids)
                or [(r['arn'], r['operation'], r['status']) for r in native] != [(arn, 'create', 200)] + [(arn, 'get', 200)] * 6):
            return False
        validate(data)
        target = paths(data)
        target.update(warehouse_paths(data))
        host = urlsplit(endpoint).netloc
        root = '/iceberg/v1/' + bucket
        ns, admin = root + '/namespaces', root + '/catalog/'
        table = ns + '/' + data['namespace'] + '/tables/events'
        control = ns + '/' + data['control']['namespace'] + '/tables/events'
        cursor = moved = clock = 0
        pids = set()

        def call(method, route, status=200, body=None):
            nonlocal cursor, clock
            r = history[cursor]
            cursor += 1
            require((r['node'], r['method'], r['path'], r['status']) == (host, method, route, status)
                    and (body is None or r['request_sha256'] == heartbeat.digest(body))
                    and r.get('error_type') == ERRORS.get(status)
                    and clock < r['monotonic_end_ns'] < process['stopped_ns'], 'wrong recovery receipt')
            clock = r['monotonic_end_ns']
            return r

        def commit(i):
            require(call('POST', table, body=payload(data))['request_id'] == data['commits'][i]['request_id'],
                    'unexpected commit receipt')

        def capture():
            call('POST', admin + 'backup', body={})
            call('POST', admin + 'backup/export', body=backup.identity(data['archives']['full']))

        def fault(key, action):
            nonlocal moved, clock
            row = data['moves'][moved]
            moved += 1
            require(clock < row['at_ns'] < process['start_ns']
                    and row == dict(key=target[key], drives=4, action=action, at_ns=row['at_ns']),
                    'incorrect drive changes or process still running')
            clock = row['at_ns']

        for phase, process in zip(PHASES, data['processes'], strict=True):
            if phase in ('metadata', 'parquet', 'conflict'):
                fault(PHASES[PHASES.index(phase) - 1], 'restore')
            if phase in ('conflict', 'restored'):
                for name, _, restore in SWAP:
                    fault(name, 'restore' if restore else 'remove')
            if phase in FAILURES:
                fault(phase, 'remove')
            require(process['pid'] > 0 and process['pid'] not in pids and process['request_start'] == cursor
                    and process['returncode'] == (0 if phase == 'restored' else -9)
                    and clock < process['start_ns'] < process['ready_ns'] < process['stopped_ns'],
                    'wrong process boundary')
            pids.add(process['pid'])
            clock = process['ready_ns']
            require(call('GET', '/iceberg/v1/config')['config'] == dict(warehouse=bucket, prefix=bucket,
                    base=discovery.ROOT, endpoints=discovery.ADVERTISED), 'incorrect discovery')
            if phase == 'healthy':
                for name in (table, control):
                    call('POST', ns)
                    call('POST', name.rsplit('/', 1)[0])
                    for method in ('GET', 'POST', 'POST', 'GET'):
                        call(method, name)
                commit(0)
                call('GET', table + '/metadata-location')
                call('GET', table)
                capture()
            if phase == 'conflict':
                for _ in range(2):
                    call('POST', admin + 'warehouse-index/backfill', 400)
                clock = process['stopped_ns']
                continue
            if phase in ('metadata', 'parquet'):
                call('GET', table, 500 if phase == 'metadata' else 200)
            call('GET', table + '/catalog/diagnostics')
            if phase in FAILURES:
                call('POST', admin + 'backup', FAILURES[phase], {})
            if phase in ('index', 'log'):
                for _ in range(2):
                    call('POST', table + '/catalog/recovery')
                call('GET', table + '/catalog/diagnostics')
            if phase == 'index':
                commit(1)
            if phase != 'metadata':
                call('GET', table + '/metadata-location')
            if phase not in ('metadata', 'parquet'):
                call('GET', table)
            call('GET', control)
            if phase == 'restored':
                capture()
                for method in ('GET', 'POST', 'GET'):
                    call(method, table)
                call('GET', table + '/metadata-location')
                call('GET', table)
            clock = process['stopped_ns']
        return moved == len(data['moves']) and cursor == len(history)
    except (AttributeError, KeyError, IndexError, TypeError, ValueError, SmokeFailure):
        return False
