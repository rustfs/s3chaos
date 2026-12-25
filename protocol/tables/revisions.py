"""Follow committed Iceberg revisions through rollbacks, bridge updates and stale writes."""

from contextlib import closing
from copy import deepcopy
from hashlib import sha256
import json
import re
from uuid import UUID, uuid4

from protocol.cross_node import client, require
from . import catalog, commits
from .buckets import check_status, finish_mutation
from .catalog import rest
from .evidence import checksum, seeded_table_complete
from .smoke import SmokeFailure, step
from .warehouse_trace import WarehouseTrace, require_http_overlap
from .heartbeat import digest


def source(data, label, location):
    return {'catalog': 'glue', 'external-namespace': data['namespace'], 'external-table': 'events_' + label,
            'external-table-uuid': data['table_uuid'], 'metadata-location': location}


def update(data, label):
    return {'requirements': [{'type': 'assert-table-uuid', 'uuid': data['table_uuid']}],
            'updates': [{'action': 'set-properties', 'updates': {'s3chaos-source': label}}]}


def parallel(*functions):
    with finish_mutation():
        return commits.overlap(list(functions))


def overlap(calls):
    return len(calls) == 2 and 0 < max(c['start_ns'] for c in calls) < min(c['end_ns'] for c in calls)


def revision(pointer, label):
    return dict(label=label, location=pointer['metadata-location'], generation=pointer['generation'],
                token_sha256=sha256(pointer['version-token'].encode()).hexdigest())


def run(nodes, state):
    first, second, third, fourth = nodes
    path = state['namespace'] + '/tables/events'
    pointer_path = path + '/metadata-location'
    rollback = path + '/catalog/rollback'
    export = path + '/catalog/export'
    bridge = path + '/catalog/external'
    sync = bridge + '/sync'
    stages = state['revisions'] = []
    captures = state['exports'] = []
    values = {}
    initial = []

    def inspect(label):
        table = catalog.load(fourth, state)
        pointer = rest(third, pointer_path)
        require(catalog.owned_metadata(table, state) == pointer['metadata-location']
                and table.properties.get('s3chaos-source') == (None if label == 'base' else label)
                and (label not in values or values[label] == table.metadata),
                'metadata pointer, table state and source revision disagree')
        catalog.check_history(table, state)
        values[label] = table.metadata
        stages.append(revision(pointer, label))
        return pointer

    def save(label, current):
        def write():
            response = rest(first, path, 'POST', update(state, label))
            return {'location': response['metadata-location']}

        def read():
            saved = rest(second, export)['table']
            require((saved['table_bucket'], saved['namespace'], saved['table'], saved['table_uuid']) ==
                    (state['warehouse'], state['namespace'], 'events', state['table_uuid']),
                    'concurrent export changed the table identity')
            return {'generation': saved['generation'], 'token_sha256': sha256(saved['version_token'].encode()).hexdigest()}

        calls = parallel(write, read)
        require_http_overlap(state['requests'][-2:])
        after = inspect(label)
        require(after['generation'] == current['generation'] + 1 and calls[0]['location'] == after['metadata-location']
                and any((calls[1]['generation'], calls[1]['token_sha256']) == (p['generation'], p['token_sha256'])
                        for p in stages[-2:]), 'concurrent export mixed revisions')
        captures.append(calls)
        return after

    def move(previous, target, label):
        body = {'metadata-location': target['metadata-location'], 'version-token': previous['version-token']}
        with finish_mutation():
            receipt = rest(first, rollback, 'POST', body)
        after = inspect(label)
        require(receipt['commit-id'] and all(receipt[k] == after[k] for k in ('metadata-location', 'version-token',
                                                                             'generation')),
                'rollback receipt differs from committed revision')
        return after

    def register(label, target):
        record = source(state, label, target['metadata-location'])
        with finish_mutation():
            result = rest(first, bridge, 'PUT', record)
        require(result == rest(second, bridge) and result['bridge']['external-table'] == record['external-table']
                and result['bridge']['external-table-uuid'] == state['table_uuid']
                and result['bridge']['metadata-location'] == record['metadata-location'].split('/', 3)[-1],
                'updated bridge does not select the intended source')
        return result

    def request(previous, target, label):
        return {**source(state, label, target['metadata-location']),
                'expected-version-token': previous['version-token'],
                'expected-metadata-location': previous['metadata-location']}

    def publish(previous, target, label):
        with finish_mutation():
            result = rest(second, sync, 'POST', request(previous, target, label))
        after = inspect(label)
        require(result['action'] == 'committed' and result['table']['metadata-location'] == target['metadata-location']
                and result['bridge'] == rest(first, bridge)
                and result['bridge']['bridge']['last-sync-status'] == 'synced'
                and result['bridge']['bridge']['last-synced-metadata-location'] == target['metadata-location'].split('/', 3)[-1],
                'external revision did not match the published metadata')
        return after

    def compete(i, route, method, target):
        body = {'metadata-location': target['metadata-location'], 'version-token': head['version-token']}
        try:
            response = rest(nodes[i], route, method, body)
        except SmokeFailure as exc:
            if exc.evidence.get('status') != 409 or exc.evidence.get('error_type') != 'CommitFailedException':
                raise
            return {'status': 409}
        require(response['metadata-location'] == target['metadata-location'], 'published an unrelated revision')
        return {'status': 200}

    with step('refuse a nonexistent reference and unsafe sequence rollback'):
        catalog.seed(first, state, capture_revision=lambda table, _: initial.append(catalog.owned_metadata(table, state)))
        base = inspect('base')
        absent = max(s['id'] for s in state['history']) + 1
        rest(first, path + '/refs/not_found', 'PUT', {'type': 'branch', 'snapshot-id': absent}, status=400)
        require('not_found' not in rest(second, path + '/refs')['refs'], 'created a branch on a missing snapshot')
        rest(second, rollback, 'POST', {'metadata-location': initial[1], 'version-token': base['version-token']}, status=400)
        require(rest(third, pointer_path) == base, 'unsafe rollback changed the catalog')

    with step('create and roll back two revisions'):
        one = save('one', base)
        two = save('two', one)
        previous = move(two, one, 'one')
        original = move(previous, base, 'base')
        commits.readback(nodes, state)

    with step('change the external source and reject invalid targets'):
        saved = register('one', one)
        invalid = one['metadata-location'].replace('/tables/events/', '/tables/other/')
        rest(second, bridge, 'PUT', source(state, 'two', invalid), status=400)
        missing = one['metadata-location'].rsplit('/', 1)[0] + '/missing-' + state['run_id'] + '.metadata.json'
        payload = request(original, one, 'one')
        rejected = rest(first, sync, 'POST', {**payload, 'metadata-location': missing}, status=400)
        require(rejected['error']['type'] == 'BadRequestException' and 'table metadata object not found' in
                rejected['error']['message'], 'missing source did not reach metadata lookup')
        require(rest(third, bridge) == saved and rest(fourth, pointer_path) == original,
                'failed external configuration or sync changed table state')
        published = publish(original, one, 'one')
        new_source = register('two', two)
        local = save('local', published)
        rest(first, sync, 'POST', request(published, two, 'two'), status=409)
        require(rest(second, pointer_path) == local and rest(third, bridge) == new_source,
                'stale external sync replaced a local commit')
        fresh = move(local, one, 'one')
        head = publish(fresh, two, 'two')
        commits.readback(nodes, state)

    with step('race rollback with metadata publication and verify recovery diagnostics'):
        claims = state['publication_race'] = parallel(lambda: compete(0, rollback, 'POST', base),
                                                        lambda: compete(1, pointer_path, 'PUT', one))
        require_http_overlap(state['requests'][-2:])
        require(sorted(r['status'] for r in claims) == [200, 409], 'publication did not have one winner')
        final = inspect('base' if claims[0]['status'] == 200 else 'one')
        exported = rest(first, export)['table']
        diagnostics = rest(second, path + '/catalog/diagnostics')
        require(diagnostics['current_metadata_status'] == 'VALID' and diagnostics['recovery_status'] == 'HEALTHY'
                and diagnostics['catalog']['table'] == exported and exported['version_token'] == final['version-token'],
                'post-conflict diagnostics disagree with the winning revision')
        for node in (third, fourth):
            recovered = rest(node, path + '/catalog/recovery', 'POST')
            require(recovered['current_version_token'] == final['version-token']
                    and recovered['current_generation'] == final['generation']
                    and recovered['manual_review_count'] == recovered['finalized_count'] == 0,
                    'healthy catalog changed on repeated recovery')
        require(rest(second, pointer_path) == final, 'diagnosis or recovery changed the winning revision')
        commits.readback(nodes, state)
        validate(state)
    with step('read every retained snapshot after an explicit metadata update'):
        body = {'metadata-location': two['metadata-location'], 'version-token': final['version-token']}
        with finish_mutation():
            committed = rest(first, pointer_path, 'PUT', body)
        require(committed['generation'] == final['generation'] + 1 and committed['metadata-location'] == body['metadata-location']
                and committed['version-token'] != final['version-token'], 'explicit update did not advance the pointer')
        state['republished'] = dict(request_sha256=digest(body), pointer=point(committed))
        check_nodes(nodes, state, committed, state['republished'])
    with step('save the catalog export before appending rows'):
        state['saved_export'] = {}
        export_file(nodes, state, committed, before=True)
    state['append_rounds'] = []
    for index, mode in enumerate(MODES):
        with step('append while readers observe ' + mode):
            committed = exercise(nodes, state, index, mode, committed)
    validate_rounds(state)
    with step('compare the saved export with the new head and the historical snapshot'):
        export_file(nodes, state, committed, before=False)
        validate_export(state)

    with step('sync two successive rows and replay each request'):
        # Keep the sequence number while selecting older heads for the two external revisions.
        targets = [committed]
        for index in (-1, -2):
            with finish_mutation():
                rest(first, path, 'POST', previous_head(state, index))
            targets.append(rest(second, pointer_path))
        before = targets.pop()
        state['incremental_sync'] = []
        for index, target in zip((-2, -1), reversed(targets), strict=True):
            report = {}
            state['incremental_sync'].append(report)
            register('two', target)
            report['before'] = scan_heads(nodes, state, before, state['history'][index - 1])
            payload = request(before, target, 'two')
            report['request_sha256'] = digest(payload)
            with finish_mutation():
                result = rest(third, sync, 'POST', payload)
            report['action'] = result['action']
            report['location'] = result['table']['metadata-location']
            report['snapshot'] = result['table']['metadata']['current-snapshot-id']
            require(result['bridge'] == rest(first, bridge)
                    and result['bridge']['bridge']['last-sync-status'] == 'synced'
                    and result['bridge']['bridge']['last-synced-metadata-location'] == report['location'].split('/', 3)[-1],
                    'bridge did not report the appended snapshot')
            after = rest(fourth, pointer_path)
            report['after'] = scan_heads(nodes, state, after, state['history'][index])
            with finish_mutation():
                rejected = rest(first, sync, 'POST', payload, status=409)
            require(rejected['error']['type'] == 'CommitFailedException' and rest(second, bridge) == result['bridge'],
                    'repeated synchronization changed the bridge')
            report['replay'] = scan_heads(nodes, state, rest(third, pointer_path), state['history'][index])
            before = after
        validate_sync(state)


def previous_head(data, index):
    previous, current = data['history'][index - 1], data['history'][index]
    return {'requirements': [{'type': 'assert-table-uuid', 'uuid': data['table_uuid']},
                             {'type': 'assert-ref-snapshot-id', 'ref': 'main', 'snapshot-id': current['id']}],
            'updates': [{'action': 'set-snapshot-ref', 'ref-name': 'main', 'type': 'branch',
                         'snapshot-id': previous['id']}]}


def scan_heads(nodes, state, pointer, expected):
    from pyiceberg.io.pyarrow import ArrowScan
    from pyiceberg.manifest import DataFileContent, ManifestContent

    reads = []
    root = re.escape(state['location'])
    for node in nodes:
        with commits.loaded(node, state) as table:
            require(catalog.owned_metadata(table, state) == pointer['metadata-location'], 'node returned stale metadata')
            snap = table.current_snapshot()
            metadata = re.escape(table.metadata_location.rsplit('/', 1)[0])
            owned = re.compile(rf'({root}/metadata|{metadata})/[\w.-]+\.avro')
            require(snap and snap.snapshot_id == expected['id'] and snap.parent_snapshot_id == expected['parent']
                    and snap.manifest_list and owned.fullmatch(snap.manifest_list), 'unexpected snapshot or manifest list')
            manifests = snap.manifests(table.io)
            require(manifests and all(m.content == ManifestContent.DATA and owned.fullmatch(m.manifest_path)
                                      for m in manifests), 'unexpected manifest or delete manifest')
            scan = table.scan(snapshot_id=snap.snapshot_id)
            tasks = list(scan.plan_files())
            files = {}
            for task in tasks:
                path = task.file.file_path
                require(not task.delete_files and task.file.content == DataFileContent.DATA
                        and re.fullmatch(root + r'/data/[\w.-]+\.parquet', path) and path not in files
                        and task.file.record_count == 1, 'unexpected data or delete file')
                files[path] = task.file.record_count
            require(files == expected['files'], 'sync file inventory differs from committed snapshot')
            # DataScan.to_arrow() would plan the files again. Read only the tasks checked above.
            reader = ArrowScan(scan.table_metadata, scan.io, scan.projection(), scan.row_filter)
            rows = sorted(reader.to_table(tasks).to_pylist(), key=lambda row: row['id'])
            require(rows == expected['rows'], 'sync returned unexpected rows')
            reads.append(dict(node=node.uri, snapshot=snap.snapshot_id, rows=rows))
    return dict(pointer=point(pointer), reads=reads)


def validate_sync(data):
    target = data['append_rounds'][-1]['final']
    first, second = data['incremental_sync']
    earlier, latest = first['before']['pointer'], second['after']['pointer']
    mid = first['after']['pointer']
    root = re.escape(f"s3://{data['warehouse']}/.rustfs-table/warehouses/")
    path = re.escape(f"/namespaces/{data['namespace']}/tables/events/metadata/")
    directory = target['location'].rsplit('/', 1)[0]
    require(re.fullmatch(root + r'[\w-][\w.-]*' + path, directory + '/') and all(
            re.fullmatch(re.escape(directory) + r'/[\w-]+\.metadata\.json', p['location'])
            for p in (earlier, mid, latest)), 'sync used metadata outside the expected table directory')
    require(second['before'] == first['after'] and latest['location'] == target['location']
            and len({p['location'] for p in (earlier, mid, latest)}) == 3
            and [p['generation'] for p in (earlier, mid, latest)] == [target['generation'] + i for i in (2, 3, 4)]
            and len({p['token_sha256'] for p in (target, earlier, mid, latest)
                     if re.fullmatch('[0-9a-f]{64}', p['token_sha256'])}) == 4
            and first['request_sha256'] != second['request_sha256'], 'wrong incremental sync sequence')
    for report, index in ((first, -2), (second, -1)):
        prior, current = data['history'][index - 1], data['history'][index]
        location = report['location']
        require(report['action'] == 'committed' and report['snapshot'] == current['id']
                and current['parent'] == prior['id'] and current['rows'][:-1] == prior['rows']
                and location == report['after']['pointer']['location']
                and re.fullmatch('[0-9a-f]{64}', report['request_sha256']) and report['replay'] == report['after'],
                'sync did not publish the expected transition exactly once')
        for stage, expected in (('before', prior), ('after', current)):
            require(report[stage]['reads'] == [dict(node=e + '/iceberg', snapshot=expected['id'], rows=expected['rows'])
                                               for e in data['endpoints']], 'sync changed or duplicated rows')


def check_sync(t, data):
    external = t.table + '/catalog/external'
    pointer = t.table + '/metadata-location'
    for index in (-1, -2):
        t.call(0, 'POST', t.table, body=previous_head(data, index))
        t.call(1, 'GET', pointer)
    for report in data['incremental_sync']:
        t.call(0, 'PUT', external, body=source(data, 'two', report['location']))
        t.call(1, 'GET', external)
        for i in range(4):
            t.call(i, 'GET', t.table)
        for writer, reader, observer, status in ((2, 0, 3, 200), (0, 1, 2, 409)):
            t.call(writer, 'POST', external + '/sync', status, checksum=report['request_sha256'])
            t.call(reader, 'GET', external)
            t.call(observer, 'GET', pointer)
            for i in range(4):
                t.call(i, 'GET', t.table)


def export_file(nodes, state, pointer, *, before):
    report = state['saved_export']
    index = 0 if before else 3
    path = state['namespace'] + '/tables/events/catalog/export'
    body = rest(nodes[index], path, raw=True)
    entry = json.loads(body)['table']
    require((entry['table_bucket'], entry['namespace'], entry['table'], entry['table_uuid']) ==
            (state['warehouse'], state['namespace'], 'events', state['table_uuid'])
            and entry['metadata_location'] == pointer['metadata-location'].split('/', 3)[-1]
            and entry['version_token'] == pointer['version-token'] and entry['generation'] == pointer['generation'],
            'export does not identify the committed table')
    target = dict(Bucket=state['warehouse'], Key=state['prefix'] + 'catalog-export.json')
    report['before' if before else 'after'] = dict(pointer=point(pointer), table_id=entry['table_id'],
        snapshot=state['history'][-1]['id'], sha256=sha256(body).hexdigest())
    endpoint = state['endpoints'][index]
    with closing(client('s3', endpoint, state)) as s3:
        if before:
            with finish_mutation():
                response = s3.put_object(**target, IfNoneMatch='*', Body=body)
        else:
            response = s3.get_object(**target)
            with closing(response['Body']) as stream:
                saved = stream.read()
            require(len(saved) == response['ContentLength'] and saved != body, 'missing or unchanged catalog head')
            report['read_sha256'] = sha256(saved).hexdigest()
        operation = 'PutObject' if before else 'GetObject'
        check_status(response, 200, operation)
        report.setdefault('objects', []).append(dict(operation=operation, endpoint=endpoint, target=target,
            status=response['ResponseMetadata']['HTTPStatusCode'], request_id=response['ResponseMetadata']['RequestId']))


def validate_export(data):
    saved = data['saved_export']
    old, new = saved['before'], saved['after']
    require(old['pointer'] == data['republished']['pointer'] and new['pointer'] == data['append_rounds'][-1]['final']
            and old['snapshot'] == data['history'][1]['id'] and new['snapshot'] == data['history'][-1]['id']
            and old['snapshot'] != new['snapshot'] and str(UUID(old['table_id'])) == old['table_id'] == new['table_id']
            and all(trial['log']['table_id'] == old['table_id'] for trial in data['append_rounds'])
            and saved['read_sha256'] == old['sha256'] != new['sha256']
            and all(re.fullmatch('[a-f0-9]{64}', item['sha256']) for item in (old, new)),
            'saved export changed after the append or the new export missed it')
    receipts = saved['objects']
    require(len({r['request_id'] for r in receipts if r['request_id']}) == 2, 'missing export file receipt')
    for r, i, op in zip(receipts, (0, 3), ('PutObject', 'GetObject'), strict=True):
        require(r['operation'] == op and r['status'] == 200 and r['endpoint'] == data['endpoints'][i]
                and r['target'] == dict(Bucket=data['warehouse'], Key=data['prefix'] + 'catalog-export.json'),
                'wrong export file target')


MODES = ('append', 'position', 'rollback', 'append')


def point(pointer):
    return dict(location=pointer['metadata-location'], generation=pointer['generation'],
                token_sha256=sha256(pointer['version-token'].encode()).hexdigest())


def check_nodes(nodes, state, expected, report):
    path = state['namespace'] + '/tables/events/metadata-location'
    pointers = report['nodes'] = []
    for node in nodes:
        pointer = rest(node, path)
        require(pointer == expected, 'metadata publication is inconsistent across nodes')
        pointers.append(point(pointer))
    commits.readback(nodes, state)


def read_snapshot(node, state, intent):
    with commits.loaded(node, state) as table:
        current = table.current_snapshot().snapshot_id
        candidate = dict(state, history=deepcopy(state['history']))
        if current != candidate['history'][-1]['id']:
            commits.apply(candidate, intent)
        catalog.check_history(table, candidate)
        return dict(location=catalog.owned_metadata(table, state), current=current,
                    history_sha256=checksum(candidate['history']))


def publish_target(node, path, mode, body):
    method, suffix = ('PUT', '/metadata-location') if mode == 'position' else ('POST', '/catalog/rollback')
    try:
        result = rest(node, path + suffix, method, body)
    except SmokeFailure as exc:
        if exc.evidence.get('status') != 409 or exc.evidence.get('error_type') != 'CommitFailedException':
            raise
        return dict(status=409)
    require(result['metadata-location'] == body['metadata-location']
            and (mode == 'position' or result['commit-id'] == body['commit-id']), 'wrong metadata publication')
    return dict(status=200, pointer=point(result))


def record_recovery(report, state, base, final, winner, loser):
    entries = report['commits']
    ids = [r['commit_id'] for r in entries]
    key = final['metadata-location'].split('/', 3)[-1]
    require((report['table_bucket'], report['namespace'], report['table']) ==
            (state['warehouse'], state['namespace'], 'events')
            and report['current_version_token'] == final['version-token']
            and report['current_generation'] == final['generation'] and report['current_metadata_location'] == key
            and report['manual_review_count'] == report['finalization_required_count'] ==
            report['idempotency_repair_required_count'] == report['staged_before_table_update_count'] == 0
            and len(ids) == len(set(ids)) and ids.count(winner) == 1 and loser not in ids
            and all(r['recovery_state'] == 'COMMITTED' for r in entries), 'unexpected recovery after concurrent mutation')
    current, = [r for r in entries if r['new_version_token'] == final['version-token']]
    require(current['commit_id'] == winner and current['expected_version_token'] == base['version-token']
            and current['new_metadata_location'] == key, 'the winning commit does not link the expected revisions')
    return dict(ids=sorted(ids), winner=winner, base=point(base), final=point(final), table_id=report['table_id'])


def exercise(nodes, state, index, mode, prior):
    first, second, third, fourth = nodes
    path = state['namespace'] + '/tables/events'
    pointer = path + '/metadata-location'
    row = dict(mode=mode)
    state['append_rounds'].append(row)
    competing = mode != 'append'
    guard = 'before_' + mode
    base = prior
    if competing:
        # Both metadata revisions have the same main snapshot. The extra branch
        # lets a standard Iceberg append distinguish them even after a rollback.
        ref = {'type': 'branch', 'snapshot-id': state['history'][-1]['id']}
        with finish_mutation():
            rest(second, path + '/refs/' + guard, 'PUT', ref)
        base = rest(third, pointer)
        require(base['generation'] == prior['generation'] + 1 and base['metadata-location'] != prior['metadata-location'],
                'missing branch publication')
    row['base'] = point(base)
    with commits.loaded(first, state) as table:
        require(catalog.owned_metadata(table, state) == base['metadata-location'], 'append prepared from another version')
        catalog.check_history(table, state)
        with finish_mutation():
            intent = row['intent'] = commits.prepare(table, 'append', 3 + index)
        if competing:
            intent['payload']['requirements'].append({'type': 'assert-ref-snapshot-id', 'ref': guard,
                                                       'snapshot-id': ref['snapshot-id']})
    other = lambda: read_snapshot(second, state, intent)
    if competing:
        row['claim_id'] = str(uuid4())
        body = {'metadata-location': prior['metadata-location'], 'version-token': base['version-token'],
                'commit-id': row['claim_id']}
        row['claim_sha256'] = digest(body)
        other = lambda: publish_target(second, path, mode, body)
    calls = row['calls'] = parallel(lambda: commits.submit(first, path, intent), other,
                                    lambda: read_snapshot(third, state, intent), lambda: point(rest(fourth, pointer)))
    require_http_overlap(state['requests'][-4:])
    appended = calls[0]['status'] == 200
    require(calls[1]['status'] == (409 if appended else 200) if competing else appended,
            'competing commits did not have a single winner')
    final = rest(first, pointer)
    row['final'] = point(final)
    require(final['generation'] == base['generation'] + 1 and final['version-token'] != base['version-token'],
            'a single operation must advance the catalog exactly once')
    if appended:
        commits.apply(state, intent)
        require(calls[0]['snapshot_id'] == state['history'][-1]['id'], 'wrong appended snapshot')
    else:
        require(row['final'] == calls[1]['pointer'] and final['metadata-location'] == prior['metadata-location'],
                'earlier revision was not selected')
    winner = intent['key'] if appended else row['claim_id']
    loser = row.get('claim_id') if appended else intent['key']
    diag = rest(second, path + '/catalog/diagnostics')
    require(diag['current_metadata_status'] == 'VALID' and diag['recovery_status'] == 'HEALTHY'
            and diag['catalog']['table']['table_uuid'] == state['table_uuid'], 'unexpected current catalog state')
    row['log'] = record_recovery(diag['commit_recovery'], state, base, final, winner, loser)
    for node in (third, fourth):
        result = rest(node, path + '/catalog/recovery', 'POST')
        require(result['finalized_count'] == 0 and record_recovery(result, state, base, final, winner, loser) == row['log'],
                'healthy recovery changed the acknowledged history')
    check_nodes(nodes, state, final, row)
    return final


def validate(data):
    claims = data['publication_race']
    require(overlap(claims) and sorted(r['status'] for r in claims) == [200, 409], 'publication did not overlap')
    winner = 'base' if claims[0]['status'] == 200 else 'one'
    stages = data['revisions']
    require([s['label'] for s in stages] == ['base', 'one', 'two', 'one', 'base', 'one', 'local', 'one', 'two', winner]
            and [s['generation'] for s in stages] == list(range(stages[0]['generation'], stages[0]['generation'] + 10))
            and len({s['token_sha256'] for s in stages if re.fullmatch('[a-f0-9]{64}', s['token_sha256'])}) == 10,
            'missing revision, reused version token or generation gap')
    locations = {s['label']: s['location'] for s in stages}
    require(len(set(locations.values())) == 4 and all(s['location'] == locations[s['label']]
            and s['location'].startswith('s3://' + data['warehouse'] + '/')
            and '/' + data['namespace'] + '/tables/events/metadata/' in s['location']
            and '..' not in s['location'] for s in stages), 'rollback selected an unrelated metadata file')
    for calls, i in zip(data['exports'], (1, 2, 6), strict=True):
        require(overlap(calls) and calls[0]['location'] == stages[i]['location']
                and any(all(calls[1][k] == item[k] for k in ('generation', 'token_sha256')) for item in stages[i-1:i+1]),
                'incomplete or mixed concurrent catalog export')


def validate_append(data, trial, index, previous):
    intent = trial['intent']
    payload = intent['payload']
    updates = payload['updates']
    require(intent['kind'] == 'append' and intent['row'] == {'id': index + 3, 'value': f'writer-{index + 3}'}
            and str(UUID(intent['key'])) == intent['key']
            and payload['identifier'] == {'namespace': [data['namespace']], 'name': 'events'}
            and [u['action'] for u in updates] == ['add-snapshot', 'set-snapshot-ref'],
            'wrong append target or row')
    snapshot, ref = updates[0]['snapshot'], updates[1]
    sid = snapshot['snapshot-id']
    requirements = payload['requirements']
    base_check = {'type': 'assert-ref-snapshot-id', 'snapshot-id': previous}
    require(type(sid) is int and sid > 0 and snapshot['parent-snapshot-id'] == previous
            and snapshot['manifest-list'].startswith(data['location'] + '/metadata/snap-')
            and '..' not in snapshot['manifest-list'] and snapshot['summary']['operation'] == 'append'
            and snapshot['summary']['added-records'] == '1' and ref['ref-name'] == 'main'
            and ref['type'] == 'branch' and ref['snapshot-id'] == sid
            and {'type': 'assert-table-uuid', 'uuid': data['table_uuid']} in requirements
            and dict(base_check, ref='main') in requirements
            and (trial['mode'] == 'append' or dict(base_check, ref='before_' + trial['mode']) in requirements),
            'append does not depend on this exact base')
    return sid


def validate_rounds(data):
    history = data['history']
    seeded = data['revisions'][-1]
    republished = data['republished']
    prior = republished['pointer']
    tokens = {r['token_sha256'] for r in data['revisions']}

    def advance(before, after):
        require(after['generation'] == before['generation'] + 1 and after['token_sha256'] not in tokens
                and re.fullmatch('[0-9a-f]{64}', after['token_sha256']) and after['location'] != before['location']
                and after['location'].startswith('s3://' + data['warehouse'] + '/')
                and '/' + data['namespace'] + '/tables/events/metadata/' in after['location']
                and '..' not in after['location'], 'invalid revision transition')
        tokens.add(after['token_sha256'])

    advance(seeded, prior)
    require(prior['location'] == data['revisions'][2]['location'] and republished['nodes'] == [prior] * 4
            and re.fullmatch('[0-9a-f]{64}', republished['request_sha256']), 'missing explicit metadata publication')
    count = 2
    proposed = {s['id'] for s in history[:2]}
    table_id = None
    log_ids = set()
    for i, (mode, trial, read) in enumerate(zip(MODES, data['append_rounds'], data['readbacks'][4:], strict=True)):
        base, final = trial['base'], trial['final']
        calls, intent = trial['calls'], trial['intent']
        require(trial['mode'] == mode and len(calls) == 4 and 0 < max(c['start_ns'] for c in calls)
                < min(c['end_ns'] for c in calls), 'append and observations were not concurrent')
        if mode == 'append':
            require(base == prior and not any(k in trial for k in ('claim_id', 'claim_sha256')) and calls[0]['status'] == 200,
                    'ordinary append did not commit')
        else:
            advance(prior, base)
            require(str(UUID(trial['claim_id'])) == trial['claim_id'] != intent['key']
                    and re.fullmatch('[a-f0-9]{64}', trial['claim_sha256'])
                    and sorted(call['status'] for call in calls[:2]) == [200, 409], 'invalid competing commit evidence')
        advance(base, final)
        old = count
        candidate = validate_append(data, trial, i, history[old - 1]['id'])
        require(candidate not in proposed, 'reused snapshot ID')
        proposed.add(candidate)
        writer = calls[0]
        require(writer['node'] == data['endpoints'][0] + '/iceberg' and writer['kind'] == 'append'
                and writer['idempotency_key'] == intent['key'], 'wrong writer receipt')
        if writer['status'] == 200:
            winner, loser = intent['key'], trial.get('claim_id')
            latest = history[count]
            previous = history[count - 1]
            count += 1
            require(latest['id'] == writer['snapshot_id'] == candidate and latest['parent'] == previous['id']
                    and latest['rows'] == previous['rows'] + [intent['row']]
                    and len(latest['files']) == count and previous['files'].items() <= latest['files'].items()
                    and all(re.fullmatch(re.escape(data['location']) + r'/data/[\w.-]+\.parquet', uri) and n == 1
                            for uri, n in latest['files'].items()) and final['location'].endswith(winner + '.metadata.json')
                    and (mode == 'append' or 'pointer' not in calls[1]), 'acknowledged append changed the wrong history')
        else:
            winner, loser = trial['claim_id'], intent['key']
            require(writer['error_type'] == 'CommitFailedException' and 'snapshot_id' not in writer
                    and calls[1]['pointer'] == final and final['location'] == prior['location'],
                    'lost append or metadata update has a different outcome')
        for observation in calls[1 if mode == 'append' else 2:3]:
            length = old if observation['location'] == base['location'] else count
            require(observation['location'] in (base['location'], final['location'])
                    and observation['current'] == history[length-1]['id']
                    and observation['history_sha256'] == checksum(history[:length]), 'reader saw an unpublished snapshot')
        observed = {key: calls[3][key] for key in ('location', 'token_sha256', 'generation')}
        require(observed in (base, final) and trial['nodes'] == [final] * 4
                and read == dict(nodes=[e + '/iceberg' for e in data['endpoints']], snapshot_count=count,
                                 current=history[count-1]['id']), 'partial metadata or post-commit readback')
        log = trial['log']
        table_id = table_id or log['table_id']
        ids = set(log['ids'])
        require(str(UUID(table_id)) == table_id == log['table_id'] and sorted(ids) == log['ids']
                and log['base'] == base and log['final'] == final and log['winner'] == winner
                and log_ids < ids and winner in ids - log_ids and loser not in ids
                and len(ids) == final['generation'] - 1, 'recovery does not identify the sole acknowledged change')
        log_ids = ids
        prior = final
    require(count == len(history), 'unacknowledged append appeared in history')


def check_rounds(t, data):
    call, pointer = t.call, t.table + '/metadata-location'

    def read_all():
        for i in range(4):
            call(i, 'GET', pointer)
        t.readback()

    call(0, 'PUT', pointer, checksum=data['republished']['request_sha256'])
    read_all()
    call(0, 'GET', t.table + '/catalog/export')
    count = 2
    for trial in data['append_rounds']:
        mode, calls = trial['mode'], trial['calls']
        if mode != 'append':
            call(1, 'PUT', t.table + '/refs/before_' + mode,
                 body={'type': 'branch', 'snapshot-id': data['history'][count - 1]['id']})
            call(2, 'GET', pointer)
        call(0, 'GET', t.table)
        for i in t.group(range(4)):
            if i == 0:
                require(t.requests[t.at]['request_id'] == calls[0]['request_id'], 'missing writer receipt')
                call(i, 'POST', t.table, calls[0]['status'], body=trial['intent']['payload'])
            elif i == 1 and mode != 'append':
                method, route = ('PUT', pointer) if mode == 'position' else ('POST', t.table + '/catalog/rollback')
                call(i, method, route, calls[1]['status'], checksum=trial['claim_sha256'])
            else:
                call(i, 'GET', pointer if i == 3 else t.table)
        count += int(calls[0]['status'] == 200)
        call(0, 'GET', pointer)
        call(1, 'GET', t.table + '/catalog/diagnostics')
        for i in (2, 3):
            call(i, 'POST', t.table + '/catalog/recovery')
        read_all()
    call(3, 'GET', t.table + '/catalog/export')


def complete(data, requests):
    try:
        seed = dict(data, history=data['history'][:2], readbacks=data['readbacks'][:4])
        if not seeded_table_complete(seed, requests, 'revisions', 4) or data['requests'] != requests:
            return False
        validate(data)
        validate_rounds(data)
        validate_export(data)
        validate_sync(data)
        t = WarehouseTrace(data, requests)
        call, pointer = t.call, t.table + '/metadata-location'
        external, rollback = t.table + '/catalog/external', t.table + '/catalog/rollback'
        export = t.table + '/catalog/export'
        one, two = [s['location'] for s in data['revisions'][1:3]]

        def inspect():
            call(3, 'GET', t.table)
            call(2, 'GET', pointer)

        def save(label):
            for i in t.group((0, 1)):
                if i == 0:
                    call(0, 'POST', t.table, body=update(data, label))
                else:
                    call(1, 'GET', export)
            inspect()

        def publish():
            call(1, 'POST', external + '/sync')
            inspect()
            call(0, 'GET', external)

        t.seed()
        inspect()
        absent = max(s['id'] for s in data['history'][:2]) + 1
        call(0, 'PUT', t.table + '/refs/not_found', 400, body={'type': 'branch', 'snapshot-id': absent})
        call(1, 'GET', t.table + '/refs')
        call(1, 'POST', rollback, 400)
        call(2, 'GET', pointer)
        save('one')
        save('two')
        for _ in range(2):
            call(0, 'POST', rollback)
            inspect()
        t.readback()
        call(0, 'PUT', external, body=source(data, 'one', one))
        call(1, 'GET', external)
        call(1, 'PUT', external, 400, body=source(data, 'two', one.replace('/tables/events/', '/tables/other/')))
        call(0, 'POST', external + '/sync', 400)
        call(2, 'GET', external)
        call(3, 'GET', pointer)
        publish()
        call(0, 'PUT', external, body=source(data, 'two', two))
        call(1, 'GET', external)
        save('local')
        call(0, 'POST', external + '/sync', 409)
        call(1, 'GET', pointer)
        call(2, 'GET', external)
        call(0, 'POST', rollback)
        inspect()
        publish()
        t.readback()
        for i in t.group((0, 1)):
            call(i, ('POST', 'PUT')[i], (rollback, pointer)[i], data['publication_race'][i]['status'])
        inspect()
        call(0, 'GET', export)
        call(1, 'GET', t.table + '/catalog/diagnostics')
        for i in (2, 3):
            call(i, 'POST', t.table + '/catalog/recovery')
        call(1, 'GET', pointer)
        t.readback()
        check_rounds(t, data)
        check_sync(t, data)
        t.cleanup()
        return t.at == len(requests)
    except (KeyError, IndexError, TypeError, AttributeError, ValueError, SmokeFailure):
        return False
