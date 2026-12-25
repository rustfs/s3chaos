"""Regressions for overlapping table and metadata reads, publication and recovery."""

from copy import deepcopy
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from . import revisions
from .smoke import SmokeFailure
from .warehouse_trace import WarehouseTrace


def campaign(*, append_wins):
    data = dict(warehouse='bucket', namespace='ns', table_uuid=str(uuid4()), location='s3://bucket/data',
                endpoints=[f'http://node{i}:9000' for i in range(4)], history=[], readbacks=[{}] * 4, append_rounds=[])
    root = 's3://bucket/.rustfs-table/warehouses/default/namespaces/ns/tables/events/metadata/'
    uri = [e + '/iceberg' for e in data['endpoints']]
    tid = str(uuid4())

    def point(number, filename):
        return dict(generation=number, location=root + filename, token_sha256=revisions.checksum(number))

    def remember(sid, row):
        previous = data['history'][-1] if data['history'] else dict(id=None, files={}, rows=[])
        files = dict(previous['files'])
        files[data['location'] + f'/data/{sid}.parquet'] = 1
        data['history'].append(dict(id=sid, parent=previous['id'], files=files, rows=previous['rows'] + [row]))

    for sid, row in enumerate(revisions.catalog.seed_rows(data), 1):
        remember(sid, row)
    data['revisions'] = [point(i, str(i)) for i in range(3, 13)]
    prior = point(13, '5')
    data['republished'] = dict(pointer=prior, request_sha256=revisions.checksum('update'), nodes=[prior] * 4)
    ids = set(str(uuid4()) for _ in range(12))
    for index, mode in enumerate(revisions.MODES):
        competing = mode != 'append'
        accepted = not competing or append_wins
        trial = dict(mode=mode)
        data['append_rounds'].append(trial)
        n = 3 + index
        parent = data['history'][-1]['id']
        base = prior
        if competing:
            base = point(prior['generation'] + 1, mode)
            ids.add(str(uuid4()))
            trial.update(claim_id=str(uuid4()), claim_sha256=revisions.checksum(mode))
        key = str(uuid4())
        number = base['generation'] + 1
        final = point(number, key + '.metadata.json') if accepted else dict(point(number, ''), location=prior['location'])
        trial.update(base=base, final=final, nodes=[final]*4)
        requirements = [{'type': 'assert-table-uuid', 'uuid': data['table_uuid']},
                        {'type': 'assert-ref-snapshot-id', 'ref': 'main', 'snapshot-id': parent}]
        if competing:
            requirements.append(dict(requirements[-1], ref='before_' + mode))
        snapshot = {'snapshot-id': n, 'parent-snapshot-id': parent,
                    'manifest-list': data['location'] + f'/metadata/snap-{n}.avro',
                    'summary': {'operation': 'append', 'added-records': '1'}}
        updates = [{'action': 'add-snapshot', 'snapshot': snapshot},
                   {'action': 'set-snapshot-ref', 'ref-name': 'main', 'type': 'branch', 'snapshot-id': n}]
        payload = dict(identifier={'namespace': ['ns'], 'name': 'events'}, requirements=requirements, updates=updates)
        intent = trial['intent'] = dict(row=dict(id=n, value=f'writer-{n}'), key=key, payload=payload, kind='append')
        writer = dict(request_id='writer-' + str(n), status=200 if accepted else 409, kind='append', node=uri[0],
                      idempotency_key=key)
        if accepted:
            writer.update(snapshot_id=n)
            winner = key
            remember(n, intent['row'])
        else:
            writer.update(error_type='CommitFailedException')
            winner = trial['claim_id']
        ids.add(winner)
        trial['log'] = dict(ids=sorted(ids), winner=winner, base=base, final=final, table_id=tid)
        now = data['history'][-1]['id']
        reader = dict(location=final['location'], current=now, history_sha256=revisions.checksum(data['history']))
        other = dict(status=409) if accepted else dict(status=200, pointer=final)
        trial['calls'] = [dict(c, start_ns=1, end_ns=10) for c in (writer, other if competing else reader, reader, base)]
        data['readbacks'].append(dict(nodes=uri, snapshot_count=len(data['history']), current=now))
        prior = final
    return data


def exchanges(data):
    rows = []

    def call(node, method, path, status=200, *, body=None, digest=None, identifier=None):
        row = dict(node=f'node{node}:9000', method=method, path=base + path, status=status,
                   request_id=identifier or str(uuid4()), request_sha256=digest or revisions.digest(body),
                   finished_ns=1_000_000_000, latency_us=1000)
        if status == 409:
            row['error_type'] = 'CommitFailedException'
        rows.append(row)

    def check_all_nodes():
        for path in ('/metadata-location', ''):
            for n in range(4):
                call(n, 'GET', path)

    base = '/iceberg/v1/bucket/namespaces/ns/tables/events'
    call(0, 'PUT', '/metadata-location', digest=data['republished']['request_sha256'])
    check_all_nodes()
    call(0, 'GET', '/catalog/export')
    count = 2
    for trial in data['append_rounds']:
        mode = trial['mode']
        writer, peer = trial['calls'][:2]
        if mode != 'append':
            ref = {'type': 'branch', 'snapshot-id': data['history'][count - 1]['id']}
            call(1, 'PUT', '/refs/before_' + mode, body=ref)
            call(2, 'GET', '/metadata-location')
        call(0, 'GET', '')
        call(2, 'GET', '')
        call(3, 'GET', '/metadata-location')
        if mode == 'append':
            call(1, 'GET', '')
        elif mode == 'position':
            call(1, 'PUT', '/metadata-location', peer['status'], digest=trial['claim_sha256'])
        else:
            call(1, 'POST', '/catalog/rollback', peer['status'], digest=trial['claim_sha256'])
        call(0, 'POST', '', writer['status'], body=trial['intent']['payload'], identifier=writer['request_id'])
        count += int(writer['status'] == 200)
        call(0, 'GET', '/metadata-location')
        call(1, 'GET', '/catalog/diagnostics')
        for node in (2, 3):
            call(node, 'POST', '/catalog/recovery')
        check_all_nodes()
    call(3, 'GET', '/catalog/export')
    return rows


class RevisionTests(TestCase):
    def test_sync_only_reads_the_expected_snapshot_files_and_reports_verified_rows(self):
        from pyiceberg.manifest import DataFileContent, ManifestContent

        root = 's3://bucket/test-owned/events'
        location = root + '/metadata/head.json'
        pointer = {'metadata-location': location, 'generation': 3, 'version-token': 'token'}
        path = root + '/data/one.parquet'
        expected = dict(id=2, parent=1, files={path: 1}, rows=[dict(id=1, value='one')])
        node = Mock(uri='http://node:9000/iceberg')
        table = Mock(metadata_location=location)
        snap = table.current_snapshot.return_value
        snap.snapshot_id, snap.parent_snapshot_id = 2, 1
        snap.manifest_list = root + '/metadata/snap.avro'
        manifest = Mock(content=ManifestContent.DATA, manifest_path=root + '/metadata/manifest.avro')
        snap.manifests.return_value = [manifest]
        task = Mock(file=Mock(content=DataFileContent.DATA, file_path=path, record_count=1), delete_files=[])
        plan = table.scan.return_value.plan_files
        plan.return_value = [task]
        state = dict(location=root)
        report = {}
        with patch.object(revisions.commits, 'load', return_value=table), \
                patch.object(revisions.catalog, 'owned_metadata', return_value=location), \
                patch('pyiceberg.io.pyarrow.ArrowScan') as reader:
            for item, key, wrong in ((snap, 'snapshot_id', 3), (snap, 'parent_snapshot_id', 7),
                    (snap, 'manifest_list', 's3://other/private.avro'),
                    (manifest, 'manifest_path', root + '/metadata/../../private.avro'),
                    (manifest, 'content', ManifestContent.DELETES), (task, 'delete_files', [Mock()]),
                    (task.file, 'file_path', root + '/data/other.parquet'), (task.file, 'file_path', 's3://other/private'),
                    (task.file, 'content', DataFileContent.POSITION_DELETES), (task.file, 'record_count', 2),
                    (table.scan.return_value, 'plan_files', Mock(return_value=[task, task])),
                    (table.scan.return_value, 'plan_files', Mock(return_value=[]))):
                with self.subTest(field=key), patch.object(item, key, wrong), self.assertRaises(SmokeFailure):
                    report['after'] = revisions.scan_heads([node], state, pointer, expected)
                reader.assert_not_called()
            convert = reader.return_value.to_table
            convert.return_value.to_pylist.return_value = [dict(id=1, value='private-content')]
            with self.assertRaises(SmokeFailure) as error:
                report['after'] = revisions.scan_heads([node], state, pointer, expected)
            self.assertNotIn('private-content', str(error.exception))
            self.assertEqual(report, {})
            plan.reset_mock()
            convert.return_value.to_pylist.return_value = expected['rows']
            result = revisions.scan_heads([node], state, pointer, expected)
            plan.assert_called_once_with()
            convert.assert_called_with([task])
            self.assertEqual(result['reads'], [dict(node=node.uri, snapshot=2, rows=expected['rows'])])

    def test_incremental_sync_checks_each_actual_read_before_and_after_replay(self):
        data = campaign(append_wins=False)
        target = data['append_rounds'][-1]['final']

        def scan(offset, expected):
            pointer = dict(target, generation=target['generation'] + offset, token_sha256=revisions.checksum(-offset))
            if offset < 4:
                pointer['location'] = target['location'].rsplit('/', 1)[0] + f'/{offset}.metadata.json'
            reads = [dict(node=e + '/iceberg', snapshot=expected['id'], rows=expected['rows']) for e in data['endpoints']]
            return dict(pointer=pointer, reads=reads)

        old, prior, latest = data['history'][-3:]
        before, mid, after = scan(2, old), scan(3, prior), scan(4, latest)
        first = dict(action='committed', snapshot=prior['id'], location=mid['pointer']['location'],
                     request_sha256=revisions.digest(1), before=before, after=mid, replay=deepcopy(mid))
        report = dict(action='committed', snapshot=latest['id'], location=target['location'],
                      request_sha256=revisions.digest(2), before=deepcopy(mid), after=after, replay=deepcopy(after))
        data['incremental_sync'] = [first, report]
        revisions.validate_sync(data)
        directory = target['location'].rsplit('/', 1)[0]
        for foreign in (directory.replace('bucket', 'foreign'), directory.replace('default', 'another'),
                        directory.replace('/ns/', '/other/'), directory.replace('/events/', '/other/'),
                        directory + '/../../other/metadata'):
            with self.subTest(path=foreign), patch.dict(before['pointer'], location=foreign + '/head.metadata.json'), \
                    self.assertRaises(SmokeFailure):
                revisions.validate_sync(data)
        for row, changes in ((report['before']['reads'][0], dict(rows=latest['rows'])),
                             (report['after']['reads'][3], dict(rows=prior['rows'])),
                             (report['replay']['reads'][1], dict(rows=latest['rows'] * 2)),
                             (report['replay']['pointer'], dict(generation=99)),
                             (report, dict(snapshot=prior['id'])), (report, dict(location='wrong'))):
            with self.subTest(changes=changes), patch.dict(row, changes), self.assertRaises(SmokeFailure):
                revisions.validate_sync(data)

    def test_sync_replay_requires_the_same_body_and_conflict(self):
        data = campaign(append_wins=True)
        data['incremental_sync'] = [dict(location=str(i), request_sha256=revisions.digest({'version': i}))
                                    for i in (1, 2)]
        rows = []
        base = '/iceberg/v1/bucket/namespaces/ns/tables/events'
        external = '/catalog/external'

        def call(node, method, suffix='', body=None, status=200):
            rows.append(dict(node=f'node{node}:9000', method=method, path=base + suffix, status=status,
                             request_sha256=revisions.digest(body), error_type='CommitFailedException' if status == 409 else None))

        for index in (-1, -2):
            call(0, 'POST', body=revisions.previous_head(data, index))
            call(1, 'GET', '/metadata-location')
        for version in (1, 2):
            call(0, 'PUT', external, revisions.source(data, 'two', str(version)))
            call(1, 'GET', external)
            for node in range(4):
                call(node, 'GET')
            for writer, reader, observer, status in ((2, 0, 3, 200), (0, 1, 2, 409)):
                call(writer, 'POST', external + '/sync', {'version': version}, status)
                call(reader, 'GET', external)
                call(observer, 'GET', '/metadata-location')
                for node in range(4):
                    call(node, 'GET')
        trace = WarehouseTrace(data, rows)
        revisions.check_sync(trace, data)
        self.assertEqual(trace.at, len(rows))
        for changes in (dict(status=200), dict(request_sha256=revisions.digest({})), dict(error_type='wrong')):
            with patch.dict(rows[-7], changes), self.assertRaises(SmokeFailure):
                revisions.check_sync(WarehouseTrace(data, rows), data)

    def test_saved_export_is_immutable_while_the_source_advances(self):
        data = campaign(append_wins=True)
        data['prefix'] = 'test-run/'
        table_id = data['append_rounds'][0]['log']['table_id']
        first = dict(pointer=data['republished']['pointer'], snapshot=2, table_id=table_id, sha256=revisions.checksum(1))
        last = dict(pointer=data['append_rounds'][-1]['final'], snapshot=6, table_id=table_id, sha256=revisions.checksum(2))
        files = [dict(operation=op, status=200, endpoint=data['endpoints'][n], request_id=str(uuid4()),
                      target=dict(Bucket='bucket', Key='test-run/catalog-export.json'))
                 for n, op in ((0, 'PutObject'), (3, 'GetObject'))]
        saved = data['saved_export'] = dict(before=first, after=last, read_sha256=first['sha256'], objects=files)
        revisions.validate_export(data)
        for trial in data['append_rounds']:
            with patch.dict(trial['log'], table_id=str(uuid4())), self.assertRaises(SmokeFailure):
                revisions.validate_export(data)
        with patch.dict(first, table_id=data['table_uuid']), patch.dict(last, table_id=data['table_uuid']), \
                self.assertRaises(SmokeFailure):
            revisions.validate_export(data)
        for row, changes in ((last, dict(snapshot=2)), (last, dict(pointer=first['pointer'])),
                             (saved, dict(read_sha256=last['sha256'])), (files[1], dict(target={})),
                             (files[1], dict(request_id=files[0]['request_id']))):
            with self.subTest(changes=changes), patch.dict(row, changes), self.assertRaises(SmokeFailure):
                revisions.validate_export(data)

    def test_the_single_winner_and_every_observation_are_bound_to_the_same_revision(self):
        for append_wins in (False, True):
            data = campaign(append_wins=append_wins)
            revisions.validate_rounds(data)
            position, rollback = data['append_rounds'][1:3]
            for row, changes in (
                    (position['calls'][1], dict(status=position['calls'][0]['status'])),
                    (position['calls'][2], dict(current=999)),
                    (position['calls'][3], dict(generation=999)),
                    (position['calls'][0], dict(start_ns=11)),
                    (rollback['calls'][2], dict(history_sha256=revisions.checksum([]))),
                    (rollback['log'], dict(winner='other')),
                    (rollback, dict(nodes=[rollback['base']] * 4)),
                    (rollback['log'], dict(ids=rollback['log']['ids'][1:])),
                    (data['history'][-1], dict(rows=[])),
                    (data['readbacks'][-1], dict(nodes=[])),
                    (data['republished'], dict(nodes=[]))):
                with self.subTest(changes=changes), patch.dict(row, changes), self.assertRaises(SmokeFailure):
                    revisions.validate_rounds(data)
            rollback['intent']['payload']['requirements'].pop()
            with self.assertRaises(SmokeFailure):
                revisions.validate_rounds(data)

    def test_every_http_request_needs_the_right_target_and_time_window(self):
        for append_wins in (False, True):
            data = campaign(append_wins=append_wins)
            history = exchanges(data)
            trace = WarehouseTrace(data, history)
            revisions.check_rounds(trace, data)
            self.assertEqual(trace.at, len(history))
            for row in history:
                if row['request_id'].startswith('writer-') or row['path'].endswith('/catalog/rollback'):
                    for changes in (dict(finished_ns=2_000_000_000), dict(request_sha256=revisions.digest({}))):
                        with self.subTest(changes=changes), patch.dict(row, changes), self.assertRaises(SmokeFailure):
                            revisions.check_rounds(WarehouseTrace(data, history), data)
            removed = deepcopy(history)
            del removed[-4]
            with self.assertRaises(SmokeFailure):
                revisions.check_rounds(WarehouseTrace(data, removed), data)

    def test_recovery_distinguishes_committed_and_rejected_requests(self):
        original = {'generation': 3, 'version-token': 'before', 'metadata-location': 's3://bucket/v3'}
        final = {'generation': 4, 'version-token': 'after', 'metadata-location': 's3://bucket/v4'}
        data = dict(namespace='ns', warehouse='bucket')
        winner = dict(commit_id='winner', new_version_token='after', expected_version_token='before',
                      new_metadata_location='v4', recovery_state='COMMITTED')
        report = dict(commits=[winner], current_metadata_location='v4', current_version_token='after',
                      current_generation=4, manual_review_count=0, finalization_required_count=0,
                      idempotency_repair_required_count=0, staged_before_table_update_count=0, table_id='id',
                      table='events', table_bucket='bucket', namespace='ns')
        args = (report, data, original, final, 'winner', 'loser')
        revisions.record_recovery(*args)
        for row, changes in ((report, dict(commits=[winner, dict(winner, commit_id='loser')])),
                             (report, dict(manual_review_count=1)), (winner, dict(expected_version_token='old')),
                             (winner, dict(recovery_state='STAGED')), (winner, dict(new_metadata_location='other'))):
            with self.subTest(changes=changes), patch.dict(row, changes), self.assertRaises(SmokeFailure):
                revisions.record_recovery(*args)
