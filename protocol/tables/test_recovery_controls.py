"""Guard the local drive boundaries, imported quarantine, and interrupted worker evidence."""

from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from protocol.cross_node import OWNER
from . import (catalog_restart, disaster_recovery, namespace_churn, publication, quarantine, records,
               unpublished, worker_recovery as worker)
from .smoke import SmokeFailure


def fingerprint(number):
    return sha256(str(number).encode()).hexdigest()


class PrivateControls(TestCase):
    def test_local_only_and_no_incomplete_reports(self):
        for module in (disaster_recovery, records, quarantine, worker, catalog_restart, publication, unpublished):
            self.assertFalse(module.complete({}, []))
            for endpoint, bucket in ((['http://other:9000'], None), (None, 'external')):
                args = SimpleNamespace(endpoint=endpoint, warehouse=bucket)
                with self.subTest(module=module.__name__), patch.object(module.private_server, 'private') as child:
                    with self.assertRaises(SmokeFailure):
                        module.run(args, {})
                    child.assert_not_called()

    def test_the_generated_record_requires_a_stopped_child_and_four_owned_drives(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            disks = [root / f'disk{i}' for i in range(4)]
            child = Mock()
            process = SimpleNamespace(root=root, disks=disks, child=child)
            for disk in disks:
                (disk / 'own' / 'current.json').mkdir(parents=True)
            child.poll.return_value = None
            with self.assertRaises(SmokeFailure):
                records.move(process, 'own/current.json', 'index')
            child.poll.return_value = -9
            for value in ('../external', '/data', 'own/../other', 'own//file', ''):
                with self.subTest(key=value), self.assertRaises(SmokeFailure):
                    records.move(process, value, 'index')
            (disks[-1] / 'own' / 'current.json').rmdir()
            (disks[-1] / 'own' / 'current.json').symlink_to(disks[0] / 'own' / 'current.json')
            with self.assertRaises(SmokeFailure):
                records.move(process, 'own/current.json', 'index')
            self.assertTrue((disks[0] / 'own' / 'current.json').is_dir())
            (disks[-1] / 'own' / 'current.json').unlink()
            (disks[-1] / 'own' / 'current.json').mkdir()
            self.assertEqual(records.move(process, 'own/current.json', 'index')['drives'], 4)
            blocked = disks[-1] / 'own' / 'current.json'
            blocked.mkdir()
            with self.assertRaises(SmokeFailure):
                records.move(process, 'own/current.json', 'index', restore=True)
            self.assertFalse((disks[0] / 'own' / 'current.json').exists())
            blocked.rmdir()
            records.move(process, 'own/current.json', 'index', restore=True)
            self.assertTrue(all((d / 'own' / 'current.json').is_dir() for d in disks))

    def test_only_a_verifiable_commit_can_rebuild_the_index(self):
        pointer = {'version-token': 'v', 'generation': 4, 'metadata-location': 's3://bucket/current.json'}
        data = dict(table_id='id', warehouse='bucket', namespace='ns', pointer=pointer, commit_id='stored',
                    index_hash=records.fingerprint('owned'))
        target = dict(commit_id='stored', idempotency_key='owned', new_version_token='v', idempotency_index_present=False,
                      recovery_state='IDEMPOTENCY_INDEX_REPAIR_REQUIRED', idempotency_index_status='MISSING', reason='missing')
        parent = dict(commit_id='base', recovery_state='COMMITTED', reason='prior commit')
        reply = dict(table_id='id', table_bucket='bucket', namespace='ns', table='events', current_version_token='v',
                     current_generation=4, current_metadata_location='current.json', finalization_required_count=0,
                     staged_before_table_update_count=0, idempotency_repair_required_count=1, manual_review_count=0,
                     commits=[target, parent], finalized_count=0)
        records.recovery(data, reply, 'index')
        for row, changes in ((target, dict(idempotency_key='other')), (target, dict(idempotency_index_present=True)),
                             (parent, dict(recovery_state='MANUAL_REVIEW')), (reply, dict(current_generation=5)),
                             (reply, dict(current_metadata_location='other')), (reply, dict(manual_review_count=1))):
            with self.subTest(changes=changes), patch.dict(row, changes), self.assertRaises(SmokeFailure):
                records.recovery(data, reply, 'index')
        omitted = dict(parent, commit_id='other', recovery_state='MANUAL_REVIEW')
        reply.update(commits=[omitted, parent], idempotency_repair_required_count=0, manual_review_count=2)
        with self.assertRaises(SmokeFailure):
            records.recovery(data, reply, 'log')
        parent['recovery_state'] = 'MANUAL_REVIEW'
        records.recovery(data, reply, 'log')

    def test_quarantine_input_is_separate_from_the_real_failure(self):
        state = dict(run_id='test', warehouse='quarantine-test')
        job = {'job': {'quarantined_object_count': 0, 'recommended-actions': ['ENABLE_DELETE']},
               'audit-events': [{'action': 'WORKER_FAILED', 'after-quarantined-object-count': 0}]}
        body = quarantine.encode(job)
        objects = [dict(bucket='.rustfs.sys', object='catalog/maintenance/' + name, data=list(body),
                        sha256=sha256(body).hexdigest(), size_bytes=len(body), etag='source')
                   for name in ('current.json', 'latest.json', 'jobs/id.json')]
        artifact = dict(version=2, table_bucket=state['warehouse'], references=[], objects=objects)
        artifact['source_catalog_etag'], artifact['backup_id'] = quarantine.identity(artifact)
        before = deepcopy(artifact)
        edited, result = quarantine.quarantine_fixture(artifact, job, state)
        self.assertEqual(before, artifact)
        self.assertNotEqual(edited['backup_id'], before['backup_id'])
        self.assertEqual(job['job']['quarantined_object_count'], 0)
        self.assertEqual(result['job']['quarantined_object_count'], 1)
        for item in edited['objects']:
            self.assertEqual(bytes(item['data']), quarantine.encode(result))
            self.assertEqual(item['sha256'], quarantine.digest(result))
        objects.pop()
        with self.assertRaises(SmokeFailure):
            quarantine.quarantine_fixture(artifact, job, state)
        artifact['source_catalog_etag'], artifact['backup_id'] = quarantine.identity(artifact)
        with self.assertRaises(SmokeFailure):
            quarantine.quarantine_fixture(artifact, job, state)

    def test_recovery_requires_real_publication_before_stop_and_response_loss(self):
        payload = {'worker-id': 'interrupted'}
        r = dict(method='POST', node='127.0.0.1:1234', path='/worker/run', request_sha256=worker.heartbeat.digest(payload),
                 pid=1, start_ns=4, sent_ns=5, observed_ns=6, paused_ns=7, disconnect='RemoteDisconnected', disconnected_ns=11)
        processes = [dict(pid=1, start_ns=1, ready_ns=2, stopped_ns=8, request_start=0, returncode=-9),
                     dict(pid=2, start_ns=9, ready_ns=10, stopped_ns=13, request_start=1, returncode=0)]
        data = dict(endpoints=['http://127.0.0.1:1234'], interrupted=r, processes=processes)
        history = [dict(monotonic_end_ns=3), dict(monotonic_end_ns=12)]
        worker.verify_interruption(data, history, '/worker/run', payload)
        for row, edit in ((r, dict(disconnect='Timeout')), (r, dict(pid=2)), (r, dict(observed_ns=9)),
                          (r, dict(request_sha256=fingerprint(0))), (processes[1], dict(request_start=0)),
                          (history[1], dict(monotonic_end_ns=10))):
            with self.subTest(edit=edit), patch.dict(row, edit), self.assertRaises(SmokeFailure):
                worker.verify_interruption(data, history, '/worker/run', payload)


def warehouse():
    source, destination = 'http://127.0.0.1:1234', 'http://127.0.0.1:2234'
    bucket = 'recovery-' + uuid4().hex
    archive = dict(backup_id=fingerprint(1), catalog_fingerprint=fingerprint(2), artifact_sha256=fingerprint(3),
                   object_count=18, verified_object_count=22, verified_bytes=22*32, maintenance_object_count=0)
    data = dict(warehouse=bucket, case='disaster-recovery', tables=[], inventory=[], archives={'full': archive},
                servers=[dict(endpoints=[node]) for node in (source, destination)], imports=['CREATED', 'ALREADY_PRESENT'],
                replay='ALREADY_RESTORED', partial_bytes=64,
                restore=dict(backup_id=archive['backup_id'], restored_snapshot_etag=archive['catalog_fingerprint'],
                             previous_snapshot_etag=fingerprint(4)))
    for _ in range(2):
        f = records.fixture(bucket, source)
        f.update(case='disaster-recovery', files={}, metadata_revisions={}, table_uuid=str(uuid4()))
        ns = f['namespace']
        view = {'view-uuid': str(uuid4()), 'properties': {OWNER: f['run_id']}, 'current-version-id': 1,
                'versions': [disaster_recovery.discovery.view_version(ns, 1)]}
        f['view'] = view
        f['checks'] = [dict(view=disaster_recovery.restart.checksum(view), retained=1, audit=2)] * 3
        rows = disaster_recovery.catalog.seed_rows(f)
        meta = f's3://{bucket}/namespaces/{ns}'
        current = {}
        for i in (1, 2):
            uri = f"{f['location']}/data/{i}.parquet"
            current[uri] = 1
            f['history'].append(dict(id=i, parent=i-1 or None, files=dict(current), rows=rows[:i]))
            f['files'][uri] = 'DATA_FILE'
            f['files'][f"{f['location']}/{i}.avro"] = 'MANIFEST_FILE'
            f['files'][f"{f['location']}/list-{i}.avro"] = 'MANIFEST_LIST'
        for i in range(4):
            f['files'][meta + '/tables/events/metadata/' + str(i)] = 'TABLE_METADATA'
        f['files'][meta + '/views/view_a/current'] = 'VIEW_METADATA'
        for uri, kind in f['files'].items():
            info = dict(sha256=fingerprint(uri), size_bytes=32)
            data['inventory'].append(dict(info, object=uri.split('/', 3)[-1], kind=kind, prepared_sha256=info['sha256'],
                                          prepare_sha256=fingerprint(uri + 'prepared')))
            if kind == 'TABLE_METADATA':
                f['metadata_revisions'][uri] = info
        f['readbacks'] = [dict(nodes=[n + '/iceberg'], snapshot_count=2, current=2)
                          for n in (source, destination, destination)]
        data['tables'].append(f)
    return data


class DisasterRecoveryTests(TestCase):
    def test_each_fixture_needs_its_own_snapshots_files_and_destination_checks(self):
        data = warehouse()
        disaster_recovery.check_inventory(data)
        left, right = data['tables']
        for row, edit in ((data, dict(imports=['CREATED'])), (data, dict(inventory=data['inventory'][:-1])),
                          (right, dict(readbacks=right['readbacks'][:1])), (right, dict(table_uuid=left['table_uuid'])),
                          (left['checks'][0], dict(audit=1)), (left['history'][1], dict(rows=right['history'][1]['rows'])),
                          (data['inventory'][0], dict(prepared_sha256=fingerprint('other'))),
                          (data['archives']['full'], dict(verified_bytes=10)), (data['restore'], dict(backup_id='stale'))):
            with self.subTest(edit=edit), patch.dict(row, edit), self.assertRaises((SmokeFailure, KeyError)):
                disaster_recovery.check_inventory(data)


class CatalogRestartTests(TestCase):
    def test_only_expected_replays_are_accepted(self):
        for phase, code, kind in (('rename', 404, 'NoSuchTableException'), ('rename', 204, None),
                                  ('namespace', 409, 'AlreadyExistsException'), ('table', 409, 'AlreadyExistsException')):
            trial = dict(phase=phase, replay=dict(status=code, error_type=kind))
            catalog_restart.require_replay(trial)
            with self.assertRaises(SmokeFailure):
                catalog_restart.require_replay(dict(trial, replay=dict(status=code, error_type='OtherException')))

    def test_generated_metadata_requires_all_drives_and_a_new_file(self):
        with TemporaryDirectory() as root:
            disks = [Path(root) / f'disk{i}' for i in range(4)]
            process = SimpleNamespace(disks=disks)
            trial = dict(phase='replace')
            for d in disks:
                (d / 'metadata' / 'old.json').mkdir(parents=True)
                (d / 'metadata' / 'old.json' / 'xl.meta').touch()
            published = unpublished.new_metadata(process, trial, 'metadata/')
            for d in disks:
                self.assertFalse(published())
                (d / 'metadata' / 'new.json').mkdir()
                (d / 'metadata' / 'new.json' / 'xl.meta').touch()
            self.assertTrue(published())
            self.assertEqual(trial['marker'], 'metadata/new.json/xl.meta')
            with self.assertRaises(SmokeFailure):
                unpublished.new_metadata(process, trial, '../other')

    def test_swap_only_indices_on_private_stopped_drives_and_reject_backfill_overwrite(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            disks = [root / f'disk{i}' for i in range(4)]
            proc = SimpleNamespace(disks=disks, root=root, child=Mock())
            proc.child.poll.return_value = -9
            state = records.fixture(None, 'http://127.0.0.1:8080')
            state.update(control=records.fixture(state['warehouse'], state['endpoints'][0]), moves=[])
            locations = records.warehouse_paths(state)
            for disk in disks:
                for label, location in locations.items():
                    (disk / location).mkdir(parents=True)
                    (disk / location / 'xl.meta').write_text(label)
            records.swap_indexes(proc, state, 'conflict')
            moved = disks[1] / locations['left'] / 'xl.meta'
            self.assertEqual(moved.read_text(), 'right')
            moved.write_text('unexpected change')
            with self.assertRaises(SmokeFailure):
                records.swap_indexes(proc, state, 'restored')

    def test_unpublished_view_and_recreated_table_keep_visible_history(self):
        state = warehouse()['tables'][0]
        ns = state['namespace']
        state.update(case='unpublished', trials=[], created=str(uuid4()))
        for i, snap in enumerate(state['history'], 1):
            snap['rows'] = publication.catalog.seed_rows(state)[:i]
        state['readbacks'] = state['readbacks'][:1] * 5
        state['view_reads'] = [unpublished.restart.checksum(state['view'])] * 4
        for phase, target in zip(unpublished.PHASES, unpublished.TARGETS, strict=True):
            version = unpublished.discovery.view_version(ns, 2 if phase == 'replace' else 1) if phase != 'table' else None
            state['trials'].append(dict(phase=phase, version=version, payload=unpublished.payload(state, phase, version),
                                         marker=unpublished.marker_root(state, target) + '00002.metadata.json/xl.meta'))
        unpublished.verify(state)
        for row, edit in ((state, dict(created=state['table_uuid'])), (state, dict(view_reads=state['view_reads'][:3])),
                          (state['trials'][0], dict(marker=state['trials'][1]['marker'])),
                          (state['trials'][2], dict(payload={'name': 'other'}))):
            with self.subTest(edit=edit), patch.dict(row, edit), self.assertRaises(SmokeFailure):
                unpublished.verify(state)
        state.update(readbacks=state['readbacks'][:4], original={OWNER: state['run_id'], 'generation': 'original'},
                     replacement={OWNER: state['run_id'], 'generation': 'replacement'}, replacement_uuid=str(uuid4()),
                     replacement_history=[dict(id=123, parent=None, rows=[{'id': 7, 'value': 'replacement'}],
                                          files={state['location'] + '-replacement/data/part.parquet': 1})])
        state['metadata'] = state['moved_metadata'] = (
            f"s3://{state['warehouse']}/{ns}/tables/events/metadata/3.metadata.json")
        catalog_restart.check_identities(state)
        for edit in (dict(replacement_uuid=state['table_uuid']), dict(replacement=state['original']),
                     dict(moved_metadata=state['metadata'] + 'x')):
            with self.subTest(edit=edit), self.assertRaises(SmokeFailure):
                catalog_restart.check_identities(dict(state, **edit))

    def test_live_page_membership_and_child_visibility(self):
        state = dict(namespace='owned', boundary=1)
        stable, a, b, old, late = namespace_churn.names(state)
        state.update(during_churn=[stable, a, b], after=[stable, a, b, late])
        for key in ('during_churn', 'after'):
            namespace_churn.check_pages(state, key)
        for change in (dict(during_churn=[stable, a]), dict(after=[stable, a, b, old, late]),
                       dict(during_churn=[stable, a, a, b]), dict(during_churn=[stable, b, a], boundary=3)):
            with self.assertRaises(SmokeFailure):
                namespace_churn.check_pages(dict(state, **change), 'after' if 'after' in change else 'during_churn')
        delete = dict(start_ns=1, end_ns=3, status=204)
        create = dict(start_ns=2, end_ns=4, status=404, error_type='NoSuchResourceException')
        self.assertFalse(namespace_churn.outcome('child', [delete, create]))
        self.assertTrue(namespace_churn.outcome('child', [dict(delete, status=409, error_type='NamespaceNotEmptyException'),
                                                         dict(create, status=200)]))
        for edit in (dict(status=200), dict(start_ns=3), dict(error_type='NoSuchViewException')):
            with self.assertRaises(SmokeFailure):
                namespace_churn.outcome('child', [delete, dict(create, **edit)])
        head = dict(delete, status=404)
        self.assertFalse(namespace_churn.outcome('drop', [delete, create, head]))
        for edit in (dict(status=401), dict(start_ns=5), dict(error_type='OtherException')):
            with self.assertRaises(SmokeFailure):
                namespace_churn.outcome('drop', [delete, dict(create, **edit), head])


class RecoveryHistoryTests(TestCase):
    def test_expiry_requires_elapsed_lease_and_single_takeover(self):
        def time(second):
            return f'2026-01-01T00:00:{second:02}Z'

        first = dict(job_id='original', operation='DRY_RUN', deleted_object_count=0, deleted_metadata_file_count=0,
                     status='QUEUED', worker_id=None, started_at=None, finished_at=None, failure_reason=None,
                     action='SCHEDULER_QUEUED', attempt=0, **{'scheduler-id': 'original', 'scheduled-at': time(0)})
        running = dict(first, status='RUNNING', worker_id=worker.ORIGINAL, attempt=1, action='WORKER_STARTED',
                       started_at=time(1))
        failed = dict(running, status='FAILED', action='WORKER_LEASE_EXPIRED', finished_at=time(6),
                      failure_reason='maintenance worker lease expired')
        fresh = dict(first, job_id='replacement', **{'scheduler-id': 'successor', 'scheduled-at': time(7)})
        done = dict(fresh, status='SUCCESSFUL', worker_id=worker.SUCCESSOR, attempt=1, action='WORKER_SUCCEEDED',
                    started_at=time(8), finished_at=time(9))
        state = dict(original=first, running=running, expired=failed, successor=fresh, completed=done,
                     active='BACKPRESSURED', expired_status='READY', wait_start=1, wait_end=5_000_000_001)
        worker.verify(state)
        for row, changes in ((failed, dict(finished_at=time(5))), (done, dict(attempt=2)), (done, dict(deleted_object_count=1)),
                             (state, dict(wait_start=2)), (failed, dict(action='WORKER_FAILED')),
                             (fresh, dict(job_id='original'))):
            with self.subTest(changes=changes), patch.dict(row, changes), self.assertRaises(SmokeFailure):
                worker.verify(state)

    def test_retry_requires_a_persisted_failure_and_the_same_job(self):
        run = uuid4().hex
        bucket, namespace = 'quarantine-' + run, 's3chaos_' + run
        key = f'.rustfs-table/warehouses/default/namespaces/{namespace}/tables/events/metadata/00003.metadata.json'
        failed = dict(status='FAILED', job_id='job', operation='DELETE', attempt=1, worker_id='before-repair',
                      started_at='2026-01-01T00:00:01Z', finished_at='2026-01-01T00:00:02Z',
                      failure_reason='table catalog entry not found: current metadata object ' + key,
                      deleted_object_count=0, deleted_metadata_file_count=0, **{'next-retry-after': '2026-01-01T00:00:03Z'})
        completed = dict(failed, status='SUCCESSFUL', attempt=2, worker_id='after-repair', failure_reason=None,
                         started_at='2026-01-01T00:00:04Z', finished_at='2026-01-01T00:00:05Z', **{'next-retry-after': None})
        retry = dict(job_id='job', failed=failed, completed=completed,
                     actions=['PLANNED', 'SCHEDULER_QUEUED', 'WORKER_STARTED', 'WORKER_FAILED', 'WORKER_STARTED', 'WORKER_SUCCEEDED'])
        data = dict(run_id=run, warehouse=bucket, namespace=namespace, pointer={'metadata-location': f's3://{bucket}/{key}'},
                    storage_retry=retry, failed={'job_id': 'fixture'})
        quarantine.check_retry(data)
        for row, changes in ((failed, dict(failure_reason='unrelated failure')), (retry, dict(actions=retry['actions'][3:])),
                             (data, dict(pointer={'metadata-location': 's3://other/' + key})),
                             (completed, dict(job_id='other')), (completed, dict(attempt=1)),
                             (completed, dict(started_at=failed['finished_at'])), (completed, dict(deleted_object_count=1))):
            with self.subTest(changes=changes), patch.dict(row, changes), self.assertRaises(SmokeFailure):
                quarantine.check_retry(data)

    def test_publication_requires_an_exact_rollback_and_two_identical_replays(self):
        state = records.fixture(None, 'http://127.0.0.1:9000')
        ns, bucket = state['namespace'], state['warehouse']
        uri = state['endpoints'][0] + '/iceberg'
        directory = 's3://' + bucket + '/metadata/' + ns + '/tables/events/metadata/'
        ids = [str(uuid4()) for _ in range(3)]
        state.update(table_id=str(uuid4()), table_uuid=str(uuid4()), trials=[], commits=[])
        rows = publication.catalog.seed_rows(state) + [dict(id=i, value=f'writer-{i}') for i in (3, 4)]
        files = {}
        for i in range(1, 5):
            files[state['location'] + f'/data/{i}.parquet'] = 1
            state['history'].append(dict(id=i, parent=i-1 or None, rows=rows[:i], files=dict(files)))
        state['readbacks'] = [dict(nodes=[uri], current=i, snapshot_count=i) for i in (2, 3, 4, 4, 4, 4)]
        for i, phase in enumerate(publication.PHASES):
            base = {'generation': 3 if i == 0 else 6, 'version-token': 'base' + str(i),
                    'metadata-location': directory + 'base.metadata.json', 'warehouse-location': state['location']}
            if i == 1:
                base = state['trials'][0]['final']
            trial = dict(phase=phase, base=base, backup_id=fingerprint(i), commit_id=ids[i],
                         version=f'version{i}', action='RETRY_COMMIT' if not i else 'RUN_COMMIT_RECOVERY',
                         recovery=publication.STAGED if not i else publication.DURABLE, repairs=[int(i > 0), 0])
            if i == 2:
                trial.update(key=None, location=state['trials'][1]['location'])
                trial['payload'] = {'metadata-location': trial['location'], 'version-token': base['version-token']}
            else:
                snapshot = {'snapshot-id': i+3, 'parent-snapshot-id': i+2,
                            'manifest-list': state['location'] + '/metadata/snap.avro'}
                payload = {'identifier': {'namespace': [ns], 'name': 'events'},
                           'updates': [{'action': 'add-snapshot', 'snapshot': snapshot}],
                           'requirements': [{'type': 'assert-table-uuid', 'uuid': state['table_uuid']},
                                            {'type': 'assert-ref-snapshot-id', 'ref': 'main', 'snapshot-id': i+2}]}
                trial.update(key=ids[i], location=directory + ids[i] + '.metadata.json', payload=payload)
                state['commits'].extend(dict(idempotency_key=ids[i], node=uri, snapshot_id=i+3, kind='append', status=200)
                                        for _ in range(2))
            trial['final'] = publication.advanced(trial)
            state['trials'].append(trial)
        publication.check_commits(state)
        staged, durable, rollback = state['trials']
        for row, changes in ((rollback, dict(location=staged['location'])), (durable, dict(repairs=[1, 1])),
                             (staged, dict(recovery=publication.DURABLE)), (state['commits'][0], dict(snapshot_id=4)),
                             (state, dict(readbacks=state['readbacks'][:-1])), (state['history'][1], dict(parent=0))):
            with self.subTest(changes=changes), patch.dict(row, changes), self.assertRaises(SmokeFailure):
                publication.check_commits(state)
