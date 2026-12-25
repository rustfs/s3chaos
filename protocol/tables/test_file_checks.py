"""Exercise publication retries, file eligibility and scoped access evidence."""

from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, patch
from urllib.parse import urlsplit

from . import catalog, file_cleanup, heartbeat, missing_files, permissions
from .smoke import SmokeFailure
from .test_compaction import local_table


def publication():
    history = []
    state = dict(endpoints=['http://127.0.0.1:8123'], requests=history, checks={}, fixtures=[],
                 staged_id=5, commit_digest=sha256(b'append').hexdigest(), processes=[])

    def call(verb, path, digest=None, code=200):
        i = len(history)
        event = dict(node='127.0.0.1:8123', request_id=f'id-{i}', method=verb, path=path, status=code,
                     monotonic_end_ns=i*10+5, request_sha256=digest)
        history.append(event)
        return event

    tables = []
    for name in ('left', 'right'):
        loc = f's3://{name}/events'
        root = '/iceberg/v1/' + name + '/namespaces'
        ns = root + '/test'
        table = ns + '/tables/events'
        state['fixtures'].append(dict(warehouse=name, namespace='test', location=loc,
                                      metadata_location=loc + '/metadata/1.json', revision=loc + '/metadata/2.json'))
        tables.append(table)
        call('GET', '/iceberg/v1/config')
        call('POST', root)
        call('POST', ns + '/tables')
        call('GET', table)
        call('POST', ns + '/views')
        call('GET', ns + '/views/view_a')
        call('POST', table)
        call('POST', table)
        call('GET', ns + '/views/view_a')
        call('GET', table)
        call('GET', table)
    state['staged'] = 's3://left/events/metadata/snap-5-0-ff.avro'
    for i, (table, label) in enumerate(zip(tables, ('manifest', 'parquet'))):
        fixture = state['fixtures'][i]
        pointer = table + '/metadata-location'
        call('GET', '/iceberg/v1/config')
        call('GET', table)
        verb, path, digest = 'POST', table, state['commit_digest']
        if i:
            call('POST', table)
            call('GET', pointer)
            call('POST', table + '/catalog/rollback')
            verb, path = 'PUT', pointer
            digest = heartbeat.digest({'version-token': 'old', 'metadata-location': fixture['revision']})
        call('GET', pointer)
        before = {'metadata-location': fixture['metadata_location'], 'generation': 3, 'version-token': 'old'}
        denied = call(verb, path, digest, 400)
        denied['error_type'] = 'BadRequestException'
        state['checks'][label] = dict(denied, before=before, after=dict(before), offset=len(history)-1,
                                      scan='FileNotFoundError')
        call('GET', pointer)
        call('GET', table)
        retry = call(verb, path, digest)
        if i:
            state['published'] = {'metadata-location': fixture['revision'], 'generation': 4, 'version-token': 'new'}
            call('GET', pointer)
        else:
            state['retry'] = dict(retry, snapshot_id=5)
        call('GET', table)
    for start, end in ((0, 25), (25, 28), (28, 36), (36, 39), (39, 42)):
        state['processes'].append(dict(request_start=start, ready_ns=start*10, stopped_ns=end*10, pid=start+1))
    return state


class FileChecks(TestCase):
    def test_republication_checks_the_same_snapshot_and_physical_parquet(self):
        with TemporaryDirectory() as root:
            table = local_table(Path(root))
            fixture = dict(namespace='test', warehouse='warehouse', history=[], table_uuid=str(table.metadata.table_uuid))
            for i, row in enumerate(catalog.seed_rows(fixture), 1):
                catalog.remember(fixture, catalog.append(table, row), catalog.seed_rows(fixture)[:i])
            catalog.check_history(table, fixture)
            first, current = fixture['history']
            target, = set(current['files']) - set(first['files'])
            node = MagicMock(uri='http://localhost/iceberg')
            reply = node._session.request.return_value.__enter__.return_value
            reply.headers = {'x-request-id': 'request'}
            reply.status_code = 200
            before = {'metadata-location': table.metadata_location, 'generation': 5}
            state = dict(checks={}, violations=[], requests=[{}])

            def check(after):
                with patch.object(catalog, 'rest', return_value=after), patch.object(catalog, 'load', return_value=table):
                    missing_files.check(node, state, fixture, 'parquet', 'PUT', {}, before)

            with self.assertRaisesRegex(SmokeFailure, 'still present'):
                check(before)
            Path(urlsplit(target).path).unlink()
            with self.assertRaisesRegex(SmokeFailure, 'pointer'):
                check({'metadata-location': 'another'})
            check(dict(before, generation=6))
            self.assertEqual(state['violations'], ['parquet'])
            self.assertEqual(state['checks']['parquet']['scan'], 'FileNotFoundError')
            self.assertEqual(state['checks']['parquet']['missing_file'], target)
            state['violations'].clear()
            reply.status_code = 400
            reply.json.return_value = {'error': {'type': 'BadRequestException'}}
            check(before)
            self.assertEqual(state['violations'], [])

    def test_rejected_publications_need_matching_retries_after_both_restarts(self):
        recorded = publication()
        missing_files.verify_publications(recorded, recorded['requests'])
        for i, change in ((28, dict(path='/unrelated')), (39, dict(method='GET')),
                          (25, dict(request_sha256='0'*64)), (39, dict(request_sha256='1'*64)),
                          (36, dict(request_id='other')), (28, dict(monotonic_end_ns=279))):
            invalid = deepcopy(recorded)
            invalid['requests'][i].update(change)
            with self.subTest(i=i, change=change), self.assertRaises(SmokeFailure):
                missing_files.verify_publications(invalid, invalid['requests'])
        for attempt, retry in ((25, 28), (36, 39)):
            invalid = deepcopy(recorded)
            duplicate = invalid['requests'][attempt]['request_id']
            invalid['requests'][retry]['request_id'] = duplicate
            if attempt == 25:
                invalid['retry']['request_id'] = duplicate
            with self.assertRaises(SmokeFailure):
                missing_files.verify_publications(invalid, invalid['requests'])
        with self.assertRaises(SmokeFailure):
            missing_files.verify_publications(recorded, recorded['requests'][:-1])
        with self.assertRaises(SmokeFailure):
            missing_files.verify_publications(dict(recorded, staged='s3://other/metadata/file.avro'), recorded['requests'])
        recorded['checks']['parquet']['scan'] = 'readable'
        with self.assertRaises(SmokeFailure):
            missing_files.verify_publications(recorded, recorded['requests'])

    def test_files_must_age_and_only_unreferenced_candidates_may_disappear(self):
        uri = 's3://warehouse/data/first.parquet'
        f = dict(expected_files={uri: dict(sha256='digest')}, history=[dict(id=1, files=[uri])])
        rows = catalog.seed_rows(f)
        plans = dict(recent=dict(at=1, candidates=['old', 'used'], metadata=['orphan'], objects=[], deletable=[]),
                     aged=dict(at=2*10**9, objects=['old', 'used'], deletable=['orphan']),
                     committed=dict(at=3*10**9, candidates=['new', 'old'], objects=['old']),
                     cleaned=dict(at=4*10**9, candidates=['new'], objects=[], metadata=[], deletable=[]))
        for item in plans.values():
            item['safety'] = 1
        observations = []
        state = dict(keys=['old', 'used', 'new'], fixtures=[f, {}], plans=plans, detached='orphan',
                     committed=2, rows=[rows[0], *rows], observations=observations, remaining_metadata=[False]*4,
                     terminal=dict(status='SUCCESSFUL', worker_id='cleanup-worker', job_id='one', operation='DELETE',
                                   deleted_object_count=1, deleted_metadata_file_count=1))
        for i, key in enumerate(['data/first.parquet', 'old', 'used', 'new', 'old', 'data/first.parquet', 'used', 'new']):
            observations.append(dict(key=key, method='put_object' if i in range(1, 4) else 'get_object',
                                     status=404 if i == 4 else 200, request_id=f'call-{i}', retries=0,
                                     sha256='digest', code='NoSuchKey' if i == 4 else None))
        file_cleanup.verify(state)
        for group, edit in (('aged', dict(at=800)), ('committed', dict(objects=['used'])),
                            ('cleaned', dict(metadata=['orphan']))):
            bad = deepcopy(state)
            bad['plans'][group].update(edit)
            with self.assertRaises(SmokeFailure):
                file_cleanup.verify(bad)
        with self.assertRaises(SmokeFailure):
            file_cleanup.verify(dict(state, remaining_metadata=[False, True, False, False]))

    def test_wrong_reader_and_credential_material_are_not_accepted_for_denials(self):
        record = dict(user=sha256(b'reader').hexdigest(), path='/iceberg/v1/owned/namespaces', method='GET',
                      status=403, error='ForbiddenException', signed=True, request_id='request', sent_ns=1, finished_ns=2)
        for change in ({}, dict(user='different'), dict(visible=[]), dict(prefixes=['location']), dict(signed=False)):
            flow = SimpleNamespace(nodes=None, catalog=iter([record | change]), previous=0)
            args = (flow, ('reader', None), {'warehouse': 'owned'}, '', 403)
            if change:
                with self.assertRaises(SmokeFailure):
                    permissions.query(*args)
            else:
                permissions.query(*args)
