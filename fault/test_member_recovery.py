"""Reject incomplete or misdirected fault evidence, and restore after ambiguous transitions."""

from contextlib import contextmanager, nullcontext
from copy import deepcopy
from functools import partial
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Event, Thread
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from fault import member_recovery as member
from protocol.s3 import fixture
from protocol.tables.smoke import SmokeFailure


TARGET = 'http://node4:9000'
BASELINE = {'drives': {'node4:9000': ['test-drive', 'other-drive']}, 'deployment_id': 'deployment'}


def sample(fault='pause', active=True, packets=10):
    details = {
        'pause': {'state': 'T' if active else 'S'},
        'disk-offline': {'path': '/data1', 'online': not active, 'drive_id': 'test-drive'},
        'partition': {'peers': [1, 2, 3], 'rules': 2 if active else 0, 'packets': packets},
        'delay': {'interface': 'eth0', 'delay_ms': 100 if active else 0, 'packets': packets},
    }
    return {'target': 4, 'endpoint': TARGET, 'machine_id': 'host4', 'pid': 123, 'observed_ns': time.time_ns(),
            'active': active, 'fault': fault, 'details': details[fault]}


def options(fault):
    return SimpleNamespace(endpoint=[f'http://node{i}:9000' for i in range(1, 5)], fault=fault, control='/control',
                           transition_timeout=5, phase_timeout=5, probe_interval=0.01, healthy=False, seed=17)


class ObservationTests(unittest.TestCase):
    def test_full_sequence_must_preserve_machine_identity(self):
        for fault in member.FAULTS:
            previous = None
            for expected in (False, True, True, False):
                row = sample(fault, expected, 10 if expected else 0)
                row['private'] = 'sensitive'
                row['details']['extra'] = 'sensitive'
                previous = member.measurement(row, expected, fault, TARGET, BASELINE, previous)
                self.assertNotIn('sensitive', json.dumps(previous))
            for difference in [{'pid': 5}, {'machine_id': 'host1'}, {'target': 1}, {'endpoint': 'http://host'},
                               {'active': 1}, {'observed_ns': previous['observed_ns']}]:
                with self.assertRaises(SmokeFailure):
                    member.measurement({**sample(fault), **difference}, True, fault, TARGET, BASELINE, previous)

    def test_fault_scope_and_state_require_specific_evidence(self):
        cases = [('pause', 'state', 'S'), ('disk-offline', 'online', True), ('disk-offline', 'path', '/'),
                 ('disk-offline', 'drive_id', 'unknown'), ('partition', 'peers', [1, 3]), ('partition', 'rules', 1),
                 ('delay', 'interface', ''), ('delay', 'delay_ms', 0), ('delay', 'packets', -1)]
        for fault, key, value in cases:
            with self.subTest(fault=fault, key=key), self.assertRaises(SmokeFailure):
                row = sample(fault)
                row['details'][key] = value
                member.measurement(row, True, fault, TARGET, BASELINE)

    def test_counter_regression_and_moved_disk_are_invalid(self):
        for fault, key, value in [('delay', 'packets', 3), ('partition', 'packets', 3),
                                  ('disk-offline', 'drive_id', 'other-drive')]:
            first = sample(fault)
            other = sample(fault)
            other['details'][key] = value
            with self.assertRaises(SmokeFailure):
                member.measurement(other, True, fault, TARGET, BASELINE, first)

    def test_saved_samples_must_bracket_workload_in_order(self):
        observations = []
        for i, operation in enumerate(['probe', 'begin', 'probe', 'probe', 'probe', 'end', 'probe']):
            row = sample('pause', 1 <= i <= 4)
            row.update(received_ns=i * 10 + 1, observed_ns=i + 1)
            observations.append({'sample': row, 'action': operation, 'start_ns': i * 10,
                                 'end_ns': i * 10 + 2, 'exit_code': 0, 'status': 'passed'})
        report = {'healthy': False, 'fault': 'pause', 'endpoints': options('pause').endpoint, 'baseline': BASELINE,
                  'begin': observations[1]['sample'], 'end': observations[5]['sample'], 'observed_fault_seconds': 4e-9,
                  'recovered': observations[-1]['sample'], 'window': {'start_ns': 25, 'end_ns': 35, 'errors': [],
                                                                      'periodic_samples': 1, 'status': 'passed',
                                                                      'active': True}}
        member.validate_window(report, observations)
        for rows in [observations[:3] + observations[4:], observations[:-1], observations[1:], observations[::-1]]:
            with self.assertRaises(SmokeFailure):
                member.validate_window(report, rows)
        with TemporaryDirectory() as tmp:
            self.assertFalse(member.validate_evidence(Path(tmp), {'case': 'member-recovery', 'status': 'passed'}))

    def test_interrupted_join_serializes_recovery_with_inflight_probe(self):
        probing, release, ending, ended = Event(), Event(), Event(), Event()
        actions = []

        def control(command, **kwargs):
            action = command[1]
            actions.append(action)
            if len(actions) == 2:
                probing.set()
                if not release.wait(5):
                    raise TimeoutError
            return SimpleNamespace(returncode=0, stdout=json.dumps(sample(active=action != 'end')))

        with TemporaryDirectory() as directory, patch.object(member.subprocess, 'run', side_effect=control):
            root = Path(directory)
            controller = member.Controller(options('pause'), root, BASELINE)

            def recover():
                ending.set()
                controller.observe('end', False)
                ended.set()

            recovery = Thread(target=recover)
            try:
                with patch.object(Thread, 'join', side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                    with controller.window({}):
                        self.assertTrue(probing.wait(3))
                recovery.start()
                self.assertTrue(ending.wait(3))
                self.assertFalse(ended.wait(0.1))
            finally:
                release.set()
                if recovery.ident is not None:
                    recovery.join(5)
            self.assertTrue(ended.is_set())
            rows = [json.loads(line) for line in (root / 'observations.jsonl').read_text().splitlines()]
            self.assertEqual([r['action'] for r in rows], ['probe', 'probe', 'end'])
            self.assertTrue(all(r['status'] == 'passed' for r in rows))
            self.assertLessEqual(rows[1]['end_ns'], rows[2]['start_ns'])

    def test_rules_without_traffic_and_early_recovery_must_fail(self):
        for mode in ('control', 'early', 'no-traffic'):
            with self.subTest(mode=mode), TemporaryDirectory() as directory:
                controller = member.Controller(options('partition'), Path(directory), BASELINE)
                n = 0

                def probe(command, **kwargs):
                    nonlocal n
                    self.assertEqual(command, ['/control', 'probe', 'partition'])
                    n += 1
                    row = sample('partition', not (mode == 'early' and n == 2), n if mode != 'no-traffic' else 0)
                    return SimpleNamespace(returncode=0, stdout=json.dumps(row))

                report = {}
                with patch.object(member.subprocess, 'run', side_effect=probe):
                    if mode == 'control':
                        with controller.window(report):
                            time.sleep(0.08)
                        self.assertGreater(report['window']['affected_packets'], 0)
                        self.assertEqual(report['window']['status'], 'passed')
                    else:
                        with self.assertRaises(SmokeFailure), controller.window(report):
                            time.sleep(0.08)
                        self.assertEqual(report['window']['status'], 'failed')


class RestorationTests(unittest.TestCase):
    def test_ambiguous_begin_still_requests_end_then_verifies_all_members(self):
        for full in (False, True):
            with self.subTest(full=full):
                self.check_ambiguous_begin(full)

    def check_ambiguous_begin(self, full):
        def save(path, report):
            if full and report['phase'] == 'recover':
                raise OSError(28, 'no space')

        args = options('pause')
        report = {'baseline': deepcopy(BASELINE), 'failures': []}
        observed = []

        def control(operation, active):
            observed.append((operation, active))
            if operation == 'begin':
                raise TimeoutError()
            return sample(active=active)

        with TemporaryDirectory() as directory, patch.object(member, 'save', save), patch.object(member, 'enable_versioning'), \
                patch.object(member, 'put', return_value=('v', 'tag', b'value', 'checksum')), \
                patch.object(member, 'prepare_part', return_value={'UploadId': 'u'}), \
                patch.object(member, 'verify_history') as history, patch.object(member, 'invoke') as invoke, \
                patch.object(member.Controller, 'observe', side_effect=control), \
                patch.object(member.recovery, 'wait_state'), patch.object(member.recovery, 'wait_members', return_value=BASELINE):
            member.member_trial(args, Path(directory), report, [Mock() for _ in range(4)])
            self.assertEqual(observed, [('probe', False), ('begin', True), ('end', False), ('probe', False)])
            keys = [c.args[1] for c in history.call_args_list]
            self.assertEqual(keys.count('fault/multipart'), 8)
            self.assertEqual(keys.count(member.MATCH_KEY), 8)
            self.assertEqual(report['conditional']['readers'], member.ALL)
            self.assertEqual(invoke.call_args.args[-1], 'reconcile')
            self.assertEqual([f for f in report['failures'] if f['phase'] != 'recovery-evidence'],
                             [{'phase': 'begin', 'error': 'TimeoutError'}])
            self.assertEqual(report['restored'], BASELINE)
            self.assertEqual(any(f['phase'] == 'recovery-evidence' for f in report['failures']), full)

    def test_interrupted_child_remains_visible_when_progress_cannot_be_saved(self):
        report = {'steps': [], 'phase': 'workload', 'failures': []}
        result = SimpleNamespace(returncode=143, stdout='partial')
        with TemporaryDirectory() as folder, patch.object(member.subprocess, 'run', return_value=result), \
                patch.object(member, 'save', side_effect=[None, OSError(28, 'no space')]):
            with self.assertRaises(KeyboardInterrupt):
                member.invoke(options('pause'), Path(folder), report, 'advance')
        self.assertTrue(report['interrupted'])
        self.assertEqual(report['steps'][0]['exit_code'], 143)
        self.assertEqual(report['steps'][0]['status'], 'interrupted')
        self.assertEqual(report['failures'][0]['error'], 'OSError')

    def test_failed_preflight_never_begins_an_injection(self):
        args = options('pause')
        with TemporaryDirectory() as directory, patch.object(member.recovery, 'wait_state', side_effect=TimeoutError()), \
                patch.object(member.Controller, 'observe') as observe:
            result = member.run(args, Path(directory))
            self.assertEqual(result['status'], 'failed')
            self.assertEqual(result['cleanup'], 'not_run')
            observe.assert_not_called()


class ConditionalRecoveryTests(unittest.TestCase):
    def trial(self, loser=412, winner=1, corrupt=False, interrupt=None):
        args = options('pause')
        root = Path(self.enterContext(TemporaryDirectory()))
        report = {'baseline': deepcopy(BASELINE), 'failures': [], 'evidence_version': 2, 'requests': 0,
                  'run_id': 'test', 'case': 'member-recovery', 'bucket': 'test-bucket', 'region': 'us-east-1',
                  'endpoints': args.endpoint, 'seed': args.seed}
        versions, parts = {}, []
        sent = Barrier(2, timeout=5)

        @contextmanager
        def window(result):
            result['window'] = {'start_ns': time.monotonic_ns()}
            yield
            result['window']['end_ns'] = time.monotonic_ns()

        def sdk(endpoint, *unused):
            client = Mock()

            def respond(method, operation, **kw):
                key = kw.get('Key', kw.get('Prefix'))
                client.meta.events.register.call_args.args[1](
                    SimpleNamespace(method=method, url=f"{endpoint}/{report['bucket']}/{key}"))
                meta = {'HTTPStatusCode': 200, 'RetryAttempts': 0, 'RequestId': 'test'}
                rows = versions.setdefault(key, [])
                response = {'ResponseMetadata': meta}
                if operation == 'create_multipart_upload':
                    return dict(response, UploadId='upload')
                if operation == 'upload_part':
                    parts.append(kw['Body'])
                    if interrupt == 'part' and len(parts) == 2:
                        report['interrupted'] = True
                    return dict(response, ETag=f'"part-{len(parts)}"', ChecksumSHA256=member.checksum(parts[-1]))
                if operation == 'list_object_versions':
                    return dict(response, IsTruncated=False, Versions=[
                        dict(Key=key, VersionId=row['VersionId'], ETag=row['ETag'], Size=len(body), IsLatest=i == 0)
                        for i, (row, body) in enumerate(rows)])
                if operation == 'get_object':
                    record, data = next((r, b) for r, b in rows if kw.get('VersionId', r['VersionId']) == r['VersionId'])
                    if corrupt and key == member.MATCH_KEY and endpoint == args.endpoint[3] and 'restored' in report:
                        data = bytes(len(data))
                    return dict(record, Body=BytesIO(data), ContentLength=len(data))
                if operation == 'complete_multipart_upload':
                    data, digest = b''.join(parts), member.part_checksum(parts)
                else:
                    data, digest = kw['Body'], member.checksum(kw['Body'])
                    if 'IfMatch' in kw:
                        sent.wait()
                        if endpoint != args.endpoint[winner - 1]:
                            if loser is None:
                                raise TimeoutError
                            meta['HTTPStatusCode'] = loser
                            code = 'PreconditionFailed' if loser == 412 else 'ConditionalRequestConflict'
                            return dict(response, Error={'Code': code})
                identity = f'v{len(rows) + 1}'
                response.update(VersionId=identity, ETag=f'"{identity}"', ChecksumSHA256=digest)
                rows.insert(0, (response, data))
                return response

            for method, names in [('PUT', ['put_object', 'upload_part']), ('GET', ['get_object', 'list_object_versions']),
                                  ('POST', ['create_multipart_upload', 'complete_multipart_upload'])]:
                for name in names:
                    getattr(client, name).side_effect = partial(respond, method, name)
            return client

        with patch.object(fixture, 'owned_bucket', return_value=nullcontext()), patch.object(fixture, 'sdk', sdk), \
                patch.object(member, 'enable_versioning'), patch.object(member, 'MIB', 1024), \
                patch.object(member.Controller, 'window', side_effect=window), \
                patch.object(member.Controller, 'observe',
                             side_effect=lambda *a: dict(sample(), received_ns=time.monotonic_ns())), \
                patch.object(member.recovery, 'wait_state'), patch.object(member.recovery, 'wait_members', return_value=BASELINE), \
                patch.object(member, 'invoke') as invoke, member.fixture(report, root, args.endpoint) as nodes:
            if interrupt == 'advance':
                invoke.side_effect = lambda *_: report.update(interrupted=True)
            member.member_trial(args, root, report, nodes)
        if interrupt:
            self.assertEqual([c.args[3] for c in invoke.call_args_list], ['advance', 'reconcile'])
            self.assertEqual(report['multipart']['readers'], member.ALL)
            self.assertEqual(report['multipart']['versions'], ['v1'])
            self.assertEqual(len(parts), 1 if interrupt == 'advance' else 2)
            self.assertEqual(report['failures'], [{'phase': 'workload', 'error': 'KeyboardInterrupt'}])
            return
        self.assertEqual([c.args[3] for c in invoke.call_args_list],
                         ['advance', 'verify', 'reconcile' if loser is None else 'verify'])
        self.assertEqual(report['multipart']['readers'], member.ALL)
        self.assertEqual(report['multipart']['versions'], ['v1', 'v2'])
        self.assertEqual(report['conditional']['versions'], ['v1', 'v2'])
        self.assertEqual(report['conditional']['survivors'], member.ALL[:3])

        def rows(name):
            return [json.loads(line) for line in (root / name).read_text().splitlines()]

        return report, rows('requests.jsonl'), rows('events.jsonl')

    def test_monitor_interruption_stops_multipart_before_the_next_write(self):
        for stage in ('advance', 'part'):
            with self.subTest(stage=stage):
                self.trial(interrupt=stage)

    def test_either_peer_can_win_and_only_the_two_writers_can_reorder(self):
        for code, winner in [(409, 1), (412, 2)]:
            report, requests, intents = self.trial(code, winner)
            self.assertEqual(report['failures'], [])
            self.assertEqual(report['conditional']['readers'], member.ALL)
            member.validate_mutations(report, requests, intents)
            indices = [i for i, r in enumerate(intents) if r in member.match_writes(intents)]
            a, b = indices
            intents[a], intents[b] = intents[b], intents[a]
            member.validate_mutations(report, requests, intents)
            intents[0], intents[1] = intents[1], intents[0]
            with self.assertRaises(SmokeFailure):
                member.validate_mutations(report, requests, intents)

    def test_partial_failure_preserves_winning_receipt_and_every_readback(self):
        report, _, _ = self.trial(None, 2)
        self.assertEqual(report['failures'], [{'phase': 'if-match-race', 'error': 'TimeoutError'}])
        self.assertEqual(report['conditional']['readers'], member.ALL)
        self.assertEqual([[v['id'] for v in row['versions']] for row in report['conditional']['observations']],
                         [['v2', 'v1']] * 4)

    def test_restored_node_must_return_original_bytes_even_with_matching_headers(self):
        report, _, _ = self.trial(corrupt=True)
        self.assertEqual(report['failures'][0]['phase'], 'if-match-readback-4')
        self.assertEqual(report['conditional']['readers'], [1, 2, 3])
        row = report['conditional']['observations'][-1]['versions'][0]
        self.assertNotEqual(row['checksum_header'], row['sha256'])

    def test_reject_incomplete_or_contradictory_saved_evidence(self):
        source = self.trial()
        for defect in ('serial', 'etag', 'code', 'two-winners', 'wrong-body', 'intent', 'version', 'missing-read',
                       'stale-read', 'early-read', 'wrong-node', 'downgrade'):
            report, requests, intents = deepcopy(source)
            pair = member.match_writes(requests)
            loser = next(r for r in pair if r['outcome'] == 'rejected')
            last = next(r for r in reversed(requests) if r['params'].get('Key') == member.MATCH_KEY)
            if defect == 'serial':
                pair[1]['sent_ns'] = pair[0]['finished_ns']
            elif defect == 'etag':
                loser['params']['IfMatch'] = '"wrong"'
            elif defect == 'code':
                loser['code'] = 'AccessDenied'
            elif defect == 'two-winners':
                loser['http_status'] = 200
            elif defect == 'wrong-body':
                loser['body_sha256'] = 'wrong'
            elif defect == 'intent':
                member.match_writes(intents)[0]['params']['IfMatch'] = '"wrong"'
            elif defect == 'version':
                report['conditional']['versions'] = ['v1', 'v1']
            elif defect == 'missing-read':
                requests.remove(last)
            elif defect == 'stale-read':
                last['response']['VersionId'] = 'v1'
            elif defect == 'early-read':
                last['sent_ns'] = report['membership_restored_ns'] - 1
            elif defect == 'wrong-node':
                last['endpoint'] = report['endpoints'][0]
            else:
                del report['evidence_version']
            with self.subTest(defect=defect), self.assertRaises((SmokeFailure, ValueError)):
                member.validate_mutations(report, requests, intents)

    def test_multipart_receipts_require_the_original_condition_and_both_parts(self):
        report, requests, _ = self.trial()
        with patch.object(member, 'MIB', 1024):
            member.validate_multipart(report, requests)
            for defect in ('missing-if-match', 'wrong-tag', 'old-identifier', 'wrong-part', 'stale-read'):
                rows = deepcopy(requests)
                complete, = [r for r in rows if r['operation'] == 'complete_multipart_upload']
                params = complete['params']
                if defect == 'missing-if-match':
                    del params['IfMatch']
                elif defect == 'wrong-tag':
                    params['IfMatch'] = '"different"'
                elif defect == 'old-identifier':
                    complete['response']['VersionId'] = report['multipart']['versions'][0]
                elif defect == 'wrong-part':
                    params['MultipartUpload']['Parts'].pop()
                else:
                    read = next(r for r in reversed(rows) if r['params'].get('Key') == report['multipart']['key'])
                    read['response']['ChecksumSHA256'] = 'old'
                with self.subTest(defect=defect), self.assertRaises((KeyError, SmokeFailure)):
                    member.validate_multipart(report, rows)

    def test_cleanup_must_remove_exactly_the_confirmed_history_and_bucket(self):
        report, _, _ = self.trial()
        objects = [dict(Key=c['key'], VersionId=v) for c in (report['conditional'], report['multipart'])
                   for v in c['versions']]
        operations = [('head_bucket', 'HEAD', 404), ('create_bucket', 'PUT', 200),
                      ('put_bucket_tagging', 'PUT', 200), ('get_bucket_tagging', 'GET', 200), ('list_multipart_uploads', 'GET', 200),
                      ('list_object_versions', 'GET', 200), ('delete_objects', 'POST', 200),
                      ('list_object_versions', 'GET', 200), ('delete_bucket', 'DELETE', 204),
                      ('head_bucket', 'HEAD', 404)]
        requests = [dict(operation=op, method=method, http_status=status, params=dict(Bucket=report['bucket']),
                         path='/' + report['bucket'], code='404' if status == 404 else None,
                         endpoint=report['endpoints'][0], outcome='rejected' if status == 404 else 'acknowledged')
                    for op, method, status in operations]
        requests[-4]['params']['Delete'] = dict(Objects=objects[::-1])
        member.validate_cleanup(report, requests)
        with self.assertRaises(SmokeFailure):
            member.validate_cleanup(report | dict(cleanup_error='SmokeFailure'), requests)
        for i in (0, -1):
            for change in (dict(path='/other'), dict(code='AccessDenied')):
                rows = deepcopy(requests)
                rows[i].update(change)
                with self.assertRaises(SmokeFailure):
                    member.validate_cleanup(report, rows)
        for defect in ('extra-version', 'duplicate', 'missing-version', 'missing-delete', 'missing-head', 'wrong-bucket'):
            rows = deepcopy(requests)
            inventory = rows[-4]['params']['Delete']['Objects']
            if defect == 'extra-version':
                inventory.append(dict(Key=member.MATCH_KEY, VersionId='extra'))
            elif defect == 'duplicate':
                inventory.append(inventory[0])
            elif defect == 'missing-version':
                inventory.pop()
            elif defect == 'missing-delete':
                rows.pop(-2)
            elif defect == 'missing-head':
                rows.pop()
            else:
                rows[-1]['params']['Bucket'] = 'unrelated'
            with self.subTest(defect=defect), self.assertRaises(SmokeFailure):
                member.validate_cleanup(report, rows)
