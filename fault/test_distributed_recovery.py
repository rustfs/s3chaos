import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fault import distributed_recovery as runner


class DistributedRecoveryTests(unittest.TestCase):
    def trial(self, mode='outage', broken=None, samples=None, interrupt=None):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name)
        args = SimpleNamespace(mode=mode, endpoint=[f'http://node{n}:9000' for n in range(1, 5)],
                               fault_node=4, transition_timeout=30, phase_timeout=45)
        calls = []
        state = dict(run_id='abc', endpoints=args.endpoint, writes=[], table_uuid='table', index_arn='index')

        def phase(argv, **kwargs):
            action = argv[3]
            flags = argv[6:]
            calls.append((action, flags))
            if interrupt and action == interrupt[0]:
                if interrupt[1] is None:
                    raise KeyboardInterrupt
                return SimpleNamespace(returncode=interrupt[1], stdout='partial output')
            if action in ('prepare', 'advance'):
                state['phase'] = 'prepared' if action == 'prepare' else 'advanced'
                state['writes'].append(dict(version_id=action, snapshot_id=len(calls),
                                            writer_node=1 if action == 'prepare' else 2,
                                            vector_keys_written=['left', 'right', 'excluded']
                                            if action == 'prepare' else ['left']))
            if action == 'cleanup':
                state['phase'] = 'cleaned'
            (path / 'fixtures.json').write_text(json.dumps(state))
            nodes = [int(i) for i in flags[1::2]] if flags and flags[0] == '--node' else range(1, 5)
            observation = runner.expected_readback(state)
            if action == 'reconcile':
                observation = {key: {'verified_writes': len(state['writes']), 'readback': value,
                                     'unknown_observed': None} for key, value in observation.items()}
            result = dict(state, status='failed' if action == broken else 'passed', action=action, consistent=True,
                          nodes=[dict(node=n, endpoint=args.endpoint[n-1], status='passed', **observation)
                                 for n in nodes])
            return SimpleNamespace(returncode=0, stdout=json.dumps(result))

        with patch.dict(runner.os.environ, {'S3CHAOS_FAULT_CONTROL': ''}), \
                patch.object(runner, 'wait_members', return_value={'deployment_id': 'test'}), \
                patch.object(runner, 'wait_state') as wait, patch.object(runner, 'readiness', side_effect=samples), \
                patch.object(runner.subprocess, 'run', side_effect=phase):
            status = runner.run(args, path)
        report = json.loads((path / 'summary.json').read_text())
        return status, calls, wait.call_args_list, report

    def test_cancellation_survives_reconciliation_and_cleanup_errors(self):
        for code in (None, -15, -2, 143, 130):
            with self.subTest(code=code), patch.object(runner, 'transition') as control:
                status, calls, _, report = self.trial(broken='cleanup', samples=['refused', 'refused'],
                                                      interrupt=('advance', code))
                self.assertEqual([c.args[0] for c in control.call_args_list], ['stop', 'start'])
                self.assertEqual([op for op, _ in calls[-2:]], ['reconcile', 'cleanup'])
                self.assertEqual((status, report['status']), (130, 'interrupted'))
                self.assertIn('cleanup_error', report)
                self.assertEqual(report['recovery'], 'ready')

    def test_interruption_during_recovery_does_not_lose_original_failure(self):
        for action in ('reconcile', 'cleanup'):
            with self.subTest(action=action):
                status, calls, _, report = self.trial('control', 'advance', ['ready', 'ready'], (action, None))
                self.assertEqual((status, report['status']), (130, 'interrupted'))
                self.assertIn('advance', report['error'])
                self.assertEqual(calls[-1][0], 'cleanup')

    def test_progress_failure_does_not_erase_an_interrupted_child(self):
        original = Path.write_text

        def full(path, text, *args, **kwargs):
            if path.name == 'summary.tmp':
                data = json.loads(text)
                if data['phase'] == 'advance' and data['steps'][-1].get('exit_code') == 143:
                    raise OSError(28, 'no space')
            return original(path, text, *args, **kwargs)

        with patch.object(Path, 'write_text', full):
            code, calls, _, report = self.trial(samples=['refused', 'refused'], interrupt=('advance', 143))
        self.assertEqual((code, report['status']), (130, 'interrupted'))
        self.assertEqual([k for k, _ in calls[-2:]], ['reconcile', 'cleanup'])
        self.assertEqual(report['evidence_errors'][0]['phase'], 'advance')

    def test_failed_progress_write_cannot_prevent_restart_or_reconciliation(self):
        write = Path.write_text

        def full(path, text, *args, **kwargs):
            if path.name == 'summary.tmp' and json.loads(text)['phase'] in ('awaiting-recovery', 'reconcile'):
                raise OSError(28, 'no space')
            return write(path, text, *args, **kwargs)

        with patch.object(Path, 'write_text', full), patch.object(runner, 'transition') as control:
            status, calls, _, report = self.trial(samples=['refused', 'refused'])
        self.assertEqual(status, 1)
        self.assertEqual([c.args[:2] for c in control.call_args_list], [('stop', 4), ('start', 4)])
        self.assertEqual([action for action, _ in calls[-2:]], ['reconcile', 'cleanup'])
        self.assertEqual(report['recovery'], 'ready')
        self.assertEqual(report['evidence_errors'][0]['phase'], 'awaiting-recovery')

    def test_outage_verifies_survivors_and_recovered_node(self):
        status, calls, wait, report = self.trial(samples=['refused', 'refused'])
        self.assertEqual(status, 0)
        self.assertEqual(calls[1:], [('verify', []), ('advance', ['--node', '2']),
                                     ('verify', ['--node', '1', '--node', '2', '--node', '3']),
                                     ('verify', []), ('cleanup', ['--node', '1'])])
        self.assertEqual([entry.args[1] for entry in wait], ['ready'] * 4 + ['refused', 'ready'])
        self.assertEqual(report['window']['samples'], 2)

    def test_early_recovery_fails_even_when_data_passes(self):
        status, calls, _, report = self.trial(samples=['refused', 'ready'])
        self.assertEqual(status, 1)
        self.assertEqual(report['window']['first_mismatch']['observed'], 'ready')
        self.assertEqual(calls[-1][0], 'cleanup')

    def test_failed_write_and_failed_cleanup_are_visible(self):
        for broken in ('advance', 'cleanup'):
            with self.subTest(broken=broken):
                status, calls, _, report = self.trial('control', broken, ['ready', 'ready'])
                self.assertEqual(status, 1)
                self.assertEqual(calls[-1][0], 'cleanup')
                self.assertIn('cleanup_error' if broken == 'cleanup' else 'error', report)

    def test_failed_degraded_write_still_requests_recovery(self):
        status, calls, waits, report = self.trial('outage', 'advance', ['refused', 'refused'])
        self.assertEqual(status, 1)
        self.assertEqual(waits[-1].args, ('http://node4:9000', 'ready', 30))
        self.assertEqual(report['recovery'], 'ready')
        self.assertEqual([c[0] for c in calls][-3:], ['advance', 'reconcile', 'cleanup'])
        self.assertIn('advance', report['error'])
        self.assertEqual(calls[-1][0], 'cleanup')

    def test_membership_checks_surviving_drives_and_returning_node_identity(self):
        nodes = [f'http://node{n}:9000' for n in range(1, 5)]
        members = [{'address': f'node{n}:9000', 'state': 'online',
                    'drives': [{'id': f'drive{n}', 'state': 'ok'}]} for n in range(1, 5)]
        view = {'deployment_id': 'first', 'members': members,
                'backend': {'totalSets': [1], 'totalDrivesPerSet': [4], 'onlineDisks': 4, 'offlineDisks': 0}}
        baseline = runner.check_view(view, nodes, None, None)
        with self.assertRaises(ValueError):
            runner.check_view({**view, 'backend': {**view['backend'], 'totalDrivesPerSet': [5]}}, nodes, None, None)
        with self.assertRaises(ValueError):
            runner.check_view(view, nodes, 'node4:9000', baseline)
        members[-1]['state'] = 'offline'
        self.assertEqual(len(runner.check_view(view, nodes, 'node4:9000', baseline)['drives']), 3)
        members[-1]['state'] = 'online'
        members[-1]['drives'][0]['id'] = 'another-drive'
        with self.assertRaises(ValueError):
            runner.check_view(view, nodes, None, baseline)

    def test_one_drive_cannot_belong_to_four_members(self):
        nodes = [f'http://node{n}:9000' for n in range(1, 5)]
        members = [{'address': f'node{n}:9000', 'state': 'online', 'drives': [{'id': 'same', 'state': 'ok'}]}
                   for n in range(1, 5)]
        with self.assertRaises(ValueError):
            runner.check_view({'deployment_id': 'id', 'members': members}, nodes, None, None)

    def test_membership_reads_use_the_management_listener(self):
        with patch.dict(runner.os.environ, {}, clear=True):
            self.assertEqual(runner.management_origin("http://[::1]:9000"), "http://[::1]:9001")
            with self.assertRaisesRegex(ValueError, "nonstandard"):
                runner.management_origin("http://localhost:19000")
            runner.os.environ["S3CHAOS_RUSTFS_ADMIN_ENDPOINT"] = "http://localhost:19001"
            self.assertEqual(runner.management_origin("http://localhost:19000"), "http://localhost:19001")
            for endpoint in ("http://localhost:19001", "https://localhost:19000"):
                with self.assertRaisesRegex(ValueError, "separate"):
                    runner.management_origin(endpoint)

    def test_admin_deadline_interrupts_a_stalled_response(self):
        def retry_address(_endpoint):
            try:
                time.sleep(5)
            except OSError:
                time.sleep(5)
        with patch.object(runner, 'cluster_view', side_effect=retry_address):
            start = time.monotonic()
            with self.assertRaisesRegex(RuntimeError, 'membership'):
                runner.wait_members('http://node1', [], None, None, 0.05)
            self.assertLess(time.monotonic() - start, 2)

    def test_missing_receipts_and_partial_node_reports_fail(self):
        state = dict(phase='prepared', run_id='trial', writes=[], endpoints=['http://n1', 'http://n2'])
        result = dict(state, action='prepare', status='passed')
        self.assertFalse(runner.complete(result, state, 'prepare', []))
        row = dict(node=1, endpoint='http://n1', status='passed', s3=[1], iceberg=[1], vectors=[1])
        result.update(action='verify', nodes=[row], consistent=True)
        self.assertFalse(runner.complete(result, state, 'verify', [1]))
        state.update(table_uuid='known', index_arn='index', writes=[
            dict(writer_node=1, version_id='v1', snapshot_id=11, vector_keys_written=['left', 'right', 'excluded'])])
        row.update(runner.expected_readback(state))
        self.assertTrue(runner.complete(result, state, 'verify', [1]))
        row['s3'][0]['sha256'] = 'wrong'
        self.assertFalse(runner.complete(result, state, 'verify', [1]))
        row.update(runner.expected_readback(state))
        self.assertFalse(runner.complete(result, state, 'verify', [1, 2]))
        row['vectors'] = None
        self.assertFalse(runner.complete(result, state, 'verify', [1]))
