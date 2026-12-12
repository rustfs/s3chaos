import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fault import distributed_recovery as runner


class DistributedRecoveryTests(unittest.TestCase):
    def trial(self, mode='outage', broken=None, samples=None):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name)
        args = SimpleNamespace(mode=mode, endpoint=[f'http://node{n}:9000' for n in range(1, 5)],
                               fault_node=4, transition_timeout=30, phase_timeout=45)
        calls = []

        def phase(argv, **kwargs):
            action = argv[3]
            flags = argv[6:]
            calls.append((action, flags))
            if action == 'prepare':
                (path / 'fixtures.json').touch()
            result = {'status': 'failed' if action == broken else 'passed', 'action': action}
            return SimpleNamespace(returncode=0, stdout=json.dumps(result))

        with patch.object(runner, 'wait_members', return_value={'deployment_id': 'test'}), \
                patch.object(runner, 'wait_state') as wait, patch.object(runner, 'readiness', side_effect=samples), \
                patch.object(runner.subprocess, 'run', side_effect=phase):
            status = runner.run(args, path)
        report = json.loads((path / 'summary.json').read_text())
        return status, calls, wait.call_args_list, report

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
