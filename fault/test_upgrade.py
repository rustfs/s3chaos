"""Rehearse version, process, topology, progress and readback failures without a live target."""

from contextlib import contextmanager
from copy import deepcopy
import json
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from fault import upgrade
from fault.distributed_recovery import expected_readback
from protocol.tables.smoke import SmokeFailure


OLD, NEW = '1' * 64, '2' * 64
ENDPOINTS = [f'http://node{i}:9000' for i in range(4)]


def evidence(count=0):
    rows = [{'endpoint': endpoint, 'pid': (11 if i < count else 1) + i,
             'version': 'rustfs test', 'commit': ('b' if i < count else 'a') * 40,
             'binary_sha256': NEW if i < count else OLD, 'machine_id': f'machine{i}'}
            for i, endpoint in enumerate(ENDPOINTS)]
    return {'deployment_id': 'trial', 'nodes': rows}


class InventoryTests(unittest.TestCase):
    def test_only_selected_node_can_switch_build_or_process(self):
        builds = {}
        old = upgrade.check_builds(evidence(), 'trial', ENDPOINTS, [OLD] * 4, builds)
        check = lambda report: upgrade.check_builds(report, 'trial', ENDPOINTS, [NEW] + [OLD] * 3, builds, old, 1)
        self.assertEqual(check(evidence(1)), evidence(1)['nodes'])
        for wrong in (evidence(), evidence(2), {**evidence(1), 'deployment_id': 'different'}):
            with self.assertRaises(SmokeFailure):
                check(wrong)
        for node, field, value in [(0, 'pid', 1), (2, 'pid', 999), (1, 'pid', True), (3, 'machine_id', 'machine0'),
                                   (0, 'machine_id', 'replacement'), (0, 'version', 'unknown'), (2, 'version', 'other'),
                                   (0, 'commit', 'a' * 40), (0, 'commit', 'b' * 9), (3, 'endpoint', ENDPOINTS[0]),
                                   (0, 'binary_sha256', OLD)]:
            changed = evidence(1)
            changed['nodes'][node][field] = value
            with self.subTest(field=field), self.assertRaises(SmokeFailure):
                check(changed)
        self.assertEqual(old, evidence()['nodes'])

    def test_reject_missing_node_and_duplicate_machine(self):
        for rows in (evidence()['nodes'][:-1], list(reversed(evidence()['nodes'])),
                     [{**row, 'machine_id': 'same'} for row in evidence()['nodes']]):
            with self.assertRaises(SmokeFailure):
                upgrade.check_builds({'nodes': rows, 'deployment_id': 'trial'}, 'trial', ENDPOINTS, [OLD] * 4, {})

    def test_reject_two_binaries_at_same_revision(self):
        altered = evidence(1)
        altered['nodes'][0]['commit'] = 'a' * 40
        with self.assertRaisesRegex(SmokeFailure, 'same Git'):
            upgrade.check_builds(altered, 'trial', ENDPOINTS, [NEW] + [OLD] * 3, {})


class TransitionTests(unittest.TestCase):
    def test_access_requires_allowed_bytes_and_exact_refusal(self):
        from botocore.exceptions import ClientError

        prefix = 'S3CHAOS_UPGRADE_'
        env = {prefix + k: v for k, v in {
            'ACCESS_BUCKET': 'test', 'READ_KEY': 'allowed', 'READ_SHA256': sha256(b'value').hexdigest(),
            'DENIED_KEY': 'denied', 'STS_ACCESS_KEY_ID': 'testkey', 'STS_SECRET_ACCESS_KEY': 'testsecret',
            'STS_SESSION_TOKEN': 'testtoken'}.items()}
        node = Mock(endpoint=ENDPOINTS[0])
        for code, data in [(403, b'value'), (404, b'value'), (403, b'other')]:
            read = {'Body': BytesIO(data), 'ContentLength': len(data),
                    'ResponseMetadata': {'RequestId': 'allowed', 'HTTPStatusCode': 200}}
            denied = ClientError({'Error': {'Code': 'AccessDenied'},
                                  'ResponseMetadata': {'RequestId': 'denied', 'HTTPStatusCode': code}}, 'GetObject')
            with patch.dict(os.environ, env), patch('boto3.client') as sdk:
                sdk.return_value.get_object.side_effect = [read, denied]
                if code == 403 and data == b'value':
                    record = upgrade.access_probe('sts', node, 'us-east-1')
                    self.assertEqual(record['request_ids'], ['allowed', 'denied'])
                    self.assertNotIn('testsecret', json.dumps(record))
                else:
                    with self.assertRaises(SmokeFailure):
                        upgrade.access_probe('sts', node, 'us-east-1')

    def test_records_overlapping_writes_on_survivors(self):
        with TemporaryDirectory() as tmp:
            command = Path(tmp) / 'test-transition'
            command.write_text('#!/bin/sh\nsleep 0.4\n')
            command.chmod(0o700)
            args = SimpleNamespace(transition=command, timeout=2)
            nodes = [Mock(bucket='bucket') for _ in range(4)]
            records, stage = {}, {}
            with patch.object(upgrade, 'put', return_value=('v', 'etag', b'fake', 'digest')) as writer, \
                    patch.object(upgrade, 'read'):
                upgrade.change(args, 'upgrade', 1, nodes, records, stage)
            self.assertGreater(stage['overlapping_pairs'], 0)
            self.assertGreater(stage['writes'], 0)
            self.assertEqual(sum(map(len, records.values())), stage['writes'])
            for operation in writer.call_args_list:
                self.assertIsNot(operation.args[0], nodes[0])
            nodes[0].call.assert_not_called()

    def test_reconcile_checks_later_versions_and_preserves_original_error(self):
        nodes = [Mock(endpoint=endpoint) for endpoint in ENDPOINTS]
        histories = {'key': [('v1', 'tag', b'a', 'expected'), ('v2', 'tag', b'b', 'expected')]}
        nodes[0].call.side_effect = [TimeoutError(), {'Body': BytesIO(b'b'), 'VersionId': 'v2',
                                                       'ETag': 'tag', 'ContentLength': 1, 'ChecksumSHA256': 'expected'}]
        result = {}
        with TemporaryDirectory() as tmp, patch.object(upgrade, 'verify_history',
                                                       side_effect=[SmokeFailure('missing history'), None, None, None]) as verify:
            summary = Path(tmp) / 'summary.json'
            with self.assertRaisesRegex(SmokeFailure, 'failed switch'):
                with upgrade.verify_on_failure(nodes, histories, result, summary):
                    raise SmokeFailure('failed switch')
            self.assertEqual(verify.call_count, 4)
            report = json.loads(summary.read_text())['s3_reconciliation']
            self.assertEqual(report['original_error'], 'failed switch')
            self.assertEqual(report['status'], 'failed')
            self.assertEqual([r['status'] for r in report['nodes']], ['failed', 'passed', 'passed', 'passed'])
            reads = report['nodes'][0]['keys'][0]['individual_reads']
            self.assertEqual([r['status'] for r in reads], ['failed', 'passed'])
            self.assertEqual(reads[0]['error'], 'TimeoutError')

    def test_verified_rolling_sequence_and_failure_stop(self):
        for rollback, fail in [(False, False), (True, False), (False, True)]:
            with self.subTest(rollback=rollback, fail=fail), TemporaryDirectory() as tmp:
                self.sequence(Path(tmp), rollback, fail)

    def sequence(self, root, rollback, fail):
        args = SimpleNamespace(endpoint=ENDPOINTS, old_sha256=OLD, new_sha256=NEW, timeout=1,
                               rollback=rollback, access=[])
        result = {'checks': [], 'transitions': []}
        switches = []
        counters = {'advance': 0, 'verify': 0}

        @contextmanager
        def fixture(*_):
            try:
                yield [Mock(endpoint=ip) for ip in ENDPOINTS]
            finally:
                if fail:
                    self.assertEqual(result['s3_reconciliation']['status'], 'passed')
                    self.assertEqual(len(result['s3_reconciliation']['nodes']), 4)
                result['cleanup'] = 'passed'

        def check_identity(args, expected, builds, baseline, previous, target):
            builds[OLD] = 'old'
            if NEW in expected:
                builds[NEW] = 'new'
            return deepcopy(expected)

        journal = {'run_id': 'id', 'endpoints': ENDPOINTS, 'writes': [], 'table_uuid': 'table', 'index_arn': 'index'}

        def cross_run(action, path, *args, **kwargs):
            if action in ('prepare', 'advance'):
                if action == 'advance':
                    counters['advance'] += 1
                    self.assertEqual(kwargs['nodes'], [1])
                journal['phase'] = 'prepared' if action == 'prepare' else 'advanced'
                journal['writes'].append({'version_id': action, 'snapshot_id': len(journal['writes']) + 1,
                                          'writer_node': 1,
                                          'vector_keys_written': ['left', 'right', 'excluded']
                                          if action == 'prepare' else ['left']})
            if action == 'cleanup':
                journal['phase'] = 'cleaned'
            path.write_text(json.dumps(journal))
            response = {'action': action, 'status': 'passed', **deepcopy(journal)}
            if action == 'verify':
                counters['verify'] += 1
                response.update(consistent=True, nodes=[
                    {'node': i, 'endpoint': origin, 'status': 'passed', **expected_readback(journal)}
                    for i, origin in enumerate(ENDPOINTS, 1)])
                if fail and counters['verify'] == 3:
                    del response['nodes'][2]['vectors']
            return response

        def switch(args, direction, number, *_):
            switches.append((direction, number))

        with patch.object(upgrade, 'wait_members', return_value={}), patch.object(upgrade, 'identity', check_identity), \
                patch.object(upgrade, 'fixture', fixture), patch.object(upgrade, 'enable_versioning'), \
                patch.object(upgrade, 'change', switch), patch.object(upgrade.cross, 'run', cross_run), \
                patch.object(upgrade, 'verify_history'), \
                patch.object(upgrade, 'put', side_effect=[('first',), ('second',)]):
            if fail:
                with self.assertRaises(SmokeFailure):
                    upgrade.execute(args, root, result)
                self.assertEqual(switches, [('upgrade', 1)])
                self.assertIn('reconciliation', result)
                self.assertEqual(result['checks'][-1]['status'], 'failed')
            else:
                upgrade.execute(args, root, result)
                expected = [('upgrade', i) for i in range(1, 5)]
                if rollback:
                    expected += [('rollback', i) for i in range(4, 0, -1)]
                self.assertEqual(switches, expected)
                self.assertEqual(counters['verify'], 1 + len(expected) * 2)
            self.assertEqual(counters['advance'], 1)
            self.assertEqual(result['fixture_cleanup'], 'passed')
