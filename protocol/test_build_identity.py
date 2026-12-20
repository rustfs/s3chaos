import unittest
from protocol.build_identity import verify
from protocol.tables.smoke import SmokeFailure


class IdentityTest(unittest.TestCase):
    def setUp(self):
        self.endpoints = [f'http://node{i}:9000' for i in range(4)]
        self.expected = dict(commit='c' * 40, version='v1', binary_sha256='1' * 64)
        self.observed = dict(deployment_id='a', nodes=[
            dict(self.expected, endpoint=endpoint, machine_id=str(i)) for i, endpoint in enumerate(self.endpoints)])

    def test_mixed_missing_duplicate_and_wrong_candidate_fail(self):
        for field, value in [('commit', 'b' * 40), ('binary_sha256', '3' * 64), ('version', None),
                             ('machine_id', '1'), ('endpoint', self.endpoints[2])]:
            with self.subTest(field=field):
                changed = dict(self.observed['nodes'][0], **{field: value})
                with self.assertRaises(SmokeFailure):
                    verify(dict(self.observed, nodes=[changed, *self.observed['nodes'][1:]]), self.endpoints, self.expected)
        with self.assertRaises(SmokeFailure):
            verify(self.observed, self.endpoints, {'version': 'v2'})
        with self.assertRaises(SmokeFailure):
            verify(self.observed, self.endpoints, {'image_digest': 'sha256:' + 'b' * 64})
        with self.assertRaises(SmokeFailure):
            verify(self.observed, self.endpoints, {})

    def test_membership_and_build_stay_bound_across_run(self):
        expected = {'version': 'v1'}
        start = verify(self.observed, self.endpoints, expected)
        self.observed['nodes'].reverse()
        self.assertEqual(verify(self.observed, self.endpoints, expected, before=start), start)
        with self.assertRaises(SmokeFailure):
            verify(dict(self.observed, deployment_id='b'), self.endpoints, expected, before=start)
        for node in self.observed['nodes']:
            node['binary_sha256'] = '2' * 64
        with self.assertRaises(SmokeFailure):
            verify(self.observed, self.endpoints, expected, before=start)
