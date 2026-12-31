"""Check private-process evidence and the loopback inventory gateway."""

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from protocol.cross_node import SmokeFailure
from protocol.s3 import accounts, engine_recovery, expiry_races, member, metadata_pages, recreate, tag_access
from protocol.s3.fixture import checksum


class PrivateIAM:
    """Return revisioned receipts for SDK scenarios that own a private server."""

    def __init__(self):
        self.policies = {}

    def __call__(self, endpoint, region, method, path, *, payload=None, query=None):
        from contextlib import nullcontext

        assert endpoint == 'http://127.0.0.1:9191'
        assert path.startswith('/rustfs/admin/v5/')
        name = path.removeprefix('/rustfs/admin/v5/')
        if name == 'policies':
            name += '/' + query['policyId']
        elif name == 'users':
            name += '/' + query['userId']
        elif name.endswith(':setAccess'):
            name = name.removesuffix(':setAccess')
            assert payload['etag'] == 'access-rev'
            self.policies[name] = payload['policies']
        elif method == 'DELETE':
            assert query == {'etag': 'revision'}
        reply = dict(name=name, etag='revision', accessEtag='access-rev', policies=self.policies.get(name, []))
        request = SimpleNamespace(headers={'Authorization': 'AWS4-HMAC-SHA256 fixture'})
        return nullcontext(SimpleNamespace(status_code=200, request=request, json=lambda: reply))


class PrivateCaseTests(TestCase):
    def test_private_admin_proof_is_bound_to_account_and_operation(self):
        endpoint = 'http://127.0.0.1:9000'
        item = dict(method='PUT', path='/rustfs/admin/v3/add-user', endpoint=endpoint, signed=True,
                    account_sha256=checksum(b'actor'), sent_ns=2, finished_ns=3, http_status=200)

        def check(**change):
            flow = SimpleNamespace(calls=[], endpoints=[endpoint], probes=iter([dict(item, **change)]), previous=1)
            accounts.admin(flow, 'add-user', 'actor')
            self.assertEqual(flow.previous, 3)

        check()
        for change in (dict(signed=False), dict(endpoint='http://foreign.test'), dict(account_sha256=checksum(b'other')),
                       dict(sent_ns=3), dict(http_status=403), dict(method='DELETE')):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                check(**change)

    def test_private_v5_binding_replay_requires_a_matching_revision_and_separate_listener(self):
        endpoint, admin = 'http://127.0.0.1:9000', 'http://127.0.0.1:9001'
        base = dict(method='POST', endpoint=admin, account_sha256=checksum(b'actor'), signed=True,
                    http_status=200, resource='users/actor')
        search = dict(base, method='GET', path='/rustfs/admin/v5/users/actor', policies=[],
                      sent_ns=2, finished_ns=3, revision='before')
        attach = dict(base, path='/rustfs/admin/v5/users/actor:setAccess', sent_ns=4, finished_ns=5,
                      expected_revision='before', revision='after')

        def replay(origin=admin, **changes):
            flow = SimpleNamespace(calls=[], endpoints=[endpoint], row={'iam_admin': origin},
                                   probes=iter([search, dict(attach, **changes)]), previous=1)
            accounts.admin(flow, 'idp/builtin/policy/attach', 'actor')
            self.assertEqual(flow.previous, 5)

        replay()
        for change in (dict(origin=endpoint), dict(expected_revision='other'), dict(signed=False),
                       dict(resource='users/other'), dict(endpoint=endpoint), dict(http_status=409)):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                replay(**change)

    def test_opa_decisions_match_the_signed_read_and_current_tag(self):
        data = dict(identity=dict(account='actor', is_owner=False), action='s3:GetObject',
                    resource=dict(bucket='bucket', object='report'),
                    context=dict(conditions={'ExistingBucketTag/department': ['finance']}))
        event = dict(tag_access.policy_event(data, 'actor', True), received_ns=5)

        def check(item, *, available=True):
            flow = Mock(calls=[], last_sent=4, previous=7, probes=iter([dict(decisions=[item])]))
            tag_access.access(flow, 'actor', 'bucket', 'finance', available=available)
            if available:
                flow.read.assert_called_once()
            else:
                flow.call.assert_called_once()

        check(event)
        check(dict(tag_access.policy_event(data, 'actor', False), received_ns=6), available=False)
        self.assertIsNone(tag_access.policy_event(data, 'other', True))
        for change in (dict(allow=False), dict(received_ns=3), dict(received_ns=8), dict(owner=True),
                       dict(account_sha256=checksum(b'other')), dict(department=['engineering']), dict(key='other')):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                check(dict(event, **change))

    def test_only_misses_for_the_stopped_owner_can_be_retried(self):
        good = dict(result='written')
        bad = dict(result='error', owner='node4')
        count = len(engine_recovery.KEYS)
        results = [good] * (count - 1) + [bad]
        self.assertEqual(engine_recovery.accepted(results, 'node4'), [True] * (count - 1) + [False])
        for items in ([good] * count, [bad] * count, results[:-2] + [bad],
                      results[:-1] + [dict(bad, owner='node2')]):
            with self.assertRaises(SmokeFailure):
                engine_recovery.accepted(items, 'node4')

    def test_reconnection_does_not_hide_lost_writes_or_mutated_readbacks(self):
        values = engine_recovery.VALUES
        all_keys = [True] * len(values)
        previous = [False, *all_keys[1:]]
        complete = engine_recovery.prefix_result(all_keys)
        prior = engine_recovery.prefix_result(previous)
        data = dict(sizes=list(map(len, values)), sha256=list(map(checksum, values)))
        flow = SimpleNamespace(calls=[])
        with patch.object(engine_recovery, 'request', side_effect=[prior, complete, data]):
            engine_recovery.verify(flow, 0, all_keys, reconnecting=previous)
        for replies in ([prior] * 81, [dict(prior, hits=3)], [complete, dict(data, sha256=[])]):
            with self.assertRaises(SmokeFailure), patch.object(engine_recovery, 'request', side_effect=replies):
                engine_recovery.verify(flow, 0, all_keys, reconnecting=previous)

    def test_expiry_preserves_each_current_version(self):
        current = dict(Key='item', VersionId='new', IsLatest=True)
        old = dict(Key='item', VersionId='old', IsLatest=False)
        flow = Mock()

        def check(items, **extra):
            flow.call.return_value = dict(IsTruncated=False, Versions=items, **extra)
            return expiry_races.history(flow, '', {'item': ('old', 'new')})

        self.assertEqual(check([current, old]), {'item'})
        self.assertEqual(check([current]), set())
        for items in ([old], [current, old, old], [current, dict(old, VersionId='other')]):
            with self.assertRaises(SmokeFailure):
                check(items)
        with self.assertRaises(SmokeFailure):
            check([current], DeleteMarkers=[old])

    def test_one_stale_website_fails_all_member_comparison(self):
        flow = Mock(indices=range(4))
        wanted = {'IndexDocument': {'Suffix': 'new.html'}}
        stale = {'IndexDocument': {'Suffix': 'old.html'}}
        flow.call.side_effect = [wanted, stale, wanted, wanted]
        with patch('protocol.s3.cycles.website_read') as website:
            with self.assertRaisesRegex(SmokeFailure, r'nodes \[2\]'):
                recreate.pages(flow, wanted)
            self.assertEqual(website.call_count, 4)
            self.assertEqual(flow.read.call_count, 8)

    def test_partial_startup_stops_started_processes_and_preserves_root_error(self):
        child = Mock(pid=12, returncode=0)
        child.poll.return_value = None
        cluster = object.__new__(member.Cluster)
        cluster.members = [SimpleNamespace(process=child), SimpleNamespace(process=None)]
        cluster.processes = [dict(pid=12)]
        cluster.launch = Mock(side_effect=[None, RuntimeError('second launch')])
        with self.assertRaisesRegex(RuntimeError, 'second launch'):
            cluster.start()
        child.terminate.assert_called_once()
        child.wait.assert_called_once()

    def test_gateway_accepts_only_its_signed_inventory(self):
        path = '/bucket?list-type=2&prefix=bulk%2F&max-keys=73&encoding-type=url'
        auth = 'AWS4-HMAC-SHA256 signed'
        self.assertTrue(metadata_pages.permitted(path, 'bucket', auth))
        self.assertFalse(metadata_pages.permitted(path, 'bucket', ''))
        for bad in (path + '&acl', path + '&prefix=other', path.replace('/bucket', '/other'), path + '#fragment',
                    'http://other.test' + path, path.replace('bulk', 'private'), path.replace('=73', '=1')):
            self.assertFalse(metadata_pages.permitted(bad, 'bucket', auth))
