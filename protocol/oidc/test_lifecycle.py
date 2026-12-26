from contextlib import ExitStack
from datetime import datetime, timezone, timedelta
import json
from io import BytesIO
import os
from pathlib import Path
import signal
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlencode

from botocore.exceptions import ClientError
import requests

from protocol import cross_node
from protocol.tables.smoke import SmokeFailure, step
from . import access, lifecycle, provider


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.stack = self.enterContext(ExitStack())
        self.report = {'requests': []}
        self.args = SimpleNamespace(public_url='https://app.test', console_prefix='/rustfs/console',
                                    backends=['n1', 'n2', 'n3', 'n4'], endpoint=[f'http://n{i}' for i in range(1, 5)])
        self.args.admin_endpoint = self.args.endpoint
        self.env = {'ISSUER': 'https://id.test/realms/qa', 'REALM': 'qa', 'ADMIN_URL': 'https://id.test',
                    'CLIENT_ID': 'test', 'CLIENT_SECRET': 'client-test-only', 'ADMIN_USERNAME': 'operator',
                    'ADMIN_PASSWORD': 'test-only', 'BACKENDS': 'n1,n2,n3,n4'}
        self.enterContext(patch.dict(os.environ, {provider.ENV + k: v for k, v in self.env.items()}))
        self.service = provider.Keycloak()
        self.stack.callback(self.service.http.close)
        self.browser = provider.Browser(self.stack, self.service, self.args, self.report)
        self.browser.http = Mock()
        self.browser.http.cookies = {}
        self.callback = self.args.public_url + provider.ROOT + 'callback/default'
        self.login = self.args.public_url + self.args.console_prefix + '/auth/login'
        self.final = self.args.public_url + self.args.console_prefix + '/auth/oidc-callback/#'
        self.secret = {'accessKey': 'access-test-only', 'secretKey': 'secret-test-only', 'sessionToken': 'session-test-only',
                       'logoutToken': 'logout-test-only', 'expiration': (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat()}

    def response(self, status, url='', backend='n1', body=b''):
        return SimpleNamespace(status_code=status, headers={'Location': url, 'X-S3Chaos-Backend': backend},
                               cookies={'rustfs_oidc_state': 'state-test-only'}, content=body, url='https://id.test')

    def stage(self):
        params = {'client_id': 'test', 'redirect_uri': self.callback, 'state': 'state-test-only'}
        auth = self.service.protocol + 'auth?' + urlencode(params)
        action = self.env['ISSUER'] + '/login-actions/authenticate'
        form = f'<form method="POST" id="kc-form-login" action="{action}"></form>'
        self.browser.http.request.side_effect = [self.response(200, body=form.encode()),
            self.response(302, self.callback + '?state=state-test-only&code=code-test-only')]
        return self.response(302, auth)

    def test_explicit_admin_nodes_and_legacy_bootstrap_stop_on_first_error(self):
        admin = [f'https://admin{i}:9001' for i in range(1, 5)]
        for mode in ('legacy', 'flags', 'environment'):
            with self.subTest(mode=mode), TemporaryDirectory() as folder, ExitStack() as mocks:
                argv = ['lifecycle', '--work-dir', folder + '/run', '--public-url', self.args.public_url]
                for endpoint in self.args.endpoint:
                    argv.extend(['--endpoint', endpoint])
                if mode == 'flags':
                    for endpoint in admin:
                        argv.extend(['--admin-endpoint', endpoint])
                nodes = ','.join(admin) if mode == 'environment' else ''
                mocks.enter_context(patch.dict(os.environ, S3CHAOS_ADMIN_NODES=nodes))
                mocks.enter_context(patch.object(lifecycle.sys, 'argv', argv))
                mocks.enter_context(patch('builtins.print'))
                request = mocks.enter_context(patch.object(requests.Session, 'request', return_value=self.response(307)))
                self.assertEqual(lifecycle.main(), 1)
                first = 'http://n1:80' if mode == 'legacy' else admin[0]
                request.assert_called_once_with('GET', first + provider.ROOT + 'providers',
                                                timeout=(5, 20), allow_redirects=False)

    def test_partial_or_unsafe_admin_origins_fail_before_network(self):
        for value in ('https://node1', 'https://a,https://a,https://b,https://c',
                      'https://a,https://b,https://c,https://user:password@node4',
                      'https://a,https://b,https://c,https://node4/path'):
            with self.subTest(value=value), TemporaryDirectory() as folder, ExitStack() as mocks:
                argv = ['lifecycle', '--work-dir', folder + '/run', '--public-url', self.args.public_url]
                for endpoint in self.args.endpoint:
                    argv.extend(['--endpoint', endpoint])
                mocks.enter_context(patch.dict(os.environ, S3CHAOS_ADMIN_NODES=value))
                mocks.enter_context(patch.object(lifecycle.sys, 'argv', argv))
                output = mocks.enter_context(patch('builtins.print'))
                request = mocks.enter_context(patch.object(requests.Session, 'request'))
                self.assertEqual(lifecycle.main(), 1)
                request.assert_not_called()
                self.assertNotIn(value, str(output.call_args))

    def test_policy_cleanup_and_revocation_never_follow_redirects_to_data(self):
        state = {'region': 'us-east-1', 'endpoints': self.args.endpoint, 'admin_endpoint': 'https://admin1:9001'}
        with patch.dict(os.environ, AWS_ACCESS_KEY_ID='fixture', AWS_SECRET_ACCESS_KEY='test-only'), \
                patch.object(requests.Session, 'request') as request, patch.object(access, 'policy', return_value={}):
            request.return_value = self.response(200)
            with ExitStack() as stack:
                access.add_policy(stack, state, 'test policy', False)
                access.revoke(state, self.service.issuer, 'subject')
            prefix = state['admin_endpoint'] + '/rustfs/admin/v3/'
            self.assertEqual([(call.args[0], call.args[1].partition('?')[0]) for call in request.call_args_list],
                             [('PUT', prefix + 'add-canned-policy'), ('POST', prefix + 'revoke-tokens/openid'),
                              ('DELETE', prefix + 'remove-canned-policy')])
            for call in request.call_args_list:
                self.assertIn('Authorization', call.kwargs['headers'])
                self.assertIs(call.kwargs['allow_redirects'], False)
            request.reset_mock()
            request.return_value = self.response(307, self.args.endpoint[0])
            with self.assertRaises(SmokeFailure):
                access.revoke(state, self.service.issuer, 'subject')
            request.assert_called_once()

    def test_sts_uses_the_selected_data_node(self):
        self.args.admin_endpoint = [f'https://admin{i}:9001' for i in range(1, 5)]
        with patch.object(requests.Session, 'request', return_value=self.response(503)) as request:
            with self.assertRaises(SmokeFailure):
                self.scenario().token_session({'id_token': 'fixture'}, 3)
            request.assert_called_once()
            self.assertEqual(request.call_args.args, ('POST', self.args.endpoint[3] + '/'))
            self.assertIs(request.call_args.kwargs['allow_redirects'], False)

    def test_interrupted_setup_registers_policy_and_user_cleanup(self):
        for target in ('policy', 'user'):
            with self.subTest(target=target), TemporaryDirectory() as folder, ExitStack() as mocks:
                root = Path(folder) / 'work'
                args = ['lifecycle', '--case', 'sessions', '--public-url', self.args.public_url, '--work-dir', str(root)]
                for url in self.args.endpoint:
                    args.extend(['--endpoint', url])

                for n in range(1, 5):
                    args.extend(['--admin-endpoint', f'https://admin{n}:9001'])

                def fixture(action, path, *_):
                    state = dict(run_id='1' * 32, phase='cleaned' if action == 'cleanup' else 'prepared')
                    path.write_text(json.dumps(state))

                def create_policy(*_):
                    if target == 'policy':
                        signal.raise_signal(signal.SIGTERM)

                def create_user(*_, **kwargs):
                    signal.raise_signal(signal.SIGTERM)
                    return Mock(headers={'Location': 'https://id.test/users/00000000-0000-0000-0000-000000000001'})

                mocks.enter_context(patch.object(lifecycle.sys, 'argv', args))
                mocks.enter_context(patch('builtins.print'))
                mocks.enter_context(patch.object(cross_node, 'run', fixture))
                mocks.enter_context(patch.multiple(lifecycle, providers=Mock(), Keycloak=Mock(return_value=self.service)))
                mocks.enter_context(patch.multiple(access, set_policy=create_policy, revoke=Mock()))
                delete = mocks.enter_context(patch.object(access, 'admin'))
                self.service.admin_request = create_user
                self.service.delete_user = Mock()
                self.service.discovery = self.service.check_user = Mock()
                self.assertEqual(lifecycle.main(), 130)
                self.assertEqual(delete.call_args.args[1:3], ('DELETE', 'remove-canned-policy'))
                self.assertEqual(delete.call_args.args[0]['admin_endpoint'], 'https://admin1:9001')
                self.assertEqual(self.service.delete_user.call_count, int(target == 'user'))
                report = json.loads((root / 'report.json').read_text())
                self.assertEqual((report['status'], report['fixtures'], report['cleanup']),
                                 ('interrupted', 'cleaned', 'passed'))

    def test_interrupted_session_stops_execution_and_keeps_the_report(self):
        with TemporaryDirectory() as directory, patch.object(lifecycle, 'Lifecycle') as client:
            root = Path(directory) / 'work'
            args = ['lifecycle', '--case', 'sessions', '--case', 'refresh', '--public-url', self.args.public_url,
                    '--work-dir', str(root)]
            for url in self.args.endpoint:
                args.extend(['--endpoint', url])
            def interrupt(local):
                local.callback(Mock(side_effect=SmokeFailure('logout cleanup failed')))
                signal.raise_signal(signal.SIGTERM)

            client.return_value.sessions.side_effect = interrupt
            with patch.object(lifecycle.sys, 'argv', args), patch('builtins.print'):
                self.assertEqual(lifecycle.main(), 130)
            report = json.loads((root / 'report.json').read_text())
            self.assertEqual(report['status'], 'interrupted')
            self.assertEqual(report['cases']['sessions']['status'], 'interrupted')
            self.assertEqual(report['signal'], 'SIGTERM')
            self.assertEqual(report['cleanup'], 'failed')
            self.assertIn('logout cleanup failed', report['message'])
            self.assertEqual(report['cases']['refresh']['status'], 'not_run')
            client.return_value.refresh.assert_not_called()

    def test_cancellation_waits_for_keycloak_restart_and_fixture_cleanup(self):
        for target in ('start-keycloak', 'session', 'fixture', 'failed-restart'):
            with self.subTest(target=target), TemporaryDirectory() as folder:
                events = []
                root = Path(folder) / 'work'
                argv = ['lifecycle', '--case', 'sessions', '--case', 'refresh', '--public-url', self.args.public_url,
                        '--work-dir', str(root)]
                for url in self.args.endpoint:
                    argv.extend(['--endpoint', url])

                def finish(action):
                    if target == 'failed-restart' and action == 'start-keycloak':
                        signal.raise_signal(signal.SIGTERM)
                        events.append(action)
                        raise SmokeFailure('restart failed')
                    if action == target:
                        signal.raise_signal(signal.SIGTERM)
                    events.append(action)

                def setup(args, report, stack):
                    stack.callback(finish, 'fixture')

                    def session(local):
                        local.callback(finish, 'session')
                        with lifecycle.outage(args, self.service, report):
                            pass

                    return Mock(sessions=Mock(side_effect=session))

                with patch.object(lifecycle.sys, 'argv', argv), patch('builtins.print'), \
                        patch.object(lifecycle, 'Lifecycle', side_effect=setup), patch.object(lifecycle, 'unavailable'), \
                        patch.object(self.service, 'discovery'), \
                        patch.object(lifecycle, 'control', side_effect=lambda a, r, action: finish(action)):
                    self.assertEqual(lifecycle.main(), 130)
                report = json.loads((root / 'report.json').read_text())
                self.assertEqual(report['status'], 'interrupted')
                self.assertEqual(report['cleanup'], 'failed' if target == 'failed-restart' else 'passed')
                self.assertEqual(events, ['stop-keycloak', 'start-keycloak', 'session', 'fixture'])
                if target != 'fixture':
                    self.assertEqual(report['cases']['refresh']['status'], 'not_run')

    def test_affine_login_logout_retains_no_session_values_in_evidence(self):
        logout = self.service.protocol + 'logout?' + urlencode({'id_token_hint': 'test-only', 'client_id': 'test',
                                                                'post_logout_redirect_uri': self.login})
        self.browser.http.get.side_effect = [self.stage(), self.response(302, self.final + urlencode(self.secret)),
                                             self.response(302, logout), self.response(303, self.login)]
        self.browser.login({'username': 'qa', 'password': 'test-only'})
        self.assertEqual(self.browser.credentials['aws_session_token'], self.secret['sessionToken'])
        self.browser.logout()
        self.assertIsNone(self.browser.logout_token)
        self.assertEqual([r['operation'] for r in self.report['requests']], ['authorize', 'keycloak_login', 'callback', 'logout'])
        self.assertNotIn('test-only', json.dumps(self.report))
        for call in self.browser.http.get.call_args_list + self.browser.http.request.call_args_list:
            self.assertIs(call.kwargs['allow_redirects'], False)

    def test_switch_requires_observed_node_change_and_precise_state_error(self):
        rejected = self.response(403, backend='n2', body=b'invalid or expired OIDC state')
        del rejected.headers['Location']
        self.browser.http.get.side_effect = [self.stage(), rejected]
        self.browser.login({'username': 'qa', 'password': 'test-only'}, ['n1', 'n2'])
        self.assertEqual([r['node'] for r in self.report['requests'] if 'node' in r], ['n1', 'n2'])
        for backend, body in [('n1', rejected.content), ('n2', b'AccessDenied')]:
            self.browser.http.get.side_effect = [self.stage(), self.response(403, backend=backend, body=body)]
            with self.assertRaises(SmokeFailure):
                self.browser.login({'username': 'qa', 'password': 'test-only'}, ['n1', 'n2'])

    def test_rejects_unexpected_form_redirects_and_duplicate_parameters(self):
        invalid = b'<form method="post" id="kc-form-login" action="https://other.test/"></form>'
        with self.assertRaises(SmokeFailure):
            provider.LoginForm().action(self.response(200, body=invalid), self.service.issuer)
        for target in ['https://other.test/path#' + urlencode(self.secret),
                       self.final + urlencode(self.secret) + '&accessKey=other']:
            with self.assertRaises(SmokeFailure):
                provider.completed_session(target, self.args.public_url, self.args.console_prefix)
        with self.assertRaisesRegex(SmokeFailure, 'expired'):
            provider.completed_session(self.final + urlencode(dict(self.secret, expiration='2000-01-01T00:00:00Z')),
                                       self.args.public_url, self.args.console_prefix)

    def test_profile_update_preserves_required_fields_and_unrelated_attributes(self):
        user = {'username': 'qa', 'id': 'user'}
        profile = dict(username='qa', id='user', email='qa@example.test', firstName='Test', lastName='User',
                       requiredActions=[], attributes={'policy': ['old'], 'other': ['keep']})
        changed = dict(profile, attributes={'policy': ['new'], 'other': ['keep']})
        self.service.admin_request = Mock(side_effect=[Mock(json=lambda: profile), None, Mock(json=lambda: changed)])
        self.service.update_user(user, 'old', 'new')
        updates = self.service.admin_request.call_args_list[1].kwargs['json']
        self.assertEqual(updates['attributes'], changed['attributes'])
        for name in ('username', 'email', 'firstName', 'lastName', 'requiredActions'):
            self.assertEqual(updates[name], profile[name])

    def test_redirect_diagnostics_omit_credentials_and_identifiers(self):
        url = 'https://private-host/realms/private-realm/login-actions/required-action?code=private-code'
        with self.assertRaisesRegex(SmokeFailure, 'Keycloak login.*HTTP 302.*required-action') as error:
            provider.destination(url, self.callback, 'Keycloak login')
        self.assertNotIn('private', str(error.exception))
        self.assertEqual(provider.safe_path('https://example.test/private-name'), '<unrecognized>')

    def test_rotation_restores_owned_component_on_failure(self):
        self.service.discovery = Mock(side_effect=[{'a'}, {'a', 'b'}, {'a'}])
        calls = []
        keys = iter(['a', 'b', 'a'])
        component = {}

        def admin(method, path, status=200, **kwargs):
            calls.append((method, path))
            if path == '/keys':
                result = {'active': {'RS256': next(keys)}, 'keys': [{'providerPriority': 100}]}
            elif path == '':
                result = {'id': 'qa-id'}
            elif path == '/components':
                component.update(kwargs['json'])
                return self.response(201, 'https://id.test/admin/realms/qa/components/owned')
            else:
                result = component
            return SimpleNamespace(json=lambda: result)

        self.service.admin_request = admin
        with self.assertRaisesRegex(RuntimeError, 'body'):
            with self.service.rotate(self.report):
                raise RuntimeError('body')
        self.assertIn(('DELETE', '/components/owned'), calls)
        self.assertEqual(component['config']['priority'], ['101'])
        self.assertEqual(self.report['key_provider']['cleanup'], 'passed')

    def test_changed_user_identity_prevents_cleanup(self):
        self.service.admin_request = Mock(return_value=SimpleNamespace(json=lambda: {'username': 'another'}))
        with self.assertRaisesRegex(SmokeFailure, 'changed'):
            self.service.delete_user({'id': 'owned', 'username': 'test'})
        self.service.admin_request.assert_called_once_with('GET', '/users/owned')

    def test_outage_restores_service_and_requires_actual_unavailability(self):
        self.service.discovery = Mock()
        self.service.http = Mock()
        self.service.http.get.side_effect = [self.response(200), requests.ConnectionError()]
        with patch.object(lifecycle, 'control') as control:
            for reason in ('still reachable', 'inside'):
                with self.assertRaisesRegex(SmokeFailure, reason):
                    with lifecycle.outage(self.args, self.service, self.report):
                        raise SmokeFailure('inside')
            self.assertEqual([c.args[-1] for c in control.call_args_list], ['stop-keycloak', 'start-keycloak'] * 2)

    def test_control_receives_no_oidc_or_aws_secrets(self):
        self.args.control, self.args.control_timeout = Path('/test/controller'), 10
        with patch.object(lifecycle.subprocess, 'run', return_value=SimpleNamespace(returncode=0)) as run:
            lifecycle.control(self.args, self.report, 'restart-node-4')
            self.assertEqual(run.call_args.args[0], [self.args.control, 'restart-node-4'])
            self.assertFalse(any(k.startswith(('AWS_', provider.ENV)) for k in run.call_args.kwargs['env']))

    def test_distinct_sessions_and_different_issuer_parents(self):
        first = {'aws_access_key_id': 'a', 'aws_session_token': 'first'}
        with self.assertRaises(SmokeFailure):
            lifecycle.distinct(first, dict(first, aws_session_token='second'))
        self.assertNotEqual(access.principal('ab', 'c'), access.principal('b', 'ca'))
        self.assertNotEqual(access.principal(self.service.issuer, 'user'), access.principal('other', 'user'))

    def test_errors_cannot_expose_session_in_text(self):
        with self.assertRaises(SmokeFailure) as observed:
            with step('OIDC operation'):
                raise requests.ConnectionError('request contains test-only')
        self.assertNotIn('test-only', str(observed.exception))

    def test_direct_node_check_does_not_stop_after_first_failure(self):
        scenario = object.__new__(lifecycle.Lifecycle)
        scenario.args, scenario.resources, scenario.report = self.args, [{}, {}], self.report
        with patch.object(access.Actor, 's3', side_effect=[SmokeFailure('bad read'), None, None, None]) as check:
            with self.assertRaisesRegex(SmokeFailure, 'bad read'):
                scenario.verify({}, 'session')
            self.assertEqual(check.call_count, 4)

    def test_expiration_rejects_generic_denial_and_success(self):
        actor = access.Actor(self.stack, {}, 'http://n1', {}, 'reader', self.report)
        client = actor.clients['s3'] = Mock()

        def rejected(code, status):
            return ClientError({'Error': {'Code': code}, 'ResponseMetadata': {'HTTPStatusCode': status}}, 'ListObjectsV2')

        client.list_objects_v2.side_effect = [rejected('ExpiredToken', 400), rejected('AccessDenied', 403),
                                               {'ResponseMetadata': {'HTTPStatusCode': 200}}]
        actor.invoke('s3', 'list_objects_v2', expired=True)
        for _ in range(2):
            with self.assertRaises(SmokeFailure):
                actor.invoke('s3', 'list_objects_v2', expired=True)

    def test_writer_and_reader_have_separate_scoped_permissions(self):
        state = {**cross_node.fixtures('a' * 32), 'index_arn': 'arn:aws:s3vectors:us-east-1::bucket/test/index/sample',
                 'warehouse': 'warehouse'}
        for writable in (True, False):
            statements = access.policy(state, writable)['Statement']
            grants = {action: stmt['Resource'] for stmt in statements for action in stmt['Action']}
            self.assertNotIn('*', [r for stmt in statements for r in stmt['Resource']])
            for action in ('s3:PutObject', 's3vectors:PutVectors', 'admin:CommitTable'):
                self.assertEqual(action in grants, writable)
            self.assertTrue(grants['admin:GetTableMetadata'][0].endswith(state['namespace'] + '/tables/events'))

    def scenario(self):
        scenario = object.__new__(lifecycle.Lifecycle)
        scenario.args, scenario.resources, scenario.report = self.args, [{}, {}], self.report
        scenario.subjects = [{'username': 'reader'}, {'username': 'writer'}]
        scenario.provider, scenario.verify = Mock(), Mock()
        return scenario

    def test_same_user_logout_checks_both_keycloak_and_rustfs_sessions(self):
        scenario = self.scenario()
        first, second = Mock(), Mock()
        first.credentials = {'aws_access_key_id': 'a', 'aws_session_token': 'first'}
        second.credentials = {'aws_access_key_id': 'b', 'aws_session_token': 'second'}
        scenario.login = Mock(side_effect=[first, second])
        scenario.provider.sessions.side_effect = [set(), {'a', 'b'}, {'b'}, set()]
        scenario.sessions(self.stack)
        first.logout.assert_called_once()
        second.logout.assert_called_once()
        self.assertEqual(scenario.verify.call_args_list[-1].args[0], second.credentials)
        self.assertEqual(self.report['test_browser_sessions'], [2, 1, 0])
        scenario.login.side_effect = [first, second]
        scenario.provider.sessions.side_effect = [set(), {'a', 'b'}, set()]
        with self.assertRaisesRegex(SmokeFailure, 'another Keycloak'):
            scenario.sessions(self.stack)

    def test_refresh_requires_new_access_token_for_original_provider_session(self):
        original = {'access_token': 'a', 'refresh_token': 'original', 'session_state': 'same'}
        for updated in (original, dict(original, access_token='b', session_state='changed')):
            scenario = self.scenario()
            scenario.token_session = Mock()
            scenario.provider.grant.side_effect = [original, updated]
            with self.assertRaisesRegex(SmokeFailure, 'refresh did not renew'):
                scenario.refresh(self.stack)
        updated = dict(original, access_token='b', refresh_token='fresh')
        scenario.provider.grant.side_effect = [original, updated]
        scenario.provider.sessions.side_effect = [set(), {'a'}, set()]
        scenario.token_session.side_effect = [{'aws_access_key_id': 'a', 'aws_session_token': 'first'},
                                               {'aws_access_key_id': 'b', 'aws_session_token': 'second'}]
        scenario.refresh(self.stack)
        self.assertEqual(scenario.provider.grant.call_args.args[-1], 'original')
        scenario.provider.logout.assert_called_once_with(updated)

    def test_policy_transitions_use_fresh_logins(self):
        scenario = self.scenario()
        scenario.resources[0] = {'run_id': 'fixture'}
        scenario.policies, self.report['policies'] = ['initial'], []
        scenario.create_user = Mock()
        scenario.login = Mock()
        with patch.object(access, 'add_policy', return_value='writer'), patch.object(access, 'set_policy') as change:
            scenario.policy(self.stack)
        self.assertEqual([c.kwargs['writable'] for c in scenario.verify.call_args_list], [False, True, False, False])
        self.assertEqual(scenario.login.call_count, 4)
        self.assertEqual(scenario.provider.update_user.call_count, 2)
        change.assert_called_once_with(scenario.resources[0], 'writer', False)

    def discovery_redirect(self, **changes):
        fields = dict(client_id='test', redirect_uri=self.callback, response_type='code', nonce='private-nonce',
                      state='state-test-only', code_challenge_method='S256', code_challenge='private-challenge')
        fields.update(changes)
        return self.response(302, self.service.protocol + 'auth?' + urlencode(fields))

    def discovery_failed(self):
        body = (b'<Error><Code>InvalidRequest</Code><Message>authorize failed: provider not discovered: default'
                b'</Message></Error>')
        return SimpleNamespace(status_code=400, headers={}, cookies={}, content=body)

    def test_recovery_observes_authorization_when_configuration_remains_visible(self):
        self.args.admin_endpoint = [f'https://admin{i}:9001' for i in range(1, 5)]
        self.args.secondary_provider = 'secondary'
        with patch.object(lifecycle, 'provider_inventory') as read:
            read.return_value = ['default', 'secondary']
            lifecycle.providers(self.args, self.report)
            self.assertEqual([call.args[1] for call in read.call_args_list], self.args.admin_endpoint)
            read.return_value = ['default']
            with self.assertRaisesRegex(SmokeFailure, 'missing'):
                lifecycle.providers(self.args, self.report)
        http = Mock()
        http.get.side_effect = [self.discovery_redirect(), self.discovery_failed(),
                                self.discovery_failed(), self.discovery_redirect()]
        self.assertTrue(lifecycle.authorize_probe(http, self.args, self.service, self.report, 'baseline'))
        self.assertFalse(lifecycle.authorize_probe(http, self.args, self.service, self.report, 'restarted'))
        self.report['startup_discovery'] = {'recovery_attempts': 0, 'callback': 'public'}
        with patch.object(lifecycle, 'browser_session') as session, patch.object(lifecycle.time, 'sleep') as wait:
            session.return_value.__enter__.return_value = http
            lifecycle.observe_recovery(self.args, self.service, self.report)
            wait.assert_called_once()
        self.assertEqual([row['status'] for row in self.report['requests']], [302, 400, 400, 302])
        self.assertEqual(self.report['startup_discovery']['recovery_attempts'], 2)
        self.assertEqual(self.report['startup_discovery']['status'], 'recovered')
        for call in http.get.call_args_list:
            self.assertEqual(call.args[0], self.args.admin_endpoint[3] + provider.ROOT + 'authorize/default')
            self.assertIs(call.kwargs['allow_redirects'], False)
        for value in ('state-test-only', 'private-nonce', 'private-challenge', self.service.issuer):
            self.assertNotIn(value, json.dumps(self.report))

    def test_discovery_rejects_other_failures_and_unexpected_redirects(self):
        broken = self.discovery_failed()
        broken.content = broken.content.replace(b'InvalidRequest', b'OtherFailure')
        wrong = self.discovery_failed()
        wrong.content = wrong.content.replace(b'default', b'wrong')
        redirected = self.discovery_failed()
        redirected.headers['Location'] = 'unexpected'
        cookie = self.discovery_failed()
        cookie.cookies = {'rustfs_oidc_state': 'unexpected'}
        scenarios = [('baseline', self.discovery_failed()), ('restarted', self.discovery_redirect())]
        for response in (broken, wrong, redirected, cookie, self.response(403), self.response(503),
                         self.discovery_redirect(state='wrong'), self.discovery_redirect(client_id='other'),
                         self.discovery_redirect(code_challenge_method='plain'),
                         self.discovery_redirect(redirect_uri='https://other.test/callback')):
            scenarios.append(('recovery', response))
        for phase, response in scenarios:
            with self.subTest(phase=phase, status=response.status_code), self.assertRaises(SmokeFailure):
                http = Mock()
                http.get.return_value = response
                lifecycle.authorize_probe(http, self.args, self.service, self.report, phase)

    def test_recovery_deadline_preserves_each_observation(self):
        self.report['startup_discovery'] = {'recovery_attempts': 0, 'callback': 'public'}
        with patch.object(lifecycle, 'browser_session') as session, \
                patch.object(lifecycle.time, 'monotonic', side_effect=[100, 191]), \
                patch.object(lifecycle.time, 'sleep') as wait:
            session.return_value.__enter__.return_value.get.return_value = self.discovery_failed()
            with self.assertRaisesRegex(SmokeFailure, 'exceeded 90 seconds'):
                lifecycle.observe_recovery(self.args, self.service, self.report)
            wait.assert_not_called()
        self.assertEqual(self.report['requests'][0]['reason'], 'provider_not_discovered')

    def test_denied_change_requires_independent_version_and_marker_check(self):
        state = {'run_id': 'run', 'bucket': 'own', 'writes': [{'version_id': 'v1'}]}
        actor = access.Actor(self.stack, state, 'http://n1', {}, 'reader', self.report)
        for version, markers in [('v2', []), ('v1', [{'VersionId': 'd'}])]:
            actor.invoke = Mock(side_effect=[{'IsTruncated': False, 'KeyCount': 1, 'Contents': [{'Key': 'event'}]},
                {'VersionId': 'v1', 'Body': BytesIO(cross_node.body(state, 0))}, {}, {}, {}, {}])
            admin = Mock()
            admin.get_object.return_value = {'VersionId': version, 'Body': BytesIO(cross_node.body(state, 0))}
            admin.list_object_versions.return_value = {'DeleteMarkers': markers}
            with patch.object(cross_node, 'client', return_value=admin):
                with self.assertRaisesRegex(SmokeFailure, 'unexpected'):
                    actor.s3({'bucket': 'peer'})
            admin.get_object.assert_called_once()

    def test_every_node_requires_the_complete_acknowledged_version_history(self):
        state = {'run_id': 'run', 'bucket': 'own', 'writes': [{'version_id': 'seed'}]}

        def visit(node, before, issued, listed, **overrides):
            actor = access.Actor(self.stack, state, node, {}, 'subject', self.report)
            actor.invoke = Mock(side_effect=[{'IsTruncated': False, 'KeyCount': 1, 'Contents': [{'Key': 'event'}]},
                {'VersionId': before, 'Body': BytesIO(cross_node.body(state, 0))}, {}, {}, {}, {'VersionId': issued}])
            admin = Mock()
            admin.get_object.return_value = {'VersionId': issued or before, 'Body': BytesIO(cross_node.body(state, 0))}
            admin.list_object_versions.return_value = {
                'IsTruncated': False, 'ResponseMetadata': {'HTTPStatusCode': 200},
                'Versions': [{'Key': 'event', 'VersionId': value, 'IsLatest': i == 0}
                             for i, value in enumerate(listed)], **overrides}
            with patch.object(cross_node, 'client', return_value=admin):
                actor.s3({'bucket': 'peer'}, writable=issued is not None)

        with self.assertRaisesRegex(SmokeFailure, 'version history'):
            visit('http://n1', 'seed', None, ['seed', 'unexpected'])
        visit('http://n1', 'seed', None, ['seed'])
        visit('http://n2', 'seed', 'v2', ['v2', 'seed'])
        visit('http://n3', 'v2', 'v3', ['v3', 'v2', 'seed'])
        visit('http://n4', 'v3', None, ['v3', 'v2', 'seed'])
        self.assertEqual([r['version_ids'] for r in self.report['requests']],
                         [['seed'], ['seed', 'v2'], ['seed', 'v2', 'v3'], ['seed', 'v2', 'v3']])
        for listing in [['v3', 'v2'], ['v3', 'v2', 'v2'], ['v3', 'foreign', 'seed']]:
            with self.subTest(listing=listing), self.assertRaisesRegex(SmokeFailure, 'version history'):
                visit('http://n4', 'v3', None, listing)
        for bad in [{'IsTruncated': True}, {'DeleteMarkers': [{'Key': 'event'}]},
                    {'Versions': [{'Key': 'event2', 'VersionId': v, 'IsLatest': v == 'v3'}
                                  for v in ['v3', 'v2', 'seed']]}]:
            with self.subTest(bad=bad), self.assertRaisesRegex(SmokeFailure, 'version history'):
                visit('http://n4', 'v3', None, ['v3', 'v2', 'seed'], **bad)
        with self.assertRaisesRegex(SmokeFailure, 'duplicate acknowledged'):
            visit('http://n4', 'v3', 'seed', ['seed', 'v3', 'v2'])

    def test_missing_required_control_never_starts_a_fixture(self):
        root = self.enterContext(TemporaryDirectory())
        self.args.work_dir = Path(root) / 'run'
        self.args.control = self.args.switch_nodes = self.args.rotate_keys = self.args.secondary_provider = None
        self.args.session_seconds, self.args.case = 120, ['recovery']
        with patch.object(lifecycle, 'Lifecycle') as service:
            with self.assertRaisesRegex(SmokeFailure, 'configuration'):
                lifecycle.run(self.args, self.report)
            service.assert_not_called()
