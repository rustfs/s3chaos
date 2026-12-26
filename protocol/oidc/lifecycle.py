"""Exercise normal Keycloak and RustFS session lifecycles on an isolated four-node deployment."""

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
from urllib.parse import urlsplit
from uuid import uuid4
from xml.etree import ElementTree

import requests

from protocol import cross_node as fixture
from protocol.cross_node import require
from protocol.data_smoke import now, sdk_versions
from protocol.tables.smoke import SmokeFailure, step
from . import access
from .provider import Browser, ENV, Keycloak, ROOT, base, browser_session, destination, one, send


CASES = ('sessions', 'refresh', 'services', 'policy', 'switch', 'providers', 'rotation', 'recovery', 'expiry')


def control(args, report, action):
    require(action in ('stop-keycloak', 'start-keycloak', 'restart-node-4'), 'unknown service control action')
    item = {'action': action, 'started': now()}
    report.setdefault('control', []).append(item)
    result = subprocess.run([args.control, action], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=args.control_timeout, check=False,
                            env={k: os.environ[k] for k in ('PATH', 'HOME', 'SSH_AUTH_SOCK') if k in os.environ})
    item.update(status=result.returncode, finished=now())
    require(result.returncode == 0, 'service control failed for ' + action)


def unavailable(http, url):
    try:
        response = http.get(url, timeout=(3, 5), allow_redirects=False)
    except requests.exceptions.SSLError:
        raise
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
        return
    require(response.status_code in (502, 503, 504), 'Keycloak still reachable or returned an unexpected response')


@contextmanager
def defer_interrupt(args, report, *, cleanup=False):
    """Finish registering ownership or restoring resources before cancellation."""
    pending = 'signal' in report
    args.deferring = True
    try:
        yield
    except BaseException:
        if cleanup:
            report['cleanup'] = 'failed'
        raise
    finally:
        args.deferring = False
    if not pending and 'signal' in report:
        raise KeyboardInterrupt


@contextmanager
def resources(args, report, *, final=False):
    stack = ExitStack()
    try:
        yield stack
    finally:
        with defer_interrupt(args, report, cleanup=True):
            stack.close()
            if final and report.get('cleanup') != 'failed':
                report['cleanup'] = 'passed'


@contextmanager
def outage(args, provider, report):
    provider.discovery()
    try:
        control(args, report, 'stop-keycloak')
        unavailable(provider.http, provider.discovery_url)
        yield
    finally:
        with defer_interrupt(args, report, cleanup=True):
            control(args, report, 'start-keycloak')
            provider.discovery()


def distinct(left, right):
    require(all(left[k] and right[k] and left[k] != right[k] for k in ('aws_access_key_id', 'aws_session_token')),
            'two independent logins returned the same session')


def provider_inventory(http, node, report):
    reply = send(http, 'GET', node + ROOT + 'providers')
    ids = sorted(p['provider_id'] for p in reply.json())
    require(len(set(ids)) == len(ids), 'duplicate provider ID on ' + node)
    report['requests'].append({'operation': 'providers', 'node': node, 'status': reply.status_code, 'method': 'GET',
                               'operation_id': uuid4().hex, 'path': ROOT + 'providers', 'provider_ids': ids,
                               'default_visible': 'default' in ids})
    return ids


def providers(args, report):
    expected = {'default'}
    if args.secondary_provider:
        expected.add(args.secondary_provider)
    with browser_session() as http:
        inventory = []
        for node in args.admin_endpoint:
            ids = provider_inventory(http, node, report)
            require(expected <= set(ids), 'provider missing on ' + node)
            inventory.append(ids)
    require(all(ids == inventory[0] for ids in inventory), 'OIDC provider lists differ across nodes')


def authorize_probe(http, args, service, report, phase):
    """Check the restarted process directly. The provider list describes UI configuration only."""
    node = args.admin_endpoint[3]
    path = ROOT + 'authorize/default'
    entry = {'operation': 'discovery_authorize', 'operation_id': uuid4().hex, 'node': node, 'method': 'GET',
             'path': path, 'provider': 'default', 'phase': phase, 'started': now()}
    report['requests'].append(entry)
    response = http.get(node + path, timeout=(5, 20), allow_redirects=False)
    entry.update(status=response.status_code, finished=now(), request_id=response.headers.get('x-amz-request-id'))
    if response.status_code == 400:
        require('Location' not in response.headers and 'rustfs_oidc_state' not in response.cookies,
                'failed discovery issued login state or a redirect')
        require(len(response.content) <= 65536, 'oversized authorize failure')
        try:
            error = ElementTree.fromstring(response.content)
        except ElementTree.ParseError:
            raise SmokeFailure('expected XML discovery rejection') from None
        require(error.tag == 'Error' and error.findtext('Code') == 'InvalidRequest'
                and error.findtext('Message') == 'authorize failed: provider not discovered: default',
                'authorization failed for a reason other than unavailable discovery')
        entry.update(reason='provider_not_discovered', error_code='InvalidRequest', redirect=False, state_cookie=False)
        require(phase != 'baseline', 'node four discovery unavailable before outage')
        return False
    require(response.status_code == 302, f'node four authorize returned HTTP {response.status_code}')
    params = destination(response.headers['Location'], service.protocol + 'auth', 'node four authorize')
    redirect = one(params, 'redirect_uri')
    urls = {origin + ROOT + 'callback/default': mode for mode, origin in [('public', args.public_url), ('direct', node)]}
    require(redirect in urls and one(params, 'client_id') == service.client_id
            and one(params, 'response_type') == 'code' and one(params, 'nonce')
            and one(params, 'code_challenge_method') == 'S256' and one(params, 'code_challenge')
            and one(params, 'state') == response.cookies.get('rustfs_oidc_state'), 'invalid node four authorization redirect')
    entry.update(redirect=True, state_cookie=True, callback=urls[redirect], pkce='S256')
    require(phase != 'restarted', 'node four authorized while startup discovery was unavailable')
    return True


def observe_recovery(args, service, report):
    # RustFS retries discovery in the background. Only the precise pending result is pollable.
    stats = report['startup_discovery']
    started = time.monotonic()
    with browser_session() as http:
        while True:
            stats['recovery_attempts'] += 1
            ready = authorize_probe(http, args, service, report, 'recovery')
            stats['recovery_seconds'] = time.monotonic() - started
            require(stats['recovery_seconds'] <= 90, 'node four discovery recovery exceeded 90 seconds')
            if ready:
                require(report['requests'][-1]['callback'] == stats['callback'], 'node four callback changed after recovery')
                stats['status'] = 'recovered'
                return
            time.sleep(min(2, 90 - stats['recovery_seconds']))


class Lifecycle:
    def __init__(self, args, report, stack):
        self.args = args
        self.report = report
        self.stack = stack
        self.provider = Keycloak()
        stack.callback(self.provider.http.close)
        providers(args, report)
        self.provider.discovery()
        self.resources = []
        self.subjects = []
        self.policies = []
        for name in ('reader', 'writer'):
            path = args.work_dir / (name + '.json')
            stack.callback(cleanup_fixture, path)
            fixture.run('prepare', path, args.endpoint)
            state = json.loads(path.read_text())
            state['admin_endpoint'] = args.admin_endpoint[0]
            self.resources.append(state)
            policy = self.add_policy(stack, state, 'oidc-', name == 'writer')
            self.policies.append(policy)
            self.subjects.append(self.create_user(stack, self.provider, policy))

    def add_policy(self, stack, state, prefix, writable):
        with defer_interrupt(self.args, self.report):
            policy = access.add_policy(stack, state, prefix + state['run_id'], writable)
            self.report.setdefault('policies', []).append(policy)
            return policy

    def create_user(self, stack, provider, policy):
        with defer_interrupt(self.args, self.report):
            user = provider.create_user(stack, policy, self.report)
            stack.callback(access.revoke, self.resources[0], provider.issuer, user['id'])
            return user

    def login(self, stack, index=0, *, provider=None, user=None):
        browser = Browser(stack, provider or self.provider, self.args, self.report)
        before = datetime.now(timezone.utc)
        browser.login(user or self.subjects[index])
        ttl = (browser.expiration - before).total_seconds()
        require(self.args.session_seconds - 5 <= ttl <= self.args.session_seconds + 30, 'unexpected Console session lifetime')
        self.report.setdefault('console_ttl_seconds', []).append(round(ttl, 3))
        return browser

    def token_session(self, grant, node=0):
        return access.assume(self.args.endpoint[node], grant, self.report)

    def verify(self, session, label, index=0, *, write=True, writable=None, services=None):
        errors = []
        for endpoint in self.args.endpoint:
            try:
                with ExitStack() as stack, step('direct access on ' + endpoint):
                    actor = access.Actor(stack, self.resources[index], endpoint, session, label, self.report)
                    peer = self.resources[1 - index]
                    actor.s3(peer, index == 1 if writable is None else writable, write=write)
                    if services is not None:
                        actor.services(peer, services, index == 1)
            except SmokeFailure as exc:
                errors.append(str(exc))
        require(not errors, ' / '.join(errors))

    def sessions(self, stack):
        user = self.subjects[0]
        before = self.provider.sessions(user)
        first = self.login(stack)
        second = self.login(stack)
        distinct(first.credentials, second.credentials)
        active = self.provider.sessions(user)
        require(len(active - before) == 2 and before <= active, 'Keycloak did not create two independent sessions')
        self.verify(first.credentials, 'first-browser')
        first.logout()
        remaining = self.provider.sessions(user)
        require(len(active - remaining) == 1 and before <= remaining <= active,
                'logout affected another Keycloak session')
        self.verify(second.credentials, 'second-browser')
        second.logout()
        require(self.provider.sessions(user) == before, 'Console logout left a Keycloak session')
        self.report['test_browser_sessions'] = [len(active - before), len(remaining - before), 0]

    def refresh(self, stack):
        user = self.subjects[0]
        before = self.provider.sessions(user)
        original = self.provider.grant(user)
        session = self.token_session(original)
        self.verify(session, 'direct-grant')
        updated = self.provider.grant(user, original['refresh_token'])
        require(original['access_token'] != updated['access_token'] and
                original.get('session_state') == updated.get('session_state'), 'refresh did not renew the same identity session')
        renewed = self.token_session(updated, 1)
        distinct(session, renewed)
        self.verify(renewed, 'refreshed-grant')
        active = self.provider.sessions(user)
        require(before <= active and len(active - before) == 1, 'refresh created another Keycloak session')
        self.provider.logout(updated)
        require(self.provider.sessions(user) == before, 'Keycloak logout left the granted session')
        self.report['refreshed_session'] = {'distinct_access_token': True, 'new_provider_sessions_after_logout': 0}

    def services(self, stack):
        files = {s['run_id']: access.table_file(s) for s in self.resources}
        for index, label in enumerate(('reader', 'writer')):
            browser = self.login(stack, index)
            self.verify(browser.credentials, label + '-console', index, services=files)
            browser.logout()
            grant = self.provider.grant(self.subjects[index])
            self.verify(self.token_session(grant, index), label + '-sts', index, services=files)
            self.provider.logout(grant)

    def policy(self, stack):
        state = self.resources[0]
        alternate = self.add_policy(stack, state, 'oidc-change-', True)
        user = self.create_user(stack, self.provider, self.policies[0])

        def verify_policy(label, writable):
            self.report['policy_phase'] = label
            browser = self.login(stack, user=user)
            self.verify(browser.credentials, label, writable=writable)
            browser.logout()

        verify_policy('before-change', False)
        self.provider.update_user(user, self.policies[0], alternate)
        verify_policy('expanded-claim', True)
        access.set_policy(state, alternate, False)
        verify_policy('updated-policy', False)
        self.provider.update_user(user, alternate, self.policies[0])
        verify_policy('restored-claim', False)

    def switch(self, stack):
        Browser(stack, self.provider, self.args, self.report).login(self.subjects[0], self.args.switch_nodes)
        recovered = self.login(stack)
        self.verify(recovered.credentials, 'new-login-after-switch')
        recovered.logout()

    def providers(self, stack):
        secondary = Keycloak(self.args.secondary_provider)
        stack.callback(secondary.http.close)
        require(secondary.issuer != self.provider.issuer, 'second provider requires a separate issuer')
        secondary.discovery()
        user = self.create_user(stack, secondary, self.policies[1])
        primary = self.login(stack)
        other = self.login(stack, provider=secondary, user=user)
        distinct(primary.credentials, other.credentials)
        self.verify(other.credentials, 'secondary-provider', 1)
        other.logout()
        self.verify(primary.credentials, 'primary-provider')
        primary.logout()

    def rotation(self, stack):
        session = self.login(stack)
        with self.provider.rotate(self.report):
            refreshed = self.login(stack)
            distinct(session.credentials, refreshed.credentials)
            self.verify(session.credentials, 'issued-before-rotation')
            self.verify(refreshed.credentials, 'issued-after-rotation')
            refreshed.logout()
        self.verify(session.credentials, 'restored-key-provider')
        session.logout()
        restored = self.login(stack)
        self.verify(restored.credentials, 'issued-after-restore')
        restored.logout()

    def recovery(self, stack):
        existing = self.token_session(self.provider.grant(self.subjects[0]))
        self.verify(existing, 'before-keycloak-outage')
        stats = self.report['startup_discovery'] = {'node': self.args.admin_endpoint[3], 'recovery_attempts': 0,
                                                   'status': 'checking'}
        with browser_session() as probe:
            authorize_probe(probe, self.args, self.provider, self.report, 'baseline')
            stats['callback'] = self.report['requests'][-1]['callback']
        with outage(self.args, self.provider, self.report):
            self.verify(existing, 'unavailable-keycloak')
            browser = Browser(stack, self.provider, self.args, self.report)
            authorize, _, _ = browser.start()
            unavailable(browser.http, authorize)
            self.report['new_login_during_outage'] = 'identity_provider_unavailable'
            control(self.args, self.report, 'restart-node-4')
            unavailable(self.provider.http, self.provider.discovery_url)
            with browser_session() as probe:
                visible = provider_inventory(probe, self.args.admin_endpoint[3], self.report)
                require(visible == self.report['requests'][3]['provider_ids'], 'node four provider configuration changed')
                authorize_probe(probe, self.args, self.provider, self.report, 'restarted')
                stats['status'] = 'provider_not_discovered'
            self.verify(existing, 'node-restarted-without-keycloak')
        observe_recovery(self.args, self.provider, self.report)
        providers(self.args, self.report)
        self.verify(existing, 'recovered-keycloak')
        fresh = self.login(stack)
        self.verify(fresh.credentials, 'new-authentication-after-recovery')
        fresh.logout()
        grant = self.provider.grant(self.subjects[1])
        self.verify(self.token_session(grant, 3), 'new-sts-through-restarted-node', 1)
        self.provider.logout(grant)

    def expiry(self, stack):
        browser = self.login(stack)
        self.verify(browser.credentials, 'valid-console-session')
        remaining = (browser.expiration - datetime.now(timezone.utc)).total_seconds()
        require(0 < remaining < self.args.session_seconds + 30, 'invalid remaining session time')
        time.sleep(remaining + 2)
        for endpoint in self.args.endpoint:
            actor = access.Actor(stack, self.resources[0], endpoint, browser.credentials, 'expired', self.report)
            actor.invoke('s3', 'list_objects_v2', Bucket=self.resources[0]['bucket'], expired=True)
        fresh = self.login(stack)
        self.verify(fresh.credentials, 'fresh-after-expiration')
        fresh.logout()


def cleanup_fixture(path):
    if path.exists():
        fixture.run('cleanup', path)


def configure(args):
    args.endpoint = fixture.origins(args.endpoint)
    admin = args.admin_endpoint
    if not admin and os.getenv('S3CHAOS_ADMIN_NODES'):
        admin = os.environ['S3CHAOS_ADMIN_NODES'].split(',')
    args.admin_endpoint = fixture.origins(admin) if admin else args.endpoint
    args.public_url = base(args.public_url)
    require(not urlsplit(args.public_url).path and re.fullmatch(r'(/[a-zA-Z0-9_-]+)*', args.console_prefix),
            'invalid public origin or Console prefix')
    args.backends = [name.strip() for name in os.environ[ENV + 'BACKENDS'].split(',')]
    require(len(set(args.backends)) == len(args.backends) == 4 and
            all(re.fullmatch('[a-zA-Z0-9_.-]+', name) for name in args.backends), 'expected four backend labels')
    if args.switch_nodes:
        require(len(set(args.switch_nodes)) == 2 and set(args.switch_nodes) <= set(args.backends),
                'switch requires two distinct backend labels')
    if args.control:
        require(args.control.is_absolute() and args.control.is_file() and os.access(args.control, os.X_OK)
                and args.control_timeout > 0, 'control must be an absolute executable path with a positive timeout')
    require(10 <= args.session_seconds <= 604800, 'invalid Console lifetime')
    args.work_dir.mkdir(mode=0o700, parents=True, exist_ok=False)


def run(args, report):
    configure(args)
    report['data_endpoints'] = args.endpoint
    report['admin_endpoints'] = args.admin_endpoint
    selected = args.case or CASES
    required = {'switch': args.switch_nodes, 'rotation': args.rotate_keys, 'recovery': args.control,
                'providers': args.secondary_provider}
    if args.case:
        require(all(required.get(name, True) for name in selected), 'selected case requires additional configuration')
    report['cases'] = {name: {'status': 'not_run'} for name in CASES}
    report['cleanup'] = 'pending'
    try:
        with resources(args, report, final=True) as stack:
            scenario = Lifecycle(args, report, stack)
            for name in selected:
                if not required.get(name, True):
                    continue
                result = report['cases'][name]
                result.update(status='running', started=now(), first_request=len(report['requests']))
                fixture.save(args.work_dir / 'report.json', report)
                print('OIDC ' + name, file=sys.stderr, flush=True)
                try:
                    with step('OIDC ' + name), resources(args, report) as local:
                        getattr(scenario, name)(local)
                except (KeyboardInterrupt, SmokeFailure) as exc:
                    if isinstance(exc, KeyboardInterrupt) or 'signal' in report:
                        result.update(status='interrupted')
                        raise
                    result.update(status='failed', message=str(exc))
                else:
                    result.update(status='passed')
                finally:
                    result.update(finished=now(), requests=len(report['requests']) - result['first_request'])
                fixture.save(args.work_dir / 'report.json', report)
    finally:
        if all(not (args.work_dir / (user + '.json')).exists() or
               json.loads((args.work_dir / (user + '.json')).read_text())['phase'] == 'cleaned'
               for user in ('reader', 'writer')):
            report['fixtures'] = 'cleaned'
    require(all(report['cases'][name]['status'] == 'passed' for name in selected if required.get(name, True)),
            'one or more OIDC cases failed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', action='append', required=True, help='four direct nodes in order')
    parser.add_argument('--admin-endpoint', action='append', help='four trusted management origins in data node order')
    parser.add_argument('--public-url', required=True, help='public RustFS Console and OIDC origin')
    parser.add_argument('--console-prefix', default='/rustfs/console')
    parser.add_argument('--work-dir', type=Path, required=True, help='new private fixture and output directory')
    parser.add_argument('--case', action='append', choices=CASES)
    parser.add_argument('--session-seconds', type=int, default=120)
    parser.add_argument('--control', type=Path)
    parser.add_argument('--control-timeout', type=int, default=300)
    parser.add_argument('--rotate-keys', action='store_true')
    parser.add_argument('--switch-nodes', nargs=2)
    parser.add_argument('--secondary-provider')
    args = parser.parse_args()
    result = {'status': 'running', 'started': now(), 'run_id': uuid4().hex, 'requests': [], 'sdk_versions': sdk_versions()}

    def cancel(signum, _frame):
        if 'signal' not in result:
            result['signal'] = signal.Signals(signum).name
            if not getattr(args, 'deferring', False):
                raise KeyboardInterrupt

    with ExitStack() as handlers:
        for signum in (signal.SIGINT, signal.SIGTERM):
            handlers.callback(signal.signal, signum, signal.signal(signum, cancel))
        try:
            with step('OIDC lifecycle'):
                run(args, result)
        except KeyboardInterrupt:
            result.update(status='interrupted')
        except SmokeFailure as exc:
            result.update(status='failed', message=str(exc))
        else:
            result['status'] = 'passed'
        cases = result.get('cases', {})
        if 'signal' in result or any(case['status'] == 'interrupted' for case in cases.values()):
            result['status'] = 'interrupted'
            for case in cases.values():
                if case['status'] == 'running':
                    case.update(status='interrupted')
        result['finished'] = now()
        if 'cases' in result:
            fixture.save(args.work_dir / 'report.json', result)
        print(json.dumps(result))
    return {'passed': 0, 'failed': 1, 'interrupted': 130}[result['status']]


if __name__ == '__main__':
    sys.exit(main())
