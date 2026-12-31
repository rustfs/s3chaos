"""Dedicated test-realm users, regular Keycloak login and RP-initiated logout."""

from contextlib import contextmanager
from datetime import datetime, timezone
from html.parser import HTMLParser
import os
import re
import secrets
from urllib.parse import parse_qs, urljoin, urlsplit
from uuid import uuid4

import requests

from protocol.cross_node import require


ROOT = '/rustfs/admin/auth/v5/oidc/'
ENV = 'RUSTFS_PROTOCOL_OIDC_'


def base(url):
    address = urlsplit(url)
    require(address.scheme in ('http', 'https') and address.hostname and address.username is None
            and address.password is None and not address.query and not address.fragment
            and not any(c.isspace() for c in url), 'invalid issuer, admin URL or public endpoint')
    return url.rstrip('/')


def safe_path(url):
    """Expose only known protocol paths, never tenant IDs, login parameters or credentials."""
    path = urlsplit(url).path
    for suffix in ('/protocol/openid-connect/auth', '/protocol/openid-connect/logout',
                   '/login-actions/authenticate', '/login-actions/required-action', '/login-actions/restart',
                   '/login-actions/registration', '/auth/oidc-callback/', '/auth/login'):
        if path.endswith(suffix):
            return suffix
    if re.search(r'/rustfs/admin/auth/v5/oidc/callback/[^/]+$', path):
        return ROOT + 'callback/{provider}'
    return '<unrecognized>'


def destination(url, expected, phase='redirect', status=302):
    require(url.partition('?')[0] == expected and '#' not in url,
            f'{phase}: unexpected redirect destination, HTTP {status}, path {safe_path(url)}')
    return parse_qs(urlsplit(url).query, keep_blank_values=True)


def one(params, key):
    values = params.get(key, [])
    require(len(values) == 1 and values[0], 'missing, repeated or empty ' + key)
    return values[0]


def send(session, method, url, expected=200, **kwargs):
    response = session.request(method, url, timeout=(5, 20), allow_redirects=False, **kwargs)
    require(response.status_code == expected, f'{method} expected HTTP {expected}, received {response.status_code}')
    return response


def browser_session():
    session = requests.Session()
    session.trust_env = False
    return session


class LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.actions = []

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == 'form' and fields.get('id') == 'kc-form-login' and fields.get('method', '').lower() == 'post':
            self.actions.append(fields['action'])

    def action(self, response, issuer):
        require(len(response.content) <= 2 * 1024 * 1024, 'oversized Keycloak login form')
        self.feed(response.content.decode())
        require(len(self.actions) == 1, 'expected one Keycloak login form')
        url = urljoin(response.url, self.actions[0])
        destination(url, issuer + '/login-actions/authenticate', 'Keycloak form', response.status_code)
        return url


class Keycloak:
    def __init__(self, provider='default'):
        env = ENV if provider == 'default' else ENV + 'SECONDARY_'
        self.provider = provider
        self.issuer = base(os.environ[env + 'ISSUER'])
        self.admin = base(os.environ.get(env + 'ADMIN_URL') or os.environ[ENV + 'ADMIN_URL'])
        self.realm = os.environ[env + 'REALM']
        self.admin_realm = os.environ.get(env + 'ADMIN_REALM') or os.environ.get(ENV + 'ADMIN_REALM') or 'master'
        require(all(re.fullmatch('[a-zA-Z0-9_.-]+', r) and r not in ('.', '..') for r in
                    [provider, self.realm, self.admin_realm]) and self.realm not in (self.admin_realm, 'master')
                and self.issuer.endswith('/realms/' + self.realm), 'use the dedicated non-admin test realm')
        self.client_id = os.environ[env + 'CLIENT_ID']
        self.client_secret = os.environ[env + 'CLIENT_SECRET']
        self.admin_identity = {field: os.environ.get(env + 'ADMIN_' + field.upper()) or os.environ[ENV + 'ADMIN_' + field.upper()]
                               for field in ('username', 'password')}
        self.claim = os.environ.get(env + 'POLICY_CLAIM') or os.environ.get(ENV + 'POLICY_CLAIM', 'policy')
        self.protocol = self.issuer + '/protocol/openid-connect/'
        self.discovery_url = self.issuer + '/.well-known/openid-configuration'
        self.http = browser_session()

    def discovery(self):
        config = send(self.http, 'GET', self.discovery_url).json()
        require(config['issuer'] == self.issuer and config['token_endpoint'] == self.protocol + 'token'
                and config['end_session_endpoint'] == self.protocol + 'logout'
                and config['jwks_uri'] == self.protocol + 'certs', 'unexpected identity provider metadata')
        keys = send(self.http, 'GET', config['jwks_uri']).json()['keys']
        require(any(k.get('use') == 'sig' for k in keys), 'missing signing key')
        return {k['kid'] for k in keys if k.get('use') == 'sig'}

    def admin_request(self, method, path, status=200, **kwargs):
        # A fresh admin grant also works after a restart or a long expiration check.
        url = f'{self.admin}/realms/{self.admin_realm}/protocol/openid-connect/token'
        token = send(self.http, 'POST', url, data={'client_id': 'admin-cli', 'grant_type': 'password',
                                                   **self.admin_identity}).json()['access_token']
        return send(self.http, method, f'{self.admin}/admin/realms/{self.realm}{path}', status,
                    headers={'Authorization': 'Bearer ' + token}, **kwargs)

    def create_user(self, stack, policy, report):
        name = 's3chaos-' + uuid4().hex
        user = {'username': name, 'password': 'Q7z!' + secrets.token_urlsafe(28)}
        payload = {'username': name, 'enabled': True, 'emailVerified': True, 'email': name + '@example.test',
                   'firstName': 'Protocol', 'lastName': 'Test', 'attributes': {self.claim: [policy]},
                   'credentials': [{'type': 'password', 'temporary': False, 'value': user['password']}]}
        response = self.admin_request('POST', '/users', 201, json=payload)
        report.setdefault('users', []).append({'realm': self.realm, 'name': name})
        user['id'] = created_id(response)
        stack.callback(self.delete_user, user)
        self.check_user(user, policy)
        return user

    def check_user(self, user, policy):
        record = self.admin_request('GET', '/users/' + user['id']).json()
        require(record['username'] == user['username'] and record['attributes'][self.claim] == [policy],
                'test user or policy attribute mismatch')

        return record

    def update_user(self, user, current, updated):
        # Keycloak treats the profile attributes on PUT as a replacement.
        # Preserve the test account's mandatory fields and unrelated attributes.
        record = self.check_user(user, current)
        fields = ('username', 'firstName', 'lastName', 'email', 'emailVerified', 'enabled', 'requiredActions')
        profile = {name: record[name] for name in fields if name in record}
        require(all(profile.get(k) for k in ('username', 'firstName', 'lastName', 'email')),
                'test user profile incomplete before policy change')
        attributes = {**record['attributes'], self.claim: [updated]}
        self.admin_request('PUT', '/users/' + user['id'], 204, json={**profile, 'attributes': attributes})
        after = self.check_user(user, updated)
        require(all(after.get(k) == value for k, value in profile.items()) and after['attributes'] == attributes,
                'test user profile changed during policy update')

    def delete_user(self, user):
        path = '/users/' + user['id']
        record = self.admin_request('GET', path).json()
        require(record['username'] == user['username'], 'test user changed before cleanup')
        self.admin_request('DELETE', path, 204)
        self.admin_request('GET', path, 404)

    def sessions(self, user):
        return {s['id'] for s in self.admin_request('GET', '/users/' + user['id'] + '/sessions').json()}

    def grant(self, user, refresh=None):
        data = {'client_id': self.client_id, 'client_secret': self.client_secret, 'scope': 'openid'}
        if refresh is not None:
            data.update(grant_type='refresh_token', refresh_token=refresh)
        else:
            data.update(grant_type='password', username=user['username'], password=user['password'])
        result = send(self.http, 'POST', self.protocol + 'token', data=data).json()
        require(result['id_token'] and result['access_token'] and result['refresh_token'] and result['expires_in'] > 0,
                'incomplete Keycloak grant')
        return result

    def logout(self, grant):
        send(self.http, 'POST', self.protocol + 'logout', 204,
             data={'client_id': self.client_id, 'client_secret': self.client_secret, 'refresh_token': grant['refresh_token']})

    @contextmanager
    def rotate(self, report):
        """Activate a disposable RS256 provider and restore the realm's previous active key."""
        original = self.admin_request('GET', '/keys').json()
        active = original['active']['RS256']
        before = self.discovery()
        require(active in before, 'active RS256 key missing from discovery')
        parent = self.admin_request('GET', '').json()['id']
        priority = max(int(k['providerPriority']) for k in original['keys']) + 1
        name = 's3chaos-' + uuid4().hex
        component = {'parentId': parent, 'name': name, 'providerId': 'rsa-generated',
                     'providerType': 'org.keycloak.keys.KeyProvider',
                     'config': {'priority': [str(priority)], 'enabled': ['true'], 'active': ['true'],
                                'algorithm': ['RS256'], 'keySize': ['2048']}}
        response = self.admin_request('POST', '/components', 201, json=component)
        report['key_provider'] = {'realm': self.realm, 'name': name, 'cleanup': 'pending'}
        path = '/components/' + created_id(response)
        try:
            new = self.admin_request('GET', '/keys').json()['active']['RS256']
            require(new not in before and {active, new} <= self.discovery(), 'JWKS rotation did not publish both keys')
            yield
        finally:
            saved = self.admin_request('GET', path).json()
            require(saved['name'] == name and saved['parentId'] == parent, 'key provider ownership changed')
            self.admin_request('DELETE', path, 204)
            require(self.admin_request('GET', '/keys').json()['active']['RS256'] == active and self.discovery() == before,
                    'signing key selection was not restored')
            report['key_provider']['cleanup'] = 'passed'


def created_id(response):
    value = urlsplit(response.headers['Location']).path.rsplit('/', 1)[-1]
    require(re.fullmatch('[a-zA-Z0-9_-]+', value), 'invalid Keycloak resource ID')
    return value


def completed_session(target, public, prefix):
    require(target.partition('#')[0] == public + prefix + '/auth/oidc-callback/', 'unexpected Console callback origin')
    values = parse_qs(urlsplit(target).fragment, keep_blank_values=True)
    expiration = datetime.fromisoformat(one(values, 'expiration'))
    require(expiration > datetime.now(timezone.utc), 'Console returned an expired session')
    credentials = dict(aws_access_key_id=one(values, 'accessKey'), aws_secret_access_key=one(values, 'secretKey'),
                       aws_session_token=one(values, 'sessionToken'))
    return credentials, expiration, one(values, 'logoutToken')


class Browser:
    def __init__(self, stack, provider, args, report):
        self.http = stack.enter_context(browser_session())
        self.provider = provider
        self.public = args.public_url
        self.prefix = args.console_prefix
        self.backends = args.backends
        self.report = report

    def request(self, operation, url, route=None, status=302, **kwargs):
        headers = {'X-S3Chaos-Route': route} if route else {}
        response = self.http.get(url, headers=headers, timeout=(5, 20), allow_redirects=False, **kwargs)
        node = response.headers.get('X-S3Chaos-Backend')
        require(node in self.backends and (route is None or route == node), 'wrong or missing Console backend')
        self.report['requests'].append({'operation': operation, 'node': node, 'status': response.status_code,
                                        'operation_id': uuid4().hex, 'method': 'GET', 'path': urlsplit(url).path,
                                        'provider': self.provider.provider})
        require(response.status_code == status, f'{operation} returned HTTP {response.status_code}, expected {status}')
        return response

    def start(self, route=None):
        service = self.provider
        response = self.request('authorize', self.public + ROOT + 'authorize/' + service.provider, route)
        authorize = response.headers['Location']
        params = destination(authorize, service.protocol + 'auth', 'RustFS authorize')
        callback = self.public + ROOT + 'callback/' + service.provider
        require(one(params, 'client_id') == service.client_id and one(params, 'redirect_uri') == callback,
                'unexpected client or redirect URI')
        state = one(params, 'state')
        require(response.cookies.get('rustfs_oidc_state') == state, 'missing browser login state')
        return authorize, callback, state

    def login(self, user, switch=None):
        service = self.provider
        authorize, callback, state = self.start(switch[0] if switch else None)
        form = LoginForm().action(send(self.http, 'GET', authorize), service.issuer)
        response = send(self.http, 'POST', form, 302, data={k: user[k] for k in ('username', 'password')})
        target = response.headers['Location']
        self.report['requests'].append({'operation': 'keycloak_login', 'method': 'POST', 'operation_id': uuid4().hex,
                                        'status': response.status_code, 'provider': service.provider,
                                        'path': safe_path(form), 'redirect_path': safe_path(target)})
        params = destination(target, callback, 'Keycloak login', response.status_code)
        require(one(params, 'state') == state and one(params, 'code'), 'unexpected authorization response')
        if switch:
            # RustFS stores the pending browser login on the authorizing node.
            rejected = self.request('callback_after_switch', target, switch[1], 403)
            require(b'invalid or expired OIDC state' in rejected.content and 'Location' not in rejected.headers,
                    'node switch failed for a reason other than missing authorization state')
            return
        response = self.request('callback', target)
        require('rustfs_oidc_state' not in self.http.cookies, 'Console callback retained login state')
        self.credentials, self.expiration, self.logout_token = completed_session(response.headers['Location'],
                                                                                self.public, self.prefix)

    def logout(self):
        service = self.provider
        target = self.request('logout', self.public + ROOT + 'logout',
                              params={'logout_token': self.logout_token}).headers['Location']
        params = destination(target, service.protocol + 'logout', 'RustFS logout')
        login = self.public + self.prefix + '/auth/login'
        require(one(params, 'post_logout_redirect_uri') == login and one(params, 'client_id') == service.client_id
                and one(params, 'id_token_hint'), 'unexpected federated logout parameters')
        response = self.http.get(target, allow_redirects=False, timeout=(5, 20))
        path = safe_path(response.headers.get('Location', ''))
        require(response.status_code in (302, 303) and response.headers.get('Location') == login,
                f'Keycloak logout: HTTP {response.status_code}, path {path}')
        self.logout_token = None
