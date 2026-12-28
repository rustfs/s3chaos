"""OIDC config update preservation qualification check for RustFS Admin API."""

import argparse
import json
import os
from pathlib import Path
import sys
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen
from uuid import uuid4

from protocol.cross_node import SmokeFailure, require
from protocol.data_smoke import now

ADMIN_OIDC_CONFIG_PATH = '/rustfs/admin/v3/oidc/config'
PRESERVED_FIELDS = ('allowed_groups', 'allowed_groups_claim', 'issuer', 'hide_from_ui')


def build_initial_provider_payload(
    *,
    display_name,
    config_url,
    client_id,
    scopes,
    allowed_groups,
    allowed_groups_claim,
    issuer,
    hide_from_ui,
):
    """Build initial PUT /rustfs/admin/v3/oidc/config/{id} payload with all preserved fields."""
    return {
        'enabled': True,
        'display_name': display_name,
        'config_url': config_url,
        'client_id': client_id,
        'scopes': list(scopes),
        'allowed_groups': list(allowed_groups),
        'allowed_groups_claim': allowed_groups_claim,
        'issuer': issuer,
        'hide_from_ui': hide_from_ui,
    }


def build_partial_update_payload(*, display_name, config_url, client_id, scopes):
    """Build a partial update payload omitting preserved fields so server retention is verified."""
    return {
        'enabled': True,
        'display_name': display_name,
        'config_url': config_url,
        'client_id': client_id,
        'scopes': list(scopes),
    }


def assert_preserved_fields(
    provider,
    *,
    expected_display_name,
    expected_allowed_groups,
    expected_allowed_groups_claim,
    expected_issuer,
    expected_hide_from_ui,
):
    """Require updated display_name and exact preservation of all four OIDC config fields."""
    require(
        provider.get('display_name') == expected_display_name,
        f'OIDC partial update did not persist display_name: {provider.get("display_name")!r}',
    )
    require(
        provider.get('allowed_groups') == list(expected_allowed_groups),
        f'OIDC partial update dropped or altered allowed_groups: '
        f'expected {list(expected_allowed_groups)!r}, got {provider.get("allowed_groups")!r}',
    )
    require(
        provider.get('allowed_groups_claim') == expected_allowed_groups_claim,
        f'OIDC partial update dropped or altered allowed_groups_claim: '
        f'expected {expected_allowed_groups_claim!r}, got {provider.get("allowed_groups_claim")!r}',
    )
    require(
        provider.get('issuer') == expected_issuer,
        f'OIDC partial update dropped or altered issuer: '
        f'expected {expected_issuer!r}, got {provider.get("issuer")!r}',
    )
    require(
        provider.get('hide_from_ui') is expected_hide_from_ui,
        f'OIDC partial update dropped or altered hide_from_ui: '
        f'expected {expected_hide_from_ui!r}, got {provider.get("hide_from_ui")!r}',
    )


def find_provider(providers, provider_id):
    """Locate provider entry by provider_id in GET /oidc/config providers list."""
    for entry in providers:
        if entry.get('provider_id') == provider_id:
            return entry
    return None


def verify_oidc_config_preservation(admin, provider_id, issuer_base, *, report=None):
    """Create a disposable OIDC provider, apply a partial update, verify field preservation, and clean up."""
    base = issuer_base.rstrip('/')
    config_url = f'{base}/.well-known/openid-configuration'
    client_id = 's3chaos-oidc-preservation-client'
    scopes = ['openid', 'profile']
    expected_groups = ['platform-admins', 'storage-ops']
    expected_groups_claim = 'groups'
    expected_issuer = f'{base}/preservation-check'
    expected_hide_from_ui = True

    initial = build_initial_provider_payload(
        display_name='S3Chaos OIDC Preservation Initial',
        config_url=config_url,
        client_id=client_id,
        scopes=scopes,
        allowed_groups=expected_groups,
        allowed_groups_claim=expected_groups_claim,
        issuer=expected_issuer,
        hide_from_ui=expected_hide_from_ui,
    )
    partial = build_partial_update_payload(
        display_name='S3Chaos OIDC Preservation Updated',
        config_url=config_url,
        client_id=client_id,
        scopes=scopes,
    )
    for field in PRESERVED_FIELDS:
        require(field not in partial, f'partial update payload must omit {field}')

    outcome = report if report is not None else {}
    outcome['provider_id'] = provider_id
    outcome['cleanup'] = 'not_run'
    primary_error = None
    cleanup_error = None
    try:
        admin.put_provider(provider_id, initial)
        before = find_provider(admin.get_config(), provider_id)
        require(before is not None, f'created OIDC provider {provider_id} missing from GET /oidc/config')
        assert_preserved_fields(
            before,
            expected_display_name='S3Chaos OIDC Preservation Initial',
            expected_allowed_groups=expected_groups,
            expected_allowed_groups_claim=expected_groups_claim,
            expected_issuer=expected_issuer,
            expected_hide_from_ui=expected_hide_from_ui,
        )

        admin.put_provider(provider_id, partial)
        after = find_provider(admin.get_config(), provider_id)
        require(after is not None, f'updated OIDC provider {provider_id} missing from GET /oidc/config')
        assert_preserved_fields(
            after,
            expected_display_name='S3Chaos OIDC Preservation Updated',
            expected_allowed_groups=expected_groups,
            expected_allowed_groups_claim=expected_groups_claim,
            expected_issuer=expected_issuer,
            expected_hide_from_ui=expected_hide_from_ui,
        )
    except Exception as exc:
        primary_error = exc
    finally:
        try:
            admin.delete_provider(provider_id)
            remaining = find_provider(admin.get_config(), provider_id)
            require(remaining is None, f'disposable OIDC provider {provider_id} remained after cleanup')
            outcome['cleanup'] = 'passed'
        except Exception as exc:
            cleanup_error = exc
            outcome['cleanup'] = 'failed'
            outcome['cleanup_error'] = f'{type(exc).__name__}: {exc}'

    if primary_error is not None:
        raise primary_error
    if cleanup_error is not None:
        raise cleanup_error
    return {
        'provider_id': provider_id,
        'preserved_fields': list(PRESERVED_FIELDS),
        'cleanup': 'passed',
    }


class RustfsOidcAdminClient:
    """SigV4-signed client for RustFS Admin OIDC config endpoints."""

    def __init__(self, endpoint, region, access_key, secret_key, session_token=None, timeout=15):
        self.endpoint = endpoint.rstrip('/')
        self.region = region
        self._access_key = access_key
        self._secret_key = secret_key
        self._session_token = session_token
        self.timeout = timeout

    def _signed_request(self, method, path, payload=None):
        from botocore.auth import S3SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.credentials import Credentials

        url = f'{self.endpoint}{path}'
        body = b'' if payload is None else json.dumps(payload, separators=(',', ':')).encode('utf-8')
        headers = {'Content-Type': 'application/json'} if payload is not None else {}
        aws_request = AWSRequest(method=method, url=url, data=body, headers=headers)
        creds = Credentials(self._access_key, self._secret_key, self._session_token)
        S3SigV4Auth(creds, 's3', self.region).add_auth(aws_request)
        prepared = aws_request.prepare()
        request = Request(prepared.url, data=body if method in ('PUT', 'POST') else None,
                          headers=dict(prepared.headers), method=method)
        try:
            with urlopen(request, timeout=self.timeout) as response:
                return response.status, response.read()
        except HTTPError as exc:
            return exc.code, exc.read()

    def get_config(self):
        status_code, raw = self._signed_request('GET', ADMIN_OIDC_CONFIG_PATH)
        require(status_code == 200, f'GET {ADMIN_OIDC_CONFIG_PATH} returned HTTP {status_code}')
        require(bool(raw and raw.strip()), 'GET /oidc/config returned empty response body')
        try:
            data = json.loads(raw.decode('utf-8'))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SmokeFailure(f'GET /oidc/config returned invalid JSON: {exc}') from exc
        require(isinstance(data, dict), 'GET /oidc/config response must be a JSON object')
        require('providers' in data, 'GET /oidc/config response missing required providers list')
        providers = data['providers']
        require(isinstance(providers, list), 'GET /oidc/config providers must be a list')
        for index, entry in enumerate(providers):
            require(isinstance(entry, dict), f'GET /oidc/config providers[{index}] must be an object')
            provider_id = entry.get('provider_id')
            require(
                isinstance(provider_id, str) and bool(provider_id.strip()),
                f'GET /oidc/config providers[{index}] missing valid provider_id',
            )
        return providers

    def put_provider(self, provider_id, payload):
        encoded_id = quote(provider_id, safe='')
        status_code, _ = self._signed_request('PUT', f'{ADMIN_OIDC_CONFIG_PATH}/{encoded_id}', payload)
        require(200 <= status_code < 300, f'PUT /oidc/config/{provider_id} returned HTTP {status_code}')

    def delete_provider(self, provider_id):
        encoded_id = quote(provider_id, safe='')
        status_code, _ = self._signed_request('DELETE', f'{ADMIN_OIDC_CONFIG_PATH}/{encoded_id}')
        require(status_code in (200, 204, 404), f'DELETE /oidc/config/{provider_id} returned HTTP {status_code}')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', default=os.getenv('S3CHAOS_ENDPOINT', ''))
    parser.add_argument('--region', default=os.getenv('AWS_DEFAULT_REGION') or 'us-east-1')
    parser.add_argument('--issuer', default=os.getenv('RUSTFS_PROTOCOL_OIDC_ISSUER', 'https://idp.example/realms/ci'))
    parser.add_argument('--output', type=Path, default=Path('target/protocol-oidc'))
    args = parser.parse_args(argv)

    run_id = uuid4().hex
    report = {
        'case': 'oidc-config-update-preservation',
        'run_id': run_id,
        'status': 'failed',
        'started_at': now(),
        'cleanup': 'not_run',
    }
    try:
        access_key = os.getenv('AWS_ACCESS_KEY_ID', '')
        secret_key = os.getenv('AWS_SECRET_ACCESS_KEY', '')
        session_token = os.getenv('AWS_SESSION_TOKEN')
        require(args.endpoint, 'endpoint is required')
        require(access_key and secret_key, 'explicit admin credentials required')
        client = RustfsOidcAdminClient(args.endpoint, args.region, access_key, secret_key, session_token)
        provider_id = f's3chaos-oidc-preserve-{run_id[:12]}'
        report['provider_id'] = provider_id
        result = verify_oidc_config_preservation(client, provider_id, args.issuer, report=report)
        report.update(result, status='passed')
    except Exception as exc:
        report['error'] = f'{type(exc).__name__}: {exc}'
    finally:
        report['finished_at'] = now()
        out_dir = args.output.resolve() / run_id
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / 'summary.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        print(json.dumps(report), flush=True)
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    sys.exit(main())
