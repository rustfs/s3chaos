"""Unit tests for OIDC config update field preservation qualification check."""

from hashlib import sha256
import unittest
from unittest.mock import patch

from protocol.oidc import config_preservation as cp
from protocol.tables.smoke import SmokeFailure


class FakeOidcAdmin:
    def __init__(self, *, drop_field=None, fail_initial_put_after_persist=False):
        self.providers = {}
        self.drop_field = drop_field
        self.fail_initial_put_after_persist = fail_initial_put_after_persist
        self.puts = []
        self.deletes = []

    def get_config(self):
        return list(self.providers.values())

    def put_provider(self, provider_id, payload):
        self.puts.append((provider_id, dict(payload)))
        prev = self.providers.get(provider_id, {})
        merged = {
            'provider_id': provider_id,
            'enabled': payload['enabled'],
            'display_name': payload['display_name'],
            'config_url': payload['config_url'],
            'client_id': payload['client_id'],
            'scopes': list(payload['scopes']),
        }
        for field, default in (
            ('allowed_groups', []),
            ('allowed_groups_claim', None),
            ('issuer', None),
            ('hide_from_ui', None),
        ):
            if field in payload:
                merged[field] = payload[field]
            elif field == self.drop_field:
                merged[field] = default
            else:
                merged[field] = prev.get(field, default)
        self.providers[provider_id] = merged
        if self.fail_initial_put_after_persist and len(self.puts) == 1:
            raise SmokeFailure('PUT /oidc/config timed out after persisting provider')

    def delete_provider(self, provider_id):
        self.deletes.append(provider_id)
        self.providers.pop(provider_id, None)


class OidcConfigPreservationTests(unittest.TestCase):
    def test_partial_update_payload_omits_all_preserved_fields(self):
        payload = cp.build_partial_update_payload(
            display_name='Updated',
            config_url='https://idp.example/.well-known/openid-configuration',
            client_id='client-1',
            scopes=['openid'],
        )
        for field in cp.PRESERVED_FIELDS:
            self.assertNotIn(field, payload)

    def test_preservation_passes_and_cleans_up_disposable_provider(self):
        admin = FakeOidcAdmin()
        result = cp.verify_oidc_config_preservation(admin, 'temp-oidc-1', 'https://idp.example/realms/ci')
        self.assertEqual(result['cleanup'], 'passed')
        self.assertEqual(result['preserved_fields'], list(cp.PRESERVED_FIELDS))
        self.assertEqual(len(admin.puts), 2)
        self.assertEqual(admin.providers, {})

    def test_each_dropped_preserved_field_fails_closed_and_cleans_up(self):
        for field in cp.PRESERVED_FIELDS:
            with self.subTest(dropped=field):
                admin = FakeOidcAdmin(drop_field=field)
                with self.assertRaisesRegex(SmokeFailure, field):
                    cp.verify_oidc_config_preservation(admin, 'temp-oidc-2', 'https://idp.example/realms/ci')
                self.assertEqual(
                    admin.providers,
                    {},
                    f'cleanup must remove disposable provider even when {field} is dropped',
                )

    def test_initial_put_failure_after_persist_still_cleans_up_provider(self):
        admin = FakeOidcAdmin(fail_initial_put_after_persist=True)
        with self.assertRaisesRegex(SmokeFailure, 'timed out'):
            cp.verify_oidc_config_preservation(admin, 'temp-oidc-3', 'https://idp.example/realms/ci')
        self.assertEqual(admin.deletes, ['temp-oidc-3'])
        self.assertEqual(admin.providers, {})

    def test_signed_requests_include_s3_content_sha256_on_put_get_and_delete(self):
        captured = []

        class FakeResponse:
            def __init__(self, status, body):
                self.status = status
                self._body = body

            def read(self):
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        def fake_urlopen(request, timeout=None):
            captured.append(request)
            if request.get_method() == 'GET':
                return FakeResponse(200, b'{"providers":[]}')
            if request.get_method() == 'DELETE':
                return FakeResponse(204, b'')
            return FakeResponse(200, b'{}')

        client = cp.RustfsOidcAdminClient(
            'http://127.0.0.1:9000',
            'us-east-1',
            'test-access-key',
            'test-secret-key',
        )
        payload = cp.build_partial_update_payload(
            display_name='Updated',
            config_url='https://idp.example/.well-known/openid-configuration',
            client_id='client-1',
            scopes=['openid'],
        )
        with patch.object(cp, 'urlopen', side_effect=fake_urlopen):
            client.put_provider('temp-oidc-sign', payload)
            self.assertEqual(client.get_config(), [])
            client.delete_provider('temp-oidc-sign')

        self.assertEqual([req.get_method() for req in captured], ['PUT', 'GET', 'DELETE'])
        for req in captured:
            headers = {k.lower(): v for k, v in req.header_items()}
            expected_digest = sha256(req.data or b'').hexdigest()
            self.assertIn('x-amz-content-sha256', headers, f'{req.get_method()} missing x-amz-content-sha256')
            self.assertEqual(headers['x-amz-content-sha256'], expected_digest)
            auth = headers.get('authorization', '')
            self.assertIn('x-amz-content-sha256', auth, f'{req.get_method()} did not sign x-amz-content-sha256')


if __name__ == '__main__':
    unittest.main()
