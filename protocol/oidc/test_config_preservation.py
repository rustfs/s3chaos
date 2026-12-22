"""Unit tests for OIDC config update field preservation qualification check."""

import unittest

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


if __name__ == '__main__':
    unittest.main()
