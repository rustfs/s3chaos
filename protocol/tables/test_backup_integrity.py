"""Regression checks for restoring the exclusive empty warehouse before seeding it."""

from unittest import TestCase
from unittest.mock import Mock, patch

from . import backup_integrity as backup
from .smoke import SmokeFailure


class BackupIntegrityTests(TestCase):
    def test_empty_restore_checks_source_fingerprint_and_inventory(self):
        archive = dict(backup_id='id', catalog_fingerprint='etag', object_count=1, verified_bytes=0,
                       verified_object_count=0, maintenance_object_count=0)
        restored = dict(status='RESTORED', table_bucket='test', backup_id='id', object_count=1,
                        maintenance_object_count=0, previous_snapshot_etag='etag', restored_snapshot_etag='etag')
        data = dict(run_id='run', warehouse='test', archives={'empty': archive}, empty_restore=restored)
        backup.validate_empty(data)
        for key in restored:
            with self.subTest(key=key), patch.dict(restored, {key: None}), self.assertRaises(SmokeFailure):
                backup.validate_empty(data)
        for key in ('verified_bytes', 'verified_object_count', 'maintenance_object_count'):
            with self.subTest(key=key), patch.dict(archive, {key: 1}), self.assertRaises(SmokeFailure):
                backup.validate_empty(data)
        nodes = [Mock() for _ in range(4)]
        for node in nodes:
            node.list_namespaces.return_value = []
        nodes[3].list_namespaces.side_effect = [[], [('unexpected',)]]
        created = dict(archive, status='CREATED')
        replies = [b'backup', dict(created, status='ALREADY_PRESENT'), restored]
        with patch.object(backup, 'capture', return_value=(created, dict(references=[]), b'backup')), \
                patch.object(backup, 'rest', side_effect=replies), \
                patch.object(backup.operators, 'rest', return_value={'phase': None}), \
                self.assertRaisesRegex(SmokeFailure, 'empty, exclusive'):
            backup.empty(nodes, data)
