"""Check the private filesystem boundary without allocating real disk space."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from protocol.cross_node import SmokeFailure
from protocol.s3 import capacity


class CapacityTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / 's3chaos-scratch'
        self.root.mkdir()
        self.size = 64 << 20
        self.record = f'1 2 0:3 / {self.root} rw - tmpfs tmpfs rw'

    def probe(self, *, names=('private', 'init'), line=None, size=None, free=None):
        def namespace(path, *args, **kwargs):
            if path in ('/proc/self/ns/mnt', '/proc/1/ns/mnt'):
                return names[path == '/proc/1/ns/mnt']
            raise OSError('unknown path')

        with patch.dict(os.environ, S3CHAOS_CAPACITY_ROOT=str(self.root)), \
                patch.object(os, 'readlink', side_effect=namespace), \
                patch.object(Path, 'read_text', return_value=line or self.record), \
                patch.object(capacity, 'capacity', return_value=(size or self.size, free or self.size)):
            return capacity.scratch()

    def test_private_fresh_mount_only(self):
        self.assertEqual(self.probe(), self.root)
        for options in (dict(names=('init', 'init')), dict(line=self.record.replace(' - ', ' shared:1 - ')),
                        dict(line=self.record.replace('tmpfs', 'ext4')), dict(line=self.record.replace(' / ', ' /sub ')),
                        dict(line=self.record + '\n7 2 0:3 / /dev/shm rw - tmpfs tmpfs rw'),
                        dict(line=self.record + '\n' + self.record), dict(size=1 << 30, free=1 << 30),
                        dict(size=4096, free=4096), dict(free=self.size - 4096)):
            with self.subTest(options=options), self.assertRaises(SmokeFailure):
                self.probe(**options)
        (self.root / 'unrelated').touch()
        with self.assertRaises(SmokeFailure):
            self.probe()

    def test_interrupted_allocation_is_released(self):
        flow = SimpleNamespace(nodes=[1], host=SimpleNamespace(root=self.root, disks=[self.root]), row={})
        with patch.object(capacity, 'capacity', side_effect=[(self.size, n) for n in (128, 0, 128)]), \
                patch.object(os, 'posix_fallocate', create=True, side_effect=lambda fd, pos, size: os.write(fd, bytes(size))):
            with self.assertRaises(KeyboardInterrupt), capacity.exhaust(flow):
                self.assertEqual((self.root / 'reserved').stat().st_size, 128)
                raise KeyboardInterrupt()
        self.assertEqual((self.root / 'reserved').stat().st_size, 0)
        self.assertEqual(flow.row, dict(total=self.size, during=0, after=128))

    def test_replay_needs_both_exhaustion_and_release(self):
        record = dict(total=self.size, during=0, after=4096)
        for change in (dict(during=False), dict(during=1), dict(after=0), dict(after=self.size+1), dict(total=1 << 30)):
            with self.subTest(change=change), self.assertRaises(SmokeFailure):
                with capacity.exhaust(SimpleNamespace(nodes=None, row=record | change)):
                    pass
