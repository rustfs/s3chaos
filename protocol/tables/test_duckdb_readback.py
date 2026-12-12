import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from protocol.tables import duckdb_readback as duckdb


class DuckDBReadbackTest(unittest.TestCase):
    def setUp(self):
        self.current = [{'id': 7, 'value': 'after-rename', 'origin': 'stream'}]
        self.rows = self.current + [{'id': 8, 'value': 'duckdb-append', 'origin': 'duckdb'}]
        self.scans = [(16, [{'id': 1, 'value': 'alpha'}]), (None, self.current)]
        self.base, self.updated = Mock(), Mock()
        self.base.metadata_location = 's3://warehouse/table/v3.metadata.json'
        self.base.current_snapshot.return_value = SimpleNamespace(snapshot_id=20)
        self.updated.current_snapshot.return_value = SimpleNamespace(snapshot_id=22, parent_snapshot_id=20)
        self.updated.scan.side_effect = lambda snapshot_id: Mock(**{
            'to_arrow.return_value.to_pylist.return_value': self.rows if snapshot_id is None else self.current})
        self.reload = Mock(side_effect=[self.base, self.updated])
        self.batches = [[[{'Success': True}], rows] for _, rows in self.scans]
        self.batches.append([[{'Success': True}], self.current, self.rows])

    def verify(self):
        return duckdb.cross_engine(self.reload, ('ns', 'events'), 'http://localhost:9000', 'warehouse', 'us-east-1', self.scans)

    def test_history_reads_and_catalog_write_use_the_requested_endpoint(self):
        with patch.object(duckdb, 'execute', side_effect=self.batches) as execute:
            self.assertEqual(self.verify()['duckdb_snapshot_id'], 22)
        queries = [call.args[0] for call in execute.call_args_list]
        self.assertIn('snapshot_from_id=16', queries[0])
        self.assertNotIn('snapshot_from_id', queries[1])
        self.assertIn("ENDPOINT 'localhost:9000'", queries[0])
        self.assertIn("ENDPOINT 'http://localhost:9000/iceberg'", queries[2])

    def test_duckdb_historical_mismatch_stops_before_rest_append(self):
        self.batches[0] = [[{'Success': True}], self.current]
        with patch.object(duckdb, 'execute', side_effect=self.batches) as execute:
            with self.assertRaisesRegex(duckdb.smoke.SmokeFailure, 'rows differ at snapshot 16'):
                self.verify()
        execute.assert_called_once()

    def test_lost_duckdb_append_fails_pyiceberg_readback(self):
        self.updated.scan.side_effect = lambda snapshot_id: Mock(**{'to_arrow.return_value.to_pylist.return_value': self.current})
        with patch.object(duckdb, 'execute', side_effect=self.batches):
            with self.assertRaisesRegex(duckdb.smoke.SmokeFailure, 'row values differ') as failure:
                self.verify()
        self.assertEqual(len(failure.exception.evidence['cross_engine']['reads']), 2)

    def test_subprocess_failure_sanitizes_stderr_and_disables_install(self):
        proc = SimpleNamespace(returncode=1, stderr='HTTP Error 403\nprivate request', stdout='')
        with patch.object(duckdb.subprocess, 'run', return_value=proc) as run:
            with self.assertRaisesRegex(duckdb.smoke.SmokeFailure, r'^query failed \(DuckDB exit 1, HTTP 403\)$'):
                duckdb.execute('SELECT 1;', 'query')
        self.assertIn('SET autoinstall_known_extensions=false;', run.call_args.kwargs['input'])
        self.assertNotIn('SELECT 1;', run.call_args.args[0])

    def test_duckdb_executable_receives_only_query_credentials_and_system_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / 'duckdb'
            binary.write_text(f'#!{sys.executable}\nimport json, os\nprint(json.dumps([sorted(os.environ)]))\n')
            binary.chmod(0o700)
            credentials = {'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN'}
            env = {key: 'test' for key in credentials}
            with patch.dict(os.environ, dict(env, DUCKDB_BIN=str(binary), UNRELATED_SECRET='test')):
                for enabled in (False, True):
                    names = set(duckdb.execute('SELECT 1;', 'probe', with_credentials=enabled)[0][0])
                    self.assertNotIn('UNRELATED_SECRET', names)
                    self.assertEqual(names & credentials, credentials if enabled else set())

    def test_direct_cli_signals_reap_duckdb_and_report_interruption(self):
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / 'pid'
            binary = Path(directory) / 'duckdb'
            binary.write_text(f'#!{sys.executable}\nimport os, signal, time\nfrom pathlib import Path\n'
                              f'signal.signal(signal.SIGINT, signal.SIG_IGN)\n'
                              f'Path({str(pid_file)!r}).write_text(str(os.getpid()))\ntime.sleep(60)\n')
            binary.chmod(0o700)
            for signum in (signal.SIGINT, signal.SIGTERM):
                with self.subTest(signal=signum):
                    pid_file.unlink(missing_ok=True)
                    env = dict(os.environ, DUCKDB_BIN=str(binary))
                    command = [sys.executable, '-m', 'protocol.tables.duckdb_readback',
                               '--endpoint', 'http://localhost', '--warehouse', 'fixture']
                    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, text=True) as process:
                        try:
                            deadline = time.monotonic() + 5
                            while not pid_file.exists() and time.monotonic() < deadline:
                                time.sleep(0.02)
                            self.assertTrue(pid_file.exists(), 'DuckDB subprocess did not start')
                            process.send_signal(signum)
                            stdout, _ = process.communicate(timeout=20)
                        finally:
                            if process.poll() is None:
                                process.terminate()
                        self.assertEqual(process.returncode, 128 + signum)
                        report = json.loads(stdout)
                        self.assertEqual(report['status'], 'interrupted')
                        self.assertEqual(report['signal'], signum.name)
                        self.assertFalse(report['cleanup_deadline_expired'])
                        with self.assertRaises(ProcessLookupError):
                            os.kill(int(pid_file.read_text()), 0)
