from unittest import TestCase
from unittest.mock import MagicMock, Mock, patch
from fault import recovery_data, service_quorum as quorum


class ServiceQuorumTest(TestCase):
    def test_unknown_request_survives_checkpoint_and_does_not_mask_other_writes(self):
        log = {'operations': []}
        saved = []
        def save():
            saved.append([i['outcome'] for i in log['operations']])
        def timeout():
            raise TimeoutError()
        quorum.attempt(log, save, 'node', 'PutVectors', {}, timeout)
        quorum.attempt(log, save, 'node', 'DeleteIndex', {}, lambda: {
            'ResponseMetadata': {'HTTPStatusCode': 503, 'RequestId': 'one', 'RetryAttempts': 0}})
        self.assertEqual(saved, [['unknown'], ['unknown'], ['unknown', 'unknown'], ['unknown', 'unavailable']])
        self.assertEqual(log['operations'][0]['exception'], 'TimeoutError')
        self.assertEqual(log['operations'][1]['request_id'], 'one')
        with self.assertRaises(recovery_data.RecoveryFailure):
            quorum.validate(log, ['node'])

    def test_all_nodes_and_operations_are_necessary(self):
        ops = ['IcebergCommit', 'TableMetadata', 'CreateTable', 'DeleteTable', 'PutVectors',
               'DeleteVectors', 'CreateIndex', 'DeleteIndex', 'UpdateIndexMode', 'UpdateMetadataConfiguration']
        record = {'operations': [dict(operation=k, status=503, retries=0, outcome='unavailable', id=k, endpoint='a',
                                     attempts=1, sha256='a'*64, started_ns=2*i+1, finished_ns=2*i+2)
                                 for i, k in enumerate(ops)],
                  'observations': [dict(endpoint=e, checks=['table-append', 'table-metadata', 'table-created',
                                                            'table-drop', 'index-data', 'index-config',
                                                            'index-created', 'index-drop'], errors={}, finished_ns=25) for e in 'abcd']}
        for key in ('append', 'metadata', 'drop'):
            record[key] = dict(uuid=key, location=key, snapshot=1)
            for row in record['observations']:
                row[key] = dict(uuid=key, location=key, snapshots=[1])
        for key in ('data', 'config', 'drop'):
            record['arn_' + key] = key
            for row in record['observations']:
                row['index_' + key] = dict(arn=key, mode='ENHANCED')
        quorum.validate(record, list('abcd'))
        for item, field, value in [(record['operations'][4], 'started_ns', 1),
                                   (record['operations'][4], 'sha256', ''),
                                   (record['observations'][0], 'finished_ns', 1),
                                   (record['observations'][1], 'created', 'unexpected'),
                                   (record['observations'][2], 'index_created', 'unexpected')]:
            with self.subTest(field=field), patch.dict(item, {field: value}), self.assertRaises(recovery_data.RecoveryFailure):
                quorum.validate(record, list('abcd'))
        for name in ('index_data', 'append'):
            row = record['observations'][2]
            value = row.pop(name)
            with self.assertRaises(recovery_data.RecoveryFailure):
                quorum.validate(record, list('abcd'))
            row[name] = value
        op = record['operations'][-2]
        op.update(outcome='unchanged-mode', status=200)
        quorum.validate(record, list('abcd'))
        op.update(outcome='acknowledged')
        with self.assertRaises(recovery_data.RecoveryFailure):
            quorum.validate(record, list('abcd'))
        op.update(outcome='unchanged-mode')
        record['observations'][1]['errors']['vectors'] = 'missing data'
        with self.assertRaises(recovery_data.RecoveryFailure):
            quorum.validate(record, list('abcd'))
        record['observations'].pop(1)
        with self.assertRaises(recovery_data.RecoveryFailure):
            quorum.validate(record, list('abcd'))

    def test_lost_vector_reply_is_read_before_retry(self):
        writer = Mock()
        observer = Mock()
        def register(event, callback):
            response = Mock(status_code=200)
            writer.put_vectors.side_effect = lambda **kwargs: callback(response, {})
        writer.meta.events.register.side_effect = register
        with patch.object(recovery_data, 'client', return_value=observer), \
                patch.object(recovery_data, 'check_contents', side_effect=ValueError('lost before retry')):
            with self.assertRaisesRegex(ValueError, 'lost before retry'):
                recovery_data.write_vectors(writer, 'node', {'discarded_replies': {}}, True, lambda: None)
        self.assertEqual(writer.put_vectors.call_count, 1)
        observer.close.assert_called_once()


class DeploymentQuorumTest(TestCase):
    def setUp(self):
        self.nodes = ['http://n%d:9000' % n for n in range(1, 5)]
        self.view = {'deployment_id': 'test', 'backend': dict(totalSets=[1], totalDrivesPerSet=[4],
                     standardSCParity=2, onlineDisks=4, offlineDisks=0),
                     'members': [dict(address=url[7:], state='online', drives=[dict(id=url, state='ok')])
                                 for url in self.nodes]}

    def test_loss_of_readiness_still_requires_two_live_servers(self):
        from fault import deployment_quorum as job

        probes = {url: dict(live='ready', ready='http-503') for url in self.nodes[:2]}
        job.validate_survivors(self.nodes, probes)
        for name, value in [('live', 'refused'), ('ready', 'http-500'), ('ready', 'TimeoutError')]:
            with self.subTest(name=name, value=value), self.assertRaises(job.RecoveryFailure):
                job.validate_survivors(self.nodes, probes | {self.nodes[0]: probes[self.nodes[0]] | {name: value}})

    def test_interrupted_namespace_creation_is_reconciled_before_cleanup(self):
        from fault import deployment_quorum as job
        from pyiceberg.exceptions import NoSuchNamespaceError

        for outcome in ('owned', 'absent', 'foreign', 'unconfirmed', 'still-present'):
            catalog = Mock()
            catalog.create_namespace.side_effect = TimeoutError()
            probes = {}
            with patch.object(quorum, 'make_catalog', return_value=catalog), self.assertRaises(TimeoutError):
                quorum.stage(self.nodes[0], 'w', 'v', probes, Mock())
            self.assertTrue(probes['namespace_requested'])
            if outcome in ('absent', 'unconfirmed'):
                catalog.load_namespace_properties.side_effect = (NoSuchNamespaceError if outcome == 'absent' else TimeoutError)
            else:
                catalog.load_namespace_properties.return_value = {} if outcome == 'foreign' else probes['owner']
            catalog.list_namespaces.return_value = [(probes['namespace'],)] if outcome == 'still-present' else []
            failure = Mock()
            with self.subTest(outcome=outcome), patch.object(job, 'make_catalog', return_value=catalog):
                job.cleanup(self.nodes[0], probes, failure)
                catalog.load_namespace_properties.assert_called_once_with(probes['namespace'])
                self.assertEqual(catalog.drop_namespace.called, outcome in ('owned', 'still-present'))
                self.assertEqual(failure.called, outcome not in ('owned', 'absent'))

    def test_failed_second_stop_still_restores_and_reads_all_members(self):
        for full in (False, True):
            with self.subTest(full=full):
                self.check_second_stop(full)

    def check_second_stop(self, full):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from fault import deployment_quorum as job

        def prepare(url, warehouse, bucket, probes, checkpoint):
            probes.update(namespace='owned', warehouse=warehouse, bucket=bucket)

        def control(action, node, timeout):
            if action == 'stop' and node == 3:
                raise TimeoutError('delivered but no reply')
            if full and action == 'start' and node == 3:
                raise TimeoutError()

        def save(path, report):
            if full and report['failures'] and report['failures'][-1]['phase'] == 'restart-3':
                raise OSError(28, 'no space')

        with TemporaryDirectory() as temp, patch.object(job, 'save', save), patch.dict(job.os.environ, S3CHAOS_TABLE_WAREHOUSE='w',
                S3CHAOS_VECTOR_BUCKET='v'), patch.object(job, 'cluster_view', return_value=self.view), \
                patch.object(job, 'wait_state'), patch.object(job, 'ObserveWindow', return_value=MagicMock(__enter__=Mock(return_value=Mock(samples=1, first_mismatch=None)))), \
                patch.object(job, 'transition', side_effect=control) as transitions, \
                patch.object(job, 'wait_members', side_effect=TimeoutError()), patch.object(job, 'cleanup'), \
                patch.object(job, 'make_catalog'), patch.object(job, 'client'), \
                patch.object(quorum, 'stage', side_effect=prepare), patch.object(quorum, 'inspect') as inspect:
            report = job.run(self.nodes, Path(temp))
        self.assertEqual(report['status'], 'failed')
        self.assertEqual([c.args[:2] for c in transitions.call_args_list],
                         [('stop', 4), ('stop', 3), ('start', 3), ('start', 4)])
        self.assertEqual([c.args[0] for c in inspect.call_args_list], self.nodes)
        phases = ['trial', 'restart-3', 'recovery-evidence', 'recovery'] if full else ['trial', 'recovery']
        self.assertEqual([f['phase'] for f in report['failures']][:len(phases)], phases)
        self.assertEqual(report['cleanup'], 'passed')

    def test_cli_propagates_interruption_to_the_qualification_launcher(self):
        from tempfile import TemporaryDirectory
        from fault import deployment_quorum as job
        import sys

        with TemporaryDirectory() as folder:
            args = ['quorum', '--output', folder]
            for node in self.nodes:
                args.extend(['--endpoint', node])
            with patch('sys.argv', args), patch.object(job.signal, 'signal'), patch('builtins.print'), \
                    patch.dict(job.os.environ, S3CHAOS_FAULT_CONTROL=sys.executable):
                for status, code in [('passed', 0), ('failed', 1), ('interrupted', 130)]:
                    report = dict(case='deployment-quorum', status=status, path=folder, run_id='trial')
                    with self.subTest(status=status), patch.object(job, 'run', return_value=report):
                        self.assertEqual(job.main(), code)

    def test_interruption_cannot_skip_other_restarts_or_other_readers(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from fault import deployment_quorum as job

        def stage(url, warehouse, bucket, probes, checkpoint):
            probes.update(namespace='owned', warehouse=warehouse, bucket=bucket)

        for point in (1, 2, 3, 'wait', 'inspect'):
            times = [KeyboardInterrupt() if i == point else i for i in range(1, 5)]
            observer = MagicMock(__enter__=Mock(return_value=Mock(samples=1, first_mismatch=None)))
            with self.subTest(point=point), TemporaryDirectory() as temp, \
                    patch.dict(job.os.environ, S3CHAOS_TABLE_WAREHOUSE='w', S3CHAOS_VECTOR_BUCKET='v'), \
                    patch.object(job, 'cluster_view', return_value=self.view), patch.object(job, 'wait_state'), \
                    patch.object(job, 'ObserveWindow', return_value=observer), patch.object(job, 'transition') as control, \
                    patch.object(job, 'wait_members', side_effect=KeyboardInterrupt if point == 'wait' else None, return_value={}), \
                    patch.object(job, 'make_catalog'), patch.object(job, 'client'), patch.object(job, 'cleanup') as cleanup, \
                    patch.object(job, 'time_ns', side_effect=times), patch.object(job, 'readiness', side_effect=['ready', 'http-503']*2), \
                    patch.object(quorum, 'stage', side_effect=stage), patch.object(quorum, 'writers'), \
                    patch.object(quorum, 'inspect', side_effect=[KeyboardInterrupt() if point == 'inspect' else None, None, None, None]) as inspect:
                report = job.run(self.nodes, Path(temp))
                self.assertEqual(report['status'], 'interrupted')
                actions = [c.args[:2] for c in control.call_args_list]
                stopped = [4] if point == 1 else [4, 3]
                self.assertEqual(actions, [('stop', n) for n in stopped] + [('start', n) for n in reversed(stopped)])
                self.assertEqual([c.args[0] for c in inspect.call_args_list], self.nodes)
                cleanup.assert_called_once()

    def test_split_sets_and_missing_fault_observations_fail(self):
        from fault import deployment_quorum as job
        baseline = job.layout(self.view, self.nodes)
        report = dict(case='deployment-quorum', status='passed', failures=[], cleanup='passed',
                      endpoints=self.nodes, initial=self.view, recovered=baseline, stopped=[4, 3],
                      started=[3, 4], survivors={n: dict(live='ready', ready='http-503') for n in self.nodes[:2]},
                      windows={}, probes={'operations': [dict(started_ns=2, finished_ns=3)]})
        with patch.object(quorum, 'validate'):
            with self.assertRaisesRegex(recovery_data.RecoveryFailure, 'observation'):
                job.verify(report)
            report['windows'] = {node: dict(samples=3, first_mismatch=None, start_ns=1, end_ns=4)
                                 for node in self.nodes[2:]}
            job.verify(report)
            report['windows'][self.nodes[-1]]['first_mismatch'] = 'ready'
            with self.assertRaisesRegex(recovery_data.RecoveryFailure, 'observation'):
                job.verify(report)
        self.view['backend'].update(totalSets=[2], totalDrivesPerSet=[2])
        with self.assertRaisesRegex(recovery_data.RecoveryFailure, 'one erasure set'):
            job.layout(self.view, self.nodes)

    def test_verification_continues_through_all_services(self):
        with patch.object(recovery_data, 'check_objects', side_effect=ValueError()), \
                patch.object(recovery_data, 'check_table', side_effect=TimeoutError()) as table, \
                patch.object(recovery_data, 'check_index') as vector:
            with self.assertRaisesRegex(recovery_data.RecoveryFailure, 'S3: ValueError / Iceberg: TimeoutError'):
                recovery_data.check_fixtures('node', {})
            table.assert_called_once()
            vector.assert_called_once()

    def test_degraded_failure_restores_before_teardown(self):
        import signal
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from fault import local_cluster as cluster

        started = []
        def start(node, binary, volumes):
            started.append(node.index)
            child = node.process = Mock(pid=len(started))
            child.poll.return_value = None
            child.kill.side_effect = lambda: setattr(child.poll, 'return_value', -signal.SIGKILL)
            child.wait.return_value = -signal.SIGKILL

        def write(endpoint, receipts, discard, save):
            receipts['object_versions'] = ['one', 'two']

        record = {}
        with TemporaryDirectory() as directory, patch.object(cluster, 'start_node', side_effect=start), \
                patch.object(cluster, 'wait_ready'), patch.object(cluster, 'erasure_set', return_value={'one': 1}), \
                patch.object(cluster, 'write_fixtures', side_effect=write), patch.object(quorum, 'stage'), \
                patch.object(cluster, 'client'), patch.object(cluster, 'make_catalog'), \
                patch.object(cluster, 'put_quorum_object', return_value={'version': 'known'}), \
                patch.object(cluster, 'verify_quorum_writes', side_effect=[TimeoutError(), {}, {}, {}, {}]) as verify, \
                patch.object(cluster, 'check_fixtures') as fixtures:
            with self.assertRaises(TimeoutError):
                cluster.trial('binary', Path(directory), record, lambda: None)
        self.assertEqual(started, [0, 1, 2, 3, 3])
        self.assertEqual(record['failed_phase'], 'three-node-write')
        self.assertEqual(verify.call_count, 5)
        self.assertEqual(fixtures.call_count, 4)

    def test_unexpected_creation_requires_verified_ownership_before_removal(self):
        from fault import deployment_quorum as job
        from botocore.exceptions import ClientError
        class Missing(ClientError):
            pass
        for owned in (True, False):
            with self.subTest(owned=owned):
                ns = 'quorum'
                probes = {'namespace': ns, 'warehouse': 'warehouse', 'bucket': 'vectors',
                          'owner': {'s3chaos-owner': 'test'}, 'owns_namespace': True,
                          'observations': [{'created': {'uuid': 'test-id'}, 'index_created': 'arn'}]}
                tags = probes['owner'] if owned else {'s3chaos-owner': 'another-run'}
                table = Mock(properties=tags)
                table.metadata.table_uuid = 'test-id'
                catalog = Mock()
                catalog.load_namespace_properties.return_value = probes['owner']
                catalog.table_exists.side_effect = [False, False, False, True, False]
                catalog.load_table.return_value = table
                catalog.list_namespaces.return_value = []
                vectors = Mock()
                vectors.exceptions.NotFoundException = Missing
                missing = Missing({'ResponseMetadata': {'HTTPStatusCode': 404},
                                   'Error': {'Code': 'NotFoundException'}}, 'GetIndex')
                ok = {'ResponseMetadata': {'HTTPStatusCode': 200}}
                created = ok | {'index': quorum.index(probes, 'created') | {'indexArn': 'arn'}}
                vectors.get_index.side_effect = [missing, missing, missing, created, missing]
                vectors.list_tags_for_resource.return_value = ok | {'tags': tags}
                vectors.delete_index.return_value = ok
                errors = []
                with patch.object(job, 'client', return_value=vectors), patch.object(job, 'make_catalog', return_value=catalog):
                    job.cleanup(self.nodes[0], probes, lambda phase, exc: errors.append(phase))
                if owned:
                    self.assertEqual(errors, [])
                    catalog.drop_table.assert_called_once_with((ns, 'created'))
                    vectors.delete_index.assert_called_once_with(indexArn='arn')
                else:
                    self.assertIn('cleanup-table-created', errors)
                    self.assertIn('cleanup-index-created', errors)
                    catalog.drop_table.assert_not_called()
                    vectors.delete_index.assert_not_called()
