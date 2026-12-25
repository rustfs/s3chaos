"""Offline replay of the mutation and re-import checks."""

from copy import deepcopy
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import Mock
from uuid import uuid4

from . import engine_mutations as workload


def fixture():
    owner = uuid4().hex
    ns = 's3chaos_' + owner
    identity = str(uuid4())
    pointer = f's3://demo/.rustfs-table/warehouses/default/namespaces/{ns}/tables/events/metadata/{uuid4()}.metadata.json'
    history, checks = [], []
    for i, (action, rows) in enumerate(workload.STAGES, 1):
        history.append(dict(id=i, writer=action, rows=workload.arrow_rows(rows)))
        checks.append(dict(snapshot=i, rows=[list(row) for row in rows]))
    engines = {name: dict(version='1', checks=deepcopy(checks), reloaded=deepcopy(checks[-1]['rows']),
                         historical=[] if name == 'duckdb' else deepcopy(checks)) for name in workload.CLIENTS}
    data = dict(status='passed', cleanup='passed', phase='finished', run_id=owner, namespace=ns, warehouse='demo',
                location=f's3://demo/test-{owner}/events', endpoints=['http://test:9000'], table_uuid=identity, history=history, engines=engines,
                reimport=dict(uuid=identity, pointer=pointer, exported_key=pointer.removeprefix('s3://demo/'), snapshot=4))
    root = '/iceberg/v1/demo/namespaces'
    namespace = root + '/' + ns
    tables = namespace + '/tables'
    events = tables + '/events'
    requests = []

    def call(method, path, status=200, body=b''):
        requests.append(dict(method=method, path=path, status=status, node='test:9000', request_id=uuid4().hex,
                             operation_id=uuid4().hex, finished_ns=len(requests)+1, request_sha256=sha256(body).hexdigest()))

    call('POST', root)
    call('GET', namespace)
    call('POST', tables)
    call('GET', events)
    call('POST', events)
    for _ in range(4):
        call('GET', events)
    call('GET', events + '/catalog/export')
    call('DELETE', events, 204)
    call('HEAD', events, 404)
    body = json.dumps({'metadata-location': pointer, 'properties': {workload.OWNER: owner}}).encode()
    call('POST', events + '/catalog/import', body=body)
    call('GET', events)
    for path in (namespace, tables, events):
        call('GET', path)
    for path in (events, namespace):
        call('DELETE', path, 204)
        call('HEAD', path, 404)
    return data, requests


class EngineMutationsTests(TestCase):
    def test_reads_use_the_requested_snapshot(self):
        for name, clause in (('spark', 'VERSION AS OF 3'), ('trino', 'FOR VERSION AS OF 3')):
            execute = Mock(return_value=workload.UPDATED)
            workload.read(name, (execute, 'test.events'), workload.UPDATED, 3)
            execute.assert_called_once_with(f'SELECT id, label FROM test.events {clause} ORDER BY id')

    def test_replay_requires_every_read_and_registration_transition(self):
        record, requests = fixture()
        self.assertTrue(workload.complete(record, requests))
        for i in range(len(requests)):
            self.assertFalse(workload.complete(record, requests[:i] + requests[i+1:]))
        for change in (
            lambda d: d['history'][2].update(id=2),
            lambda d: d['history'][3]['rows'].append(dict(id=3, label='gamma')),
            lambda d: d['engines']['duckdb']['reloaded'].pop(),
            lambda d: d['engines']['spark']['checks'].pop(),
            lambda d: d['engines']['trino']['historical'][1].update(snapshot=1),
            lambda d: d['engines']['trino']['historical'][2]['rows'][1].__setitem__(1, 'beta'),
            lambda d: d['reimport'].update(uuid=str(uuid4())),
            lambda d: d['reimport'].update(snapshot=3),
            lambda d: d['reimport'].update(exported_key='other/table.json'),
            lambda d: d.update(primary_failure='failed'),
            lambda d: d.update(location='s3://other/events'),
            lambda d: d.update(cleanup='failed'),
        ):
            broken = deepcopy(record)
            change(broken)
            self.assertFalse(workload.complete(broken, requests))
        self.assertFalse(workload.complete(record, [*requests[:12], dict(requests[12], finished_ns=1),
                                                    *requests[13:]]))
        requests[12]['request_sha256'] = 'b' * 64
        self.assertFalse(workload.complete(record, requests))
