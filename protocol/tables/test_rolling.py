"""Check all catalog calls around member transitions, including the final worker run."""

from unittest import TestCase
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from . import rolling
from .test_restart import report


def object_boundary(flow, stage, task):
    """Keep one timed S3 boundary for each stage of this catalog-only fixture."""
    flow.previous = next(flow.calls)['finished_ns']
    flow.count += 1
    return task


def rolling_report():
    data = report()
    session = data['requests']
    baseline = data['checks'][0].pop('boundary')
    replay = next(i for i, r in enumerate(session) if r['request_id'] == data['commits'][1]['request_id'])
    inspect = session[baseline:replay]
    resume = [session[baseline], *session[replay:]]
    nodes = [f'http://127.0.0.1:{19000 + n}' for n in range(4)]
    disks = list('abcd')
    layout = dict(deployment='private', erasure_set=disks, disks_in_node_order=disks)
    data.update(case='rolling', previous_sha256='2'*64, endpoints=nodes, layout=layout, requests=[],
                processes=[], milestones=[], s3_calls=[])
    data['readbacks'] = [dict(data['readbacks'][0], nodes=[nodes[i] + '/iceberg']) for i in (0, 0, 1, 2, 3, 0)]

    def record(rows, index):
        for row in rows:
            entry = dict(row, node=urlsplit(nodes[index]).netloc, operation_id=uuid4().hex,
                         monotonic_end_ns=(len(data['requests']) + 1) * 100000)
            if entry['request_sha256'] != data['commit_digest']:
                entry['request_id'] = uuid4().hex
            data['requests'].append(entry)

    for stage, index in enumerate((0, 0, 1, 2, 3)):
        start = len(data['requests'])
        record(inspect if stage else session[:baseline], index)
        stamp = data['requests'][-1]['monotonic_end_ns']
        data['milestones'].append(dict(index=index, layout=layout, observed=data['checks'][0], start=start,
                                       end=len(data['requests']), ready_ns=start * 100000 + 10000,
                                       s3_start=stage, s3_end=stage + 1))
        data['s3_calls'].append(dict(request_id=uuid4().hex, retries=0, sent_ns=stamp + 100, finished_ns=stamp + 200))
    record(resume, 0)
    last = data['requests'][-1]['monotonic_end_ns']
    for i in range(8):
        index = i % 4
        ready = data['milestones'][index + 1]['ready_ns']
        data['processes'].append(dict(index=index, pid=i + 1, endpoint=nodes[index], returncode=0,
                                      start_ns=1 if i < 4 else ready - 1, stopped_ns=ready - 2 if i < 4 else last + 1,
                                      binary_sha256=data['previous_sha256' if i < 4 else 'binary_sha256']))
    return data


class RollingCatalogTests(TestCase):
    def setUp(self):
        self.enterContext(patch.object(rolling, 'objects', object_boundary))
        self.data = rolling_report()
        self.history = self.data['requests']
        self.start = self.data['milestones'][-1]['end']
        self.assertTrue(rolling.complete(self.data, self.history))

    def check_incomplete(self, rows):
        self.assertFalse(rolling.complete(dict(self.data, requests=rows), rows))

    def test_final_discovery_alone_does_not_prove_recovery(self):
        self.assertEqual(self.history[self.start]['path'], '/iceberg/v1/config')
        self.check_incomplete(self.history[:self.start + 1])

    def test_worker_post_cannot_be_inferred_from_terminal_job_state(self):
        worker, = [i for i, row in enumerate(self.history) if row['path'].endswith('/maintenance/worker/run')]
        self.assertEqual(self.history[worker]['method'], 'POST')
        self.check_incomplete(self.history[:worker] + self.history[worker + 1:])
        with patch.dict(self.history[worker], request_sha256='0'*64):
            self.check_incomplete(self.history)

    def test_every_resume_exchange_and_original_commit_are_required(self):
        for i in range(self.start, len(self.history)):
            with self.subTest(index=i):
                self.check_incomplete(self.history[:i] + self.history[i + 1:])
                with patch.dict(self.history[i], request_sha256='0'*64):
                    self.check_incomplete(self.history)
        for row in self.history:
            if row['request_sha256'] == self.data['commit_digest']:
                with patch.dict(row, request_id='another-commit'):
                    self.check_incomplete(self.history)

    def test_each_member_has_the_expected_discovery_and_table_read(self):
        for marker in self.data['milestones']:
            with self.subTest(index=marker['index']):
                with patch.dict(self.history[marker['start']], config={}):
                    self.check_incomplete(self.history)
                with patch.dict(self.history[marker['end'] - 1], path='/iceberg/v1/config'):
                    self.check_incomplete(self.history)
        with patch.dict(self.history[-1], node='127.0.0.1:19001'):
            self.check_incomplete(self.history)
