"""Verify the node, method, resource, status and payload for each warehouse receipt."""

from collections import Counter
from contextlib import ExitStack, closing
import re
from urllib.parse import urlsplit

from protocol.cross_node import OWNER, require
from . import catalog, operators
from .buckets import finish_mutation
from .smoke import make_catalog, step
from .catalog import operator_endpoints
from .heartbeat import digest


def require_http_overlap(records):
    require(len(records) >= 2 and all(type(r.get('finished_ns')) is int and type(r.get('latency_us')) is int
            and 0 < 1000 * r['latency_us'] < r['finished_ns'] for r in records),
            'missing HTTP timing for competing requests')
    require(max(r['finished_ns'] - 1000 * r['latency_us'] for r in records) < min(r['finished_ns'] for r in records),
            'competing HTTP requests did not overlap')


class WarehouseTrace:
    def __init__(self, data, requests):
        self.hosts = [urlsplit(e).netloc for e in operator_endpoints(data['endpoints'])]
        self.requests = requests
        self.at = 0
        self.select(data)

    def select(self, data):
        root = f"/iceberg/v1/{data['warehouse']}"
        self.admin = root + '/catalog/'
        self.root = root + '/namespaces'
        self.ns = self.root + '/' + data['namespace']
        self.tables = self.ns + '/tables'
        self.table = self.tables + '/events'
        self.views = self.ns + '/views'
        self.view = self.views + '/view_a'

    def call(self, i, method, path, status=200, *, body=None, checksum=None, error_type=None):
        item = self.requests[self.at]
        self.at += 1
        require((item['node'], item['method'], item['path'], item['status']) == (self.hosts[i], method, path, status)
                and (body is None or item['request_sha256'] == digest(body))
                and (checksum is None or item['request_sha256'] == checksum), 'wrong warehouse receipt')
        if error_type:
            require(item['error_type'] == error_type, 'wrong explicit rejection')
        elif status in (400, 409):
            expected = 'BadRequestException' if status == 400 else 'CommitFailedException'
            require(item['error_type'] == expected, 'wrong warehouse rejection')

    def group(self, expected, *, competing=True):
        group = self.requests[self.at:self.at + len(expected)]
        require(Counter(r['node'] for r in group) == Counter(self.hosts[i] for i in expected),
                'missing node in concurrent warehouse calls')
        if competing:
            require_http_overlap(group)
        return [self.hosts.index(r['node']) for r in group]

    def preflight(self):
        for i in range(4):
            self.call(i, 'GET', self.root)
            self.call(i, 'GET', self.admin + 'directory')

    def seed(self):
        self.call(0, 'POST', self.root)
        self.call(0, 'GET', self.ns)
        self.call(0, 'POST', self.tables)
        for method in ('GET', 'POST', 'POST', 'GET'):
            self.call(0, method, self.table)

    def readback(self):
        for i in self.group(range(4), competing=False):
            self.call(i, 'GET', self.table)

    def cleanup(self, *, view=False):
        self.call(0, 'GET', self.ns)
        if view:
            self.call(0, 'GET', self.views)
            self.call(0, 'GET', self.view)
            self.call(0, 'DELETE', self.view, 204)
        self.call(0, 'GET', self.tables)
        self.call(0, 'GET', self.table)
        for target in (self.table, self.ns):
            self.call(0, 'DELETE', target, 204)
            self.call(0, 'HEAD', target, 404)


def run_pair(state, peer, cleanup, exercise, *, capture_revision=None):
    require(peer and peer != state['warehouse'] and re.fullmatch('[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', peer),
            'a distinct second test warehouse is required')
    state['peer_warehouse'] = peer
    fixtures, groups = [], []
    state['warehouses'] = fixtures

    def release(first, fixture):
        state['cleanup'] = 'running'
        fixture['cleanup'] = 'failed'
        with step('remove test warehouse fixture'):
            cleanup(first, fixture)
        fixture['cleanup'] = operators.cleanup_status(fixture)

    try:
        with ExitStack() as stack:
            for name in (state['warehouse'], peer):
                fixture = {k: state[k] for k in ('case', 'endpoints', 'region', 'run_id', 'namespace', 'prefix')}
                fixture.update(warehouse=name, location=f"s3://{name}/{state['prefix']}events", history=[], cleanup='pending')
                fixtures.append(fixture)
                with step('prepare an exclusive test warehouse'):
                    nodes = [stack.enter_context(closing(make_catalog(e, name, state['region']))) for e in state['endpoints']]
                    for node in nodes:
                        catalog.instrument(node, state['requests'])
                    operators.preflight(nodes)
                    with finish_mutation():
                        nodes[0].create_namespace(state['namespace'], {OWNER: state['run_id']})
                        stack.callback(release, nodes[0], fixture)
                    require(nodes[0].load_namespace_properties(state['namespace']) == {OWNER: state['run_id']},
                            'namespace ownership lost')
                    with finish_mutation():
                        catalog.seed(nodes[0], fixture, capture_revision=capture_revision)
                    groups.append(nodes)
            with step('verify independent warehouse catalogs'):
                require(fixtures[0]['table_uuid'] != fixtures[1]['table_uuid'], 'duplicate table identity across warehouses')
                exercise(*groups, *fixtures)
    finally:
        state['cleanup'] = 'failed' if any(f['cleanup'] == 'failed' for f in fixtures) else (
            'passed' if fixtures and all(f['cleanup'] == 'passed' for f in fixtures) else 'pending')
