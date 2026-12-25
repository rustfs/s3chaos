"""Interrupt staged commits, published commits and a rollback on a private RustFS child."""

from contextlib import closing
from hashlib import sha256
import re
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, require
from protocol.evidence import positive_int
from protocol.s3 import restart as private_server
from . import catalog, commits, discovery, heartbeat, restart, revisions, worker_recovery
from .catalog import rest
from .evidence import http_receipts
from .smoke import SmokeFailure, step


PHASES = ('staged', 'published', 'rollback')
STAGED = 'STAGED_BEFORE_TABLE_UPDATE'
DURABLE = 'FINALIZATION_REQUIRED'


def table_marker(data, phase, key):
    prefix = worker_recovery.root(data['warehouse'])
    if phase == 'staged':
        table_id = sha256(data['table_id'].encode()).hexdigest()
        return prefix + 'commit-idempotency/' + table_id + '/' + sha256(key.encode()).hexdigest() + '.json/xl.meta'
    return prefix + 'namespaces/' + data['namespace'] + '/tables/events/table-entry.json/xl.meta'


def diagnostic(node, data, trial, path):
    response = rest(node, path + '/catalog/diagnostics')
    result = response['commit_recovery']
    state = STAGED if trial['phase'] == 'staged' else DURABLE
    action = 'RETRY_COMMIT' if state == STAGED else 'RUN_COMMIT_RECOVERY'
    require(response['current_metadata_status'] == 'VALID' and response['recovery_status'] == 'RECOVERABLE'
            and response['recommended_actions'] == [action] and result['table_id'] == data['table_id']
            and result['staged_before_table_update_count'] == int(state == STAGED)
            and result['finalization_required_count'] == int(state == DURABLE)
            and result['manual_review_count'] == result['idempotency_repair_required_count'] == 0,
            'the interrupted commit is missing its expected recovery state')
    record, = [r for r in result['commits'] if r['recovery_state'] == state]
    require(record['status'] == 'STAGED' and record['expected_version_token'] == trial['base']['version-token']
            and (trial['phase'] == 'rollback' or record['idempotency_key'] == record['commit_id'] == trial['key']),
            'wrong staged commit identity')
    trial.update(recovery=state, commit_id=record['commit_id'], action=action,
                 location='s3://' + data['warehouse'] + '/' + record['new_metadata_location'],
                 version=record['new_version_token'])
    expected = trial['base'] if state == STAGED else advanced(trial)
    require(rest(node, path + '/metadata-location') == expected
            and result['current_generation'] == expected['generation']
            and result['current_version_token'] == expected['version-token'], 'interrupted publication exposed a mixed revision')
    rejected = rest(node, 'backup', 'POST', {}, warehouse=True, status=409)
    require(rejected['error']['type'] == 'CommitFailedException', 'backup accepted unfinalized history')


def advanced(trial):
    return {**trial['base'], 'generation': trial['base']['generation'] + 1,
            'metadata-location': trial['location'], 'version-token': trial['version']}


def inspect(node, data, trial, path, intent):
    phase = trial['phase']
    diagnostic(node, data, trial, path)
    if phase == 'published':
        commits.apply(data, intent)
    commits.readback([node], data)
    trial['repairs'] = []
    for expected in (int(phase != 'staged'), 0):
        fixed = rest(node, path + '/catalog/recovery', 'POST')
        require(fixed['finalized_count'] == expected and fixed['manual_review_count'] == 0
                and fixed['staged_before_table_update_count'] == int(phase == 'staged')
                and fixed['finalization_required_count'] == fixed['idempotency_repair_required_count'] == 0,
                'commit repair changed an unconfirmed update or repeated finalization')
        trial['repairs'].append(fixed['finalized_count'])
    if phase == 'staged':
        commits.apply(data, intent)
    if phase != 'rollback':
        for _ in range(2):
            restart.submit(node, data, intent)
    else:
        with commits.loaded(node, data) as table:
            require('s3chaos-source' not in table.properties and catalog.owned_metadata(table, data) ==
                    trial['payload']['metadata-location'], 'rollback failed to select the intended revision')
    final = rest(node, path + '/metadata-location')
    require(final == advanced(trial), 'recovery did not publish exactly one intended revision')
    response = rest(node, path + '/catalog/diagnostics')
    logs = response['commit_recovery']['commits']
    require(response['recovery_status'] == 'HEALTHY' and response['current_metadata_status'] == 'VALID'
            and len(logs) == final['generation'] - 1 and all(r['recovery_state'] == 'COMMITTED' for r in logs)
            and [r['commit_id'] for r in logs if r['new_version_token'] == final['version-token']] == [trial['commit_id']],
            'recovered history does not have one matching commit')
    receipt = rest(node, 'backup', 'POST', {}, warehouse=True)
    require(receipt['status'] == 'CREATED' and receipt['verified_object_count'] >= 10,
            'recovered catalog could not be backed up')
    trial['backup_id'] = receipt['backup_id']
    trial['final'] = final
    commits.readback([node], data)


def run(args, data):
    require(not args.endpoint and not args.warehouse, 'publication requires a private process')
    run = uuid4().hex
    bucket = 'publication-' + run
    data.update(run_id=run, warehouse=bucket, namespace='s3chaos_' + run, prefix=f'test-{run}/',
                location=f's3://{bucket}/test-{run}/events', history=[], trials=[], requests=restart.Exchanges(),
                status='running', phase='boot', cleanup='pending')
    path = data['namespace'] + '/tables/events'
    route = f'/iceberg/v1/{bucket}/namespaces/' + path
    host = {'requests': 0}
    try:
        with private_server.private(args, host, {'RUSTFS_TABLE_CATALOG_PUBLICATION_FENCE_FLEET_CONFIRMED': 'true'}) as process:
            data.update(endpoints=host['endpoints'], region=host['region'])
            endpoint = host['endpoints'][0]
            restart.bucket(data, True)
            with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                node.create_namespace(data['namespace'], {OWNER: run})
                catalog.seed(node, data)
                data['table_id'] = rest(node, path + '/catalog/export')['table']['table_id']
            for i, phase in enumerate(PHASES):
                data['phase'] = phase
                trial = dict(phase=phase)
                data['trials'].append(trial)
                with step('interrupt ' + phase + ' at the recorded catalog write'):
                    with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                        if phase == 'rollback':
                            previous = data['trials'][i - 1]['final']
                            rest(node, path, 'POST', revisions.update(data, 'intermediate'))
                            base = rest(node, path + '/metadata-location')
                            require(base['generation'] == previous['generation'] + 1, 'missing pre-rollback revision')
                            trial.update(key=None, base=base, payload={'metadata-location': previous['metadata-location'],
                                                                    'version-token': base['version-token']})
                            headers, intent = {}, None
                        else:
                            with commits.loaded(node, data) as table:
                                intent = commits.prepare(table, 'append', i + 3)
                            trial.update(key=intent['key'], payload=intent['payload'], base=rest(node, path + '/metadata-location'))
                            headers = {'Idempotency-Key': intent['key']}
                    marker = worker_recovery.publication_marker(process, trial, table_marker(data, phase, trial['key']),
                                                               new=phase == 'staged')
                    target = route + ('/catalog/rollback' if phase == 'rollback' else '')
                    worker_recovery.publish(process, data, target, trial['payload'], marker, headers=headers)
                    trial['interrupted'] = data.pop('interrupted')
                with step('diagnose, recover and replay ' + phase):
                    restart.bucket(data, False)
                    with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                        inspect(node, data, trial, path, intent)
    finally:
        data.update({k: host[k] for k in ('processes', 'private_disks_removed', 'binary_sha256') if k in host})
        data['cleanup'] = 'passed' if host.get('private_disks_removed') else 'failed'
    data.update(status='passed', phase='finished')


class PublicationTrace:
    """Check complete HTTP receipts around a sequence of interrupted private calls."""

    def __init__(self, data, history, case, prefix, count):
        self.data = data
        self.history = history
        self.at = 0
        endpoint, = data['endpoints']
        self.host = urlsplit(endpoint).netloc
        self.bucket = data['warehouse']
        self.root = '/iceberg/v1/' + self.bucket
        self.namespaces = self.root + '/namespaces'
        self.ns = self.namespaces + '/' + data['namespace']
        self.tables = self.ns + '/tables'
        self.table = self.tables + '/events'
        native = data['bucket_requests']
        ids = [r['request_id'] for r in [*native, *history]]
        self.request_ids = set(ids)
        arn = 'arn:aws:s3tables:us-east-1:123456789012:bucket/' + self.bucket
        run = data['run_id']
        require(data['case'] == case and data['status'] == 'passed' and data['phase'] == 'finished'
                and data['cleanup'] == 'passed' and data['private_disks_removed'] is True
                and not any(data.get(k) for k in ('error', 'failure', 'failed_readbacks', 'cleanup_failure'))
                and re.fullmatch('[0-9a-f]{64}', data['binary_sha256']) and data['region'] == 'us-east-1'
                and re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', endpoint)
                and len(data['processes']) == len({p['pid'] for p in data['processes']}) == count + 1
                and history == data['requests'] and http_receipts(history) and all(ids) and len(self.request_ids) == len(ids)
                and self.bucket == prefix + run and re.fullmatch('[0-9a-f]{32}', run)
                and data['prefix'] == f'test-{run}/' and data['location'] == f's3://{self.bucket}/test-{run}/events'
                and data['namespace'] == 's3chaos_' + run and str(UUID(data['table_uuid'])) == data['table_uuid']
                and [(r['arn'], r['operation'], r['status']) for r in native]
                == [(arn, 'create', 200)] + [(arn, 'get', 200)] * count, 'incomplete private catalog report')

    def check_processes(self, codes, *receipts):
        """Bind serial REST responses to each process and check IDs across auxiliary requests."""
        processes, history = self.data['processes'], self.history
        require(processes[0]['request_start'] == 0, 'unassigned catalog requests')
        stops = [p['request_start'] for p in processes[1:]] + [len(history)]
        previous = 0
        for process, code, stop in zip(processes, codes, stops, strict=True):
            start = process['request_start']
            require(type(start) is int and 0 <= start < stop <= len(history)
                    and positive_int(process['pid']) and type(process['returncode']) is int and process['returncode'] == code
                    and all(positive_int(process[k]) for k in ('start_ns', 'ready_ns', 'stopped_ns'))
                    and previous < process['start_ns'] < process['ready_ns'] < process['stopped_ns'],
                    'invalid private process lifetime')
            previous = process['ready_ns']
            for event in history[start:stop]:
                end = event['monotonic_end_ns']
                require(positive_int(end) and previous < end < process['stopped_ns'],
                        'out-of-order catalog receipt or request outside private process')
                previous = end
            previous = process['stopped_ns']
        ids = [r['request_id'] for group in receipts for r in group]
        require(all(isinstance(v, str) and v.strip() for v in ids) and len(set(ids)) == len(ids)
                and self.request_ids.isdisjoint(ids), 'missing or repeated private request ID')

    def call(self, method, route, status=200, body=None, *, error='CommitFailedException'):
        r = self.history[self.at]
        self.at += 1
        require((r['node'], r['method'], r['path'], r['status']) == (self.host, method, route, status)
                and (body is None or r['request_sha256'] == heartbeat.digest(body))
                and (status != 409 or r['error_type'] == error), 'wrong publication exchange')
        return r

    def discover(self):
        require(self.call('GET', '/iceberg/v1/config')['config'] == dict(warehouse=self.bucket, prefix=self.bucket,
                base=discovery.ROOT, endpoints=discovery.ADVERTISED), 'incorrect client discovery')

    def interruption(self, trial, i, route, marker, new):
        require(self.at == self.data['processes'][i+1]['request_start'] and trial['marker'] == marker
                and len(trial['before']) == len(trial['after']) == 4 and all(
                    a != b and len(b) == 2 and min(b) > 0 and (a is None if new else len(a) == 2 and min(a) > 0)
                    for a, b in zip(trial['before'], trial['after'], strict=True)), 'wrong marker or interruption stage')
        worker_recovery.verify_interruption(dict(self.data, interrupted=trial['interrupted']), self.history,
                                            route, trial['payload'], index=i)
        self.discover()


def check_commits(data):
    observed = data['history']
    uri = data['endpoints'][0] + '/iceberg'
    rows = catalog.seed_rows(data) + [dict(id=i, value='writer-' + str(i)) for i in (3, 4)]
    prior, files, ids = None, {}, set()
    for i, snapshot in zip(range(1, 5), observed, strict=True):
        require(snapshot['id'] > 0 and snapshot['id'] not in ids and snapshot['parent'] == prior
                and snapshot['rows'] == rows[:i] and len(snapshot['files']) == i
                and files.items() <= snapshot['files'].items() and all(
                    re.fullmatch(re.escape(data['location']) + r'/data/[\w.-]+\.parquet', path) and n == 1
                    for path, n in snapshot['files'].items()), 'incomplete published history')
        prior, files = snapshot['id'], snapshot['files']
        ids.add(prior)
    require(data['readbacks'] == [dict(nodes=[uri], snapshot_count=i, current=observed[i-1]['id'])
                                 for i in (2, 3, 4, 4, 4, 4)], 'missing historical or post-replay readback')
    trials = data['trials']
    require(len(data['commits']) == 4 and len({t['backup_id'] for t in trials}) == 3
            and len({t['commit_id'] for t in trials}) == 3 and trials[1]['base'] == trials[0]['final']
            and len({t['base']['version-token'] for t in trials} | {t['version'] for t in trials}) == 5
            and str(UUID(data['table_id'])) == data['table_id'], 'wrong replay, version or backup identity')
    for i, (phase, generation, t) in enumerate(zip(PHASES, (3, 4, 6), trials, strict=True)):
        require(t['phase'] == phase and t['base']['generation'] == generation and t['final'] == advanced(t)
                and t['repairs'] == [int(phase != 'staged'), 0]
                and t['recovery'] == (STAGED if phase == 'staged' else DURABLE)
                and t['action'] == ('RETRY_COMMIT' if phase == 'staged' else 'RUN_COMMIT_RECOVERY')
                and str(UUID(t['commit_id'])) == t['commit_id'] and re.fullmatch('[a-f0-9]{64}', t['backup_id']),
                'wrong publication recovery classification')
        for pointer in (t['base'], t['final']):
            location = pointer['metadata-location']
            require(pointer['warehouse-location'] == data['location'] and pointer['version-token']
                    and location.startswith('s3://' + data['warehouse'] + '/') and '..' not in location
                    and '/' + data['namespace'] + '/tables/events/metadata/' in location, 'wrong metadata owner')
        if phase == 'rollback':
            require(t['key'] is None and t['location'] == trials[1]['location'] != t['base']['metadata-location']
                    and t['payload'] == {'metadata-location': t['location'], 'version-token': t['base']['version-token']},
                    'rollback selected an unrelated revision')
            continue
        body = t['payload']
        snapshot, = [u['snapshot'] for u in body['updates'] if u['action'] == 'add-snapshot']
        require(body['identifier'] == {'namespace': [data['namespace']], 'name': 'events'}
                and {'type': 'assert-table-uuid', 'uuid': data['table_uuid']} in body['requirements']
                and {'type': 'assert-ref-snapshot-id', 'ref': 'main', 'snapshot-id': observed[i+1]['id']} in body['requirements']
                and snapshot['snapshot-id'] == observed[i+2]['id'] and snapshot['parent-snapshot-id'] == observed[i+1]['id']
                and snapshot['manifest-list'].startswith(data['location'] + '/metadata/')
                and t['location'].endswith(t['commit_id'] + '.metadata.json')
                and all(c['idempotency_key'] == t['key'] == t['commit_id'] and c['snapshot_id'] == snapshot['snapshot-id']
                        and c['node'] == uri and c['kind'] == 'append' and c['status'] == 200
                        for c in data['commits'][2*i:2*i+2]), 'append replay differs from its intended snapshot')


def complete(data, history):
    try:
        trace = PublicationTrace(data, history, 'publication', 'publication-', len(PHASES))
        check_commits(data)
        call, table = trace.call, trace.table
        pointer = table + '/metadata-location'
        trace.discover()
        call('POST', trace.namespaces)
        call('POST', trace.tables)
        for method in ('GET', 'POST', 'POST', 'GET'):
            call(method, table)
        call('GET', table + '/catalog/export')
        for i, trial in enumerate(data['trials']):
            phase = trial['phase']
            trace.discover()
            if phase == 'rollback':
                call('POST', table, body=revisions.update(data, 'intermediate'))
            else:
                call('GET', table)
            call('GET', pointer)
            route = table + ('/catalog/rollback' if phase == 'rollback' else '')
            trace.interruption(trial, i, route, table_marker(data, phase, trial['key']), phase == 'staged')
            call('GET', table + '/catalog/diagnostics')
            call('GET', pointer)
            call('POST', trace.root + '/catalog/backup', 409, {})
            call('GET', table)
            for _ in range(2):
                call('POST', table + '/catalog/recovery')
            if phase == 'rollback':
                call('GET', table)
            else:
                for receipt in data['commits'][2*i:2*i+2]:
                    require(call('POST', table, body=trial['payload'])['request_id'] == receipt['request_id'],
                            'missing replay receipt')
            call('GET', pointer)
            call('GET', table + '/catalog/diagnostics')
            call('POST', trace.root + '/catalog/backup', body={})
            call('GET', table)
        return trace.at == len(history)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure):
        return False
