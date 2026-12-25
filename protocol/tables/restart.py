"""Restart a private RustFS child between catalog publication and worker claim."""

from contextlib import closing
from hashlib import sha256
import re
from time import monotonic_ns
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, client, require
from protocol.s3 import restart as private_server
from . import catalog, commits, directory, discovery, heartbeat, scheduler
from .buckets import bucket_arn, check_status, finish_mutation
from .catalog import rest
from .evidence import checksum, http_receipts
from .smoke import SmokeFailure, step


SETTINGS = {'RUSTFS_TABLE_CATALOG_DIRECTORY_INDEX': 'true',
            'RUSTFS_TABLE_CATALOG_DIRECTORY_INDEX_FLEET_CONFIRMED': 'true'}
PAGE_SIZE = 128
SCHEDULER = {'scheduler-id': 'restart-scheduler'}
WORKER = 'restart-worker'


class Exchanges(list):
    """Use the private process clock alongside ordinary REST receipt timestamps."""
    def append(self, row):
        row['monotonic_end_ns'] = monotonic_ns()
        super().append(row)


def bucket(state, create):
    name = state['warehouse']
    with closing(client('s3tables', state['endpoints'][0], state)) as tables:
        arn = bucket_arn(tables, name)
        response = (tables.create_table_bucket(name=name) if create
                    else tables.get_table_bucket(tableBucketARN=arn))
        check_status(response, 200, 'CreateTableBucket' if create else 'GetTableBucket')
        require(response['arn'] == arn and (create or response['name'] == name), 'table bucket identity changed')
        state.setdefault('bucket_requests', []).append(dict(arn=arn, operation='create' if create else 'get',
            status=200, request_id=response['ResponseMetadata']['RequestId']))


def submit(node, state, intent):
    result = commits.submit(node, state['namespace'] + '/tables/events', intent)
    require(result['status'] == 200 and result['snapshot_id'] == state['history'][-1]['id'],
            'commit or replay returned the wrong snapshot')
    state.setdefault('commits', []).append(result)


def source(state, location):
    return {'catalog': 'glue', 'external-namespace': state['namespace'], 'external-table': 'events',
            'external-table-uuid': state['table_uuid'], 'metadata-location': location}


def extra_names():
    return [f'page_{i:03d}' for i in range(PAGE_SIZE + 2)]


def setup(node, state):
    ns = state['namespace']
    path = ns + '/tables/events/'
    policy = path + 'maintenance/config'
    node.create_namespace(ns, {OWNER: state['run_id']})
    require(node.load_namespace_properties(ns) == {OWNER: state['run_id']}, 'missing namespace owner')
    catalog.seed(node, state)
    table = catalog.load(node, state)
    original = catalog.owned_metadata(table, state)
    with table.transaction() as transaction:
        transaction.set_properties({'s3chaos-revision': 'temporary'})
    changed = rest(node, path + 'metadata-location')
    rollback = rest(node, path + 'catalog/rollback', 'POST',
                    {'metadata-location': original, 'version-token': changed['version-token']})
    restored = catalog.load(node, state)
    require(rollback['metadata-location'] == original == catalog.owned_metadata(restored, state)
            and rollback['generation'] == changed['generation'] + 1 and 's3chaos-revision' not in restored.properties,
            'rollback did not restore the original table')
    state['rollback'] = {'location': original, 'generation': rollback['generation']}
    intent = commits.prepare(restored, 'append', 3)
    commits.apply(state, intent)
    submit(node, state, intent)
    current = catalog.load(node, state)
    catalog.check_history(current, state)
    state['pointer'] = catalog.owned_metadata(current, state)
    state['commit_digest'] = heartbeat.digest(intent['payload'])
    saved = discovery.create_view(node, state)
    for i in (2, 3):
        value = discovery.view_version(ns, i)
        updates = [{'action': 'add-view-version', 'view-version': value},
                   {'action': 'set-current-view-version', 'view-version-id': i}]
        rest(node, ns + '/views/view_a', 'POST', {'updates': updates})
        published = rest(node, ns + '/views/view_a')['metadata']
        require(published['versions'] == saved['versions'] + [value] and published['current-version-id'] == i
                and published['view-uuid'] == saved['view-uuid'], 'view history changed during replacement')
        saved = published
    state['view'] = dict(uuid=saved['view-uuid'], digest=checksum(saved))
    bridge = rest(node, path + 'catalog/external', 'PUT', source(state, state['pointer']))
    require(bridge['status'] == 'bridge-configured' and bridge['bridge']['metadata-location'] ==
            state['pointer'].split('/', 3)[-1], 'external bridge points to other metadata')
    state['bridge_digest'] = checksum(bridge)
    config = rest(node, policy)
    config.update({'worker-paused': False, 'background-enabled': True, 'delete-enabled': False,
                   'worker-lease-timeout-seconds': 900, 'retain-recent-metadata-files': 3})
    rest(node, policy, 'PUT', config)
    state['policy'] = config
    for name in extra_names():
        node.create_namespace(name, {OWNER: state['run_id']})
    directory.status(node, None)
    start = rest(node, 'directory', 'POST', warehouse=True)
    page = rest(node, 'directory', 'POST', warehouse=True)
    require(start['phase'] == page['phase'] == 'building' and start['scanned_objects'] == 0
            and page['scanned_objects'] == PAGE_SIZE, 'directory did not stop after one full page')
    state['first_page'] = page['scanned_objects']
    queued = rest(node, path + 'maintenance/scheduler/run', 'POST', SCHEDULER)
    job = queued['report']['job']
    require(queued['scheduler']['status'] == job['status'] == 'QUEUED' and job['attempt'] == 0
            and job['scheduler-id'] == SCHEDULER['scheduler-id'] and not job['worker_id']
            and job['operation'] == 'DRY_RUN' and job['table_bucket'] == state['warehouse'] and job['namespace'] == ns
            and job['table'] == 'events' and re.fullmatch('[a-zA-Z0-9_-]+', job['job_id']), 'expected fresh queued job')
    state['queue'] = {'job': job['job_id'], 'digest': checksum(queued['report'])}
    return intent


def inspect(node, state):
    ns = state['namespace']
    path = ns + '/tables/events/'
    require(sorted(node.list_namespaces()) == sorted((name,) for name in [ns, *extra_names()])
            and node.load_namespace_properties(ns) == {OWNER: state['run_id']}
            and node.list_tables(ns) == [(ns, 'events')], 'catalog inventory changed across restart')
    view = rest(node, ns + '/views/view_a')['metadata']
    require(view['view-uuid'] == state['view']['uuid'] and checksum(view) == state['view']['digest']
            and [v['version-id'] for v in view['versions']] == [1, 2, 3] and view['current-version-id'] == 3,
            'view definition or prior versions changed')
    pointer = rest(node, path + 'metadata-location')
    require(pointer['metadata-location'] == state['pointer'] and pointer['generation'] == state['rollback']['generation'] + 1,
            'committed metadata location or generation changed')
    bridge = rest(node, path + 'catalog/external')
    config = rest(node, path + 'maintenance/config')
    require(checksum(bridge) == state['bridge_digest'] and config == state['policy'], 'bridge or table configuration changed')
    directory.status(node, 'building')
    job_id = state['queue']['job']
    queued = rest(node, path + 'maintenance/jobs/' + job_id)
    require(checksum(queued) == state['queue']['digest'] and rest(node, path + 'maintenance/jobs/current') == queued,
            'queued maintenance job changed across restart')
    scheduler_state = rest(node, path + 'maintenance/scheduler')
    require(scheduler_state['status'] == 'QUEUED' and scheduler_state['config_source'] == 'TABLE_OVERRIDE'
            and scheduler_state['background_enabled'] and not scheduler_state['delete_enabled'], 'queue not visible')
    commits.readback([node], state)
    return {'job_digest': checksum(queued), 'config_digest': checksum(config), 'view_digest': checksum(view),
            'bridge_digest': checksum(bridge), 'generation': pointer['generation'], 'pointer': pointer['metadata-location'],
            'namespace_count': 1 + len(extra_names()), 'directory': 'building'}


def resume(node, state, intent):
    table = state['namespace'] + '/tables/events/'
    submit(node, state, intent)
    after = rest(node, table + 'metadata-location')
    require(after['metadata-location'] == state['pointer'] and after['generation'] == state['rollback']['generation'] + 1,
            'commit replay published a duplicate generation')
    page = rest(node, 'directory', 'POST', warehouse=True)
    require(page['phase'] == 'ready' and 0 < page['scanned_objects'] < PAGE_SIZE,
            'directory did not continue from its persisted cursor')
    state['last_page'] = page['scanned_objects']
    directory.status(node, 'ready')
    job_id = state['queue']['job']
    request = scheduler.condition(WORKER, job_id)
    terminal = rest(node, table + 'maintenance/worker/run', 'POST', request)
    job = terminal['job']
    require(job['job_id'] == job_id and job['worker_id'] == WORKER and job['attempt'] == 1
            and job['operation'] == 'DRY_RUN' and rest(node, table + 'maintenance/jobs/' + job_id) == terminal
            and rest(node, table + 'maintenance/jobs/current') == terminal, 'worker did not complete the queued job')
    state['terminal'] = dict(heartbeat.completion(terminal), worker=job['worker_id'], attempt=job['attempt'])
    commits.readback([node], state)
    disabled = rest(node, 'directory', 'DELETE', warehouse=True)
    require(disabled['phase'] is None, 'directory did not disable after restart')
    directory.status(node, None)


def run(args, state):
    require(not args.endpoint and not args.warehouse, 'restart accepts only a private RustFS binary')
    run_id = uuid4().hex
    bucket_name = 'restart-' + run_id
    host = {'requests': 0}
    state.update(run_id=run_id, namespace='s3chaos_' + run_id, warehouse=bucket_name, prefix=f'test-{run_id}/',
                 location=f's3://{bucket_name}/test-{run_id}/events', history=[], requests=Exchanges(),
                 status='running', phase='boot', cleanup='pending', checks=[])
    try:
        with private_server.private(args, host, SETTINGS) as process:
            state.update(endpoints=host['endpoints'], region=host['region'])
            endpoint = state['endpoints'][0]
            for before in (True, False):
                if not before:
                    with finish_mutation():
                        process.restart()
                state['phase'] = 'prepare' if before else 'recover'
                with step('check private table bucket and catalog'):
                    bucket(state, before)
                    with closing(discovery.connect(endpoint, state, state['requests'])) as node:
                        if before:
                            intent = setup(node, state)
                        checked = inspect(node, state)
                        if before:
                            host['requests'] = len(state['requests'])
                            checked['boundary'] = host['requests']
                        else:
                            require(checked == {k: v for k, v in state['checks'][0].items() if k != 'boundary'},
                                    'catalog state changed across restart')
                            resume(node, state, intent)
                        state['checks'].append(checked)
    finally:
        state.update({k: host[k] for k in ('processes', 'private_disks_removed', 'binary_sha256') if k in host})
        state['cleanup'] = 'passed' if host.get('private_disks_removed') else 'failed'
    state.update(status='passed', phase='finished')


def validate_state(data, *, read_nodes=None):
    run = data['run_id']
    ns, bucket_name = 's3chaos_' + run, 'restart-' + run
    location = f's3://{bucket_name}/test-{run}/events'
    require(re.fullmatch('[0-9a-f]{32}', run) and data['namespace'] == ns and data['warehouse'] == bucket_name
            and data['location'] == location and data['prefix'] == f'test-{run}/'
            and str(UUID(data['table_uuid'])) == data['table_uuid'] and str(UUID(data['view']['uuid'])) == data['view']['uuid']
            and data['first_page'] == PAGE_SIZE and 0 < data['last_page'] < PAGE_SIZE,
            'missing private table, view or directory state')
    refs = (data['pointer'], data['rollback']['location'])
    require(len(set(refs)) == 2 and all(uri.startswith('s3://' + bucket_name + '/')
            and f'/{ns}/tables/events/metadata/' in uri and '..' not in uri for uri in refs),
            'wrong rollback or append location')
    before, after = data['checks']
    expected = dict(job_digest=data['queue']['digest'], config_digest=checksum(data['policy']),
                    view_digest=data['view']['digest'], bridge_digest=data['bridge_digest'],
                    generation=data['rollback']['generation'] + 1, pointer=data['pointer'],
                    namespace_count=1+len(extra_names()), directory='building')
    require(after == expected == {k: v for k, v in before.items() if k != 'boundary'}
            and all(re.fullmatch('[a-f0-9]{64}', after[k]) for k in (
                'view_digest', 'job_digest', 'bridge_digest', 'config_digest'))
            and data['policy']['background-enabled'] is True and data['policy']['delete-enabled'] is False
            and data['policy']['worker-paused'] is False and data['policy']['worker-lease-timeout-seconds'] == 900
            and data['policy']['retain-recent-metadata-files'] == 3, 'missing restart evidence')
    rows = [{'id': 1, 'value': 'event_1'}, {'id': 2, 'value': 'event_2'}, {'id': 3, 'value': 'writer-3'}]
    parent, files, ids = None, {}, set()
    for i, snapshot in zip((1, 2, 3), data['history'], strict=True):
        require(snapshot['rows'] == rows[:i] and snapshot['parent'] == parent and snapshot['id'] > 0
                and snapshot['id'] not in ids and len(snapshot['files']) == i
                and files.items() <= snapshot['files'].items() and all(
                    re.fullmatch(re.escape(location) + r'/data/[\w.-]+\.parquet', uri) and n == 1
                    for uri, n in snapshot['files'].items()), 'incomplete snapshot chain')
        parent, files = snapshot['id'], snapshot['files']
        ids.add(parent)
    endpoint = data['endpoints'][0] + '/iceberg'
    expected_reads = read_nodes or [0, 0, 0]
    require(data['readbacks'] == [dict(nodes=[data['endpoints'][i] + '/iceberg'], snapshot_count=3, current=parent)
                                  for i in expected_reads], 'missing snapshot reads before or after recovery')
    prior, replay = data['commits']
    require(prior['idempotency_key'] == replay['idempotency_key'] == str(UUID(prior['idempotency_key']))
            and all(c['status'] == 200 and c['snapshot_id'] == parent and c['node'] == endpoint and c['kind'] == 'append'
                    for c in (prior, replay)), 'commit replay did not match')
    created, saved = data['bucket_requests']
    arn = f'arn:aws:s3tables:us-east-1:123456789012:bucket/{bucket_name}'
    require([created['operation'], saved['operation']] == ['create', 'get']
            and all(b['status'] == 200 and b['request_id'] and b['arn'] == arn for b in (created, saved)),
            'private bucket identity changed')
    terminal = data['terminal']
    heartbeat.validate_completion(terminal)
    require(terminal['job'] == data['queue']['job'] and terminal['worker'] == WORKER and terminal['attempt'] == 1,
            'terminal report does not match the queued job')


def verify_catalog_session(data, requests, node, *, setup=False, inspect=True, resume=False):
    """Verify one client connection, from discovery through its last expected catalog call."""
    host = urlsplit(data['endpoints'][node]).netloc
    root = '/iceberg/v1/' + data['warehouse']
    namespaces = root + '/namespaces'
    ns = namespaces + '/' + data['namespace']
    table, view = ns + '/tables/events', ns + '/views/view_a'
    path = table + '/maintenance/'
    index = root + '/catalog/directory'
    job = path + 'jobs/' + data['queue']['job']
    cursor = 0

    def call(method, route, body=None):
        nonlocal cursor
        require(cursor < len(requests), 'missing private catalog exchange')
        rec = requests[cursor]
        cursor += 1
        require((rec['node'], rec['method'], rec['path'], rec['status']) == (host, method, route, 200),
                'wrong private exchange')
        if body is not None:
            require(rec['request_sha256'] == heartbeat.digest(body), 'wrong catalog mutation payload')
        elif method in ('GET', 'DELETE') or route == index:
            require(rec['request_sha256'] == sha256(b'').hexdigest(), 'expected an empty catalog request body')
        return rec

    def commit(i):
        record = call('POST', table)
        require(record['request_sha256'] == data['commit_digest']
                and record['request_id'] == data['commits'][i]['request_id'], 'wrong commit replay receipt')

    require(call('GET', '/iceberg/v1/config')['config'] == dict(warehouse=data['warehouse'],
            prefix=data['warehouse'], base=discovery.ROOT, endpoints=discovery.ADVERTISED),
            'incomplete client discovery')

    if setup:
        call('POST', namespaces)
        call('GET', ns)
        call('POST', ns + '/tables')
        for m in ('GET', 'POST', 'POST', 'GET', 'GET', 'POST'):
            call(m, table)
        call('GET', table + '/metadata-location')
        call('POST', table + '/catalog/rollback')
        call('GET', table)
        commit(0)
        call('GET', table)
        call('POST', ns + '/views')
        call('GET', view)
        for _ in range(2):
            call('POST', view)
            call('GET', view)
        call('PUT', table + '/catalog/external', source(data, data['pointer']))
        call('GET', path + 'config')
        call('PUT', path + 'config', data['policy'])
        for _ in extra_names():
            call('POST', namespaces)
        call('GET', index)
        call('POST', index)
        call('POST', index)
        call('POST', path + 'scheduler/run', SCHEDULER)

    if inspect:
        for route in (namespaces, ns, ns + '/tables', view, table + '/metadata-location',
                      table + '/catalog/external', path + 'config', index, job, path + 'jobs/current',
                      path + 'scheduler', table):
            call('GET', route)

    if resume:
        commit(1)
        call('GET', table + '/metadata-location')
        call('POST', index)
        call('GET', index)
        call('POST', path + 'worker/run', scheduler.condition(WORKER, data['queue']['job']))
        call('GET', job)
        call('GET', path + 'jobs/current')
        call('GET', table)
        call('DELETE', index)
        call('GET', index)
    require(cursor == len(requests), 'unexpected private catalog exchange')


def complete(data, requests):
    try:
        if (data['case'] != 'restart' or data['status'] != 'passed' or data['phase'] != 'finished'
                or data['cleanup'] != 'passed' or data['requests'] != requests or not http_receipts(requests)
                or any(data.get(k) for k in ('failure', 'error', 'cleanup_failure', 'primary_failure'))
                or not all(r['request_id'] and r['latency_us'] > 0 for r in requests)
                or len({r['request_id'] for r in requests}) != len(requests)):
            return False
        clock = [dict(sent_ns=r['monotonic_end_ns'] - r['latency_us'] * 1000, finished_ns=r['monotonic_end_ns'])
                 for r in requests]
        if (not private_server.validate(data, clock) or any(a['finished_ns'] >= b['finished_ns']
                for a, b in zip(clock, clock[1:]))):
            return False
        validate_state(data)
        boundary = data['checks'][0]['boundary']
        verify_catalog_session(data, requests[:boundary], 0, setup=True)
        verify_catalog_session(data, requests[boundary:], 0, resume=True)
        return True
    except (AttributeError, IndexError, KeyError, OverflowError, TypeError, ValueError, SmokeFailure):
        return False
