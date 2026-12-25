"""Interrupt metadata creation before a catalog entry becomes visible."""

from contextlib import closing
import re
import time
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, require
from protocol.s3 import restart as private_server
from . import activation, catalog, commits, discovery, file_cleanup, namespace_races, restart, scheduler, worker_recovery
from .catalog import rest
from .evidence import two_snapshot_history
from .publication import PublicationTrace
from .smoke import SmokeFailure, step


PHASES = ('view', 'replace', 'table')
TARGETS = ('views/view_b', 'views/view_a', 'tables/candidate')


def marker_root(data, target):
    return data['warehouse'] + '/.rustfs-table/warehouses/default/namespaces/' + data['namespace'] + '/' + target + '/metadata/'


def new_metadata(process, trial, prefix):
    """Watch for the generated metadata file on all four private disks."""
    dirs = [disk / prefix for disk in process.disks]
    require(len(dirs) == 4 and all(path.resolve() == disk.resolve(strict=True) / prefix
            for path, disk in zip(dirs, process.disks, strict=True)), 'foreign metadata directory')
    previous = {p.name for p in dirs[0].glob('*.json')}
    require(all({p.name for p in directory.glob('*.json')} == previous for directory in dirs)
            and len(previous) == int(trial['phase'] == 'replace'), 'unexpected existing metadata')
    trial['before'] = [None] * 4

    def published():
        for candidate in dirs[0].glob('*.json'):
            if candidate.name in previous:
                continue
            try:
                stats = [(path / candidate.name / 'xl.meta').stat() for path in dirs]
            except FileNotFoundError:
                continue
            trial.update(marker=prefix + candidate.name + '/xl.meta', after=[[s.st_ino, s.st_mtime_ns] for s in stats])
            return True
        return False

    return published


def payload(data, phase, version):
    if phase == 'table':
        return namespace_races.table_body(data, 'candidate', 'unpublished')
    if phase == 'replace':
        return {'requirements': [{'type': 'assert-view-uuid', 'uuid': data['view']['view-uuid']}],
                'updates': [{'action': 'add-view-version', 'view-version': version},
                            {'action': 'set-current-view-version', 'view-version-id': 2}]}
    return {'name': 'view_b', 'schema': {'schema-id': 0, 'type': 'struct',
            'fields': [{'id': 1, 'name': 'id', 'type': 'long', 'required': True}]},
            'properties': {OWNER: data['run_id']}, 'view-version': version}


def generation(table, number):
    snapshot = table.current_snapshot()
    require(table.properties.get(OWNER) and len(table.snapshots()) == 1 and snapshot.parent_snapshot_id is None,
            'candidate inherited another generation')
    rows = table.scan().to_arrow().to_pylist()
    require(rows == [dict(id=number, value='generation-' + str(number))], 'candidate readback differs')
    return dict(uuid=str(table.metadata.table_uuid), rows=rows, pointer=table.metadata_location,
                location=table.location(), **activation.append_receipt(table.io, snapshot, table.location()))


def retired_files(data):
    old = data['generations'][0]
    marker = data['trials'][-1]['marker']
    bucket = data['warehouse']
    metadata = sorted([marker.removeprefix(bucket + '/').removesuffix('/xl.meta'),
                       *[urlsplit(path).path[1:] for path in (old['initial'], old['pointer'])]])
    return metadata, sorted(old['files'])


def reclaim(process, node, data, trial):
    ns = data['namespace']
    target = ns, 'candidate'
    path = ns + '/tables/candidate/maintenance/'
    generations = data['generations'] = []
    for number in (1, 2):
        created = rest(node, ns + '/tables', 'POST', trial['payload'])
        table = node.load_table(target)
        require(str(table.metadata.table_uuid) == created['metadata']['table-uuid'] != data['table_uuid']
                and table.properties.get(OWNER) == data['run_id'] and not table.snapshots()
                and table.location() == trial['payload']['location'] and table.metadata_location == created['metadata-location'],
                'creation retry returned unrelated data')
        catalog.append(table, dict(id=number, value='generation-' + str(number)))
        generations.append(dict(generation(table, number), initial=created['metadata-location']))
        if number == 1:
            data['created'] = generations[-1]['uuid']
            node.drop_table(target)
            require(not node.table_exists(target), 'old candidate remained registered')
    metadata, objects = retired_files(data)
    run_cleanup(node, path, data, metadata, objects)
    live = generation(node.load_table(target), 2)
    data['reloaded'] = live
    expected = dict.fromkeys(metadata + objects, False)
    expected.update(dict.fromkeys([*live['files'], urlsplit(live['pointer']).path[1:]], True))
    data['physical'] = {key: [(disk / data['warehouse'] / key / 'xl.meta').is_file() for disk in process.disks]
                        for key in expected}
    verify_cleanup(data)
    node.drop_table(target)
    require(not node.table_exists(target), 'replacement remained registered')
    commits.readback([node], data)


def verify_cleanup(data):
    old, fresh = data['generations']
    location = data['location'] + '-unpublished'
    require(old['uuid'] == data['created'] and len({data['table_uuid'], old['uuid'], fresh['uuid']}) == 3
            and old['snapshot'] != fresh['snapshot'] and not old['files'].keys() & fresh['files'].keys()
            and data['reloaded'] == {k: v for k, v in fresh.items() if k != 'initial'}, 'replacement changed')
    metadata, objects = retired_files(data)
    root = marker_root(data, 'tables/candidate')
    for number, item in enumerate(data['generations'], 1):
        require(str(UUID(item['uuid'])) == item['uuid'] and item['location'] == location and item['snapshot'] > 0
                and item['rows'] == [dict(id=number, value='generation-' + str(number))]
                and all(re.fullmatch(re.escape('s3://' + root) + r'[a-f0-9-]+\.metadata\.json', item[key])
                        for key in ('initial', 'pointer')) and len(item['files']) == 3
                and sum(key.endswith('.parquet') for key in item['files']) == 1
                and all(re.fullmatch(re.escape(urlsplit(location).path[1:]) + r'/(data/[\w.-]+\.parquet|metadata/[\w.-]+\.avro)', key)
                        and re.fullmatch(r'[a-zA-Z0-9+/]{43}=', digest) for key, digest in item['files'].items()),
                'wrong generation or file owner')
    recent, aged, final = (data['plans'][k] for k in ('recent', 'aged', 'cleaned'))
    job = data['job']
    verify_job(data)
    require(len(set(metadata)) == 3 and 1 <= recent['safety'] == aged['safety'] == final['safety'] <= 1200
            and recent['at'] + recent['safety'] * 10**9 < aged['at'] < final['at']
            and sorted(recent['metadata']) == sorted(aged['metadata']) == sorted(aged['deletable']) == metadata
            and recent['candidates'] == aged['candidates'] == aged['objects'] == objects
            and not recent['deletable'] and not recent['objects']
            and all(not final[k] for k in ('metadata', 'deletable', 'candidates', 'objects'))
            and job['status'] == 'SUCCESSFUL' and job['operation'] == 'DELETE' and job['job_id']
            and job['worker_id'] == 'retired-worker' and job['deleted_metadata_file_count'] == 3
            and job['deleted_object_count'] == 3, 'missing retirement or incorrect worker counts')
    expected = {key: [False] * 4 for key in metadata + objects}
    for key in [*fresh['files'], urlsplit(fresh['pointer']).path[1:]]:
        require(key not in expected, 'overlapping files')
        expected[key] = [True] * 4
    require(data['physical'] == expected, 'retired files survived or active files disappeared')


def inspect(node, data, trial, target, process):
    ns = data['namespace']
    if trial['phase'] != 'replace':
        rest(node, ns + '/' + target, 'HEAD', status=404)
        rest(node, ns + '/' + target, status=404)
    require(rest(node, ns + '/views')['identifiers'] == [{'namespace': [ns], 'name': 'view_a'}]
            and node.list_tables(ns) == [(ns, 'events')], 'an incomplete object was registered')
    saved = rest(node, ns + '/views/view_a')['metadata']
    require(saved == data['view'], 'previously published view changed')
    data['view_reads'].append(restart.checksum(saved))
    commits.readback([node], data)
    if trial['phase'] == 'table':
        reclaim(process, node, data, trial)


def run(args, data):
    require(not args.endpoint and not args.warehouse, 'unpublished requires a private process')
    run = uuid4().hex
    bucket = 'unpublished-' + run
    ns = 's3chaos_' + run
    data.update(run_id=run, warehouse=bucket, namespace=ns, prefix=f'test-{run}/',
                location=f's3://{bucket}/test-{run}/events', history=[], trials=[], requests=restart.Exchanges(),
                status='running', phase='boot', cleanup='pending', view_reads=[])
    host = {'requests': 0}
    try:
        with private_server.private(args, host, {'RUSTFS_TABLE_CATALOG_PUBLICATION_FENCE_FLEET_CONFIRMED': 'true'}) as process:
            data.update(endpoints=host['endpoints'], region=host['region'])
            endpoint, = data['endpoints']
            restart.bucket(data, True)
            with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                node.create_namespace(ns, {OWNER: run})
                with commits.loaded(node, data, new=True) as table:
                    data['view'] = discovery.create_view(node, data)
                    rows = catalog.seed_rows(data)
                    for i, row in enumerate(rows, 1):
                        catalog.remember(data, catalog.append(table, row), rows[:i])
                current = rest(node, ns + '/views/view_a')['metadata']
                require(current == data['view'], 'appending rows changed the view')
                data['view_reads'].append(restart.checksum(current))
                commits.readback([node], data)
            for phase, target in zip(PHASES, TARGETS, strict=True):
                data['phase'] = phase
                version = discovery.view_version(ns, 2 if phase == 'replace' else 1) if phase != 'table' else None
                trial = dict(phase=phase, payload=payload(data, phase, version), version=version)
                data['trials'].append(trial)
                action = target if phase == 'replace' else target.split('/')[0]
                route = f'/iceberg/v1/{bucket}/namespaces/{ns}/{action}'
                with step('interrupt ' + phase + ' after writing metadata'):
                    changed = new_metadata(process, trial, marker_root(data, target))
                    worker_recovery.publish(process, data, route, trial['payload'], changed)
                    trial['interrupted'] = data.pop('interrupted')
                with step('verify unpublished ' + phase):
                    restart.bucket(data, False)
                    with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                        inspect(node, data, trial, target, process)
    finally:
        data.update({k: host[k] for k in ('processes', 'private_disks_removed', 'binary_sha256') if k in host})
        data['cleanup'] = 'passed' if host.get('private_disks_removed') else 'failed'
    data.update(status='passed', phase='finished')


def verify(data):
    view = data['view']
    ns = data['namespace']
    require(str(UUID(view['view-uuid'])) == view['view-uuid'] and view['properties'][OWNER] == data['run_id']
            and len(view['versions']) == view['current-version-id'] == 1
            and view['versions'][0]['representations'] == discovery.view_version(ns, 1)['representations']
            and data['view_reads'] == [restart.checksum(view)] * 4
            and str(UUID(data['created'])) == data['created'] != data['table_uuid']
            and two_snapshot_history(data, data['endpoints'], 5), 'view history or original table changed')
    for phase, target, trial in zip(PHASES, TARGETS, data['trials'], strict=True):
        version = trial['version']
        if phase == 'table':
            require(version is None, 'invalid table intent')
        else:
            expected = discovery.view_version(ns, 2 if phase == 'replace' else 1)
            require(version['timestamp-ms'] > 0 and version == dict(expected, **{'timestamp-ms': version['timestamp-ms']}),
                    'altered candidate view definition')
        require(trial['phase'] == phase and trial['payload'] == payload(data, phase, version)
                and re.fullmatch(re.escape(marker_root(data, target)) + r'[a-f0-9-]+\.metadata\.json/xl\.meta', trial['marker']),
                'unexpected metadata path or intent')


def complete(data, history):
    try:
        trace = PublicationTrace(data, history, 'unpublished', 'unpublished-', 3)
        verify(data)
        verify_cleanup(data)
        call, views = trace.call, trace.ns + '/views'
        view = views + '/view_a'
        trace.discover()
        call('POST', trace.namespaces)
        call('POST', trace.tables)
        call('GET', trace.table)
        call('POST', views)
        call('GET', view)
        call('POST', trace.table)
        call('POST', trace.table)
        call('GET', view)
        call('GET', trace.table)
        for i, (phase, target) in enumerate(zip(PHASES, TARGETS, strict=True)):
            trial = data['trials'][i]
            resource = trace.ns + '/' + target
            route = resource if phase == 'replace' else resource.rsplit('/', 1)[0]
            trace.interruption(trial, i, route, trial['marker'], True)
            if phase != 'replace':
                call('HEAD', resource, 404)
                rejected = call('GET', resource, 404)
                expected = 'NoSuchViewException' if phase == 'view' else 'NoSuchTableException'
                require(rejected['error_type'] == expected, 'unexpected failure loading an unpublished entry')
            for path in (views, trace.tables, view, trace.table):
                call('GET', path)
            if phase == 'table':
                for number in (1, 2):
                    call('POST', route, body=trial['payload'])
                    call('GET', resource)
                    call('POST', resource)
                    if number == 1:
                        call('DELETE', resource, 204)
                        call('HEAD', resource, 404)
                path = resource + '/maintenance/'

                def plan(label):
                    event = call('POST', path + 'metadata', body={'retain-recent-metadata-files': 0})
                    require(event['monotonic_end_ns'] <= data['plans'][label]['at'] < history[trace.at]['monotonic_end_ns'],
                            'plan outside its maintenance window')

                plan('recent')
                plan('aged')
                call('GET', path + 'config')
                call('PUT', path + 'config', body=data['config'])
                call('POST', path + 'scheduler/run', body={'scheduler-id': 'retired-table'})
                identifier = data['job']['job_id']
                call('POST', path + 'worker/run', body=scheduler.condition('retired-worker', identifier))
                call('GET', path + 'jobs/' + identifier)
                plan('cleaned')
                call('GET', resource)
                call('DELETE', resource, 204)
                call('HEAD', resource, 404)
                call('GET', trace.table)
        return trace.at == len(history)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure):
        return False


def verify_job(data):
    config = data['config']
    require(str(UUID(data['job']['job_id'])) == data['job']['job_id'] and config['delete-enabled'] is True
            and config['worker-paused'] is False and config['background-enabled'] is True
            and config['retain-recent-metadata-files'] == 0, 'cleanup was not configured for deletion')


def run_cleanup(node, path, data, metadata, objects):
    data['plans'] = {}
    first = file_cleanup.plan(node, path, data, 'recent')
    require(sorted(first['metadata']) == metadata and first['candidates'] == objects
            and not first['deletable'] and not first['objects'], 'incorrect retention of recently retired files')
    time.sleep(first['safety'] + 3)
    aged = file_cleanup.plan(node, path, data, 'aged')
    require(sorted(aged['deletable']) == metadata and aged['objects'] == objects, 'wrong cleanup scope')
    config = rest(node, path + 'config')
    config.update({'retain-recent-metadata-files': 0, 'background-enabled': True,
                   'delete-enabled': True, 'worker-paused': False})
    data['config'] = config
    rest(node, path + 'config', 'PUT', config)
    queued = rest(node, path + 'scheduler/run', 'POST', {'scheduler-id': 'retired-table'})['report']['job']
    require(queued['status'] == 'QUEUED' and queued['operation'] == 'DELETE', 'no queued reclamation')
    request = scheduler.condition('retired-worker', queued['job_id'])
    report = rest(node, path + 'worker/run', 'POST', request)
    require(report == rest(node, path + 'jobs/' + queued['job_id']), 'cleanup receipt differs from job')
    data['job'] = {k: report['job'][k] for k in ('job_id', 'worker_id', 'operation', 'status',
                                                'deleted_metadata_file_count', 'deleted_object_count')}
    verify_job(data)
    file_cleanup.plan(node, path, data, 'cleaned')
