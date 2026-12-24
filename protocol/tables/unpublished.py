"""Interrupt metadata creation before a catalog entry becomes visible."""

from contextlib import closing
import re
from uuid import UUID, uuid4

from protocol.cross_node import OWNER, require
from protocol.s3 import restart as private_server
from . import catalog, commits, discovery, namespace_races, restart, worker_recovery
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


def inspect(node, data, trial, target):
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
        created = rest(node, ns + '/tables', 'POST', trial['payload'])
        table = node.load_table((ns, 'candidate'))
        data['created'] = str(table.metadata.table_uuid)
        require(data['created'] == created['metadata']['table-uuid'] != data['table_uuid']
                and table.properties.get(OWNER) == data['run_id'] and not table.snapshots()
                and table.location() == trial['payload']['location'], 'creation retry returned unrelated data')
        node.drop_table((ns, 'candidate'))
        require(not node.table_exists((ns, 'candidate')), 'cleanup left the retried table visible')
        commits.readback([node], data)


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
                        inspect(node, data, trial, target)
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
                call('POST', route, body=trial['payload'])
                call('GET', resource)
                call('DELETE', resource, 204)
                call('HEAD', resource, 404)
                call('GET', trace.table)
        return trace.at == len(history)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure):
        return False
