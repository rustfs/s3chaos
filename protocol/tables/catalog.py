"""Iceberg REST checks shared by the catalog and multi-node workloads."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
import json
import re
from time import time_ns
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import OWNER, origins, require
from .buckets import finish_mutation
from .smoke import SmokeFailure, check_table_target, http_observation, step, verify_rows, verify_snapshots


def operator_endpoints(values):
    """REST receipts retain only the host and port for each direct endpoint."""
    nodes = origins(values)
    require(len({urlsplit(node).netloc for node in nodes}) == len(nodes),
            'operators requires four distinct host and port pairs')
    return nodes


def response_receipt(response):
    headers = response.headers
    request_id = headers.get('x-amz-request-id') or headers.get('x-request-id') or headers.get('x-amzn-requestid')
    if not isinstance(request_id, str) or not re.fullmatch(r'[A-Za-z0-9._:/+=-]{1,128}', request_id):
        request_id = None
    receipt = {'status': response.status_code, 'request_id': request_id}
    if response.status_code >= 400:
        try:
            kind = response.json()['error']['type']
        except (ValueError, KeyError, TypeError):
            kind = None
        if isinstance(kind, str) and re.fullmatch(r'[A-Za-z]{1,60}Exception', kind):
            receipt['error_type'] = kind
    return receipt


def instrument(catalog, evidence):
    instrument_session(catalog._session, evidence)


def instrument_session(session, evidence):
    """Record signed REST exchanges without request bodies, tokens or response credentials."""
    def record(response, **kwargs):
        request = response.request
        uri = urlsplit(request.url)
        body = request.body or b''
        if isinstance(body, str):
            body = body.encode()
        evidence.append(dict(operation_id=uuid4().hex, node=uri.netloc, method=request.method, path=uri.path,
                             **response_receipt(response),
                             finished_ns=time_ns(), latency_us=int(response.elapsed.total_seconds() * 1e6),
                             request_sha256=sha256(body).hexdigest()))

    session.hooks['response'].append(record)


def rest(catalog, path, method='GET', payload=None, *, status=200, key=None, params=None, delegate=False,
         warehouse=False, raw=False):
    headers = {'X-Iceberg-Access-Delegation': 'vended-credentials' if delegate else None}
    if key:
        headers['Idempotency-Key'] = key
    scope = 'catalog' if warehouse else 'namespaces'
    url = f'{catalog.uri.rstrip("/")}/v1/{catalog.properties["prefix"]}/{scope}/{path}'
    # Backup imports must preserve the exact bytes of the exported artifact.
    if isinstance(payload, bytes):
        headers['Content-Type'] = 'application/json'
        body = {'data': payload}
    else:
        body = {'json': payload}
    with catalog._session.request(method, url, **body, headers=headers, params=params,
                                  allow_redirects=False, timeout=(5, 90)) as response:
        if response.status_code != status:
            raise SmokeFailure(f'{method} {path}: expected HTTP {status}, {http_observation(response)}',
                               dict(node=catalog.uri, method=method, path=path, **response_receipt(response)))
        if method != 'HEAD' and status != 204:
            return response.content if raw else response.json()


def load(catalog, state, name='events'):
    endpoint = catalog.uri.rstrip('/').removesuffix('/iceberg')
    table = check_table_target(catalog.load_table((state['namespace'], name)), endpoint, state['warehouse'])
    require(table.properties.get(OWNER) == state['run_id'] and str(table.metadata.table_uuid) == state['table_uuid']
            and table.location().rstrip('/') == state['location'], 'table ownership or location changed')
    return table


def verify_empty_child(catalog, child, original_uuid):
    """Resolve an ambiguous create only for the generated, empty child at its exact location."""
    from uuid import UUID

    if child.get('table_uuid'):
        table = load(catalog, child)
    else:
        namespace = child['namespace']
        require(catalog.load_namespace_properties(namespace).get(OWNER) == child['run_id'],
                'Cannot confirm the secondary namespace')
        endpoint = catalog.uri.rstrip('/').removesuffix('/iceberg')
        table = check_table_target(catalog.load_table((namespace, 'events')), endpoint, child['warehouse'])
        require(table.properties.get(OWNER) == child['run_id'] and table.location().rstrip('/') == child['location'],
                'Cannot confirm the secondary table')
    uid = str(table.metadata.table_uuid)
    require(str(UUID(uid)) == uid and uid != original_uuid and not table.snapshots(),
            'Expected an independent empty table')
    child['table_uuid'] = uid


def owned_metadata(table, state):
    """Only reuse metadata already returned for this run's registered events table."""
    owner = state['run_id']
    ns, bucket = state['namespace'], state['warehouse']
    location = f's3://{bucket}/test-{owner}/events'
    uri = urlsplit(table.metadata_location)
    parts = uri.path.split('/')
    require(re.fullmatch('[a-f0-9]{32}', owner) and ns == 's3chaos_' + owner
            and state['location'] == table.location().rstrip('/') == location
            and table.properties.get(OWNER) == owner and str(table.metadata.table_uuid) == state['table_uuid']
            and uri.scheme == 's3' and uri.netloc == bucket and not uri.query and not uri.fragment
            and not any(p in ('', '.', '..') or '%' in p or '\\' in p for p in parts[1:])
            and parts[-5:-1] == [ns, 'tables', 'events', 'metadata'] and parts[-1].endswith('.json'),
            'metadata source does not belong to the generated table')
    return table.metadata_location


def import_owned_table(catalog, state):
    """Import the same generated metadata twice and check the full table after both calls."""
    from pyiceberg.table.metadata import TableMetadataUtil

    target = state['namespace'], 'events'
    path = target[0] + '/tables/events/'
    original = load(catalog, state)
    pointer = owned_metadata(original, state)
    check_history(original, state)
    payload = {'metadata-location': pointer, 'properties': {OWNER: state['run_id']}}
    report = state['table_import'] = {'metadata_location': pointer, 'reads': []}
    catalog.drop_table(target)
    require(not catalog.table_exists(target) and catalog.list_tables(target[0]) == [], 'table still registered before import')
    first = None
    for _ in range(2):
        response = rest(catalog, path + 'catalog/import', 'POST', payload)
        loaded = load(catalog, state)
        info = rest(catalog, path + 'catalog/export')['table']
        require(owned_metadata(loaded, state) == response['metadata-location'] == pointer
                and TableMetadataUtil.parse_obj(response['metadata']) == original.metadata == loaded.metadata
                and info['table_bucket'] == state['warehouse'] and (info['namespace'], info['table']) == target
                and info['table_uuid'] == state['table_uuid'] and info['table_id'] and info['version_token']
                and info['generation'] > 0 and catalog.list_tables(target[0]) == [target],
                'catalog import changed the registered identity, metadata or inventory')
        check_history(loaded, state)
        report['reads'].append({'table_id': info['table_id'], 'generation': info['generation'],
                                'snapshot': loaded.current_snapshot().snapshot_id})
        if first is None:
            first = info
        else:
            require(info == first, 'repeating catalog import changed the catalog entry')
    report['status'] = 'passed'


def row_table(table, rows):
    import pyarrow as arrow

    return arrow.Table.from_pylist(rows, schema=table.schema().as_arrow())


def create(catalog, state):
    import pyarrow as arrow

    target = (state['namespace'], 'events')
    with finish_mutation():
        try:
            table = catalog.create_table(target, location=state['location'],
                                         schema=arrow.schema([('id', arrow.int64()), ('value', arrow.string())]),
                                         properties={OWNER: state['run_id'], 'commit.retry.num-retries': '0'})
        except (OSError, KeyboardInterrupt):
            # Recover ownership after a lost create response without converting the failure to success.
            if not state.get('table_uuid') and catalog.table_exists(target):
                verify_empty_child(catalog, state, original_uuid=None)
            raise
        state['table_uuid'] = str(table.metadata.table_uuid)
    return load(catalog, state)


def append(table, row):
    table.append(row_table(table, [row]))
    return table.current_snapshot().snapshot_id


def manifest_file(uri, location, identifier, metadata_location=None):
    """Accept a direct Avro child of this table's own or managed metadata directory."""
    if not isinstance(uri, str) or any(char in uri for char in ('%', '?', '#', '\\')):
        return False
    directory, _, name = uri.rpartition('/')
    if not re.fullmatch(r'[\w.-]+\.avro', name) or {'.', '..'}.intersection(directory.split('/')):
        return False
    root = urlsplit(location)
    if not root.path.startswith('/') or root.scheme not in ('', 'file', 's3') or (root.scheme == 's3') != bool(root.netloc):
        return False
    if directory == location.rstrip('/') + '/metadata':
        return True
    if root.scheme != 's3' or not isinstance(identifier, tuple) or len(identifier) != 2:
        return False
    namespace, table = identifier
    managed = (re.escape(f's3://{root.netloc}/.rustfs-table/warehouses/') + r'[\w-][\w.-]*/namespaces/'
               + re.escape(f'{namespace}/tables/{table}/metadata'))
    return (re.fullmatch(managed, directory) is not None
            and (metadata_location is None or metadata_location.rpartition('/')[0] == directory))


def inventory(table, snapshot_id):
    """Traverse the snapshot's manifest list and independently verify each planned data file."""
    snapshot = table.snapshot_by_id(snapshot_id)
    prefix = table.location().rstrip('/') + '/'
    require(snapshot and manifest_file(snapshot.manifest_list, prefix, table.name(), table.metadata_location),
            'missing or misplaced manifest list')
    manifests = snapshot.manifests(table.io)
    require(manifests and all(manifest_file(m.manifest_path, prefix, table.name(), table.metadata_location) and
                              len(table.io.new_input(m.manifest_path)) == m.manifest_length for m in manifests),
            'missing, misplaced or truncated manifest')
    files = {}
    for task in table.scan(snapshot_id=snapshot_id).plan_files():
        data = task.file
        path = data.file_path
        require(path.startswith(prefix) and path not in files, 'misplaced or duplicate data file')
        require(len(table.io.new_input(path)) == data.file_size_in_bytes, 'incorrect data file length')
        files[path] = data.record_count
    return files


def check_history(table, state):
    history = state['history']
    ids = [s['id'] for s in history]
    require(len(ids) == len(set(ids)) and ids, 'duplicate or missing expected snapshot')
    verify_snapshots(table, state['table_uuid'], {s['id']: s['parent'] for s in history}, ids[-1])
    def verify(snapshot):
        sid = snapshot['id']
        try:
            with step(f'snapshot {sid} manifest and data file inventory'):
                files = inventory(table, sid)
            with step(f'snapshot {sid} historical Parquet scan'):
                verify_rows(table, snapshot['rows'], sid)
        except SmokeFailure as exc:
            exc.evidence['snapshot_id'] = sid
            raise
        require(sum(files.values()) == len(snapshot['rows']), 'manifest row count differs from expected rows')
        if 'files' in snapshot:
            require(files == snapshot['files'], 'data file inventory changed for an immutable snapshot')
        else:
            snapshot['files'] = files

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(verify, history))
    with step(f'current snapshot {ids[-1]} Parquet scan'):
        verify_rows(table, history[-1]['rows'])


def remember(state, snapshot_id, rows):
    history = state['history']
    require(type(snapshot_id) is int and snapshot_id > 0 and all(s['id'] != snapshot_id for s in history),
            'duplicate or invalid commit snapshot')
    history.append(dict(id=snapshot_id, parent=history[-1]['id'] if history else None, rows=sorted(rows, key=lambda r: r['id'])))


def properties_and_views(catalog, state):
    ns = state['namespace']
    before = catalog.load_namespace_properties(ns)
    change = {'updates': {'stage': 'updated'}, 'removals': ['initial']}
    changed = rest(catalog, ns + '/properties', 'POST', change)
    require(changed.get('updated') == ['stage'] and changed.get('removed') == ['initial'], 'wrong property update response')
    rest(catalog, ns + '/properties', 'POST', {'updates': {'stage': 'invalid'}, 'removals': ['stage']}, status=422)
    del before['initial']
    require(catalog.load_namespace_properties(ns) == {**before, 'stage': 'updated'}, 'namespace properties differ')
    require((ns,) in catalog.list_namespaces(), 'namespace missing from listing')
    rest(catalog, ns, 'HEAD', status=204)

    def version(number):
        return {'version-id': number, 'schema-id': 0, 'timestamp-ms': time_ns() // 1_000_000,
                'summary': {'operation': 'replace'}, 'default-namespace': [ns],
                'representations': [{'type': 'sql', 'dialect': 'spark', 'sql': f'SELECT CAST({number} AS BIGINT) AS id'}]}

    views = ns + '/views'
    names = ['view_a', 'view_b']
    for name in names:
        rest(catalog, views, 'POST', {'name': name, 'schema': {'schema-id': 0, 'type': 'struct',
             'fields': [{'id': 1, 'name': 'id', 'type': 'long', 'required': True}]},
             'properties': {OWNER: state['run_id']}, 'view-version': version(1)})
    page = rest(catalog, views, params={'pageSize': 1})
    token = page.get('next-page-token')
    require(isinstance(token, str) and token and len(page['identifiers']) == 1, 'incomplete view cursor')
    last = rest(catalog, views, params={'pageSize': 1, 'pageToken': token})
    require(not last.get('next-page-token') and sorted((v['namespace'], v['name'])
            for v in page['identifiers'] + last['identifiers']) == [([ns], name) for name in names],
            'view listing lost or duplicated an identifier')
    for name in names:
        path = views + '/' + name
        rest(catalog, path, 'HEAD', status=204)
        prior = rest(catalog, path)
        update = version(2)
        rest(catalog, path, 'POST', {'updates': [{'action': 'add-view-version', 'view-version': update},
                                                {'action': 'set-current-view-version', 'view-version-id': 2}]})
        saved = rest(catalog, path)
        old, new = prior['metadata'], saved['metadata']
        require(saved['metadata-location'] != prior['metadata-location'] and old['view-uuid'] == new['view-uuid']
                and old['current-version-id'] == 1 and new['current-version-id'] == 2
                and new['versions'] == old['versions'] + [update], 'view replacement changed version history')
        rest(catalog, path, 'DELETE', status=204)
        rest(catalog, path, 'HEAD', status=404)
    state['views'] = names


def credentials(catalog, table, state, required):
    path = state['namespace'] + '/tables/events'
    loaded = rest(catalog, path)
    require(not loaded.get('storage-credentials') and 's3.secret-access-key' not in loaded['config'],
            'LoadTable sent credentials without delegation')
    result = rest(catalog, path + '/credentials')
    config, entries = result['config'], result['storage-credentials']
    if not entries:
        require(not required and config['rustfs.credential-vending'] == 'unsupported'
                and config['rustfs.credential-mode'] == 'client-provided-s3-credentials-required'
                and config['rustfs.credential-vending-reason'] == 'credential-vending-disabled',
                'missing required table credentials or unexpected fallback')
        state['credentials'] = 'disabled'
        return

    import boto3
    from botocore.config import Config
    from botocore.exceptions import ClientError

    selected = rest(catalog, path, delegate=True)
    require({e['prefix'] for e in selected['storage-credentials']} == {e['prefix'] for e in entries},
            'LoadTable delegation scopes differ from the credentials endpoint')
    scope = state['location'] + '/'
    require(config['rustfs.credential-scope-prefix'] == scope and len(entries) == 2
            and {e['prefix'] for e in entries} == {scope, table.metadata_location}, 'unexpected credential scopes')
    for entry in entries:
        cfg = entry['config']
        require(cfg['rustfs.credential-scope-prefix'] == entry['prefix']
                and int(cfg['rustfs.credential-expiration-unix-seconds']) > time_ns() // 1_000_000_000
                and all(cfg[k] for k in ('s3.access-key-id', 's3.secret-access-key', 's3.session-token')),
                'credential scope, contents or expiration differs')
    cfg = next(e['config'] for e in entries if e['prefix'] == scope)
    with closing(boto3.client('s3', endpoint_url=state['endpoints'][0], region_name=state['region'],
                 aws_access_key_id=cfg['s3.access-key-id'], aws_secret_access_key=cfg['s3.secret-access-key'],
                 aws_session_token=cfg['s3.session-token'], config=Config(s3={'addressing_style': 'path'},
                 retries={'total_max_attempts': 1}))) as s3:
        path = next(iter(state['history'][0]['files']))
        response = s3.get_object(Bucket=state['warehouse'], Key=urlsplit(path).path[1:])
        with closing(response['Body']) as stream:
            require(stream.read(4) == b'PAR1', 'scoped read did not return Parquet')
        response = s3.get_object(Bucket=state['warehouse'], Key=urlsplit(table.metadata_location).path[1:])
        with closing(response['Body']) as stream:
            metadata = json.load(stream)
            require(metadata['table-uuid'] == state['table_uuid']
                    and metadata['current-snapshot-id'] == state['history'][-1]['id'], 'credential read stale metadata')
        probe = {'Bucket': state['warehouse'], 'Key': urlsplit(scope).path[1:] + 'credential-probe'}
        s3.put_object(**probe, Body=b'fixture')
        try:
            with closing(s3.get_object(**probe)['Body']) as stream:
                require(stream.read() == b'fixture', 'scoped put returned incorrect content')
        finally:
            s3.delete_object(**probe)
        try:
            s3.get_object(Bucket=state['warehouse'], Key=state['control'])
        except ClientError as exc:
            require(exc.response['ResponseMetadata']['HTTPStatusCode'] == 403
                    and exc.response['Error']['Code'] == 'AccessDenied', 'unexpected scope rejection')
        else:
            require(False, 'table credential could read the unrelated control object')
    state['credentials'] = 'scoped-data-and-metadata-read-write-and-denial'


COMPACTION = {'target-file-size-bytes': 16 << 20, 'small-file-threshold-bytes': 4 << 20,
              'min-input-files': 2, 'max-rewrite-bytes-per-job': 64 << 20}
EXPIRATION_REQUEST = {'snapshot-expiration': {'min-snapshots-to-keep': 1, 'max-snapshot-age-ms': 1},
                      'commit-snapshot-expiration': True}
COMPACTION_REQUEST = {'compaction': COMPACTION, 'commit-compaction': True}


def maintenance(catalog, state):
    path = state['namespace'] + '/tables/events/maintenance/metadata'
    history = state['history']
    before, current = history[-2:]
    shared = set(before['files']).intersection(current['files'])
    require(shared, 'expiration test needs a data file used by both snapshots')
    expired = rest(catalog, path, 'POST', EXPIRATION_REQUEST)['snapshot-expiration']
    require(expired['expired_snapshot_ids'] == [before['id']] and expired['committed_metadata_location'],
            'snapshot expiration unexpectedly skipped or changed snapshots')
    history.remove(before)
    state['expired_snapshot'] = before
    table = load(catalog, state)
    check_history(table, state)
    require(table.snapshot_by_id(before['id']) is None, 'expired snapshot remains accessible')
    state['shared_files_retained'] = sorted(shared)
    compact = rest(catalog, path, 'POST', COMPACTION_REQUEST)['compaction']
    require(compact['rewrite_group_count'] > 0 and compact['committed-metadata-location'], 'no committed compaction')
    table = load(catalog, state)
    manifest = table.current_snapshot().manifest_list
    state['compaction_manifest_list'] = manifest
    state['compaction_manifest_scheme'] = (urlsplit(manifest).scheme or 'relative') if manifest else 'missing'
    remember(state, table.current_snapshot().snapshot_id, current['rows'])
    check_history(table, state)
    require(len(history[-1]['files']) < len(current['files']), 'compaction did not reduce data file count')
    state['compaction'] = {'files_before': len(current['files']), 'files_after': len(history[-1]['files'])}


def seed_rows(state):
    # File isolation checks need distinct Parquet contents even for same-name tables.
    prefix = f"{state['warehouse']}_{state['namespace']}_event" if state.get('case') in ('scope', 'disaster-recovery') else 'event'
    return [{'id': i, 'value': f'{prefix}_{i}'} for i in (1, 2)]


def seed(catalog, state, *, capture_revision=None):
    table = create(catalog, state)
    if capture_revision:
        capture_revision(table, state)
    for row in seed_rows(state):
        remember(state, append(table, row), (state['history'][-1]['rows'] if state['history'] else []) + [row])
        if capture_revision:
            capture_revision(table, state)
    check_history(load(catalog, state), state)


def lifecycle(catalog, state, blocked_delete, required):
    ns = state['namespace']
    if blocked_delete:
        blocked_delete()
    properties_and_views(catalog, state)
    seed(catalog, state)
    if blocked_delete:
        blocked_delete()
    table = load(catalog, state)
    require(catalog.table_exists((ns, 'events')), 'created table missing from HEAD')
    check_history(table, state)
    from protocol.cross_node import client
    with closing(client('s3', state['endpoints'][0], state)) as s3:
        s3.put_object(Bucket=state['warehouse'], Key=state['control'], Body=b'unrelated')
    credentials(catalog, table, state, required)
    target, renamed = (ns, 'events'), (ns, 'renamed')
    pointer = table.metadata_location
    catalog.drop_table(target)
    require(not catalog.table_exists(target), 'drop left a registered table')
    catalog.register_table(target, pointer)
    require(load(catalog, state).metadata_location == pointer, 'RegisterTable changed the metadata pointer')
    import_owned_table(catalog, state)
    catalog.rename_table(target, renamed)
    require(not catalog.table_exists(target) and catalog.list_tables(ns) == [renamed], 'rename changed catalog inventory')
    check_history(load(catalog, state, 'renamed'), state)
    catalog.rename_table(renamed, target)
    check_history(load(catalog, state), state)
    table = load(catalog, state)
    retained = table.current_snapshot().snapshot_id
    table.manage_snapshots().create_tag(retained, 'retained').create_branch(retained, 'audit').commit()
    table.update_spec().add_identity('id').commit()
    table = load(catalog, state)
    row = {'id': 3, 'value': 'partitioned'}
    remember(state, append(table, row), state['history'][-1]['rows'] + [row])
    table = load(catalog, state)
    require(len(table.specs()) == 2 and table.spec().fields[0].source_id == table.schema().find_field('id').field_id,
            'partition evolution changed the source field identity')
    for name, kind in [('retained', 'tag'), ('audit', 'branch')]:
        ref = table.refs()[name]
        require(ref.snapshot_ref_type == kind and ref.snapshot_id == retained, 'snapshot reference moved')
    check_history(table, state)
    state['partition_spec_id'] = table.spec().spec_id
