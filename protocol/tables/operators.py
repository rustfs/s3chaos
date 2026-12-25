"""Four-node checks for RustFS catalog administration in an exclusive test warehouse."""

from base64 import b64encode
from contextlib import closing, contextmanager
from hashlib import sha256
import json
import re

from protocol.cross_node import OWNER, client, require
from . import commits, extensions
from .buckets import check_status, finish_mutation
from .catalog import load, owned_metadata, rest, seed
from .smoke import SmokeFailure, step


def preflight(nodes):
    for node in nodes:
        require(node.list_namespaces() == [], 'operators requires an empty, exclusive test warehouse')
        require(rest(node, 'directory', warehouse=True)['phase'] is None, 'warehouse directory already active')


def uncertain_outcome(exc):
    return isinstance(exc, (OSError, KeyboardInterrupt)) or (
        isinstance(exc, SmokeFailure) and exc.evidence.get('status') in (408, 504))


@contextmanager
def managed_resource(state, name, remove):
    """Finish in-flight writes before cleanup and retain ambiguous outcomes after transport failures."""
    cleanup = state.setdefault('operator_cleanup', {})
    cleanup[name] = 'pending'
    uncertain = failed = False

    def mutate(operation, *args, **kwargs):
        nonlocal uncertain
        with finish_mutation():
            try:
                return operation(*args, **kwargs)
            except (Exception, KeyboardInterrupt) as exc:
                # A timed-out write can publish after an immediate absence check.
                uncertain = uncertain_outcome(exc)
                raise

    try:
        yield mutate
    except (Exception, KeyboardInterrupt):
        failed = True
        raise
    finally:
        with finish_mutation():
            try:
                remove()
            except (Exception, KeyboardInterrupt) as exc:
                cleanup[name] = 'pending' if uncertain_outcome(exc) else 'failed'
                state['operator_cleanup_failure'] = str(exc) if isinstance(exc, SmokeFailure) else type(exc).__name__
                if not failed or isinstance(exc, KeyboardInterrupt):
                    raise
            else:
                if not uncertain:
                    cleanup[name] = 'passed'


def cleanup_status(state):
    results = state.get('operator_cleanup', {}).values()
    if 'failed' in results:
        return 'failed'
    return 'passed' if all(s in ('passed', 'not_run') for s in results) else 'pending'


def indexes(nodes, state, directory):
    first, second, third, fourth = nodes
    ns = state['namespace']

    def verify_visible(node):
        require(node.list_tables(ns) == [(ns, 'events')], 'index maintenance changed table inventory')
        for peer in nodes:
            require(peer.table_exists((ns, 'events')), 'indexed table missing from HEAD')
        commits.readback(nodes, state)

    before = owned_metadata(load(first, state), state)
    for node in (first, second):
        rest(node, 'warehouse-index/backfill', 'POST', warehouse=True, status=204)
        require(owned_metadata(load(third, state), state) == before, 'backfill changed the metadata location')

    if directory:
        scans = state['directory_scans'] = []

        def disable():
            disabled = rest(fourth, 'directory', 'DELETE', warehouse=True)
            require(disabled['phase'] is None and rest(first, 'directory', warehouse=True)['phase'] is None,
                    'directory remained active after rollback')

        # Cancel an in-progress build, then rebuild to completion on different nodes.
        for cancel in (True, False):
            with managed_resource(state, 'directory', disable) as mutate:
                started = mutate(rest, first, 'directory', 'POST', warehouse=True)
                require(started['phase'] == 'building' and started['scanned_objects'] == 0
                        and rest(second, 'directory', warehouse=True)['phase'] == 'building',
                        'directory activation did not enter the building phase')
                if not cancel:
                    for i in range(32):
                        progress = mutate(rest, nodes[(i + 1) % len(nodes)], 'directory', 'POST', warehouse=True)
                        scans.append(progress['scanned_objects'])
                        require(progress['phase'] in ('building', 'ready') and 0 <= scans[-1] <= 128,
                                'invalid directory progress')
                        if progress['phase'] == 'ready':
                            break
                    require(sum(scans) > 0 and rest(third, 'directory', warehouse=True)['phase'] == 'ready',
                            'directory did not finish scanning the populated warehouse')
                    verify_visible(fourth)
    verify_visible(second)


def capture_revision(table, state):
    """RustFS allows S3 reads of a reserved metadata file only while it is the active pointer."""
    uri = owned_metadata(table, state)
    bucket = state['warehouse']
    revisions = state.setdefault('metadata_revisions', {})
    require(uri not in revisions, 'metadata commit reused a previous file')
    with closing(client('s3', state['endpoints'][0], state)) as s3:
        reply = s3.get_object(Bucket=bucket, Key=uri.removeprefix(f's3://{bucket}/'))
        with closing(reply['Body']) as stream:
            body = stream.read()
    require(len(body) == reply['ContentLength'] and json.loads(body)['table-uuid'] == state['table_uuid'],
            'current metadata is truncated or belongs to another table')
    revisions[uri] = {'size_bytes': len(body), 'sha256': sha256(body).hexdigest()}
    return body


def backup_files(table, state):
    current = owned_metadata(table, state)
    revisions = state['metadata_revisions']
    expected = {current: 'TABLE_METADATA'}
    expected.update({entry.metadata_file: 'TABLE_METADATA' for entry in table.metadata.metadata_log})
    require(len(revisions) == 4 and revisions.keys() == expected.keys(), 'metadata history differs from captured revisions')
    prefixes = (current.rsplit('/', 1)[0] + '/', state['location'] + '/')

    def owned_file(uri):
        return isinstance(uri, str) and uri.startswith(prefixes) and not any(s in uri for s in ('..', '%', '\\', '?', '#'))

    for snapshot in state['history']:
        saved = table.snapshot_by_id(snapshot['id'])
        require(owned_file(saved.manifest_list), 'manifest list outside the generated table')
        expected[saved.manifest_list] = 'MANIFEST_LIST'
        expected.update({m.manifest_path: 'MANIFEST_FILE' for m in saved.manifests(table.io)})
        expected.update({path: 'DATA_FILE' for path in snapshot['files']})
    require(all(owned_file(uri) for uri in expected), 'backup file outside generated table')
    return expected


def backup_inventory(artifact, report, table, state):
    """Compare the v2 backup with an independent traversal of the generated Iceberg snapshots."""
    bucket = state['warehouse']
    require(artifact['version'] == report['source_snapshot_version'] == 2
            and artifact['table_bucket'] == report['table_bucket'] == bucket
            and artifact['backup_id'] == report['backup_id'] and re.fullmatch('[a-f0-9]{64}', report['backup_id'])
            and artifact['source_catalog_etag'] == report['catalog_fingerprint'] == report['source_snapshot_etag']
            and artifact['created_at'] == report['created_at'] and report['status'] == 'CREATED',
            'backup identity differs from the creation receipt')
    objects = artifact['objects']
    refs = artifact['references']
    require(len({(o['bucket'], o['object']) for o in objects}) == len(objects) == report['object_count'] > 0
            and len({r['object'] for r in refs}) == len(refs) == report['verified_object_count'] > 0
            and sum(r['size_bytes'] for r in refs) == report['verified_bytes'], 'inconsistent backup inventory totals')
    for obj in objects:
        require(isinstance(obj['data'], list) and len(obj['data']) == obj['size_bytes'] <= 16 << 20,
                'invalid embedded backup object size')
        body = bytes(obj['data'])
        require(sha256(body).hexdigest() == obj['sha256'], 'embedded backup object failed verification')
    current = owned_metadata(table, state)
    expected = backup_files(table, state)
    revisions = state['metadata_revisions']
    actual = {f"s3://{r['bucket']}/{r['object']}": r for r in refs}
    require({uri: ref['kind'] for uri, ref in actual.items()} == expected
            and [o['object'] for o in objects if o['bucket'] == bucket] == [actual[current]['object']],
            'backup omitted or added Iceberg files')
    for uri, ref in actual.items():
        if uri in revisions:
            require(all(ref[k] == revisions[uri][k] for k in ('size_bytes', 'sha256')),
                    'backup metadata differs from the captured revision')
            if uri == current:
                embedded, = [o for o in objects if o['bucket'] == bucket]
                require(embedded['sha256'] == ref['sha256'], 'embedded metadata differs from the current file')
            continue
        with table.io.new_input(uri).open() as stream:
            body = stream.read()
        require(len(body) == ref['size_bytes'] and sha256(body).hexdigest() == ref['sha256'],
                'backup reference differs from the original file')
    return actual


def require_absent(s3, bucket, key):
    from botocore.exceptions import ClientError

    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        check_status(exc.response, 404, 'HeadObject')
        return
    raise SmokeFailure('unexpected object in the generated table data directory')


def prepare(nodes, table, state, identity, inventory):
    # Only this run's immutable first Parquet file is eligible for the repair exercise.
    uri, = state['history'][0]['files']
    require(re.fullmatch(re.escape(state['location']) + r'/data/[\w.-]+\.parquet', uri),
            'repair target is outside the fixture')
    ref = inventory[uri]
    with table.io.new_input(uri).open() as stream:
        body = stream.read()
    require(ref['kind'] == 'DATA_FILE' and ref['object'] == uri.removeprefix(f"s3://{state['warehouse']}/")
            and sha256(body).hexdigest() == ref['sha256'], 'repair target differs from verified inventory')
    request = {**identity, 'object': ref['object'], 'data-base64': b64encode(body).decode('ascii')}
    bucket = state['warehouse']
    probe = f"{state['location']}/data/unlisted-{state['run_id']}.parquet"
    require(probe not in inventory, 'unlisted preparation probe is in the backup inventory')
    key = probe.removeprefix(f's3://{bucket}/')
    # A vended table session lacks ListBucket, so it cannot prove absence with a 404.
    with closing(client('s3', state['endpoints'][0], state)) as s3:
        require_absent(s3, bucket, key)
        rejected = rest(nodes[1], 'backup/prepare', 'POST', {**request, 'object': key}, warehouse=True, status=400)
        require(rejected['error']['type'] == 'BadRequestException', 'unlisted preparation returned the wrong error')
        require_absent(s3, bucket, key)
        check_status(s3.delete_object(Bucket=bucket, Key=ref['object']), 204, 'DeleteObject')
        require_absent(s3, bucket, ref['object'])
    for node, status in zip(nodes[2:], ('PREPARED', 'ALREADY_PRESENT'), strict=True):
        result = rest(node, 'backup/prepare', 'POST', request, warehouse=True)
        require(result['status'] == status and result['table_bucket'] == state['warehouse']
                and result['backup_id'] == identity['backup-id']
                and all(result[k] == ref[k] for k in ('object', 'size_bytes', 'sha256')),
                'backup preparation receipt differs from the file inventory')
        with table.io.new_input(uri).open() as stream:
            require(stream.read() == body, 'repaired Parquet file differs from original bytes')
    return {key: ref[key] for key in ('object', 'size_bytes', 'sha256')}


def backup(nodes, state):
    first, second, third, fourth = nodes
    witness = state['namespace'] + '_restore'
    props = {OWNER: state['run_id'], 'purpose': 'restore'}

    def remove_witness():
        require(first.load_namespace_properties(witness) == props, 'restore namespace ownership changed')
        first.drop_namespace(witness)
        require(not first.namespace_exists(witness), 'restore namespace still present after drop')

    def cleanup_witness():
        if first.namespace_exists(witness):
            remove_witness()

    with managed_resource(state, 'witness', cleanup_witness) as mutate:
        mutate(first.create_namespace, witness, props)
        created = rest(first, 'backup', 'POST', {}, warehouse=True)
        identity = {'backup-id': created['backup_id']}
        artifact = rest(second, 'backup/export', 'POST', identity, warehouse=True, raw=True)
        with commits.loaded(first, state) as table:
            inventory = backup_inventory(json.loads(artifact), created, table, state)
            report = state['backup'] = {k: created[k] for k in (
                'backup_id', 'object_count', 'verified_object_count', 'verified_bytes', 'catalog_fingerprint')}
            report['artifact_sha256'] = sha256(artifact).hexdigest()
            mutate(remove_witness)
            # Import and file preparation must leave the missing namespace unpublished.
            rejected = rest(third, 'backup/import', 'POST', artifact[:-1], warehouse=True, status=400)
            require(rejected['error']['type'] == 'BadRequestException', 'incomplete backup returned the wrong error')
            for node in (third, fourth):
                imported = rest(node, 'backup/import', 'POST', artifact, warehouse=True)
                require(imported == dict(created, status='ALREADY_PRESENT') and not node.namespace_exists(witness),
                        'repeat import changed the artifact or published the catalog')
            require(rest(first, 'backup/export', 'POST', identity, warehouse=True, raw=True) == artifact,
                    'saved backup bytes changed after import')
            report['prepared'] = mutate(prepare, nodes, table, state, identity, inventory)
            require(not fourth.namespace_exists(witness), 'file preparation published the catalog')
        request = {**identity, 'restore-id': state['run_id'], 'allow-replace': False}
        receipt = mutate(rest, second, 'restore', 'POST', request, warehouse=True)
        require(receipt['status'] == 'RESTORED' and receipt['restored_snapshot_etag'] == created['catalog_fingerprint']
                and receipt['previous_snapshot_etag'] != receipt['restored_snapshot_etag']
                and all(receipt[k] == created[k] for k in ('backup_id', 'table_bucket', 'object_count',
                                                           'maintenance_object_count')), 'incorrect restore receipt')
        replay = mutate(rest, third, 'restore', 'POST', request, warehouse=True)
        require(replay == dict(receipt, status='ALREADY_RESTORED'), 'duplicate restore changed the original receipt')
        for node in nodes:
            require(node.load_namespace_properties(witness) == props, 'restored namespace differs from backup')
            refs = rest(node, state['namespace'] + '/tables/events/refs')['refs']
            for key, kind, snapshot in zip(('retained', 'audit'), ('tag', 'branch'), state['history'], strict=True):
                require(refs[key]['type'] == kind and refs[key]['snapshot-id'] == snapshot['id'],
                        'restored reference changed')
        commits.readback(nodes, state)
        report['restored_fingerprint'] = replay['restored_snapshot_etag']


def bridge(nodes, state):
    from pyiceberg.table.metadata import TableMetadataUtil

    first, second, third, fourth = nodes
    path = state['namespace'] + '/tables/events/'
    external = path + 'catalog/external'
    original = load(first, state)
    current = owned_metadata(original, state)
    with original.transaction() as txn:
        txn.set_properties({'s3chaos-source': state['run_id']})
    candidate = load(first, state)
    require(candidate.metadata.properties.get('s3chaos-source') == state['run_id'],
            'external source revision is missing the committed property')
    location = owned_metadata(candidate, state)
    pointer = rest(first, path + 'metadata-location')
    require(pointer['metadata-location'] == location and current != location, 'missing external source revision')
    rest(first, path + 'catalog/rollback', 'POST', {'metadata-location': current, 'version-token': pointer['version-token']})
    base = rest(second, path + 'metadata-location')
    require(base['metadata-location'] == current and base['version-token'] != pointer['version-token'],
            'original metadata was not restored before sync')
    source = {'catalog': 'glue', 'external-namespace': state['namespace'], 'external-table': 'events',
              'external-table-uuid': state['table_uuid'], 'metadata-location': location}
    source_key = location.removeprefix(f"s3://{state['warehouse']}/")
    for node in (first, second):
        saved = rest(node, external, 'PUT', source)
        require(saved['status'] == 'bridge-configured' and saved == rest(third, external)
                and saved['bridge']['metadata-location'] == source_key
                and all(saved['bridge'][k] == source[k] for k in source if k != 'metadata-location')
                and rest(fourth, path + 'metadata-location') == base, 'bridge registration changed table state')
    request = {**source, 'expected-metadata-location': current, 'expected-version-token': base['version-token']}
    synced = rest(third, external + '/sync', 'POST', request)
    after = rest(fourth, path + 'metadata-location')
    require(synced['action'] == 'committed' and synced['table']['metadata-location'] == after['metadata-location'] == location
            and TableMetadataUtil.parse_obj(synced['table']['metadata']) == candidate.metadata
            and after['generation'] == base['generation'] + 1 and after['version-token'] != base['version-token']
            and synced['bridge']['bridge']['last-sync-status'] == 'synced'
            and synced['bridge']['bridge']['last-synced-metadata-location'] == source_key,
            'external sync did not publish the revision')
    rejected = rest(first, external + '/sync', 'POST', request, status=409)
    require(rejected['error']['type'] == 'CommitFailedException' and rest(second, path + 'metadata-location') == after
            and rest(fourth, external) == synced['bridge'] and load(first, state).metadata == candidate.metadata,
            'stale sync changed the committed metadata or bridge')
    state['bridge'] = {'before': current, 'after': location, 'generation': base['generation'],
                       'synced_generation': after['generation']}
    commits.readback(nodes, state)


def run(nodes, state, directory):
    state['operator_cleanup'] = {'directory': 'not_run', 'witness': 'not_run'}
    first = nodes[0]
    with step('seed operator test snapshots'):
        seed(first, state, capture_revision=capture_revision)
        table = load(first, state)
        refs = table.manage_snapshots().create_tag(state['history'][0]['id'], 'retained')
        refs.create_branch(state['history'][1]['id'], 'audit').commit()
        capture_revision(table, state)
    with step('warehouse index and directory'):
        indexes(nodes, state, directory)
    with step('warehouse backup and restore'):
        backup(nodes, state)
    with step('external catalog registration and sync'):
        bridge(nodes, state)
    with step('completed worker heartbeat'):
        target = state['namespace'] + '/tables/events/'
        config = rest(first, target + 'maintenance/config')
        config.update({'background-enabled': False, 'delete-enabled': False, 'worker-paused': True})
        extensions.dry_run(first, target, state, config)
        job_path = target + 'maintenance/jobs/' + state['maintenance_job']['job']
        finished = rest(nodes[1], job_path)
        job = finished['job']
        require(job['status'] == 'SUCCESSFUL' and isinstance(job['lease_id'], str) and job['lease_id'].strip()
                and job['worker_id'] == 'check-' + state['run_id'] + '-worker', 'missing completed worker lease')
        heartbeat = {'lease-id': job['lease_id'], 'worker-id': job['worker_id']}
        expected = sha256(json.dumps(heartbeat).encode()).hexdigest()
        rejected = rest(nodes[2], job_path + '/heartbeat', 'POST', heartbeat, status=409)
        require(state['requests'][-1]['request_sha256'] == expected, 'heartbeat did not use the completed lease')
        require(rejected['error']['type'] == 'CommitFailedException' and rest(nodes[3], job_path) == finished,
                'late heartbeat changed a completed job')
        state['maintenance_job'].update(late_heartbeat=409, heartbeat_sha256=expected)
        commits.readback(nodes, state)
