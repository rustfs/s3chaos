"""RustFS extensions to the Iceberg REST catalog, including restricted operator routes."""

import os
import re

from protocol.cross_node import require
from .catalog import check_history, load, owned_metadata, rest
from .smoke import http_observation


# Paths relative to /iceberg/v1. Keep in sync with table_catalog/routes.rs.
# Use only a dedicated, generated bucket for the administrative permission checks.
OPERATOR_ROUTES = {
    'buckets/{w}': 'GET PUT DELETE',
    '{w}/catalog/directory': 'GET POST DELETE',
    '{w}/catalog/backup': 'POST',
    '{w}/catalog/backup/export': 'POST',
    '{w}/catalog/backup/import': 'POST',
    '{w}/catalog/backup/prepare': 'POST',
    '{w}/catalog/restore': 'POST',
    '{w}/catalog/warehouse-index/backfill': 'POST',
    '{t}/refs': 'GET',
    '{t}/refs/audit': 'PUT DELETE',
    '{t}/metadata-location': 'GET PUT',
    '{t}/maintenance/metadata': 'POST',
    '{t}/maintenance/config': 'GET PUT',
    '{t}/maintenance/jobs/fixture': 'GET',
    '{t}/maintenance/scheduler': 'GET',
    '{t}/maintenance/scheduler/run': 'POST',
    '{t}/maintenance/worker/run': 'POST',
    '{t}/maintenance/jobs/fixture/heartbeat': 'POST',
    '{t}/maintenance/jobs/fixture/quarantine': 'POST',
    '{t}/catalog/export': 'GET',
    '{t}/catalog/import': 'POST',
    '{t}/catalog/external': 'GET PUT',
    '{t}/catalog/external/sync': 'POST',
    '{t}/catalog/diagnostics': 'GET',
    '{t}/catalog/recovery': 'POST',
    '{t}/catalog/rollback': 'POST',
}


def restricted_routes(state):
    """Check that a dedicated principal with no admin permissions cannot use operator APIs."""
    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    import requests

    w = state['warehouse']
    require(w == 'table-test-' + state['run_id'], 'operator checks require a disposable bucket')
    creds = Credentials(os.environ['S3CHAOS_TABLE_DENIED_ACCESS_KEY_ID'],
                        os.environ['S3CHAOS_TABLE_DENIED_SECRET_ACCESS_KEY'],
                        os.environ.get('S3CHAOS_TABLE_DENIED_SESSION_TOKEN'))
    t = f'{w}/namespaces/{state["namespace"]}/tables/events'
    checks = state['operator_checks'] = []
    with requests.Session() as session:
        session.trust_env = False
        for path, methods in OPERATOR_ROUTES.items():
            for method in methods.split():
                url = state['endpoints'][0] + '/iceberg/v1/' + path.format(w=w, t=t)
                req = AWSRequest(method=method, url=url, data=b'{}' if method in ('PUT', 'POST') else b'',
                                 headers={'Content-Type': 'application/json'})
                S3SigV4Auth(creds, 's3', state['region']).add_auth(req)
                with session.request(method, url, data=req.data, headers=dict(req.headers),
                                     timeout=(5, 20), allow_redirects=False) as response:
                    checks.append({'route': method + ' ' + path, 'status': response.status_code,
                                   'request_id': response.headers.get('x-amz-request-id')})
                    require(response.status_code == 403, f'{method} {path} expected 403, {http_observation(response)}')
                    error = response.json()['error']
                    require(error['type'] == 'ForbiddenException' and error['code'] == 403
                            and 'signature' not in error['message'].lower(),
                            f'{method} {path} missing Iceberg ForbiddenException')


def bucket_toggle(catalog, state):
    name = state['warehouse']
    require(name == 'table-test-' + state['run_id'], 'bucket toggle requires generated bucket')
    url = f'{catalog.uri.rstrip("/")}/v1/buckets/{name}'

    def configure(method, enabled):
        with catalog._session.request(method, url, allow_redirects=False, timeout=(5, 20)) as reply:
            require(reply.status_code == 200, f'bucket toggle {method}: {http_observation(reply)}')
            config = reply.json()
            require(config['enabled'] is enabled and config['table-bucket'] == name and config['warehouse'] == name,
                    'bucket enablement or identity mismatch')

    configure('GET', True)
    try:
        configure('DELETE', False)
        configure('GET', False)
    finally:
        configure('PUT', True)
    configure('GET', True)
    state['enabled_transitions'] = [True, False, True]


def dry_run(catalog, target, state, config):
    scheduler = 'check-' + state['run_id']
    path = target + 'maintenance/'
    active = dict(config, **{'background-enabled': True, 'worker-paused': False})
    try:
        rest(catalog, path + 'config', 'PUT', active)
        scheduled = rest(catalog, path + 'scheduler/run', 'POST', {'scheduler-id': scheduler})
        job = scheduled['report']['job']
        identifier = job.get('job-id') or job.get('job_id')
        require(re.fullmatch(r'[A-Za-z0-9_-]+', identifier) and job['scheduler-id'] == scheduler
                and job['operation'] == 'DRY_RUN' and job['status'] == scheduled['scheduler']['status'] == 'QUEUED',
                'worker scheduler changed job identity or operation')
        job_path = path + 'jobs/' + identifier
        inspection = rest(catalog, job_path + '/quarantine', 'POST', {'action': 'INSPECT'})
        require(inspection['action'] == 'INSPECT' and inspection['report']['job'] == job
                and rest(catalog, job_path)['job'] == job, 'job inspection disagrees with queued work')
        result = rest(catalog, path + 'worker/run', 'POST', {'worker-id': scheduler + '-worker'})
        completed = result['job']
        require((completed.get('job-id') or completed.get('job_id')) == identifier
                and completed['operation'] == 'DRY_RUN' and completed['status'] == 'SUCCESSFUL'
                and completed['deleted_metadata_file_count'] == completed['deleted_object_count'] == 0
                and result['audit-events'] and rest(catalog, job_path)['job'] == completed,
                'dry-run result changed identity, deleted data or lacked a completion record')
        state['maintenance_job'] = {'job': identifier, 'status': completed['status'], 'audit_events': len(result['audit-events'])}
    finally:
        rest(catalog, path + 'config', 'PUT', config)


def pointer_roundtrip(catalog, state):
    """Move between two property revisions without changing Iceberg sequence numbers."""
    from pyiceberg.table.metadata import TableMetadataUtil

    path = state['namespace'] + '/tables/events/'
    report = state['metadata_publication'] = {'revisions': []}
    seen = set()

    def readback(stage, previous=None, expected=None):
        table = load(catalog, state)
        pointer = rest(catalog, path + 'metadata-location')
        location = owned_metadata(table, state)
        require(pointer['metadata-location'] == location and pointer['version-token']
                and pointer['version-token'] not in seen and pointer['generation'] > 0,
                'published metadata pointer or version token differs')
        if previous is not None:
            require(pointer['generation'] == previous['generation'] + 1
                    and pointer['metadata-location'] != previous['metadata-location']
                    and pointer['warehouse-location'] == previous['warehouse-location'],
                    'metadata publication did not advance exactly once')
        if expected is not None:
            require(table.metadata == expected, 'publication changed the selected Iceberg metadata')
        check_history(table, state)
        seen.add(pointer['version-token'])
        report['revisions'].append({'stage': stage, 'generation': pointer['generation'], 'location': location,
                                    'snapshot': table.current_snapshot().snapshot_id})
        return table, pointer

    table, before = readback('original')
    key = 's3chaos-publication'
    require(key not in table.properties, 'test property already exists')
    original = table.metadata
    with table.transaction() as txn:
        txn.set_properties({key: state['run_id']})
    table, changed = readback('property', before)
    require(table.properties == {**original.properties, key: state['run_id']},
            'property commit changed unrelated properties')
    updated = table.metadata

    rollback = rest(catalog, path + 'catalog/rollback', 'POST',
                    {'metadata-location': before['metadata-location'], 'version-token': changed['version-token']})
    _, reverted = readback('rollback', changed, original)
    require(reverted['metadata-location'] == before['metadata-location'] and rollback['commit-id']
            and all(rollback[k] == reverted[k] for k in ('generation', 'version-token', 'metadata-location'))
            and TableMetadataUtil.parse_obj(rollback['metadata']) == original, 'rollback receipt differs from readback')

    # A previously valid token must not become valid again when the old location reappears.
    rejected = rest(catalog, path + 'metadata-location', 'PUT',
                    {'metadata-location': changed['metadata-location'], 'version-token': before['version-token']},
                    status=409)
    require(rejected['error']['type'] == 'CommitFailedException'
            and rest(catalog, path + 'metadata-location') == reverted, 'stale token rejection or metadata differs')
    report['stale_http_status'] = 409
    receipt = rest(catalog, path + 'metadata-location', 'PUT',
                   {'metadata-location': changed['metadata-location'], 'version-token': reverted['version-token']})
    _, published = readback('republished', reverted, updated)
    require(receipt == published and published['metadata-location'] == changed['metadata-location'],
            'metadata publication receipt differs from readback')
    report['status'] = 'passed'


def native_checks(catalog, state):
    target = state['namespace'] + '/tables/events/'
    pointer = rest(catalog, target + 'metadata-location')
    check = load(catalog, state)
    base = check.current_snapshot().snapshot_id
    require(pointer['metadata-location'] == check.metadata_location and pointer['version-token'] and
            pointer['generation'] > 0, 'invalid metadata pointer')
    rest(catalog, target + 'refs/source', 'PUT', {'snapshot-id': base, 'type': 'tag'})
    refs = rest(catalog, target + 'refs')
    require(refs['refs']['source']['snapshot-id'] == base and refs['refs']['source']['type'] == 'tag'
            and refs['current-snapshot-id'] == base, 'new tag or current head differs')
    rest(catalog, target + 'refs/source', 'DELETE', {'expected-snapshot-id': base})
    require('source' not in rest(catalog, target + 'refs')['refs'], 'deleted tag is still listed')
    current = rest(catalog, target + 'metadata-location')
    require(current['metadata-location'] == load(catalog, state).metadata_location
            and current['generation'] > pointer['generation'] and current['version-token'] != pointer['version-token'],
            'ref change did not advance the metadata pointer')
    rest(catalog, target + 'metadata-location', 'PUT', {'metadata-location': current['metadata-location'],
                                                       'version-token': pointer['version-token']}, status=409)
    require(rest(catalog, target + 'metadata-location') == current, 'stale CAS modified metadata')
    exported = rest(catalog, target + 'catalog/export')['table']
    require(exported['table_uuid'] == state['table_uuid'] and exported['namespace'] == state['namespace']
            and exported['table'] == 'events' and exported['table_bucket'] == state['warehouse']
            and exported['version_token'] == current['version-token'] and exported['generation'] == current['generation'],
            'exported identity or metadata version differs')
    diagnostics = rest(catalog, target + 'catalog/diagnostics')
    require(diagnostics['catalog']['table'] == exported and diagnostics['current_metadata_status'] == 'VALID'
            and diagnostics['recovery_status'] == 'HEALTHY', 'diagnostics report an inconsistent current table')
    recovery = rest(catalog, target + 'catalog/recovery', 'POST')
    require(recovery['current_version_token'] == current['version-token']
            and recovery['current_generation'] == current['generation'] and recovery['manual_review_count'] == 0
            and recovery['finalized_count'] == 0, 'unexpected work while recovering an intact table')
    bridge = rest(catalog, target + 'catalog/external')
    require(bridge['status'] == 'bridge-unconfigured' and not bridge.get('bridge')
            and bridge['table-bucket'] == state['warehouse'] and bridge['namespace'] == state['namespace']
            and bridge['table'] == 'events', 'unexpected external catalog registration')
    config = rest(catalog, target + 'maintenance/config')
    config.update({'background-enabled': False, 'delete-enabled': False, 'worker-paused': True})
    rest(catalog, target + 'maintenance/config', 'PUT', config)
    effective = rest(catalog, target + 'maintenance/config')
    require(effective == config, 'maintenance override did not persist')
    scheduler = rest(catalog, target + 'maintenance/scheduler')
    require(scheduler['config_source'] == 'TABLE_OVERRIDE' and scheduler['worker_paused']
            and not scheduler['background_enabled'] and not scheduler['delete_enabled']
            and scheduler['table_bucket'] == state['warehouse'] and scheduler['namespace'] == state['namespace']
            and scheduler['table'] == 'events', 'scheduler differs from table override')
    dry_run(catalog, target, state, config)
    require(rest(catalog, target + 'metadata-location') == current, 'dry-run or recovery changed metadata')
    check_history(load(catalog, state), state)
    pointer_roundtrip(catalog, state)
    state['native_checks'] = ['refs', 'metadata-location', 'catalog/export', 'catalog/diagnostics',
                              'catalog/external', 'maintenance/config', 'maintenance/scheduler',
                              'catalog/import', 'catalog/rollback', 'metadata-location/republish']
