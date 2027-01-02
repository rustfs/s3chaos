"""Exercise quarantine decisions against a generated v2 fixture in a disposable local catalog."""

from contextlib import ExitStack, closing, contextmanager
from copy import deepcopy
from hashlib import sha256
from time import sleep, time_ns
import json
import re
import secrets
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import OWNER, require
from protocol.s3 import restart as private_server
from . import backup_integrity as backup, catalog, commits, discovery, heartbeat, records, restart, scheduler
from .buckets import finish_mutation
from .catalog import rest
from .evidence import http_receipts, two_snapshot_history
from .smoke import SmokeFailure, step
from .warehouse_trace import require_http_overlap


ACTIONS = ('RELEASE', 'ABANDON', 'RETRY')
PHASES = (*ACTIONS, 'RACE')
FAILURE = 'metadata delete is disabled by maintenance config'
NO_QUARANTINE = 'maintenance job has no active quarantine boundary'
INSPECT = {'action': 'INSPECT'}
REQUEST = {'delete': True, 'retain-recent-metadata-files': 2}
SOURCE = 'generated v2 fixture from a real failed DELETE job'


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode()


def digest(value):
    return sha256(encode(value)).hexdigest()


def identity(artifact):
    objects = artifact['objects']
    fingerprint = digest([[o['bucket'], o['object'], o['sha256']] for o in objects])
    return fingerprint, digest([2, artifact['table_bucket'], fingerprint, objects, artifact['references']])


def quarantine_fixture(artifact, failed, state):
    """Only the failed named job and its two aliases change in the generated test fixture."""
    require(artifact['version'] == 2 and artifact['table_bucket'] == state['warehouse'] == 'quarantine-' + state['run_id']
            and identity(artifact) == (artifact['source_catalog_etag'], artifact['backup_id']),
            'source inventory does not match its public v2 identity')
    fixture = deepcopy(artifact)
    job = deepcopy(failed)
    job['job']['quarantined_object_count'] = 1
    job['job']['recommended-actions'].append('REVIEW_QUARANTINE')
    event = job['audit-events'][-1]
    event['after-quarantined-object-count'] = 1
    event['recommended-actions'] = job['job']['recommended-actions']
    changed = []
    for obj in fixture['objects']:
        if obj['bucket'] != '.rustfs.sys' or '/maintenance/' not in obj['object']:
            continue
        report = json.loads(bytes(obj['data']))
        if 'job' not in report:
            continue
        require(report == failed, 'unexpected maintenance record in a fresh warehouse')
        raw = encode(job)
        obj.update(data=list(raw), sha256=sha256(raw).hexdigest(), size_bytes=len(raw), etag=None)
        changed.append(obj['object'].rsplit('/', 1)[1])
    require(len(set(changed)) == len(changed) == 3 and {'current.json', 'latest.json'} <= set(changed),
            'fixture must include exactly one named failure and both job aliases')
    fixture['source_catalog_etag'], fixture['backup_id'] = identity(fixture)
    return fixture, job


def command(action):
    return {'action': action, 'reason': 'exercise-' + action.lower()}


def restore(data, phase):
    return {'backup-id': data['fixture']['backup_id'], 'restore-id': data['run_id'] + '-' + phase, 'allow-replace': True}


def setup(node, data, path):
    node.create_namespace(data['namespace'], {OWNER: data['run_id']})
    catalog.seed(node, data)
    data['pointer'] = rest(node, data['namespace'] + '/tables/events/metadata-location')
    config = rest(node, path + 'config')
    config.update({'quarantine-enabled': True, 'quarantine-retention-seconds': 3600, 'max-retry-attempts': 0,
                   'background-enabled': True, 'worker-paused': False, 'delete-enabled': False,
                   'retain-recent-metadata-files': 2})
    rest(node, path + 'config', 'PUT', config)
    require(rest(node, path + 'config') == config, 'failed to configure maintenance')
    data['policy'] = config
    failed = rest(node, path + 'metadata', 'POST', REQUEST)
    job = failed['job']
    require(job['status'] == 'FAILED' and job['operation'] == 'DELETE' and job['failure_reason'] == FAILURE
            and job['quarantine-enabled'] is True and job['quarantined_object_count'] == 0
            and job['table_bucket'] == data['warehouse'] and job['namespace'] == data['namespace']
            and job['table'] == 'events' and job['attempt'] == 1 and not job['next-retry-after']
            and job['deleted_object_count'] == job['deleted_metadata_file_count'] == 0
            and failed['audit-events'][-1]['action'] == 'WORKER_FAILED', 'expected a failed non-destructive delete')
    identifier = job['job_id']
    require(re.fullmatch('[a-zA-Z0-9_-]+', identifier), 'invalid generated job ID')
    data['failed'] = {k: job[k] for k in ('job_id', 'operation', 'status', 'failure_reason', 'quarantined_object_count',
                                        'attempt', 'deleted_object_count', 'deleted_metadata_file_count')}
    target = path + 'jobs/' + identifier
    for action in ACTIONS:
        error = rest(node, target + '/quarantine', 'POST', command(action), status=409)['error']
        require(error['type'] == 'CommitFailedException' and error['message'] == NO_QUARANTINE
                and rest(node, target) == failed, 'decision changed a failure without active quarantine')
    created, artifact, _ = backup.capture([node, node], data, 'full')
    fixture, job = quarantine_fixture(artifact, failed, data)
    body = encode(fixture)
    imported = rest(node, 'backup/import', 'POST', body, warehouse=True)
    require(imported['status'] == 'CREATED' and imported['backup_id'] == fixture['backup_id'] != created['backup_id']
            and imported['catalog_fingerprint'] == fixture['source_catalog_etag']
            and imported['maintenance_object_count'] == created['maintenance_object_count'] == 4
            and backup.export(node, imported) == body and rest(node, target) == failed,
            'fixture changed the catalog before explicit restore')
    data['fixture'] = dict(source=SOURCE, backup_id=imported['backup_id'], fingerprint=imported['catalog_fingerprint'],
                           artifact_sha256=sha256(body).hexdigest(), failed_digest=digest(failed), injected_digest=digest(job))
    return job


def worker(node, path, data, phase, decided, summary):
    label = phase.lower()
    if phase == 'RETRY':
        policy = data['policy'] | {'delete-enabled': True}
        rest(node, path + 'config', 'PUT', policy)
        require(rest(node, path + 'config') == policy, 'delete permission remained disabled')
    plan = rest(node, path + 'scheduler/run', 'POST', {'scheduler-id': label})
    fresh = plan['report']['job']
    require(fresh['status'] == plan['scheduler']['status'] == 'QUEUED' and fresh['attempt'] == 0
            and fresh['job_id'] != decided['job']['job_id'] and fresh['scheduler-id'] == label,
            'scheduler reused the failed attempt')
    request = scheduler.condition(label, fresh['job_id'])
    saved = rest(node, path + 'worker/run', 'POST', request)
    job = saved['job']
    require(rest(node, path + 'worker/run', 'POST', request) == saved and rest(node, path + 'jobs/current') == saved
            and rest(node, path + 'jobs/' + decided['job']['job_id']) == decided
            and job['status'] == 'SUCCESSFUL' and job['attempt'] == 1 and job['worker_id'] == label
            and job['operation'] == ('DELETE' if phase == 'RETRY' else 'DRY_RUN')
            and job['deleted_object_count'] == job['deleted_metadata_file_count'] == 0
            and job['job_id'] == fresh['job_id'] and saved['audit-events'][-1]['action'] == 'WORKER_SUCCEEDED',
            'replacement job lost history, ran twice or deleted a retained object')
    summary['worker'] = {k: job[k] for k in ('job_id', 'status', 'operation', 'worker_id', 'attempt',
                                            'deleted_metadata_file_count', 'deleted_object_count')}


@contextmanager
def administrators(process, data):
    from protocol.s3 import accounts
    from protocol.s3.cycles import Flow

    flow = Flow(data['endpoints'], data['warehouse'], data, calls=[] if process is None else None)
    flow.host, flow.region = process, data['region']
    resource = f"arn:aws:s3:::{data['warehouse']}/namespaces/{data['namespace']}/tables/events"
    policy = {'Version': '2012-10-17', 'Statement': [
        {'Effect': 'Allow', 'Action': ['admin:RunTableMaintenance'], 'Resource': [resource]}]}
    users = {}
    with ExitStack() as stack:
        for action in ACTIONS[:2]:
            user = action.lower() + data['run_id'][:12]
            secret = secrets.token_hex(24) if process else None
            accounts.admin(flow, 'add-canned-policy', user, policy=policy)
            stack.callback(accounts.admin, flow, 'remove-canned-policy', user)
            accounts.admin(flow, 'add-user', user, secret=secret)
            stack.callback(accounts.admin, flow, 'remove-user', user)
            accounts.admin(flow, 'idp/builtin/policy/attach', user)
            stack.callback(accounts.admin, flow, 'detach', user)
            users[action] = dict(aws_access_key_id=user, aws_secret_access_key=secret, aws_session_token=None)
        yield users
    if process is None:
        require(next(flow.probes, None) is None, 'unexpected administrator operation')


def signed_decision(data, user, route, action):
    from protocol.oidc.access import signed

    endpoint, = data['endpoints']
    path = '/iceberg/v1/' + data['warehouse'] + '/namespaces/' + route
    account = user['aws_access_key_id']
    with signed(endpoint, data['region'], 'POST', path, actor=user, payload=command(action)) as response:
        request = response.request
        require(('Credential=' + account + '/') in request.headers.get('Authorization', '')
                and request.url == endpoint + path and request.method == 'POST', 'unexpected quarantine principal')
        row = dict(node=urlsplit(endpoint).netloc, method=request.method, path=path, operation_id=uuid4().hex,
                   finished_ns=time_ns(), latency_us=int(response.elapsed.total_seconds() * 1e6),
                   request_sha256=sha256(request.body).hexdigest(), principal_sha256=sha256(account.encode()).hexdigest(),
                   **catalog.response_receipt(response))
        data['requests'].append(row)
        if response.status_code != 200:
            raise SmokeFailure('quarantine decision returned HTTP ' + str(response.status_code), row)
        return response.json()


def verify_administrators(data, pair, winner):
    require_http_overlap(pair)
    probes = data['probes']
    count, ready = (20, 8) if 'iam_admin' in data else (10, 6)
    require(len(probes) == count and sorted(r['status'] for r in pair) == [200, 409] and winner in ACTIONS[:2]
            and probes[ready-1]['finished_ns'] < min(r['monotonic_end_ns'] for r in pair)
            <= max(r['monotonic_end_ns'] for r in pair) < probes[ready]['sent_ns'],
            'missing competing decisions or incomplete administrator lifetime')
    loser, = [a for a in ACTIONS[:2] if a != winner]
    with administrators(None, data) as users:
        for r in pair:
            action = winner if r['status'] == 200 else loser
            signer = sha256(users[action]['aws_access_key_id'].encode()).hexdigest()
            require(r['principal_sha256'] == signer and r['request_sha256'] == heartbeat.digest(command(action)),
                    'wrong quarantine decision signer or payload')


def decide(node, process, data, phase, path, injected):
    job_id = data['failed']['job_id']
    jobs = path + 'jobs/'
    route = jobs + job_id + '/quarantine'
    inspection = rest(node, route, 'POST', INSPECT)
    current = rest(node, path + 'scheduler')
    require(inspection['action'] == 'INSPECT' and inspection['report'] == injected
            and current == inspection['scheduler'] and current['status'] == 'QUARANTINED'
            and current['quarantine'] == dict(active=True, enabled=True, source_job_id=job_id, retention_seconds=3600,
                                              quarantined_object_count=1)
            and all(rest(node, jobs + label) == injected for label in (job_id, 'current', 'latest')),
            'restored quarantine state differs from the controlled fixture')

    def issue(action, actor=None):
        try:
            response = signed_decision(data, actor, route, action) if actor else rest(node, route, 'POST', command(action))
        except SmokeFailure as exc:
            require(exc.evidence.get('status') == 409 and exc.evidence.get('error_type') == 'CommitFailedException',
                    'unexpected decision error')
            return {'action': action, 'status': 409}
        require(response['action'] == action and response['scheduler']['status'] == 'READY'
                and response['scheduler']['quarantine']['active'] is False, 'quarantine remained active')
        return {'action': action, 'status': 200, 'report': response['report']}

    if phase == 'RACE':
        with administrators(process, data) as users:
            outcomes = commits.overlap([lambda action=a: issue(action, users[action]) for a in ACTIONS[:2]])
        require(sorted(r['status'] for r in outcomes) == [200, 409], 'competing decisions did not select one winner')
        winner, = [r for r in outcomes if r['status'] == 200]
        verify_administrators(data, data['requests'][-2:], winner['action'])
    else:
        winner = issue(phase)
    action, decided = winner['action'], winner['report']
    event = decided['audit-events'][-1]
    require(decided['audit-events'][:-1] == injected['audit-events'] and event['actor'] == 'OPERATOR'
            and event['action'] == 'QUARANTINE_' + action and event['reason'] == command(action)['reason']
            and event['before-status'] == event['after-status'] == decided['job']['status'] == 'FAILED'
            and event['before-quarantined-object-count'] == 1 and event['after-quarantined-object-count'] == 0
            and decided['job']['quarantined_object_count'] == 0 and decided['job']['job_id'] == job_id
            and all(rest(node, jobs + label) == decided for label in (job_id, 'current', 'latest')),
            'decision did not preserve the original audit history and publish exactly one operator action')
    summary = dict(phase=phase, action=action, event=event, observed_digest=digest(injected),
                   decided_digest=digest(decided), status=current['status'], count=current['quarantine']['quarantined_object_count'])
    data['decisions'].append(summary)
    if phase in ('RETRY', 'ABANDON'):
        worker(node, path, data, phase, decided, summary)
    require(rest(node, data['namespace'] + '/tables/events/metadata-location') == data['pointer'],
            'maintenance changed the published table')
    commits.readback([node], data)


def retry_policy(data):
    return data['policy'] | {'delete-enabled': True, 'max-retry-attempts': 2, 'retry-initial-backoff-seconds': 1}


def retry_target(data):
    pointer = data['pointer']['metadata-location']
    prefix = f"s3://{data['warehouse']}/.rustfs-table/warehouses/default/namespaces/{data['namespace']}/tables/events/metadata/"
    require(data['warehouse'] == 'quarantine-' + data['run_id'] and data['namespace'] == 's3chaos_' + data['run_id']
            and re.fullmatch('[a-f0-9]{32}', data['run_id'])
            and re.fullmatch(re.escape(prefix) + r'[0-9a-f-]+\.metadata\.json', pointer), 'unowned maintenance metadata')
    return pointer[5:]


def retry_condition(identifier, attempt):
    worker_id = 'after-repair' if attempt else 'before-repair'
    return scheduler.condition(worker_id, identifier) | {'expected-attempt': attempt}


def check_retry(data):
    retry = data['storage_retry']
    identifier = retry['job_id']
    failed, done = retry['failed'], retry['completed']
    key = retry_target(data).split('/', 1)[1]
    require(re.fullmatch('[a-zA-Z0-9_-]+', identifier) and identifier != data['failed']['job_id']
            and all(row['job_id'] == identifier and row['operation'] == 'DELETE'
                    and row['deleted_object_count'] == row['deleted_metadata_file_count'] == 0
                    and row['worker_id'] == retry_condition(identifier, i)['worker-id']
                    and row['attempt'] == i+1 and row['status'] == ('FAILED' if i == 0 else 'SUCCESSFUL')
                    for i, row in enumerate((failed, done))), 'wrong maintenance retry identity or outcome')
    require(failed['failure_reason'] == 'table catalog entry not found: current metadata object ' + key
            and done['failure_reason'] is None
            and done['next-retry-after'] is None and retry['actions'] ==
            ['PLANNED', 'SCHEDULER_QUEUED', 'WORKER_STARTED', 'WORKER_FAILED', 'WORKER_STARTED', 'WORKER_SUCCEEDED']
            and heartbeat.timestamp(failed['started_at']) <= heartbeat.timestamp(failed['finished_at'])
            < heartbeat.timestamp(failed['next-retry-after']) <= heartbeat.timestamp(done['started_at'])
            <= heartbeat.timestamp(done['finished_at']), 'missing failure audit or retry before backoff elapsed')


def storage_retry(process, data, path):
    endpoint, = data['endpoints']
    key = retry_target(data)
    retry = data['storage_retry'] = dict(moves=[])
    jobs = path + 'jobs/'
    with closing(discovery.connect(endpoint, data, data['requests'])) as node:
        with commits.loaded(node, data) as table:
            require(catalog.owned_metadata(table, data) == data['pointer']['metadata-location'], 'current metadata changed')
        rest(node, path + 'config', 'PUT', retry_policy(data))
        require(rest(node, path + 'config') == retry_policy(data), 'retry config was not retained')
        result = rest(node, path + 'scheduler/run', 'POST', {'scheduler-id': 'storage'})
        queued = result['report']
        job = queued['job']
        require(result['scheduler']['status'] == job['status'] == 'QUEUED' and job['attempt'] == 0
                and job['operation'] == 'DELETE' and job['scheduler-id'] == 'storage'
                and re.fullmatch('[a-zA-Z0-9_-]+', job['job_id']), 'expected a fresh queued DELETE job')
        identifier = retry['job_id'] = job['job_id']
    previous = queued
    for attempt, label in enumerate(('failed', 'completed')):
        process.result['requests'] = len(data['requests'])
        with finish_mutation():
            process.stop(abrupt=True)
            try:
                retry['moves'].append(records.move(process, key, 'metadata', restore=bool(attempt)))
            finally:
                process.start()
        restart.bucket(data, False)
        with closing(discovery.connect(endpoint, data, data['requests'])) as node:
            require(rest(node, jobs + identifier) == previous, 'interrupted job changed after restart')
            claim = retry_condition(identifier, attempt)
            if not attempt:
                error = rest(node, path + 'worker/run', 'POST', claim, status=404)['error']
                require(error['type'] == 'NoSuchResourceException', 'unexpected storage fault')
                report = rest(node, jobs + identifier)
            else:
                sleep(1.1)
                report = rest(node, path + 'worker/run', 'POST', claim)
                require(rest(node, jobs + identifier) == report, 'successful retry was not published')
            require(rest(node, path + 'worker/run', 'POST', claim) == report
                    and all(rest(node, jobs + alias) == report for alias in ('current', 'latest'))
                    and report['audit-events'][:-2] == previous['audit-events'], 'replay changed the maintenance history')
            job = report['job']
            retry[label] = {k: job[k] for k in ('job_id', 'status', 'attempt', 'operation', 'worker_id', 'failure_reason',
                            'deleted_object_count', 'deleted_metadata_file_count', 'started_at', 'finished_at', 'next-retry-after')}
            retry['actions'] = [e['action'] for e in report['audit-events']]
            previous = report
            if attempt:
                check_retry(data)
                require(rest(node, data['namespace'] + '/tables/events/metadata-location') == data['pointer'],
                        'storage retry changed the metadata pointer')
                commits.readback([node], data)


def run(args, data):
    require(not args.endpoint and not args.warehouse, 'quarantine requires a private process')
    host = {'requests': 0}
    run_id = uuid4().hex
    bucket = 'quarantine-' + run_id
    data.update(run_id=run_id, warehouse=bucket, namespace='s3chaos_' + run_id, prefix=f'test-{run_id}/',
                location=f's3://{bucket}/test-{run_id}/events', history=[], decisions=[], requests=restart.Exchanges(),
                status='running', phase='boot', cleanup='pending')
    path = data['namespace'] + '/tables/events/maintenance/'
    try:
        with private_server.private(args, host, {'RUSTFS_TABLE_CATALOG_PUBLICATION_FENCE_FLEET_CONFIRMED': 'true'}, management=True) as process:
            data.update(endpoints=host['endpoints'], region=host['region'])
            endpoint = data['endpoints'][0]
            with step('record a real failed delete and import a controlled quarantine fixture'):
                restart.bucket(data, True)
                with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                    injected = setup(node, data, path)
            for phase in PHASES:
                data['phase'] = phase
                with step('exercise quarantine decision ' + phase):
                    with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                        result = rest(node, 'restore', 'POST', restore(data, phase), warehouse=True)
                        require(result['status'] == 'RESTORED' and result['backup_id'] == data['fixture']['backup_id']
                                and result['restored_snapshot_etag'] == data['fixture']['fingerprint'],
                                'quarantine fixture did not restore')
                    if phase == 'RELEASE':
                        host['requests'] = len(data['requests'])
                        with finish_mutation():
                            process.restart()
                        restart.bucket(data, False)
                    with closing(discovery.connect(endpoint, data, data['requests'])) as node:
                        decide(node, process, data, phase, path, injected)
            data['phase'] = 'storage-retry'
            with step('retry a worker after restoring missing metadata'):
                storage_retry(process, data, path)
    finally:
        data.update({k: host[k] for k in ('processes', 'private_disks_removed', 'binary_sha256') if k in host})
        data['cleanup'] = 'passed' if host.get('private_disks_removed') is True else 'failed'
    data.update(status='passed', phase='finished')


def verify(data):
    full, fixture, failed = data['archives']['full'], data['fixture'], data['failed']
    checksums = [full[k] for k in ('backup_id', 'catalog_fingerprint', 'artifact_sha256')]
    checksums.extend(fixture[k] for k in ('backup_id', 'fingerprint', 'artifact_sha256', 'failed_digest', 'injected_digest'))
    policy = data['policy']
    require(fixture['source'] == SOURCE and full['maintenance_object_count'] == 4 and full['verified_object_count'] == 9
            and full['verified_bytes'] > 0 and policy['background-enabled'] is True and policy['worker-paused'] is False
            and policy['quarantine-enabled'] is True and policy['quarantine-retention-seconds'] == 3600
            and policy['delete-enabled'] is False and policy['max-retry-attempts'] == 0
            and policy['retain-recent-metadata-files'] == 2, 'missing generated fixture or policy')
    original = failed['job_id']
    require(re.fullmatch('[a-zA-Z0-9_-]+', original) and failed == dict(job_id=original, operation='DELETE',
            status='FAILED', failure_reason=FAILURE, quarantined_object_count=0, attempt=1, deleted_object_count=0,
            deleted_metadata_file_count=0), 'no genuine failed delete before injection')
    jobs, last = {original}, None
    for phase, row in zip(PHASES, data['decisions'], strict=True):
        action = row['action']
        event = row['event']
        require(row['phase'] == phase and action in (ACTIONS[:2] if phase == 'RACE' else (phase,))
                and row['observed_digest'] == fixture['injected_digest'] and row['status'] == 'QUARANTINED'
                and row['count'] == 1 and event['actor'] == 'OPERATOR' and event['action'] == 'QUARANTINE_' + action
                and event['reason'] == command(action)['reason'] and event['before-status'] == event['after-status'] == 'FAILED'
                and event['before-quarantined-object-count'] == 1 and event['after-quarantined-object-count'] == 0
                and event['recommended-actions'] == ['INVESTIGATE_FAILURE'], 'wrong operator action or audit event')
        stamp = heartbeat.timestamp(event['timestamp'])
        require(last is None or last < stamp, 'operator actions are not ordered')
        last = stamp
        checksums.append(row['decided_digest'])
        if phase in ('RETRY', 'ABANDON'):
            identifier = row['worker']['job_id']
            require(re.fullmatch('[a-zA-Z0-9_-]+', identifier) and identifier not in jobs and row['worker'] ==
                    dict(job_id=identifier, status='SUCCESSFUL', worker_id=phase.lower(), attempt=1,
                         operation='DELETE' if phase == 'RETRY' else 'DRY_RUN',
                         deleted_object_count=0, deleted_metadata_file_count=0), 'missing or duplicate replacement worker')
            jobs.add(identifier)
        else:
            require('worker' not in row, 'unscheduled worker')
    require(len(set(checksums)) == len(checksums) and all(re.fullmatch('[0-9a-f]{64}', v) for v in checksums),
            'fixture, source report or decision digest is missing')


def complete(data, history):
    try:
        endpoint, = data['endpoints']
        bucket, ns = data['warehouse'], data['namespace']
        native = data['bucket_requests']
        arn = 'arn:aws:s3tables:us-east-1:123456789012:bucket/' + bucket
        ids = [r['request_id'] for r in [*native, *history]]
        pointer = data['pointer']
        if (data['case'] != 'quarantine' or data['status'] != 'passed' or data['phase'] != 'finished'
                or data['cleanup'] != 'passed' or data['private_disks_removed'] is not True
                or not re.fullmatch('[a-f0-9]{64}', data['binary_sha256']) or data['region'] != 'us-east-1'
                or data['requests'] != history or not http_receipts(history) or not all(ids) or len(set(ids)) != len(ids)
                or any(data.get(k) for k in ('failure', 'cleanup_failure', 'error', 'failed_readbacks'))
                or not re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', endpoint)
                or bucket != 'quarantine-' + data['run_id'] or not two_snapshot_history(data, [endpoint], 5)
                or pointer['generation'] != 3 or pointer['warehouse-location'] != data['location']
                or not pointer['metadata-location'].startswith(f's3://{bucket}/')
                or f'/{ns}/tables/events/metadata/' not in pointer['metadata-location'] or '..' in pointer['metadata-location']
                or [(r['arn'], r['operation'], r['status']) for r in native] != [(arn, 'create', 200)] + [(arn, 'get', 200)] * 3):
            return False
        verify(data)
        check_retry(data)
        start, end, missing, fixed = data['processes']
        if (start['returncode'] != -9 or start['request_start'] != 0 or end['returncode'] != -9
                or start['pid'] == end['pid'] or min(start['pid'], end['pid']) <= 0 or not (
                    0 < start['start_ns'] < start['ready_ns'] < start['stopped_ns']
                    < end['start_ns'] < end['ready_ns'] < end['stopped_ns'])):
            return False
        host = urlsplit(endpoint).netloc
        root = '/iceberg/v1/' + bucket
        namespaces, admin = root + '/namespaces', root + '/catalog/'
        tables = namespaces + '/' + ns + '/tables'
        table = tables + '/events'
        path = table + '/maintenance/'
        jobs = path + 'jobs/'
        identifier = data['failed']['job_id']
        route = jobs + identifier + '/quarantine'
        cursor = 0
        process = start

        def call(method, target, body=None, status=200, checksum=None):
            nonlocal cursor
            row = history[cursor]
            cursor += 1
            require((row['node'], row['method'], row['path'], row['status']) == (host, method, target, status)
                    and process['ready_ns'] < row['monotonic_end_ns'] < process['stopped_ns']
                    and (body is None or row['request_sha256'] == heartbeat.digest(body))
                    and (checksum is None or row['request_sha256'] == checksum)
                    and row.get('error_type') == records.ERRORS.get(status),
                    'wrong maintenance request')
            return row

        def discover():
            require(call('GET', '/iceberg/v1/config')['config'] == dict(warehouse=bucket, prefix=bucket,
                    base=discovery.ROOT, endpoints=discovery.ADVERTISED), 'incorrect discovery')

        def aliases():
            for label in (identifier, 'current', 'latest'):
                call('GET', jobs + label)

        discover()
        call('POST', namespaces)
        call('POST', tables)
        for method in ('GET', 'POST', 'POST', 'GET'):
            call(method, table)
        call('GET', table + '/metadata-location')
        call('GET', path + 'config')
        call('PUT', path + 'config', data['policy'])
        call('GET', path + 'config')
        call('POST', path + 'metadata', REQUEST)
        for action in ACTIONS:
            call('POST', route, command(action), 409)
            call('GET', jobs + identifier)
        call('POST', admin + 'backup', {})
        call('POST', admin + 'backup/export', backup.identity(data['archives']['full']))
        call('POST', admin + 'backup/import', checksum=data['fixture']['artifact_sha256'])
        call('POST', admin + 'backup/export', backup.identity(data['fixture']))
        call('GET', jobs + identifier)
        for row in data['decisions']:
            phase = row['phase']
            discover()
            call('POST', admin + 'restore', restore(data, phase))
            if phase == 'RELEASE':
                require(end['request_start'] == cursor, 'wrong restart position')
                process = end
            discover()
            call('POST', route, INSPECT)
            call('GET', path + 'scheduler')
            aliases()
            if phase == 'RACE':
                pair = history[cursor:cursor + 2]
                verify_administrators(data, pair, row['action'])
                require(process['ready_ns'] < data['probes'][0]['sent_ns']
                        and data['probes'][-1]['finished_ns'] < process['stopped_ns'],
                        'administrator actions outside the current process')
                for r in pair:
                    call('POST', route, status=r['status'])
            else:
                call('POST', route, command(phase))
            aliases()
            if phase == 'RETRY':
                call('PUT', path + 'config', data['policy'] | {'delete-enabled': True})
                call('GET', path + 'config')
            if phase in ('ABANDON', 'RETRY'):
                call('POST', path + 'scheduler/run', {'scheduler-id': phase.lower()})
                for _ in range(2):
                    call('POST', path + 'worker/run', scheduler.condition(phase.lower(), row['worker']['job_id']))
                call('GET', jobs + 'current')
                call('GET', jobs + identifier)
            call('GET', table + '/metadata-location')
            call('GET', table)
        discover()
        call('GET', table)
        call('PUT', path + 'config', retry_policy(data))
        call('GET', path + 'config')
        call('POST', path + 'scheduler/run', {'scheduler-id': 'storage'})
        retry = data['storage_retry']
        require(len(retry['moves']) == 2 and len({p['pid'] for p in data['processes']}) == 4, 'missing process or move')
        for i, proc in enumerate((missing, fixed)):
            moved = retry['moves'][i]
            require(proc['request_start'] == cursor and proc['pid'] > 0 and proc['returncode'] == (0 if i else -9)
                    and process['stopped_ns'] < moved['at_ns'] < proc['start_ns'] < proc['ready_ns'] < proc['stopped_ns']
                    and moved == dict(key=retry_target(data), action='restore' if i else 'remove',
                                      drives=4, at_ns=moved['at_ns']), 'invalid maintenance fault')
            process = proc
            discover()
            name = retry['job_id']
            claim = retry_condition(name, i)
            call('GET', jobs + name)
            call('POST', path + 'worker/run', claim, 200 if i else 404)
            call('GET', jobs + name)
            call('POST', path + 'worker/run', claim)
            call('GET', jobs + 'current')
            call('GET', jobs + 'latest')
        call('GET', table + '/metadata-location')
        call('GET', table)
        return cursor == len(history)
    except (KeyError, AttributeError, IndexError, TypeError, ValueError, SmokeFailure):
        return False
