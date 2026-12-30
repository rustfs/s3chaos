"""Exercise encryption, retention and lifecycle transitions on an isolated RustFS process."""

from contextlib import contextmanager
from datetime import datetime, timedelta
import re
import socket
import time

from protocol.cross_node import OWNER, require
from protocol.s3 import restart
from protocol.s3.fixture import checksum, version


CHECKS = {'kms-cycle': 'rotation', 'retention-cycle': 'expiry', 'lifecycle-cycle': 'rules',
          'write-crash': 'recovery', 'account-cycle': 'users', 'expiry-races': 'scanner',
          'tag-access': 'authorization'}
SCANNER = {'RUSTFS_SCANNER_ENABLED': 'true', 'RUSTFS_SCANNER_CYCLE': '2', 'RUSTFS_SCANNER_START_DELAY_SECS': '0'}
DENIED = (403, 'AccessDenied')
ABSENT = (404, 'NoSuchKey')


@contextmanager
def private(args, result):
    from fault.local_s3_policy import config

    from protocol.s3 import expiry_races, tag_access

    if args.case == 'tag-access':
        with tag_access.private(args, result) as host:
            yield host
        return
    def kms_settings(root):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            address = f'127.0.0.1:{sock.getsockname()[1]}'
        return dict(config(root), RUSTFS_ADMIN_LEGACY_ON_S3='false', RUSTFS_CONSOLE_ADDRESS=address)

    settings = {'kms-cycle': kms_settings, 'expiry-races': expiry_races.SETTINGS}.get(args.case, SCANNER)
    with restart.private(args, result, settings) as host:
        yield host


def reboot(flow):
    if flow.calls is None:
        flow.row['boundary'] = flow.host.result['requests']
        flow.host.restart()
    else:
        require(flow.row['boundary'] == flow.row['request_start'] + flow.count, 'wrong restart boundary')


def kms_request(flow, method, action, expected, etag=None):
    path = '/rustfs/admin/v5/kms' + (':' + action if action else '')
    if flow.calls is None:
        from protocol.oidc.access import signed

        require(flow.endpoints == ['http://' + flow.host.address] and flow.host.child.poll() is None,
                'missing private server')
        endpoint = 'http://' + flow.host.settings['RUSTFS_CONSOLE_ADDRESS']
        require(re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', endpoint) and endpoint not in flow.endpoints,
                'missing private management listener')
        flow.row.setdefault('kms_admin', endpoint)
        payload = {'etag': etag} if etag else None
        event = dict(endpoint=endpoint, method=method, path=path, expected_revision=etag, sent_ns=time.monotonic_ns())
        flow.row.setdefault('probes', []).append(event)
        with signed(endpoint, flow.region, method, path, payload=payload) as reply:
            event.update(finished_ns=time.monotonic_ns(), http_status=reply.status_code,
                         signed=reply.request.headers.get('Authorization', '').startswith('AWS4-HMAC-SHA256 '))
            require(reply.status_code == 200, f'KMS {action} failed with HTTP {reply.status_code}')
            result = reply.json()
            event.update(resource=result['name'], status=result['state'], etag=result['etag'])
    else:
        event = next(flow.probes)
    endpoint = flow.row['kms_admin']
    require(re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', endpoint) and endpoint not in flow.endpoints
            and event['endpoint'] == endpoint and event['path'] == path and event['method'] == method
            and event['signed'] is True and event['http_status'] == 200 and event['resource'] == 'kms'
            and event['expected_revision'] == etag and re.fullmatch(r'"[a-f0-9]{64}"', event['etag'])
            and event['status'] == expected and flow.previous <= event['sent_ns'] < event['finished_ns'],
            f'KMS {action} did not reach {expected}')
    flow.previous = event['finished_ns']
    return event['etag']


def control(flow, action):
    """Change only the KMS attached to the temporary loopback process."""
    if flow.calls is not None and 'kms_admin' not in getattr(flow, 'row', {}):
        # Replay only. A historical probe recorded the transition in one request.
        event = next(flow.probes)
        state = {'stop': 'Configured', 'start': 'Running'}[action]
        require(event['endpoint'] == flow.endpoints[0] and event['path'] == '/rustfs/admin/v3/kms/' + action
                and event['method'] == 'POST' and event['signed'] is True and event['http_status'] == 200
                and event['success'] is True and event['status'] == state
                and flow.previous <= event['sent_ns'] < event['finished_ns'], 'invalid historical KMS transition')
        flow.previous = event['finished_ns']
        return
    expected = {'stop': 'CONFIGURED', 'start': 'RUNNING'}[action]
    etag = kms_request(flow, 'GET', '', 'RUNNING') if action == 'stop' else None
    kms_request(flow, 'POST', action, expected, etag)


def default_key(flow, key_id):
    rule = {'SSEAlgorithm': 'aws:kms', 'KMSMasterKeyID': key_id}
    config = {'Rules': [{'ApplyServerSideEncryptionByDefault': rule}]}
    flow.call(0, 'put_bucket_encryption', ServerSideEncryptionConfiguration=config)
    saved = flow.call(0, 'get_bucket_encryption')['ServerSideEncryptionConfiguration']['Rules']
    require(len(saved) == 1 and saved[0]['ApplyServerSideEncryptionByDefault'] == rule, 'wrong bucket default KMS key')


def encrypted(flow, key, identity, key_id, body):
    args = {'Key': key, 'VersionId': identity}
    head = flow.call(0, 'head_object', **args)
    value = flow.read(0, key, body, VersionId=identity, identity=identity)
    for reply in (head, value):
        require(reply['ServerSideEncryption'] == 'aws:kms' and reply['kms_id_sha256'] == checksum(key_id.encode())
                and version(reply) == identity and reply['ContentLength'] == len(body), 'wrong key, size or version')


def rotation(flow):
    from fault.local_s3_policy import KEYS
    from protocol.s3.cycles import check_versions, enable_versions

    key, before, after = 'item', b'first key', b'second key'
    primary, secondary = KEYS
    enable_versions(flow)
    default_key(flow, primary)
    first = version(flow.call(0, 'put_object', Key=key, Body=before))
    default_key(flow, secondary)
    second = version(flow.call(0, 'put_object', Key=key, Body=after))
    copied = version(flow.call(0, 'copy_object', Key='copy',
                               CopySource={'Bucket': flow.bucket, 'Key': key, 'VersionId': first}))
    originals = [(key, first, primary, before), (key, second, secondary, after), ('copy', copied, secondary, before)]
    for target in originals:
        encrypted(flow, *target)
    check_versions(flow, key, [second, first])
    if flow.calls is None:
        path = flow.host.root / 'local-keys' / (secondary + '.key')
        hidden = flow.host.root / 'unavailable.key'
        path.rename(hidden)
    try:
        reboot(flow)
        encrypted(flow, *originals[0])
        for name, identity, _, _ in originals[1:]:
            flow.call(0, 'get_object', Key=name, VersionId=identity, error=(400, 'KMS.NotFoundException'))
        flow.call(0, 'put_object', Key=key, Body=b'missing key', error=(400, 'KMS.NotFoundException'))
        check_versions(flow, key, [second, first])
    finally:
        if flow.calls is None:
            hidden.rename(path)
    try:
        control(flow, 'stop')
        for destination in ('unpublished', key):
            flow.call(0, 'put_object', Key=destination, Body=b'no plaintext fallback', error=(503, 'ServiceUnavailable'))
    finally:
        control(flow, 'start')
    flow.call(0, 'get_object', Key='unpublished', error=ABSENT)
    check_versions(flow, 'unpublished', [])
    check_versions(flow, key, [second, first])
    for target in originals:
        encrypted(flow, *target)
    flow.call(0, 'delete_bucket_encryption', expected=204)
    flow.call(0, 'get_bucket_encryption', error=(400, 'ServerSideEncryptionConfigurationNotFoundError'))
    default_key(flow, primary)
    last = version(flow.call(0, 'put_object', Key=key, Body=b'after recovery'))
    check_versions(flow, key, [last, second, first])
    for target in originals + [(key, last, primary, b'after recovery')]:
        encrypted(flow, *target)
    return [[key, v] for v in (first, second, last)] + [['copy', copied]]


def legal_hold(flow):
    from protocol.s3.cycles import check_versions

    key = 'held'
    old = version(flow.call(0, 'put_object', Key=key, Body=b'held'))
    target = dict(Key=key, VersionId=old)
    flow.call(0, 'put_object_legal_hold', **target, LegalHold={'Status': 'ON'})
    try:
        latest = version(flow.call(0, 'put_object', Key=key, Body=b'current'))
        flow.call(0, 'delete_object', **target, expected=204, error=DENIED)
    finally:
        flow.call(0, 'put_object_legal_hold', **target, LegalHold={'Status': 'OFF'})
    flow.call(0, 'delete_object', **target, expected=204)
    check_versions(flow, key, [latest])
    flow.read(0, key, b'current', identity=latest)
    return [key, latest]


def expiry(flow):
    from protocol.s3.cycles import check_versions

    base = {'ObjectLockEnabled': 'Enabled'}
    rule = dict(base, Rule={'DefaultRetention': {'Mode': 'GOVERNANCE', 'Days': 1}})
    flow.call(0, 'put_object_lock_configuration', ObjectLockConfiguration=rule)
    reboot(flow)
    require(flow.call(0, 'get_object_lock_configuration')['ObjectLockConfiguration'] == rule, 'lost governance default')
    governed = version(flow.call(0, 'put_object', Key='governed', Body=b'governed'))
    target = {'Key': 'governed', 'VersionId': governed}
    try:
        modified = datetime.fromisoformat(flow.read(0, 'governed', b'governed', identity=governed)['LastModified'])
        policy = flow.call(0, 'get_object_retention', **target)['Retention']
        end = datetime.fromisoformat(policy['RetainUntilDate'])
        require(policy['Mode'] == 'GOVERNANCE' and abs((end - modified).total_seconds() - 86400) < 60,
                'recovered rule did not protect a new object')
        flow.call(0, 'put_object_lock_configuration', ObjectLockConfiguration=base, anonymous=True, error=DENIED)
        require(flow.call(0, 'get_object_lock_configuration')['ObjectLockConfiguration'] == rule
                and flow.call(0, 'get_object_retention', **target)['Retention'] == policy, 'denied update changed protection')
        flow.call(0, 'delete_object', **target, expected=204, error=DENIED)
    finally:
        flow.call(0, 'delete_object', **target, BypassGovernanceRetention=True, expected=204)
    flow.call(0, 'put_object_lock_configuration', ObjectLockConfiguration=base)
    remaining = legal_hold(flow)

    key = 'compliance'
    identity = version(flow.call(0, 'put_object', Key=key, Body=b'compliance'))
    target = {'Key': key, 'VersionId': identity}
    created = datetime.fromisoformat(flow.read(0, key, b'compliance', identity=identity)['LastModified'])
    until = created + timedelta(seconds=12)
    protection = dict(Mode='COMPLIANCE', RetainUntilDate=until)
    flow.call(0, 'put_object_retention', **target, Retention=protection)
    try:
        shorter = dict(protection, RetainUntilDate=until - timedelta(seconds=3))
        flow.call(0, 'put_object_retention', **target, Retention=shorter, BypassGovernanceRetention=True, error=DENIED)
        saved = flow.call(0, 'get_object_retention', **target)['Retention']
        require(saved['Mode'] == 'COMPLIANCE' and datetime.fromisoformat(saved['RetainUntilDate']) == until,
                'compliance deadline shortened')
        flow.call(0, 'delete_object', **target, BypassGovernanceRetention=True, expected=204, error=DENIED)
        require(flow.finished_at < until, 'deletion denial observed after expiry')
        flow.read(0, key, b'compliance', identity=identity)
    finally:
        if flow.calls is None:
            time.sleep(max(0, until.timestamp() - time.time() + 1))
    require(flow.call(0, 'get_object_retention', **target)['Retention'] == saved, 'reported deadline changed')
    flow.call(0, 'delete_object', **target, expected=204)
    require(flow.started_at > until, 'delete did not follow expiry')
    flow.call(0, 'get_object', **target, error=(404, 'NoSuchVersion'))
    check_versions(flow, key, [])
    return [remaining]


def install(flow, rules):
    if rules:
        flow.call(0, 'put_bucket_lifecycle_configuration', LifecycleConfiguration={'Rules': rules})
        check_rules(flow, rules)
    else:
        flow.call(0, 'delete_bucket_lifecycle', expected=204)
        flow.call(0, 'get_bucket_lifecycle_configuration', error=(404, 'NoSuchLifecycleConfiguration'))


def check_rules(flow, rules):
    from protocol.s3.cycles import canonical

    saved = flow.call(0, 'get_bucket_lifecycle_configuration')['Rules']
    require(len(saved) == len(rules), 'wrong number of lifecycle rules')
    for expected in rules:
        actual, = [rule for rule in saved if rule['ID'] == expected['ID']]
        require(actual['Status'] == expected['Status'] and canonical(actual['Expiration']) == canonical(expected['Expiration'])
                and all(actual['Filter'].get(k) == v for k, v in expected['Filter'].items()), 'wrong lifecycle rule')


def scan(flow, expired, retained):
    # A positive expiration in each round proves the rest of the inventory survived an active scanner.
    for _ in range(91):
        page = flow.call(0, 'list_objects_v2')
        keys = [r['Key'] for r in page.get('Contents', [])]
        require(page['IsTruncated'] is False and page['KeyCount'] == len(keys) and keys == sorted(set(keys))
                and retained <= set(keys) <= expired | retained, 'scanner changed unrelated inventory')
        if set(keys) == retained:
            for key in sorted(expired):
                flow.call(0, 'get_object', Key=key, error=ABSENT)
            for key in sorted(retained):
                flow.read(0, key, key.encode())
            return
        if flow.calls is None:
            time.sleep(1)
    require(False, 'expected lifecycle removals did not complete')


def lifecycle(flow):
    tag = {'Key': 'state', 'Value': 'expire'}
    controls = {'keep', 'retired/keep', 'tags/removed', 'tags/added'}
    first, second, last = 'first/remove', 'second/remove', 'last/remove'
    for key in sorted(controls | {first, second, last}):
        flow.call(0, 'put_object', Key=key, Body=key.encode())
    modified = datetime.fromisoformat(flow.read(0, 'keep', b'keep')['LastModified'])
    past = (modified - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    rule = {'ID': 'by-prefix', 'Filter': {'Prefix': 'retired/'}, 'Status': 'Enabled', 'Expiration': {'Days': 30}}
    install(flow, [rule])
    install(flow, [])
    flow.call(0, 'put_object_tagging', Key='tags/removed', Tagging={'TagSet': [tag]})
    require(flow.call(0, 'get_object_tagging', Key='tags/removed')['TagSet'] == [tag], 'missing initial tag')
    owner = [{'Key': OWNER, 'Value': flow.bucket.removeprefix('qualification-')}]
    for _ in range(2):
        flow.call(0, 'delete_object_tagging', Key='tags/removed', expected=204)
        require(flow.call(0, 'get_object_tagging', Key='tags/removed')['TagSet'] == []
                and flow.call(0, 'get_bucket_tagging')['TagSet'] == owner, 'object tag deletion crossed resources')
        flow.read(0, 'tags/removed', b'tags/removed')
    flow.call(0, 'put_object_tagging', Key='tags/added', Tagging={'TagSet': [dict(tag, Value='keep')]})
    by_tag = dict(rule, ID='by-tag', Filter={'Tag': tag}, Expiration={'Date': past})
    by_prefix = dict(rule, Filter={'Prefix': 'first/'}, Expiration={'Date': past})
    install(flow, [by_prefix, by_tag])
    reboot(flow)
    check_rules(flow, [by_prefix, by_tag])
    scan(flow, {first}, controls | {second, last})
    flow.call(0, 'put_object_tagging', Key='tags/added', Tagging={'TagSet': [tag]})
    controls.remove('tags/added')
    install(flow, [dict(by_prefix, Filter={'Prefix': 'second/'}), by_tag])
    flow.call(0, 'put_object', Key=first, Body=first.encode())
    controls.add(first)
    scan(flow, {second, 'tags/added'}, controls | {last})
    install(flow, [])
    flow.call(0, 'put_object', Key=second, Body=second.encode())
    flow.call(0, 'put_object_tagging', Key=second, Tagging={'TagSet': [tag]})
    controls.add(second)
    install(flow, [dict(by_prefix, ID='only-last', Filter={'Prefix': 'last/'})])
    scan(flow, {last}, controls)
    require(flow.call(0, 'get_object_tagging', Key=second)['TagSet'] == [tag], 'retired tag rule still applied')
    install(flow, [])
    return [[key, 'null'] for key in sorted(controls)]


def run(flow, step):
    from protocol.s3 import accounts, expiry_races, tag_access
    from protocol.s3.write_crash import recover

    require(len(flow.endpoints) == 1 and flow.endpoints[0].startswith('http://127.0.0.1:'),
            'private process required')
    return {'rotation': rotation, 'expiry': expiry, 'rules': lifecycle, 'recovery': recover,
            'users': accounts.run, 'scanner': expiry_races.run, 'authorization': tag_access.run}[step](flow)
