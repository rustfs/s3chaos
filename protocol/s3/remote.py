"""Live replication to an independent S3 deployment and restoration from a RustFS tier."""

from contextlib import closing, contextmanager, ExitStack, nullcontext
from datetime import datetime, timedelta
import json
import os
import re
import subprocess
from time import sleep
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import OWNER, origins, require
from protocol.s3.cycles import Flow, enable_versions
from protocol.s3.fixture import checksum, defer_cancellation, status, version


ARCHIVE_KEY = 'archive/payload'
ARCHIVE = b'archive-live-data-' * 65536
KEYS = ('replicate/first', 'replicate/replaced', 'replicate/disabled', 'replicate/recreated')
MISSING_RULE = (404, 'ReplicationConfigurationNotFoundError')


def inventory(case, checks):
    if case in ('s3-archive-cycle', 's3-archive-restart', 's3-archive-location'):
        return [(ARCHIVE_KEY, checks[0]['version'])]
    if case == 's3-archive-history':
        return [(ARCHIVE_KEY, v) for v in checks[0]['versions']]
    if case == 's3-replication-retention':
        return list(zip(('unlocked', 'replicate/protected'), checks[0]['versions'], strict=True))
    if case == 's3-replication-fanout':
        return [('replicate/multipart', checks[0]['versions'][0])]
    keys = OUTAGE_KEYS if case == 's3-replication-outage' else KEYS
    return list(zip(keys, checks[0]['versions'], strict=True))


def check_receipts(data, row, calls):
    if (len(data['endpoints']) != 4 or data['bucket'] != 'qualification-' + data['run_id']
            or not all(r['run_id'] == data['run_id'] for r in calls)
            or any(a['finished_ns'] > b['sent_ns'] for a, b in zip(calls, calls[1:]))):
        return False
    flow = Flow(data['endpoints'], data['bucket'], row, calls=calls)
    selector = data['case'].removeprefix('s3-')
    if row['name'] != selector + '/' + CHECKS[selector]:
        return False
    if selector in REPLICATION:
        versions = REPLICATION[selector](flow)
        if row['versions'] != versions or any(d['cleanup'] != 'passed' for d in row['targets']):
            return False
    elif selector == 'archive-restart':
        if row['version'] != restart(flow) or row['control'] != ['stop', 'start'] * 2:
            return False
    elif selector == 'archive-history':
        if row['versions'] != historical(flow):
            return False
    elif selector == 'archive-location':
        if row['version'] != check_location(flow):
            return False
    elif selector == 'archive-cycle':
        if row['version'] != restore(flow) or row['control'] != ['stop', 'start', 'stop', 'start']:
            return False
    else:
        return False
    return next(flow.calls, None) is None


def poll(flow, probe, ready, description, limit=150):
    for _ in range(limit):
        result = probe()
        if ready(result):
            return result
        if flow.nodes:
            sleep(.4)
    require(False, description + ' did not converge')


@contextmanager
def unavailable(flow, variable='S3CHAOS_TIER_CONTROL'):
    if not flow.nodes:
        yield
        return
    helper = os.environ[variable]
    require(os.path.isabs(helper) and os.access(helper, os.X_OK), 'expected an executable tier controller')

    def invoke(action):
        with defer_cancellation():
            subprocess.run([helper, action], check=True, timeout=75, start_new_session=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            flow.row['control'].append(action)

    try:
        invoke('stop')
        yield
    finally:
        invoke('start')


def archive(nodes, args, check):
    with check(args.case + '/' + CHECKS[args.case]) as row:
        row.update(tier=os.environ['S3CHAOS_ARCHIVE_TIER'], control=[])
        worker = restart if args.case == 'archive-restart' else restore
        row['version'] = worker(Flow([n.endpoint for n in nodes], nodes[0].bucket, row, nodes=nodes))


def transition(flow, body=ARCHIVE):
    tier = flow.row['tier']
    require(re.fullmatch('[A-Z][A-Z0-9_-]{1,30}', tier) and tier != 'STANDARD', 'expected a named remote tier')
    rule = {'ID': 'archive', 'Status': 'Enabled', 'Filter': {'Prefix': 'archive/'},
            'Transitions': [{'Days': 0, 'StorageClass': tier}]}
    flow.call(0, 'put_bucket_lifecycle_configuration', LifecycleConfiguration={'Rules': [rule]})
    observed = flow.call(1, 'get_bucket_lifecycle_configuration')['Rules']
    require(len(observed) == 1 and all(observed[0].get(k) == v for k, v in rule.items()), 'transition rule differs')
    original = flow.call(0, 'put_object', Key=ARCHIVE_KEY, Body=body, Metadata={'origin': 'archive'})

    def archived():
        return flow.call(1, 'head_object', Key=ARCHIVE_KEY)

    result = poll(flow, archived, lambda r: r.get('StorageClass') == tier, 'archive', 225)
    require(not result.get('Restore') and result['ETag'] == original['ETag']
            and result['ContentLength'] == len(body) and result['Metadata'] == {'origin': 'archive'},
            'unexpected transitioned object')
    return original


def archive_location(nodes, args, check):
    with check('archive-location/backend') as row:
        row.update(tier=os.environ['S3CHAOS_ARCHIVE_TIER'], bucket=os.environ['S3CHAOS_ARCHIVE_BUCKET'],
                   endpoint=origins([os.environ['S3CHAOS_REPLICA_ENDPOINT']], count=1)[0])
        flow = Flow([n.endpoint for n in nodes], nodes[0].bucket, row, nodes=nodes)
        with closing(destination(row['endpoint'], args.region)) as client:
            row['version'] = check_location(flow, client)


def check_location(flow, client=None):
    row = flow.row
    bucket = row['bucket']
    require(re.fullmatch('[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', bucket) and bucket != flow.bucket
            and origins([row['endpoint']], count=1) == [row['endpoint']] and row['endpoint'] not in flow.endpoints,
            'expected a dedicated archive bucket and endpoint')
    body = ARCHIVE + flow.bucket.encode()

    def listing():
        reply = client.list_objects_v2(Bucket=bucket)
        keys = {item['Key']: item['Size'] for item in reply.get('Contents', ())}
        require(reply['IsTruncated'] is False and reply['KeyCount'] == len(keys) == len(reply.get('Contents', ())),
                'use a dedicated single-page archive bucket')
        return keys, reply

    if client:
        before, initial = listing()
    original = transition(flow, body)
    if client:
        after, final = listing()
        key, = after.keys() - before.keys()
        require(after[key] == len(body), 'incorrect tier object size')
        target = client.get_object(Bucket=bucket, Key=key)
        with closing(target['Body']) as stream:
            digest = checksum(stream.read(len(body) + 1))
        row['backend'] = dict(before=sorted(checksum(k.encode()) for k in before),
                              after=sorted(checksum(k.encode()) for k in after), key=checksum(key.encode()),
                              size=target['ContentLength'], sha256=digest,
                              reads=[dict(status=status(r), request_id=r['ResponseMetadata']['RequestId'],
                                          retries=r['ResponseMetadata']['RetryAttempts'], endpoint=client.meta.endpoint_url,
                                          bucket=bucket, operation='GetObject' if i == 2 else 'ListObjectsV2',
                                          key=checksum(key.encode()) if i == 2 else None)
                                     for i, r in enumerate((initial, final, target))])
    verify_location(row['backend'], body, row['endpoint'], bucket)
    flow.call(2, 'restore_object', expected=202, Key=ARCHIVE_KEY, RestoreRequest={'Days': 1})
    poll(flow, lambda: flow.call(3, 'head_object', Key=ARCHIVE_KEY),
         lambda r: r.get('StorageClass') == row['tier'] and 'ongoing-request="false"' in r.get('Restore', ''),
         'restore from observed archive')
    for i in flow.indices:
        flow.read(i, ARCHIVE_KEY, body, tag=original['ETag'])
    flow.call(0, 'delete_bucket_lifecycle', expected=204)
    return original.get('VersionId') or 'null'


def verify_location(proof, body, endpoint, bucket):
    reads = proof['reads']
    require(len(reads) == len({r['request_id'] for r in reads}) == 3
            and all(r['endpoint'] == endpoint and r['bucket'] == bucket for r in reads)
            and [(r['operation'], r['key']) for r in reads] == [
                ('ListObjectsV2', None), ('ListObjectsV2', None), ('GetObject', proof['key'])]
            and all(r['request_id'] and r['status'] == 200 and r['retries'] == 0 for r in reads)
            and all(re.fullmatch('[A-Za-z0-9+/]{43}=', k) for k in proof['before'] + proof['after'])
            and len(set(proof['before'])) == len(proof['before']) and proof['key'] not in proof['before']
            and sorted(proof['after']) == sorted(proof['before'] + [proof['key']])
            and proof['size'] == len(body) and proof['sha256'] == checksum(body), 'archive location or content mismatch')


def restore(flow):
    tier = flow.row['tier']
    original = transition(flow)
    tag = original['ETag']

    def head():
        reply = flow.call(1, 'head_object', Key=ARCHIVE_KEY)
        require(reply['ContentLength'] == len(ARCHIVE) and reply['ETag'] == tag
                and reply['Metadata'] == {'origin': 'archive'}, 'restore changed the object')
        return reply

    def read_back(i):
        reply = flow.read(i, ARCHIVE_KEY, ARCHIVE, tag=tag)
        require(reply['Metadata'] == {'origin': 'archive'}, 'restore lost user metadata')

    def request(i):
        flow.call(i, 'restore_object', expected=202, Key=ARCHIVE_KEY, RestoreRequest={'Days': 1})

    def finished(r):
        text = r.get('Restore', '')
        return r['StorageClass'] == tier and 'ongoing-request="false"' in text and 'expiry-date=' in text

    read_back(2)
    with unavailable(flow):
        request(0)
        poll(flow, head, lambda r: 'ongoing-request="true"' in r.get('Restore', ''), 'pending restore', 50)
        flow.call(0, 'restore_object', expected=202, Key=ARCHIVE_KEY, RestoreRequest={'Days': 1},
                  error=(409, 'RestoreAlreadyInProgress'))
        poll(flow, head, lambda r: not r.get('Restore'), 'failed restore cleanup')
    request(2)
    poll(flow, head, finished, 'successful restore')
    with unavailable(flow):
        for i in flow.indices:
            read_back(i)
    expired = poll(flow, head, lambda r: not r.get('Restore'), 'temporary copy expiry', 300)
    require(expired['StorageClass'] == tier, 'archive lost on expiry')
    read_back(3)
    request(3)
    poll(flow, head, finished, 'second restore')
    read_back(0)
    flow.call(0, 'delete_bucket_lifecycle', expected=204)
    return original.get('VersionId') or 'null'


def safe_registration(url):
    parsed = urlsplit(url)
    return parsed.scheme == 'https' or (parsed.scheme == 'http' and parsed.hostname in ('127.0.0.1', '::1'))


def valid_arn(arn, bucket):
    return isinstance(arn, str) and bool(re.fullmatch(
        r'arn:(?:minio|rustfs):replication:[\w-]*:[a-f0-9-]{36}:' + re.escape(bucket), arn))


def replication(nodes, args, check):
    lock = args.case == 'replication-retention'
    with check(args.case + '/' + CHECKS[args.case]) as row:
        endpoint = origins([os.environ['S3CHAOS_REPLICA_ENDPOINT']], count=1)[0]
        require(endpoint not in [n.endpoint for n in nodes], 'use a separate replica target')
        row.update(targets=[], replicas=[], control=[])
        flow = Flow([n.endpoint for n in nodes], nodes[0].bucket, row, nodes=nodes)
        with ExitStack() as stack:
            client = stack.enter_context(closing(destination(endpoint, args.region)))
            for suffix in (('a',) if lock or args.case == 'replication-outage' else ('a', 'b')):
                target = {'bucket': flow.bucket + '-' + suffix, 'cleanup': 'pending'}
                row['targets'].append(target)
                stack.enter_context(owned_destination(client, target, lock=lock))
            row['versions'] = REPLICATION[args.case](flow, client)
        require(all(t['cleanup'] == 'passed' for t in row['targets']), 'replica cleanup incomplete')


def destination(endpoint, region):
    import boto3
    from botocore.config import Config
    return boto3.client('s3', endpoint_url=endpoint, region_name=region,
                        aws_access_key_id=os.environ['S3CHAOS_REPLICA_ACCESS_KEY_ID'],
                        aws_secret_access_key=os.environ['S3CHAOS_REPLICA_SECRET_ACCESS_KEY'],
                        config=Config(connect_timeout=5, read_timeout=15, signature_version='s3v4',
                                      retries={'total_max_attempts': 1}, s3={'addressing_style': 'path'}))


def history(client, bucket):
    result = client.list_object_versions(Bucket=bucket)
    require(status(result) == 200 and result['IsTruncated'] is False and not result.get('DeleteMarkers'),
            'unexpected destination history')
    return sorted([[v['Key'], version(v)] for v in result.get('Versions', [])])


def absent(method, bucket, code):
    from botocore.exceptions import ClientError
    try:
        method(Bucket=bucket)
    except ClientError as exc:
        if status(exc.response) == 404 and exc.response['Error']['Code'] == code:
            return
        raise
    require(False, 'destination already exists')


@contextmanager
def owned_destination(client, target, *, lock=False):
    bucket = target['bucket']
    tags = [{'Key': OWNER, 'Value': uuid4().hex}]
    absent(client.head_bucket, bucket, '404')
    config = {} if client.meta.region_name == 'us-east-1' else {
        'CreateBucketConfiguration': {'LocationConstraint': client.meta.region_name}}
    if lock:
        config['ObjectLockEnabledForBucket'] = True
    require(status(client.create_bucket(Bucket=bucket, **config)) == 200, 'destination creation failed')
    absent(client.get_bucket_tagging, bucket, 'NoSuchTagSet')
    mode = client.get_bucket_versioning(Bucket=bucket).get('Status')
    require(not history(client, bucket) and mode == ('Enabled' if lock else None),
            'unexpected destination contents')

    def verify():
        require(client.get_bucket_tagging(Bucket=bucket)['TagSet'] == tags, 'destination ownership changed')

    allowed = target['owned'] = []
    try:
        client.put_bucket_tagging(Bucket=bucket, Tagging={'TagSet': tags})
        verify()
        client.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={'Status': 'Enabled'})
        require(client.get_bucket_versioning(Bucket=bucket)['Status'] == 'Enabled', 'replica versioning disabled')
        yield
    finally:
        verify()
        entries = history(client, bucket)
        require(all(entry in allowed for entry in entries), 'refusing to remove unknown versions')
        if lock and (recovered := target.get('recovered')):
            key, identity = recovered['key'], recovered['version']
            if [key, identity] in entries:
                details = client.head_object(Bucket=bucket, Key=key, VersionId=identity)
                require(status(details) == 200 and version(details) == identity
                        and details.get('ReplicationStatus') == 'REPLICA'
                        and details.get('Metadata') == recovered['metadata'], 'unverified recovered replica')
        for key, identity in entries:
            extra = {'BypassGovernanceRetention': True} if lock else {}
            client.delete_object(Bucket=bucket, Key=key, VersionId=identity, **extra)
        verify()
        require(not history(client, bucket), 'destination not empty')
        require(status(client.delete_bucket(Bucket=bucket)) == 204, 'replica bucket deletion failed')
        absent(client.head_bucket, bucket, '404')
        target['cleanup'] = 'passed'


def register(flow, target, client):
    import requests
    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    endpoint = urlsplit(client.meta.endpoint_url)
    url = flow.endpoints[0] + '/rustfs/admin/v3/set-remote-target?bucket=' + flow.bucket
    body = json.dumps({'endpoint': endpoint.netloc, 'targetbucket': target['bucket'],
                       'secure': endpoint.scheme == 'https', 'type': 'replication',
                       'credentials': {'accessKey': os.environ['S3CHAOS_REPLICA_ACCESS_KEY_ID'],
                                       'secretKey': os.environ['S3CHAOS_REPLICA_SECRET_ACCESS_KEY']}}).encode()
    request = AWSRequest(method='PUT', url=url, data=body, headers={'Content-Type': 'application/json'})
    credentials = Credentials(os.environ['AWS_ACCESS_KEY_ID'], os.environ['AWS_SECRET_ACCESS_KEY'],
                              os.getenv('AWS_SESSION_TOKEN'))
    S3SigV4Auth(credentials, 's3', client.meta.region_name).add_auth(request)
    require(safe_registration(url), 'registration requires HTTPS or a loopback node')
    with requests.Session() as session:
        session.trust_env = False
        with session.put(url, headers=dict(request.headers), data=body, timeout=20, allow_redirects=False) as response:
            require(response.status_code == 200, f'remote registration failed HTTP {response.status_code}')
            arn = response.json()
            require(valid_arn(arn, target['bucket']), 'unexpected destination ARN')
            target.update(arn=arn, http=response.status_code)


def replica(flow, client, target, key, identity, body, receipt):
    bucket = target['bucket']
    if client:
        poll(flow, lambda: history(client, bucket), lambda entries: [key, identity] in entries, 'replica', 220)
        obj = client.get_object(Bucket=bucket, Key=key)
        with closing(obj['Body']) as stream:
            digest = checksum(stream.read(len(body) + 1))
        meta = client.head_object(Bucket=bucket, Key=key, VersionId=identity)
        receipt.update(bucket=bucket, key=key, version=version(obj), sha256=digest, bytes=obj['ContentLength'],
                       get=status(obj), head=status(meta), state=meta.get('ReplicationStatus'),
                       request_ids=[obj['ResponseMetadata']['RequestId'], meta['ResponseMetadata']['RequestId']])
    require(receipt['bucket'] == bucket and receipt['key'] == key and receipt['version'] == identity
            and receipt['sha256'] == checksum(body) and receipt['bytes'] == len(body)
            and receipt['get'] == receipt['head'] == 200 and receipt['state'] == 'REPLICA'
            and len(receipt['request_ids']) == 2 and all(receipt['request_ids']), 'wrong replica or version')


def registered(flow, client):
    enable_versions(flow)
    targets = flow.row['targets']
    receipts = flow.row['replicas']
    for target, suffix in zip(targets, ('a', 'b'), strict=True):
        require(target['bucket'] == flow.bucket + '-' + suffix, 'incorrect destination')
        if client:
            register(flow, target, client)
        require(target['http'] == 200 and valid_arn(target['arn'], target['bucket']), 'registration missing')
    require(targets[0]['arn'] != targets[1]['arn'], 'destinations share an ARN')

    return targets, receipts


def rules(flow, client=None):
    targets, receipts = registered(flow, client)

    def install(target):
        rule = {'ID': 'replicate-test', 'Priority': 1, 'Status': 'Enabled', 'Filter': {'Prefix': 'replicate/'},
                'DeleteMarkerReplication': {'Status': 'Enabled'}, 'Destination': {'Bucket': target['arn']}}
        flow.call(0, 'put_bucket_replication', ReplicationConfiguration={'Role': '', 'Rules': [rule]})
        for i in flow.indices:
            observed = flow.call(i, 'get_bucket_replication')['ReplicationConfiguration']['Rules']
            require(len(observed) == 1 and all(observed[0].get(k) == v for k, v in rule.items()),
                    'replication rule differs')

    def remove():
        flow.call(0, 'delete_bucket_replication', expected=204)
        for i in flow.indices:
            flow.call(i, 'get_bucket_replication', error=MISSING_RULE)

    versions = []
    expected = [[], []]
    for i, target_index in enumerate((0, 1, None, 0)):
        if target_index is None:
            remove()
        else:
            install(targets[target_index])
        key = KEYS[i]
        body = (flow.bucket + '/' + key).encode() * 1024
        original = flow.call(i, 'put_object', Key=key, Body=body)
        identity = version(original)
        versions.append(identity)
        if client and target_index is not None:
            targets[target_index]['owned'].append([key, identity])
        flow.read((i + 1) % 4, key, body, identity=identity)
        if target_index is not None:
            n = sum(map(len, expected))
            if client:
                receipts.append({})
            replica(flow, client, targets[target_index], key, identity, body, receipts[n])
            expected[target_index].append([key, identity])
    require(len(receipts) == 3, 'unexpected number of replicas')
    remove()
    for target, entries in zip(targets, expected, strict=True):
        if client:
            target['versions'] = history(client, target['bucket'])
        require(sorted(target['owned']) == target['versions'] == sorted(entries), 'replication leaked across rules')
    return versions


def archive_history(nodes, args, check):
    with check('archive-history/version') as row:
        row['tier'] = os.environ['S3CHAOS_ARCHIVE_TIER']
        row['versions'] = historical(Flow([n.endpoint for n in nodes], nodes[0].bucket, row, nodes=nodes))


def historical(flow):
    enable_versions(flow)
    old = transition(flow)
    flow.call(0, 'delete_bucket_lifecycle', expected=204)
    versions = [version(old)]
    bodies = [ARCHIVE, b'intermediate', b'latest']
    for i, body in enumerate(bodies[1:], 1):
        versions.append(version(flow.call(i, 'put_object', Key=ARCHIVE_KEY, Body=body)))
    require(len(set(versions)) == 3, 'version overwrite')
    args = dict(Key=ARCHIVE_KEY, VersionId=versions[0])
    flow.call(1, 'restore_object', expected=202, RestoreRequest={'Days': 1}, **args)

    def head():
        result = flow.call(2, 'head_object', **args)
        require(version(result) == versions[0] and result['StorageClass'] == flow.row['tier'],
                'unexpected archive identity')
        return result.get('Restore', '')

    require('ongoing-request="true"' in head(), 'did not observe restore in progress')
    flow.read(3, ARCHIVE_KEY, ARCHIVE, VersionId=versions[0], identity=versions[0])
    poll(flow, head, lambda value: 'ongoing-request="false"' in value and 'expiry-date=' in value,
         'historical restore')
    for i in flow.indices:
        flow.read(i, ARCHIVE_KEY, bodies[-1], identity=versions[-1])
        for j, (identity, body) in enumerate(zip(versions, bodies, strict=True)):
            result = flow.read(i, ARCHIVE_KEY, body, VersionId=identity, identity=identity)
            require(bool(result.get('Restore')) == (j == 0), 'restore affected a different version')
        rows = flow.call(i, 'list_object_versions', Prefix=ARCHIVE_KEY)
        require(not rows['IsTruncated'] and not rows.get('DeleteMarkers')
                and [version(v) for v in rows['Versions']] == versions[::-1], 'archive history differs')
    return versions


OUTAGE_KEYS = ('replicate/resume', 'replicate/resume', 'replicate/queued', 'replicate/off')


def backlog(flow, client=None):
    enable_versions(flow)
    target, = flow.row['targets']
    require(target['bucket'] == flow.bucket + '-a', 'wrong destination')
    if client:
        register(flow, target, client)
    require(target['http'] == 200 and valid_arn(target['arn'], target['bucket']), 'registration missing')
    rule = {'ID': 'recover', 'Priority': 1, 'Status': 'Enabled', 'Filter': {'Prefix': 'replicate/'},
            'DeleteMarkerReplication': {'Status': 'Enabled'}, 'Destination': {'Bucket': target['arn']}}
    flow.call(0, 'put_bucket_replication', ReplicationConfiguration={'Role': '', 'Rules': [rule]})
    versions = []
    receipts = flow.row['replicas']
    expected = []
    for i in range(3):
        key = OUTAGE_KEYS[i]
        body = (flow.bucket + str(i)).encode() * 1024
        with unavailable(flow, 'S3CHAOS_REPLICA_CONTROL'):
            for j in flow.indices:
                observed = flow.call(j, 'get_bucket_replication')['ReplicationConfiguration']['Rules']
                require(len(observed) == 1 and all(observed[0].get(k) == v for k, v in rule.items()),
                        'saved rule unavailable during outage')
            original = flow.call(i, 'put_object', Key=key, Body=body, ServerSideEncryption='AES256')
            identity = version(original)
            versions.append(identity)
            if client:
                target['owned'].append([key, identity])
            obj = flow.read(i + 1, key, body, identity=identity)
            require(obj.get('ServerSideEncryption') == 'AES256' and flow.call(i, 'head_object', Key=key).get('ReplicationStatus') in ('PENDING', 'FAILED'),
                    'could not observe pending encrypted replication')
            if i == 2:
                flow.call(0, 'delete_bucket_replication', expected=204)
                for j in flow.indices:
                    flow.call(j, 'get_bucket_replication', error=MISSING_RULE)
        if i < 2:
            if client:
                receipts.append({})
            replica(flow, client, target, key, identity, body, receipts[i])
            expected.append([key, identity])
    last = flow.call(3, 'put_object', Key=OUTAGE_KEYS[-1], Body=b'disabled')
    versions.append(version(last))
    flow.read(0, OUTAGE_KEYS[-1], b'disabled', identity=versions[-1])
    if client:
        sleep(2)
        target['versions'] = history(client, target['bucket'])
    require(len(receipts) == 2 and target['owned'] == expected + [[OUTAGE_KEYS[2], versions[2]]]
            and target['versions'] in (sorted(expected), sorted(target['owned']))
            and flow.row['control'] == ['stop', 'start'] * 3, 'unexpected delivery after disable')
    return versions


def fanout(flow, client=None):
    targets, receipts = registered(flow, client)
    rules = [{'ID': 'fanout-' + str(i), 'Priority': i, 'Status': 'Enabled', 'Filter': {'Prefix': 'replicate/'},
              'DeleteMarkerReplication': {'Status': 'Enabled'}, 'Destination': {'Bucket': target['arn']}}
             for i, target in enumerate(targets, 1)]
    flow.call(0, 'put_bucket_replication', ReplicationConfiguration={'Role': '', 'Rules': rules})
    for i in flow.indices:
        observed = flow.call(i, 'get_bucket_replication')['ReplicationConfiguration']['Rules']
        require(len(observed) == 2 and sorted(observed, key=lambda r: r['Priority']) == rules,
                'two active destinations required')
    key = 'replicate/multipart'
    uid = flow.call(0, 'create_multipart_upload', Key=key)['UploadId']
    bodies = [b'a' * (5 << 20), b'end']
    parts = []
    for i, part in enumerate(bodies, 1):
        result = flow.call(i, 'upload_part', Key=key, UploadId=uid, PartNumber=i, Body=part)
        parts.append({'ETag': result['ETag'], 'PartNumber': i})
    identity = version(flow.call(3, 'complete_multipart_upload', Key=key, UploadId=uid,
                                 MultipartUpload={'Parts': parts}))
    if client:
        for target in targets:
            target['owned'].append([key, identity])
    body = b''.join(bodies)
    flow.read(0, key, body, identity=identity)
    for i, target in enumerate(targets):
        if client:
            receipts.append({})
        replica(flow, client, target, key, identity, body, receipts[i])
    tags = [{'Key': 'revision', 'Value': 'second'}]
    flow.call(1, 'put_object_tagging', Key=key, VersionId=identity, Tagging={'TagSet': tags})
    require(flow.call(3, 'get_object_tagging', Key=key, VersionId=identity)['TagSet'] == tags,
            'updated tags missing on source')
    for target in targets:
        if client:
            def fetch_tags():
                return client.get_object_tagging(Bucket=target['bucket'], Key=key, VersionId=identity)

            reply = poll(flow, fetch_tags, lambda r: r.get('TagSet') == tags, 'replica tags')
            target.update(tags=reply['TagSet'], tag_http=status(reply), tag_request=reply['ResponseMetadata']['RequestId'],
                          versions=history(client, target['bucket']))
        require(target['owned'] == target['versions'] == [[key, identity]] and target['tags'] == tags
                and target['tag_http'] == 200 and target['tag_request'], 'wrong replica tags or extra versions')
    flow.call(0, 'delete_bucket_replication', expected=204)
    flow.call(1, 'get_bucket_replication', error=MISSING_RULE)
    require(len(receipts) == 2, 'missing destination')
    return [identity]


def verify_retention_write(flow, key, identity, metadata):
    tags = flow.call(0, 'get_bucket_tagging')['TagSet']
    require(tags == [{'Key': OWNER, 'Value': metadata[OWNER]}], 'source bucket ownership changed')
    saved = flow.call(0, 'head_object', Key=key, VersionId=identity)
    require(version(saved) == identity and saved.get('Metadata') == metadata, 'unverified retention write')


def recover_retention_write(flow, target, key, metadata):
    """A failed PUT may already be durable. Never infer ownership from the latest version alone."""
    page = flow.call(0, 'list_object_versions', Prefix=key)
    require(page['IsTruncated'] is False and not page.get('DeleteMarkers'), 'ambiguous retention history')
    candidates = [version(v) for v in page.get('Versions', []) if v['Key'] == key
                  and [key, version(v)] not in target['owned']]
    if not candidates:
        return None
    require(len(candidates) == 1, 'refusing to claim unknown retention versions')
    identity, = candidates
    verify_retention_write(flow, key, identity, metadata)
    target['recovered'] = dict(key=key, version=identity, metadata=metadata)
    target['owned'].append([key, identity])
    return identity


def retention(flow, client=None):
    target, = flow.row['targets']
    require(target['bucket'] == flow.bucket + '-a', 'unexpected retention destination')
    if client:
        register(flow, target, client)
    require(target['http'] == 200 and valid_arn(target['arn'], target['bucket']), 'missing registration')
    rule = {'ID': 'protected', 'Priority': 1, 'Status': 'Enabled', 'Filter': {'Prefix': 'replicate/'},
            'DeleteMarkerReplication': {'Status': 'Disabled'}, 'Destination': {'Bucket': target['arn']}}
    key, control = 'replicate/protected', 'unlocked'
    owner = flow.bucket.removeprefix('qualification-')
    require(flow.bucket == 'qualification-' + owner and re.fullmatch('[0-9a-f]{32}', owner),
            'expected a generated source bucket')
    guarded = {OWNER: owner, 's3chaos-write': 'protected-' + owner}
    replacement = {OWNER: owner, 's3chaos-write': 'replacement-' + owner}
    protected = pending = None
    try:
        flow.call(0, 'put_bucket_replication', ReplicationConfiguration={'Role': '', 'Rules': [rule]})
        baseline = version(flow.call(1, 'put_object', Key=control, Body=b'old'))
        reference = flow.read(0, control, b'old', identity=baseline)
        deadline = datetime.fromisoformat(reference['LastModified']) + timedelta(hours=1)
        body = b'protected version'
        with defer_cancellation() if client else nullcontext():
            pending = guarded
            protected = version(flow.call(2, 'put_object', Key=key, Body=body, Metadata=guarded,
                                          ObjectLockMode='GOVERNANCE', ObjectLockRetainUntilDate=deadline))
            if client:
                target['owned'].append([key, protected])
                flow.row['replicas'].append({})
            pending = None
        source = dict(Key=key, VersionId=protected)
        destination = dict(source, Bucket=target['bucket'])
        receipt = flow.row['replicas'][0]
        replica(flow, client, target, key, protected, body, receipt)
        current = version(flow.call(3, 'put_object', Key=control, Body=b'new'))
        with defer_cancellation() if client else nullcontext():
            pending = replacement
            latest = version(flow.call(1, 'put_object', Key=key, Body=b'current', Metadata=replacement))
            if client:
                target['owned'].append([key, latest])
                flow.row['replicas'].append({})
            pending = None
        replica(flow, client, target, key, latest, b'current', flow.row['replicas'][1])
        policy = {'ID': 'noncurrent', 'Status': 'Enabled', 'Filter': {'Prefix': ''},
                  'NoncurrentVersionExpiration': {'NoncurrentDays': 1}}
        flow.call(0, 'put_bucket_lifecycle_configuration', LifecycleConfiguration={'Rules': [policy]})

        def scanned(page):
            require(not page['IsTruncated'] and not page.get('DeleteMarkers'), 'unexpected version inventory')
            observed = {(e['Key'], version(e)) for e in page['Versions']}
            expected = {(control, current), (key, protected), (key, latest)}
            require(expected <= observed <= expected | {(control, baseline)}, 'protected history changed')
            return observed == expected

        poll(flow, lambda: flow.call(1, 'list_object_versions'), scanned, 'noncurrent control expiration', 360)
        flow.call(0, 'delete_bucket_lifecycle', expected=204)
        denied = flow.call(0, 'delete_objects', Delete={'Objects': [source]})
        require(not denied.get('Deleted') and len(denied['Errors']) == 1
                and denied['Errors'][0] == dict(source, Code='AccessDenied'), 'protected batch deletion')
        for i in flow.indices:
            flow.read(i, key, body, VersionId=protected, identity=protected)
            saved = flow.call(i, 'get_object_retention', **source)['Retention']
            require(saved['Mode'] == 'GOVERNANCE' and datetime.fromisoformat(saved['RetainUntilDate']) == deadline,
                    'source lost retention')
        if client:
            reply = client.get_object_retention(**destination)
            policy = reply['Retention']
            target.update(retention_http=status(reply), request=reply['ResponseMetadata']['RequestId'],
                          mode=policy['Mode'], until=policy['RetainUntilDate'].isoformat(),
                          versions=history(client, target['bucket']))
        require(target['retention_http'] == 200 and target['request'] and target['mode'] == 'GOVERNANCE'
                and datetime.fromisoformat(target['until']) == deadline and len(flow.row['replicas']) == 2
                and target['owned'] == [[key, protected], [key, latest]]
                and sorted(target['versions']) == sorted(target['owned']), 'replica lost protection or versions')
        return [current, latest]
    finally:
        with defer_cancellation() if client else nullcontext():
            try:
                flow.call(0, 'delete_bucket_replication', expected=204)
            finally:
                try:
                    if client and pending:
                        recovered = recover_retention_write(flow, target, key, pending)
                        if pending == guarded:
                            protected = recovered
                finally:
                    if protected:
                        verify_retention_write(flow, key, protected, guarded)
                        flow.call(0, 'delete_object', Key=key, VersionId=protected,
                                  BypassGovernanceRetention=True, expected=204)


REPLICATION = {'replication-retention': retention, 'replication-cycle': rules, 'replication-outage': backlog, 'replication-fanout': fanout}
CASES = {**dict.fromkeys(REPLICATION, replication), 'archive-location': archive_location, 'archive-cycle': archive, 'archive-history': archive_history,
         'archive-restart': archive}
CHECKS = {'replication-retention': 'locked', 'replication-cycle': 'rules', 'replication-outage': 'backlog', 'replication-fanout': 'multipart',
          'archive-location': 'backend', 'archive-cycle': 'restore', 'archive-history': 'version', 'archive-restart': 'interrupted'}


def resume_restore(flow, head):
    # A HEAD can keep advertising the interrupted generation. A new RestoreObject
    # probes the distributed worker lock before replacing an orphan.
    state = head()
    if 'ongoing-request="true"' in state:
        reply = flow.call(0, 'restore_object', expected=202, allow=(409,),
                          Key=ARCHIVE_KEY, RestoreRequest={'Days': 1})
        if reply['http'] == 409:
            require(reply['code'] == 'RestoreAlreadyInProgress', 'unexpected restore conflict')
            state = poll(flow, head, lambda x: 'ongoing-request="true"' not in x, 'active restore')
    if not state:
        flow.call(0, 'restore_object', expected=202, Key=ARCHIVE_KEY, RestoreRequest={'Days': 1})
    poll(flow, head, lambda x: 'ongoing-request="false"' in x and 'expiry-date=' in x, 'restore after restart')


def restart(flow):
    original = transition(flow)

    def head():
        result = flow.call(2, 'head_object', Key=ARCHIVE_KEY)
        require(result['StorageClass'] == flow.row['tier'] and result['ETag'] == original['ETag']
                and result['ContentLength'] == len(ARCHIVE), 'archive changed on restart')
        return result.get('Restore', '')

    with unavailable(flow):
        flow.call(0, 'restore_object', expected=202, Key=ARCHIVE_KEY, RestoreRequest={'Days': 1})
        require('ongoing-request="true"' in head(), 'no active restore at restart')
        if flow.nodes:
            helper = os.environ['S3CHAOS_RESTORE_CONTROL']
            require(os.path.isabs(helper) and os.access(helper, os.X_OK), 'invalid restart helper')
            with defer_cancellation():
                result = subprocess.run([helper, 'restart', flow.endpoints[0]], stdin=subprocess.DEVNULL,
                                        check=True, capture_output=True, timeout=75, start_new_session=True)
                before, after = result.stdout.split()
                require(before and after, 'empty process identities')
                flow.row['incarnations'] = [checksum(before), checksum(after)]
        ids = flow.row['incarnations']
        require(len(ids) == len(set(ids)) == 2 and all(re.fullmatch('[A-Za-z0-9+/]{43}=', v) for v in ids),
                'restart unverified')
    resume_restore(flow, head)
    with unavailable(flow):
        for i in flow.indices:
            reply = flow.read(i, ARCHIVE_KEY, ARCHIVE, tag=original['ETag'])
            require(reply['Metadata'] == {'origin': 'archive'}, 'restore changed object metadata')
    flow.call(0, 'delete_bucket_lifecycle', expected=204)
    return original.get('VersionId') or 'null'
