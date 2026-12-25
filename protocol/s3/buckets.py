"""Per-bucket controls, protected versions, expiry and encryption."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
import time
from uuid import uuid4

from protocol.cross_node import require
from protocol.s3.conditional import enable_versioning, put
from protocol.s3.cycles import Flow
from protocol.s3.fixture import Node, describe, etag, expected_error, owned_bucket, race, read, status
from protocol.s3.objects import check_acl


def duplicate_params(region):
    if region == 'us-east-1':
        return {}
    return {'CreateBucketConfiguration': {'LocationConstraint': region}, 'allow': (409,)}


def check_duplicate(reply, region):
    if region == 'us-east-1':
        require(status(reply) == 200, 'expected idempotent us-east-1 create')
    else:
        expected_error(reply, (409, 'BucketAlreadyOwnedByYou'))


def bucket_race(nodes, args, check):
    first, last = nodes[0], nodes[-1]
    first.call('put_object', Key='sentinel', Body=b'nonempty')
    for i in range(args.rounds):
        with check(f'bucket-race/{i}') as evidence:
            created, deleted = race([(first, 'create_bucket', duplicate_params(args.region)),
                                     (last, 'delete_bucket', {'allow': (409,), 'expected': 204})])
            check_duplicate(created, args.region)
            expected_error(deleted, (409, 'BucketNotEmpty'))
            for node in nodes:
                read(node.call('get_object', Key='sentinel'), b'nonempty')
            evidence['responses'] = [status(created), status(deleted)]


def within_window(elapsed, wire_ns):
    # monotonic() uses float seconds while the request journal records integer nanoseconds.
    return (type(elapsed) in (int, float) and 0 <= elapsed <= 5 and 0 <= wire_ns <= 5_000_000_000
            and wire_ns <= elapsed * 1_000_000_000 + 1_000)


def propagated(fetch, op, field, expected, previous, evidence, *, replay=False):
    # S3 bucket settings can propagate asynchronously. Retry only a known prior state.
    key = op + ('_deleted' if expected is None else '')
    start = time.monotonic()
    attempts = 0
    while True:
        observed = fetch(op).get(field)
        attempts += 1
        if not replay:
            evidence[key] = {'attempts': attempts, 'seconds': time.monotonic() - start}
        stats = evidence[key]
        require(type(stats['seconds']) in (int, float) and 0 <= stats['seconds'] <= 5,
                f'{op} did not converge within 5 seconds')
        if observed == expected:
            require(type(stats['attempts']) is int and stats['attempts'] == attempts, f'{op} attempt count mismatch')
            return
        require(observed == previous, f'{op} unexpected state')
        if not replay:
            time.sleep(0.1)


SETTINGS = ('website', 'accelerate', 'payment', 'notification')


def bucket_setting(flow, step):
    """Run the same configuration transitions against the service and the saved observations."""
    def confirm(op, field, expected, previous):
        first_sent = None

        def fetch(operation):
            nonlocal first_sent
            website = operation == 'get_bucket_website'
            result = flow.call(-1, operation, allow=(404,) if website else ())
            if first_sent is None:
                first_sent = flow.last_sent
            if website:
                require((result['http'] == 404 and result['code'] == 'NoSuchWebsiteConfiguration' and field not in result)
                        or (result['http'] == 200 and result.get(field) is not None), 'invalid website configuration')
            return result

        propagated(fetch, op, field, expected, previous, flow.row, replay=flow.calls is not None)
        stats = flow.row[op + ('_deleted' if expected is None else '')]
        require(within_window(stats['seconds'], flow.previous - first_sent), f'{op} inconsistent request duration')

    if step == 'website':
        index = {'Suffix': 'index.html'}
        flow.call(0, 'put_bucket_website', WebsiteConfiguration={'IndexDocument': index})
        confirm('get_bucket_website', 'IndexDocument', index, None)
        flow.call(0, 'delete_bucket_website', expected=204)
        confirm('get_bucket_website', 'IndexDocument', None, index)
    elif step == 'accelerate':
        flow.call(0, 'put_bucket_accelerate_configuration', AccelerateConfiguration={'Status': 'Enabled'})
        confirm('get_bucket_accelerate_configuration', 'Status', 'Enabled', None)
    elif step == 'payment':
        flow.call(0, 'put_bucket_request_payment', RequestPaymentConfiguration={'Payer': 'Requester'})
        try:
            confirm('get_bucket_request_payment', 'Payer', 'Requester', 'BucketOwner')
        finally:
            flow.call(0, 'put_bucket_request_payment', RequestPaymentConfiguration={'Payer': 'BucketOwner'})
    else:
        flow.call(0, 'put_bucket_notification_configuration', NotificationConfiguration={'EventBridgeConfiguration': {}})
        try:
            confirm('get_bucket_notification_configuration', 'EventBridgeConfiguration', {}, None)
        finally:
            flow.call(0, 'put_bucket_notification_configuration', NotificationConfiguration={})
        confirm('get_bucket_notification_configuration', 'EventBridgeConfiguration', None, {})


def logging_state(nodes, expected, previous):
    def observe(node):
        row = {'endpoint': node.endpoint, 'status': 'failed'}
        try:
            propagated(node.call, 'get_bucket_logging', 'LoggingEnabled', expected, previous, row)
            row['status'] = 'passed'
        except Exception as exc:
            row['reason'] = describe(exc)
        return row

    with ThreadPoolExecutor(len(nodes)) as pool:
        return list(pool.map(observe, nodes))


def bucket_logging(nodes, region, evidence):
    first = nodes[0]
    run_id = uuid4().hex
    destination = evidence['destination'] = {'run_id': run_id, 'bucket': 'qualification-logs-' + run_id,
                                             'cleanup': 'not_run'}
    prefix = 'access/' + run_id + '/'
    setting = evidence['configuration'] = {'TargetBucket': destination['bucket'], 'TargetPrefix': prefix}
    target = Node(first.endpoint, destination['bucket'], region, first.log)
    with closing(target.client), owned_bucket(target, destination, region):
        target.call('put_object', Key='sentinel', Body=b'destination')
        first.call('put_object', Key='logging-sentinel', Body=b'source')
        for node in nodes:
            require('LoggingEnabled' not in node.call('get_bucket_logging'), 'logging initially enabled')
        try:
            first.call('put_bucket_logging', BucketLoggingStatus={'LoggingEnabled': setting})
            evidence['enabled'] = logging_state(nodes, setting, None)
        finally:
            first.call('put_bucket_logging', BucketLoggingStatus={})
            evidence['disabled'] = logging_state(nodes, None, setting)
        for node in nodes:
            read(node.call('get_object', Key='logging-sentinel'), b'source')
            read(node.call('get_object', Bucket=target.bucket, Key='sentinel'), b'destination')
        inventory = target.call('list_objects_v2', capture=Flow([target.endpoint], target.bucket, evidence))
        keys = [obj['Key'] for obj in inventory.get('Contents', [])]
        require(inventory.get('IsTruncated') is False and inventory.get('KeyCount') == len(set(keys)) == len(keys)
                and 'sentinel' in keys
                and all(k == 'sentinel' or (k.startswith(prefix) and k != prefix) for k in keys),
                'unexpected logging destination objects')
        evidence['observed_log_objects'] = len(keys) - 1
    require(destination['cleanup'] == 'passed', 'logging destination cleanup failed')
    for phase in ('enabled', 'disabled'):
        require(all(row['status'] == 'passed' for row in evidence[phase]), f'logging {phase} state differs across readers')


def bucket(nodes, args, check):
    first, last = nodes[0], nodes[-1]
    with check('bucket/identity'):
        check_duplicate(first.call('create_bucket', **duplicate_params(args.region)), args.region)
        last.call('head_bucket')
        listed = last.call('list_buckets', Prefix=first.bucket)
        require([row['Name'] for row in listed['Buckets']] == [first.bucket], 'bucket listing mismatch')
        region = last.call('get_bucket_location').get('LocationConstraint')
        require(region == (None if args.region == 'us-east-1' else args.region), 'wrong LocationConstraint')
        first.call('put_bucket_acl', ACL='private')
        check_acl(last.call('get_bucket_acl'))
    with check('bucket/cors'):
        rules = [{'AllowedMethods': ['GET'], 'AllowedOrigins': ['https://example.org'],
                  'ExposeHeaders': ['ETag'], 'MaxAgeSeconds': 77}]
        first.call('put_bucket_cors', CORSConfiguration={'CORSRules': rules})
        require(last.call('get_bucket_cors')['CORSRules'] == rules, 'CORS rules changed')
        last.call('delete_bucket_cors', expected=204)
        expected_error(first.call('get_bucket_cors', allow=(404,)), (404, 'NoSuchCORSConfiguration'))
    for step in SETTINGS:
        with check('bucket/' + step) as evidence:
            bucket_setting(Flow([node.endpoint for node in nodes], first.bucket, evidence, nodes=nodes), step)
    with check('bucket/logging') as evidence:
        bucket_logging(nodes, args.region, evidence)
    with check('bucket/access'):
        block = {name: True for name in ('BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy',
                                         'RestrictPublicBuckets')}
        first.call('put_public_access_block', PublicAccessBlockConfiguration=block)
        require(last.call('get_public_access_block')['PublicAccessBlockConfiguration'] == block, 'block changed')
        policy = {'Version': '2012-10-17', 'Statement': [
            {'Effect': 'Deny', 'Principal': '*', 'Action': 's3:GetObject',
             'Resource': f'arn:aws:s3:::{first.bucket}/private/*'}]}
        first.call('put_bucket_policy', Policy=json.dumps(policy), expected=204)
        try:
            rule = json.loads(last.call('get_bucket_policy')['Policy'])['Statement'][0]
            require(rule['Effect'] == 'Deny' and 's3:GetObject' in rule['Action']
                    and policy['Statement'][0]['Resource'] in rule['Resource'], 'policy changed')
            require(last.call('get_bucket_policy_status')['PolicyStatus']['IsPublic'] is False, 'private policy is public')
        finally:
            first.call('delete_bucket_policy', expected=204)
        expected_error(last.call('get_bucket_policy', allow=(404,)), (404, 'NoSuchBucketPolicy'))
        first.call('delete_public_access_block', expected=204)
        expected_error(last.call('get_public_access_block', allow=(404,)), (404, 'NoSuchPublicAccessBlockConfiguration'))
    with check('bucket/lifecycle'):
        enable_versioning(nodes)
        rules = [{'ID': 'expire', 'Filter': {'Prefix': 'archive/'}, 'Status': 'Enabled',
                  'NoncurrentVersionExpiration': {'NoncurrentDays': 1},
                  'AbortIncompleteMultipartUpload': {'DaysAfterInitiation': 1}}]
        first.call('put_bucket_lifecycle_configuration', LifecycleConfiguration={'Rules': rules})
        returned = last.call('get_bucket_lifecycle_configuration')['Rules']
        require(len(returned) == 1 and all(returned[0].get(k) == v for k, v in rules[0].items()),
                'lifecycle configuration changed')
        first.call('delete_bucket_lifecycle', expected=204)
        expected_error(last.call('get_bucket_lifecycle_configuration', allow=(404,)), (404, 'NoSuchLifecycleConfiguration'))
    with check('bucket/replication-absent'):
        first.call('delete_bucket_replication', expected=204)
        expected_error(last.call('get_bucket_replication', allow=(404,)), (404, 'ReplicationConfigurationNotFoundError'))
    with check('bucket/tag-removal'):
        tags = first.call('get_bucket_tagging')['TagSet']
        first.call('delete_bucket_tagging', expected=204)
        try:
            expected_error(last.call('get_bucket_tagging', allow=(404,)), (404, 'NoSuchTagSet'))
        finally:
            first.call('put_bucket_tagging', Tagging={'TagSet': tags})


def check_batch(reply, allowed, protected):
    accepted = [(d['Key'], d.get('VersionId')) for d in reply.get('Deleted', [])]
    refused = [(d['Key'], d.get('VersionId'), d['Code']) for d in reply.get('Errors', [])]
    require(accepted == [(allowed['Key'], allowed['VersionId'])]
            and refused == [(protected['Key'], protected['VersionId'], 'AccessDenied')],
            'batch result did not identify exactly the deleted and protected versions')


def retention(nodes, args, check):
    first, last = nodes[0], nodes[-1]
    with check('retention/batch') as evidence:
        first.call('put_object_lock_configuration', ObjectLockConfiguration={'ObjectLockEnabled': 'Enabled'})
        require(last.call('get_object_lock_configuration')['ObjectLockConfiguration']['ObjectLockEnabled'] == 'Enabled',
                'lock configuration missing')
        allowed = {'Key': 'allowed', 'VersionId': put(first, 'allowed', b'allowed')[0]}
        protected = {'Key': 'held', 'VersionId': put(first, 'held', b'held')[0]}
        first.call('put_object_legal_hold', **protected, LegalHold={'Status': 'ON'})
        try:
            require(last.call('get_object_legal_hold', **protected)['LegalHold']['Status'] == 'ON', 'missing legal hold')
            result = last.call('delete_objects', Delete={'Objects': [protected, allowed]})
            check_batch(result, allowed, protected)
            for node in nodes:
                read(node.call('get_object', **protected), b'held', identity=protected['VersionId'])
                expected_error(node.call('get_object', **allowed, allow=(404,)), (404, 'NoSuchVersion'))
            evidence.update(deleted=allowed, retained=protected)
        finally:
            first.call('put_object_legal_hold', **protected, LegalHold={'Status': 'OFF'})
    with check('retention/governance') as evidence:
        target = {'Key': 'governed', 'VersionId': put(first, 'governed', b'governed')[0]}
        until = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(minutes=3)
        first.call('put_object_retention', **target, Retention={'Mode': 'GOVERNANCE', 'RetainUntilDate': until})
        try:
            retention_rule = last.call('get_object_retention', **target)['Retention']
            require(retention_rule['Mode'] == 'GOVERNANCE' and retention_rule['RetainUntilDate'] == until,
                    'incorrect retention mode or date')
            expected_error(last.call('delete_object', **target, expected=204, allow=(403,)), (403, 'AccessDenied'))
            read(first.call('get_object', **target), b'governed', identity=target['VersionId'])
        finally:
            first.call('delete_object', **target, BypassGovernanceRetention=True, expected=204)
        expected_error(last.call('get_object', **target, allow=(404,)), (404, 'NoSuchVersion'))
        evidence['version'] = target['VersionId']


def encryption(nodes, args, check):
    first, last = nodes[0], nodes[-1]
    with check(f'encryption/{args.case}') as evidence:
        params, read_params = {}, {}
        if args.case == 'kms':
            key_id = os.environ.get('S3CHAOS_KMS_KEY_ID')
            require(key_id, 'S3CHAOS_KMS_KEY_ID is required')
            params = {'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': key_id}
        elif args.case == 'sse-c':
            require(all(n.endpoint.startswith('https://') for n in nodes), 'SSE-C requires HTTPS')
            params = read_params = {'SSECustomerAlgorithm': 'AES256', 'SSECustomerKey': os.urandom(32)}
        else:
            rules = [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256'}}]
            first.call('put_bucket_encryption', ServerSideEncryptionConfiguration={'Rules': rules})
            result = last.call('get_bucket_encryption')['ServerSideEncryptionConfiguration']['Rules']
            require(result[0]['ApplyServerSideEncryptionByDefault']['SSEAlgorithm'] == 'AES256', 'wrong bucket encryption')
        body = b'round trip after server-side encryption'
        reply = first.call('put_object', Key='encrypted', Body=body, **params)
        if args.case == 'sse-c':
            refused = last.call('get_object', Key='encrypted', allow=(400,))
            if 'Body' in refused:
                refused['Body'].close()
            expected_error(refused, (400, 'InvalidRequest'))
        for node in nodes:
            get = node.call('get_object', Key='encrypted', **read_params)
            read(get, body, tag=etag(reply))
            if args.case == 'kms':
                require(get.get('ServerSideEncryption') == 'aws:kms' and get['SSEKMSKeyId'] == key_id, 'wrong KMS key')
            elif args.case == 'sse-c':
                require(get.get('SSECustomerAlgorithm') == 'AES256' and get.get('SSECustomerKeyMD5')
                        and get['SSECustomerKeyMD5'] == reply['SSECustomerKeyMD5'], 'SSE-C metadata mismatch')
            else:
                require(get.get('ServerSideEncryption') == 'AES256', 'wrong object encryption')
        if args.case == 'encryption':
            first.call('delete_bucket_encryption', expected=204)
        evidence['etag'] = etag(reply)


def expiry(nodes, args, check):
    first, last = nodes[0], nodes[-1]
    with check('expiry/current') as evidence:
        for key in ('expire/object', 'keep/object'):
            first.call('put_object', Key=key, Body=key.encode())
            read(last.call('get_object', Key=key), key.encode())
        past = (datetime.now(timezone.utc) - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        rule = {'ID': 'expire', 'Filter': {'Prefix': 'expire/'}, 'Status': 'Enabled', 'Expiration': {'Date': past}}
        first.call('put_bucket_lifecycle_configuration', LifecycleConfiguration={'Rules': [rule]})
        start = time.monotonic()
        while time.monotonic() - start < args.expiry_timeout:
            if status(last.call('head_object', Key='expire/object', allow=(404,))) == 404:
                break
            time.sleep(1)
        else:
            raise TimeoutError('expiry deadline elapsed')
        for node in nodes:
            read(node.call('get_object', Key='keep/object'), b'keep/object')
            expected_error(node.call('get_object', Key='expire/object', allow=(404,)), (404, 'NoSuchKey'))
        evidence['elapsed_seconds'] = time.monotonic() - start
    if getattr(args, 'observe_noncurrent', False):
        with check('expiry/noncurrent-and-incomplete') as evidence:
            enable_versioning(nodes)
            key = 'archive/object'
            expired = put(first, key, b'old')
            current = put(first, key, b'current')
            upload = {'Key': 'archive/incomplete'}
            upload['UploadId'] = first.call('create_multipart_upload', **upload)['UploadId']
            first.call('upload_part', **upload, PartNumber=1, Body=b'incomplete')
            require(len(last.call('list_parts', **upload).get('Parts', [])) == 1, 'missing incomplete upload')
            read(last.call('get_object', Key=key, VersionId=expired[0]), expired[2], identity=expired[0])
            rule = {'ID': 'archive', 'Filter': {'Prefix': 'archive/'}, 'Status': 'Enabled',
                    'NoncurrentVersionExpiration': {'NoncurrentDays': 1},
                    'AbortIncompleteMultipartUpload': {'DaysAfterInitiation': 1}}
            first.call('put_bucket_lifecycle_configuration', LifecycleConfiguration={'Rules': [rule]})
            start = time.monotonic()
            while time.monotonic() - start < args.expiry_timeout:
                history = last.call('list_object_versions', Prefix=key)
                require(history.get('IsTruncated') is False and not history.get('DeleteMarkers'),
                        'lifecycle returned truncated history or unexpected marker')
                ids = [v['VersionId'] for v in history.get('Versions', [])]
                require(ids in ([current[0]], [current[0], expired[0]]), 'lifecycle changed the current version')
                parts = last.call('list_parts', **upload, allow=(404,))
                if status(parts) == 404 and len(ids) == 1:
                    expected_error(parts, (404, 'NoSuchUpload'))
                    break
                time.sleep(min(300, max(0, start + args.expiry_timeout - time.monotonic())))
            else:
                raise TimeoutError('noncurrent expiry and incomplete upload deadline elapsed')
            for node in nodes:
                read(node.call('get_object', Key=key), current[2], identity=current[0], tag=current[1])
                expected_error(node.call('get_object', Key=key, VersionId=expired[0], allow=(404,)),
                               (404, 'NoSuchVersion'))
                expected_error(node.call('list_parts', **upload, allow=(404,)), (404, 'NoSuchUpload'))
            evidence.update(current=current[0], expired=expired[0], elapsed_seconds=time.monotonic() - start)
