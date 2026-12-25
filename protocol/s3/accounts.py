"""Create two scoped IAM users on an isolated RustFS process with disposable storage."""

from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timedelta
import secrets
import time

from protocol.cross_node import OWNER, require
from protocol.s3.fixture import Node, checksum
from protocol.s3.protection import ABSENT, DENIED, reboot


def admin(flow, action, account, policy=None, secret=None):
    from protocol.s3.cycles import canonical

    policy_name = 'scoped-' + account
    method, query, payload = {
        'add-user': ('PUT', {'accessKey': account}, {'secretKey': secret, 'status': 'enabled'}),
        'add-canned-policy': ('PUT', {'name': policy_name}, policy),
        'idp/builtin/policy/attach': ('POST', None, {'policies': [policy_name], 'user': account}),
        'remove-user': ('DELETE', {'accessKey': account}, None),
        'remove-canned-policy': ('DELETE', {'name': policy_name}, None),
    }[action]
    endpoint = flow.endpoints[0]
    path = '/rustfs/admin/v3/' + action
    expected = dict(method=method, path=path, endpoint=endpoint, account_sha256=checksum(account.encode()))
    if policy:
        expected['policy_sha256'] = checksum(canonical(policy).encode())
    if flow.calls is None:
        from protocol.oidc.access import signed

        require(endpoint == 'http://' + flow.host.address and flow.host.child.poll() is None,
                'IAM setup requires the live private process')
        record = dict(expected, sent_ns=time.monotonic_ns())
        flow.row.setdefault('probes', []).append(record)
        with signed(endpoint, flow.region, method, path, payload=payload, query=query) as response:
            record.update(http_status=response.status_code, finished_ns=time.monotonic_ns(),
                          signed=response.request.headers.get('Authorization', '').startswith('AWS4-HMAC-SHA256 '))
    else:
        record = next(flow.probes)
    require(all(record[k] == v for k, v in expected.items()) and record['signed'] is True
            and record['http_status'] == 200 and flow.previous <= record['sent_ns'] < record['finished_ns'],
            f'{action} failed for private fixture')
    flow.previous = record['finished_ns']


@contextmanager
def users(flow, accounts, buckets, shared):
    nodes, endpoints = flow.nodes, flow.endpoints
    try:
        flow.endpoints = endpoints * 3
        flow.nodes = list(nodes) if nodes else None
        with ExitStack() as stack:
            for i, (account, bucket) in enumerate(zip(accounts, buckets), 1):
                resources = [f'arn:aws:s3:::{name}{suffix}' for name in (bucket, shared) for suffix in ('', '/*')]
                policy = {'Version': '2012-10-17', 'Statement': [
                    {'Effect': 'Allow', 'Action': ['s3:*'], 'Resource': resources}]}
                secret = secrets.token_hex(24) if nodes else None
                admin(flow, 'add-canned-policy', account, policy=policy)
                stack.callback(admin, flow, 'remove-canned-policy', account)
                admin(flow, 'add-user', account, secret=secret)
                stack.callback(admin, flow, 'remove-user', account)
                admin(flow, 'idp/builtin/policy/attach', account)
                flow.sessions[i] = checksum((flow.bucket + ':' + account).encode())
                if nodes:
                    credentials = dict(aws_access_key_id=account, aws_secret_access_key=secret)
                    actor = Node(endpoints[0], flow.bucket, flow.region, nodes[0].log, credentials=credentials)
                    stack.enter_context(closing(actor.client))
                    flow.nodes.append(actor)
            yield
    finally:
        flow.nodes, flow.endpoints = nodes, endpoints
        flow.sessions.clear()


def claim(flow, bucket):
    owner = [{'Key': OWNER, 'Value': flow.bucket.removeprefix('qualification-')}]
    flow.call(0, 'put_bucket_tagging', Bucket=bucket, Tagging={'TagSet': owner})
    require(flow.call(0, 'get_bucket_tagging', Bucket=bucket)['TagSet'] == owner, 'missing private ownership tag')


def distinct(flow, index, account, bucket, write=False):
    from protocol.s3.cycles import canonical

    resource = f'arn:aws:s3:::{bucket}/item'
    principal = {'AWS': [account]}
    rule = dict(Effect='Allow', Action='s3:GetObject', Principal=principal, Resource=resource)
    if write:
        policy = canonical({'Version': '2012-10-17', 'Statement': [rule]})
        flow.call(0, 'put_bucket_policy', Bucket=bucket, Policy=policy, expected=204)
    saved = flow.call(0, 'get_bucket_policy', Bucket=bucket)
    require(saved['statements'] == [dict(effect='Allow', actions=['s3:GetObject'], resources=[resource])]
            and saved['principal_ids'] == [[checksum(account.encode())]], 'wrong stored user grant')
    public = flow.call(0, 'get_bucket_policy_status', Bucket=bucket)['PolicyStatus']
    require(public['IsPublic'] is False, 'named user reported as public')
    flow.read(index, 'item', bucket.encode(), Bucket=bucket)
    for caller, anonymous in ((0, True), (3-index, False)):
        flow.call(caller, 'get_object', Bucket=bucket, Key='item', error=DENIED, anonymous=anonymous)


def rules(flow, bucket, index, past, install):
    prefix = f'cleanup-{index}/'
    keep, expire = f'cleanup-{3-index}/item', prefix + 'item'
    rule = {'ID': 'same-name', 'Filter': {'Prefix': prefix}, 'Status': 'Enabled', 'Expiration': {'Date': past}}
    if install:
        for key in (keep, expire):
            flow.call(0, 'put_object', Bucket=bucket, Key=key, Body=key.encode())
        flow.call(0, 'put_bucket_lifecycle_configuration', Bucket=bucket, LifecycleConfiguration={'Rules': [rule]})
        return
    actual, = flow.call(0, 'get_bucket_lifecycle_configuration', Bucket=bucket)['Rules']
    require(actual['Filter']['Prefix'] == prefix and actual['Status'] == 'Enabled' and actual['ID'] == 'same-name'
            and datetime.fromisoformat(actual['Expiration']['Date']) == past, 'lifecycle rules crossed buckets')
    for _ in range(91):
        page = flow.call(index, 'list_objects_v2', Bucket=bucket)
        names = [entry['Key'] for entry in page['Contents']]
        require(page['IsTruncated'] is False and names in (sorted([keep, 'item']), sorted([keep, expire, 'item'])),
                'unexpected expiry in another bucket')
        if expire not in names:
            break
        if flow.calls is None:
            time.sleep(1)
    flow.call(0, 'get_object', Bucket=bucket, Key=expire, error=ABSENT)
    flow.read(index, keep, keep.encode(), Bucket=bucket)
    flow.call(0, 'delete_bucket_lifecycle', Bucket=bucket, expected=204)
    flow.call(0, 'delete_object', Bucket=bucket, Key=keep, expected=204)


def list_owned(flow, buckets, shared):
    for i, own in enumerate(buckets, 1):
        reply = flow.call(i, 'list_buckets')
        require(sorted(reply.get('names', [])) == sorted([own, shared]) and 'cursor_sha256' not in reply,
                'user saw missing, duplicated or foreign buckets')
    listing = flow.call(0, 'list_buckets')
    require(sorted(listing['names']) == sorted([flow.bucket, shared, *buckets]) and 'cursor_sha256' not in listing,
            'incorrect deployment owner inventory')


def deletion(flow, bucket):
    deleted, written = flow.parallel((0, 'delete_bucket', dict(Bucket=bucket, expected=204, allow=(409,))),
                                      (1, 'put_object', dict(Bucket=bucket, Key='during', Body=b'during', allow=(404,))))
    if written['http'] == 200:
        require((deleted['http'], deleted['code']) == (409, 'BucketNotEmpty'), 'deletion lost a successful write')
        flow.read(1, 'during', b'during', Bucket=bucket)
        flow.call(1, 'delete_object', Bucket=bucket, Key='during', expected=204)
        flow.call(0, 'delete_bucket', Bucket=bucket, expected=204)
    else:
        require(written['code'] == 'NoSuchBucket' and deleted['http'] == 204, 'unexplained concurrent deletion result')
    flow.call(0, 'get_bucket_location', Bucket=bucket, error=(404, 'NoSuchBucket'))


def run(flow):
    from protocol.s3.cycles import acl_owner

    run_id = flow.bucket.removeprefix('qualification-')
    accounts = ['s3' + label + run_id[:12] for label in ('a', 'b')]
    buckets = [flow.bucket + suffix for suffix in ('-a', '-b')]
    shared = flow.bucket + '-shared'
    for name in [*buckets, shared]:
        flow.call(0, 'get_bucket_location', Bucket=name, error=(404, 'NoSuchBucket'))
    with users(flow, accounts, buckets, shared):
        for i, bucket in enumerate(buckets, 1):
            flow.call(i, 'create_bucket', Bucket=bucket, withhold=True)
            claim(flow, bucket)
            flow.call(i, 'put_object', Bucket=bucket, Key='item', Body=bucket.encode())
            distinct(flow, i, accounts[i-1], bucket, write=True)
            owner = acl_owner(flow.call(0, 'get_bucket_acl', Bucket=bucket))
            flow.call(i, 'create_bucket', Bucket=bucket)
            require(acl_owner(flow.call(i, 'get_bucket_acl', Bucket=bucket)) == owner, 'retry changed bucket owner')
            distinct(flow, i, accounts[i-1], bucket)
        flow.parallel((1, 'create_bucket', dict(Bucket=shared)), (2, 'create_bucket', dict(Bucket=shared)))
        claim(flow, shared)
        owner = acl_owner(flow.call(0, 'get_bucket_acl', Bucket=shared))
        for i in (1, 2):
            flow.call(i, 'create_bucket', Bucket=shared)
            require(acl_owner(flow.call(i, 'get_bucket_acl', Bucket=shared)) == owner, 'shared owner changed')
        list_owned(flow, buckets, shared)
        require(flow.call(0, 'get_object_lock_configuration')['ObjectLockConfiguration']['ObjectLockEnabled'] == 'Enabled',
                'missing object lock')
        flow.call(0, 'get_object_lock_configuration', Bucket=shared, error=(404, 'ObjectLockConfigurationNotFoundError'))
        flow.call(0, 'put_bucket_accelerate_configuration', Bucket=shared, AccelerateConfiguration={'Status': 'Enabled'})
        require(flow.call(0, 'get_bucket_accelerate_configuration', Bucket=shared)['Status'] == 'Enabled',
                'acceleration not configured')
        flow.call(0, 'delete_bucket', Bucket=shared, expected=204)
        flow.call(2, 'create_bucket', Bucket=shared)
        claim(flow, shared)
        flow.call(2, 'put_object', Bucket=shared, Key='fresh', Body=b'new bucket')
        modified = datetime.fromisoformat(flow.read(1, 'fresh', b'new bucket', Bucket=shared)['LastModified'])
        past = (modified - timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        for i, bucket in enumerate(buckets, 1):
            rules(flow, bucket, i, past, install=True)
        reboot(flow)
        list_owned(flow, buckets, shared)
        for i, bucket in enumerate(buckets, 1):
            distinct(flow, i, accounts[i-1], bucket)
            rules(flow, bucket, i, past, install=False)
        for _ in range(2):
            flow.call(0, 'delete_bucket_policy', Bucket=buckets[0], expected=204)
            flow.call(0, 'get_bucket_policy', Bucket=buckets[0], error=(404, 'NoSuchBucketPolicy'))
            flow.read(1, 'item', buckets[0].encode(), Bucket=buckets[0])
            distinct(flow, 2, accounts[1], buckets[1])
        require('Status' not in flow.call(0, 'get_bucket_accelerate_configuration', Bucket=shared),
                'recreated bucket inherited acceleration')
        flow.read(1, 'fresh', b'new bucket', Bucket=shared)
        flow.call(0, 'delete_object', Bucket=shared, Key='fresh', expected=204)
        for i, bucket in enumerate(buckets, 1):
            flow.call(i, 'delete_object', Bucket=bucket, Key='item', expected=204)
            flow.call(0, 'delete_bucket', Bucket=bucket, expected=204)
        deletion(flow, shared)
        require(flow.call(0, 'list_buckets')['names'] == [flow.bucket], 'temporary buckets remain')
    return []
