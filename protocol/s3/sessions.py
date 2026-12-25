"""Exercise independently scoped S3 sessions and access changes during a single session."""

from contextlib import ExitStack, closing, contextmanager
import hashlib
import re
import time
from urllib.parse import urlencode

from protocol.cross_node import require
from protocol.s3.fixture import Node, checksum, etag, version

DENIED = (403, 'AccessDenied')


def grant(bucket, actions, suffix='', condition=None):
    result = dict(Effect='Allow', Action=['s3:' + item for item in actions], Resource=f'arn:aws:s3:::{bucket}{suffix}')
    if condition:
        result['Condition'] = condition
    return result


def assume(flow, i, label, statements):
    from protocol.s3.cycles import canonical

    args = dict(RoleArn='arn:aws:iam::000000000000:role/s3chaos-s3', RoleSessionName='s3-' + label,
                DurationSeconds=900, Policy=canonical(dict(Version='2012-10-17', Statement=statements)))
    body = urlencode(dict(Action='AssumeRole', Version='2011-06-15', **args)).encode()
    endpoint = flow.endpoints[i]
    wanted = dict(operation='AssumeRole', method='POST', path='/', endpoint=endpoint, body_sha256=checksum(body))
    value = None
    if flow.calls is None:
        import boto3
        from botocore.config import Config

        def sign(request, **kwargs):
            require(request.body == body, 'wrong STS request')
            request.headers['X-Amz-Content-SHA256'] = checksum_hex

        checksum_hex = hashlib.sha256(body).hexdigest()
        config = Config(connect_timeout=5, read_timeout=30, proxies={}, retries={'total_max_attempts': 1})
        region = flow.nodes[i].client.meta.region_name
        with closing(boto3.client('sts', endpoint_url=endpoint, region_name=region, config=config)) as sts:
            sts.meta.events.register('before-sign.sts.AssumeRole', sign)
            event = dict(wanted, sent_ns=time.monotonic_ns(), issued_at=time.time())
            flow.row.setdefault('probes', []).append(event)
            result = sts.assume_role(**args)
            meta = result['ResponseMetadata']
            credentials = result['Credentials']
            require(all(credentials.get(k) for k in ('AccessKeyId', 'SecretAccessKey', 'SessionToken')), 'missing STS keys')
            value = dict(aws_access_key_id=credentials['AccessKeyId'], aws_secret_access_key=credentials['SecretAccessKey'],
                         aws_session_token=credentials['SessionToken'])
            event.update(finished_ns=time.monotonic_ns(), http_status=meta['HTTPStatusCode'], retries=meta['RetryAttempts'],
                         expires_at=credentials['Expiration'].timestamp(),
                         session_id=checksum((flow.bucket + ':' + credentials['AccessKeyId']).encode()))
    else:
        event = next(flow.probes, None)
        require(event is not None, 'missing STS request receipt')
    require(all(event[k] == v for k, v in wanted.items()) and event['http_status'] == 200 and event['retries'] == 0
            and flow.previous <= event['sent_ns'] < event['finished_ns']
            and 840 <= event['expires_at'] - event['issued_at'] <= 960
            and re.fullmatch('[a-zA-Z0-9+/]{43}=', event['session_id'])
            and event['session_id'] not in flow.sessions.values(), 'invalid or duplicated STS response')
    flow.previous = event['finished_ns']
    return event['session_id'], value


@contextmanager
def clients(flow, *scopes, shared=False):
    original = flow.nodes
    with ExitStack() as stack:
        try:
            if original:
                flow.nodes = list(original)
            require(not shared or len(scopes) == 1, 'sharing requires one scoped session')
            for i, (name, statements) in enumerate(scopes * (len(flow.endpoints) - 1) if shared else scopes, 1):
                if not shared or i == 1:
                    identity, creds = assume(flow, i, name, statements)
                flow.sessions[i] = identity
                if original:
                    base = original[i]
                    flow.nodes[i] = Node(base.endpoint, base.bucket, base.client.meta.region_name, base.log, credentials=creds)
                    stack.enter_context(closing(flow.nodes[i].client))
            yield
        finally:
            flow.sessions.clear()
            flow.nodes = original


def scopes(flow):
    from protocol.s3.cycles import acl_owner, enable_versions, purge_versions

    enable_versions(flow)

    def scoped(name):
        return name, [grant(flow.bucket, ['GetObject', 'PutObject', 'GetObjectAcl'], f'/{name}/*'),
                      grant(flow.bucket, ['ListBucket'], condition={'StringLike': {'s3:prefix': name + '/*'}})]

    targets = []
    with clients(flow, scoped('alpha'), scoped('beta')):
        for i, name in enumerate(('alpha', 'beta'), 1):
            key = name + '/item'
            receipt = flow.call(i, 'put_object', Key=key, Body=name.encode())
            targets.append((key, version(receipt)))
        for i, (key, identity) in enumerate(targets, 1):
            prefix = key.split('/')[0] + '/'
            other = targets[2-i][0]
            flow.read(i, key, prefix[:-1].encode(), identity=identity)
            require(acl_owner(flow.call(i, 'get_object_acl', Key=key)) == acl_owner(
                flow.call(0, 'get_object_acl', Key=key, VersionId=identity)), 'owner and session disagree on object ACL')
            flow.call(i, 'get_object', Key=other, error=DENIED)
            flow.call(i, 'put_object', Key=other, Body=b'blocked', error=DENIED)
            flow.call(i, 'copy_object', Key=key, CopySource={'Bucket': flow.bucket, 'Key': other}, error=DENIED)
            flow.call(i, 'copy_object', Key=other, CopySource={'Bucket': flow.bucket, 'Key': key}, error=DENIED)
            for op in ('list_objects', 'list_objects_v2'):
                page = flow.call(i, op, Prefix=prefix)
                require(page['IsTruncated'] is False and [r['Key'] for r in page['Contents']] == [key], 'escaped scope')
                flow.call(i, op, Prefix=other.split('/')[0] + '/', error=DENIED)
            flow.call(i, 'list_multipart_uploads', error=DENIED)
    for key, identity in targets:
        flow.read(0, key, key.split('/')[0].encode(), identity=identity)
    purge_versions(flow, targets)


def block(flow, actions, keys=False):
    from protocol.s3.cycles import canonical

    rule = grant(flow.bucket, actions, '/*' if keys else '')
    rule.update(Effect='Deny', Principal='*')
    policy = canonical(dict(Version='2012-10-17', Statement=[rule]))
    flow.call(0, 'put_bucket_policy', Policy=policy, expected=204)
    wanted = dict(effect='Deny', actions=sorted(rule['Action']), resources=[rule['Resource']])
    for i in (0, 3):
        if i not in flow.sessions:
            require(flow.call(i, 'get_bucket_policy')['statements'] == [wanted], 'unexpected saved policy')


def revoke(flow):
    from protocol.s3.cycles import acl_owner, enable_versions, purge_versions

    enable_versions(flow)
    targets = [(key, version(flow.call(0, 'put_object', Key=key, Body=key.encode()))) for key in ('scope/a', 'scope/b')]
    rights = [grant(flow.bucket, ['GetObject', 'GetObjectAttributes'], '/scope/*'),
              grant(flow.bucket, ['ListBucket', 'GetBucketAcl'])]
    with clients(flow, ('reader', rights)):
        key = 'scope/a'
        owner = acl_owner(flow.call(0, 'get_bucket_acl'))
        flow.call(1, 'head_bucket')
        require(acl_owner(flow.call(1, 'get_bucket_acl')) == owner, 'wrong owner under scoped grant')
        flow.read(1, key, key.encode())
        flow.call(1, 'get_object_acl', Key=key, VersionId=targets[0][1], error=DENIED)
        page = flow.call(1, 'list_objects_v2', Prefix='scope/', MaxKeys=1)
        require(page['KeyCount'] == 1 and page['IsTruncated'] is True and page['Contents'][0]['Key'] == key,
                'wrong first page')
        token = flow.cursor if flow.calls is None else page['cursor_sha256']
        try:
            block(flow, ['ListBucket', 'GetBucketAcl'])
            flow.call(1, 'head_bucket', error=(403, '403'))
            flow.call(1, 'get_bucket_acl', error=DENIED)
            flow.call(1, 'list_objects_v2', Prefix='scope/', MaxKeys=1, ContinuationToken=token, error=DENIED)
            flow.read(1, key, key.encode())
            flow.call(1, 'delete_bucket_policy', error=DENIED)
            flow.call(0, 'delete_bucket_policy', expected=204)
            flow.call(1, 'head_bucket')
            require(acl_owner(flow.call(1, 'get_bucket_acl')) == owner, 'ACL grant not restored')
            page = flow.call(1, 'list_objects_v2', Prefix='scope/', MaxKeys=1, ContinuationToken=token)
            require(page['IsTruncated'] is False and [r['Key'] for r in page['Contents']] == ['scope/b'], 'wrong last page')
            block(flow, ['GetObject', 'GetObjectAttributes'], keys=True)
            flow.call(1, 'get_object', Key=key, error=DENIED)
            flow.call(1, 'head_object', Key=key, error=(403, '403'))
            flow.call(1, 'get_object_attributes', Key=key, ObjectAttributes=['ETag'], error=DENIED)
            flow.call(1, 'head_bucket')
        finally:
            flow.call(0, 'delete_bucket_policy', expected=204)
        flow.read(1, key, key.encode())
    purge_versions(flow, targets)


def uploads(flow):
    from protocol.s3.cycles import enable_versions, purge_versions, upload_start, verify_uploads

    enable_versions(flow)
    with clients(flow, ('uploader', [grant(flow.bucket, ['PutObject'], '/pending')]),
                 ('observer', [grant(flow.bucket, ['GetObject'], '/*')])):
        task = upload_start(flow, 'pending', 1)
        flow.call(2, 'list_multipart_uploads', error=DENIED)
        flow.call(2, 'list_parts', **task, error=DENIED)
        first = b'first version'
        part = flow.call(1, 'upload_part', **task, PartNumber=1, Body=first, ChecksumSHA256=checksum(first))
        spec = {'Parts': [dict(PartNumber=1, ETag=etag(part), ChecksumSHA256=checksum(first))]}
        try:
            block(flow, ['PutObject'], keys=True)
            payload = b'unauthorized overwrite'
            flow.call(1, 'upload_part', **task, PartNumber=1, Body=payload, ChecksumSHA256=checksum(payload), error=DENIED)
            flow.call(1, 'complete_multipart_upload', **task, MultipartUpload=spec, error=DENIED)
            flow.call(0, 'get_object', Key='pending', error=(404, 'NoSuchKey'))
            saved = flow.call(3, 'get_part', **task, PartNumber=1, ChecksumMode='ENABLED')
            require(saved['body_sha256'] == checksum(first), 'unauthorized overwrite changed the staged part')
        finally:
            flow.call(0, 'delete_bucket_policy', expected=204)
        done = flow.call(1, 'complete_multipart_upload', **task, MultipartUpload=spec)
        flow.read(2, 'pending', first, identity=version(done), tag=etag(done))
    verify_uploads(flow, 'pending', [])
    purge_versions(flow, [('pending', version(done))])


def run(flow, step):
    require(len(flow.endpoints) == 4, 'independent sessions require four endpoints')
    {'prefixes': scopes, 'revocation': revoke, 'uploads': uploads}[step](flow)
    return []
