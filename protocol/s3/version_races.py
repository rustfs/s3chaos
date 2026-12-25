"""Check version and data identities during concurrent S3 operations on four direct nodes."""

import re

from protocol.cross_node import require
from protocol.s3.fixture import checksum, etag, version
from protocol.s3.sessions import DENIED, clients, grant


def conditional(flow):
    # Before enabling versioning, a stale conditional delete must leave the replacement untouched.
    first, second = 'ready', 'changed'
    targets = [dict(Key=k, ETag=etag(flow.call(i, 'put_object', Key=k, Body=k.encode())))
               for i, k in enumerate((first, second))]
    replacement = etag(flow.call(2, 'put_object', Key=second, Body=b'new'))
    result = flow.call(3, 'delete_objects', Delete={'Objects': targets})
    require(result.get('Deleted') == [{'Key': first}]
            and result.get('Errors') == [dict(Key=second, Code='PreconditionFailed')],
            'conditional batch did not identify just the stale target')
    for i in flow.indices:
        flow.call(i, 'get_object_attributes', Key=first, ObjectAttributes=['ETag'], error=(404, 'NoSuchKey'))
        flow.read(i, second, b'new', tag=replacement)
    flow.call(0, 'put_object', Key=first, Body=b'reused')
    retried = flow.call(1, 'delete_objects', Delete={'Objects': [{'Key': second, 'ETag': replacement}]})
    require(retried.get('Deleted') == [{'Key': second}] and not retried.get('Errors'), 'retry did not remove changed key')
    for i in flow.indices:
        flow.call(i, 'get_object', Key=second, error=(404, 'NoSuchKey'))
        flow.read(i, first, b'reused')
    flow.call(0, 'delete_object', Key=first, expected=204)


def transition(flow):
    from protocol.s3.cycles import check_versions, enable_versions

    key = 'preexisting'
    require(not flow.call(0, 'get_bucket_versioning').get('Status'), 'fixture already versioned')
    flow.call(0, 'put_object', Key=key, Body=b'original')
    enable_versions(flow)
    current = version(flow.call(1, 'put_object', Key=key, Body=b'current'))
    check_versions(flow, key, [current, 'null'])
    history = [(key, 'null', b'original'), (key, current, b'current')]
    for state, previous in (('Suspended', 'Enabled'), ('Enabled', 'Suspended')):
        changed = 'during-' + state.lower()
        stable = 'after-' + state.lower()
        _, write = flow.parallel((0, 'put_bucket_versioning', dict(VersioningConfiguration={'Status': state})),
                                 (1, 'put_object', dict(Key=changed, Body=changed.encode())))
        for i in flow.indices:
            flow.confirm(i, 'get_bucket_versioning', 'Status', state, previous)
        confirmed = flow.call(2, 'put_object', Key=stable, Body=stable.encode())
        for name, reply in ((changed, write), (stable, confirmed)):
            identity = reply.get('VersionId', 'null')
            require(identity == 'null' or version(reply) == identity, 'invalid transition version')
            if name == stable:
                require((identity == 'null') == (state == 'Suspended'), 'post-transition write used stale state')
            check_versions(flow, name, [identity])
            history.append((name, identity, name.encode()))
    for name, identity, expected in history:
        for i in flow.indices:
            flow.read(i, name, expected, identity=None if identity == 'null' else identity, VersionId=identity)
    for name, identity, _ in history:
        flow.call(3, 'delete_object', Key=name, VersionId=identity, expected=204)
    for name in sorted({k for k, _, _ in history}):
        check_versions(flow, name, [])


def batch(flow):
    from protocol.s3.cycles import check_versions, purge_versions

    key = 'batch'
    base, target = [version(flow.call(0, 'put_object', Key=key, Body=body)) for body in (b'base', b'target')]
    entry = dict(Key=key, VersionId=target)
    removed, changed = flow.parallel((1, 'delete_objects', dict(Delete={'Objects': [entry]})),
                                     (2, 'put_object', dict(Key=key, Body=b'new')))
    require(removed.get('Deleted') == [entry] and not removed.get('Errors'), 'wrong version deleted')
    latest = version(changed)
    check_versions(flow, key, [latest, base])
    duplicate = dict(Key=key, VersionId=base)
    repeated = flow.call(3, 'delete_objects', Delete={'Objects': [duplicate, duplicate]})
    require(repeated.get('Deleted') == [duplicate, duplicate] and not repeated.get('Errors'),
            'duplicate results do not match both submitted entries')
    check_versions(flow, key, [latest])
    for i in flow.indices:
        for old in (entry, duplicate):
            flow.call(i, 'get_object', **old, error=(404, 'NoSuchVersion'))
        flow.read(i, key, b'new', identity=latest)
    purge_versions(flow, [(key, latest)])


def copied_part(result, number):
    # Use the service's returned completion token. Verify the plaintext independently by GET.
    part = result['CopyPartResult']
    require(re.fullmatch(r'[A-Za-z0-9+/]{43}=', part['ChecksumSHA256']), 'invalid copy checksum')
    return dict(PartNumber=number, ETag=etag(part), ChecksumSHA256=part['ChecksumSHA256'])


def source_deletion(flow, multipart):
    from protocol.s3.cycles import check_versions, purge_versions, verify_uploads

    src, key = ('part-source', 'part-target') if multipart else ('source', 'target')
    first, suffix = b'first' * 1048576, b'last encrypted bytes'
    latest = version(flow.call(0, 'put_object', Key=src, Body=suffix, ServerSideEncryption='AES256'))
    old = version(flow.call(0, 'put_object', Key=key, Body=b'old'))
    target = dict(Key=src, VersionId=latest)
    params = dict(Key=key, CopySource=dict(target, Bucket=flow.bucket), allow=(404,))
    cleanup = [(key, old)]
    if multipart:
        source = 'first-part'
        original = version(flow.call(0, 'put_object', Key=source, Body=first, ServerSideEncryption='AES256'))
        cleanup.append((source, original))
        request = flow.call(1, 'create_multipart_upload', Key=key, ChecksumAlgorithm='SHA256',
                            ServerSideEncryption='AES256')
        task = {'Key': key, 'UploadId': request['UploadId']}
        copied = flow.call(2, 'upload_part_copy', **task, PartNumber=1,
                           CopySource={'Bucket': flow.bucket, 'Key': source, 'VersionId': original})
        require(copied['CopySourceVersionId'] == original, 'first copy used wrong version')
        parts = [copied_part(copied, 1)]
        params.update(task, PartNumber=2)
    result, _ = flow.parallel((1, 'upload_part_copy' if multipart else 'copy_object', params),
                              (2, 'delete_object', dict(target, expected=204)))
    check_versions(flow, src, [])
    success = result['http'] == 200
    if success:
        require(result['CopySourceVersionId'] == latest, 'copy observed an unknown version')
    else:
        require(result['code'] in ('NoSuchKey', 'NoSuchVersion'), 'copy failed for unrelated reason')
    body = suffix
    if multipart:
        if success:
            parts.append(copied_part(result, 2))
        for i in flow.indices:
            page = flow.call(i, 'list_parts', **task)
            require(page['IsTruncated'] is False and page['Parts'] == [
                dict(p, Size=len(content))
                for p, content in zip(parts, (first, suffix))], 'unconfirmed or missing copied part')
        result = flow.call(3, 'complete_multipart_upload', **task, MultipartUpload={'Parts': parts})
        body = first + (suffix if success else b'')
        verify_uploads(flow, key, [])
    if multipart or success:
        cleanup.append((key, version(result)))
        check_versions(flow, key, [version(result), old])
    else:
        check_versions(flow, key, [old])
    for i in flow.indices:
        flow.read(i, key, b'old', VersionId=old, identity=old)
        if multipart or success:
            final = flow.read(i, key, body, identity=version(result))
            if multipart:
                require(final['ServerSideEncryption'] == 'AES256', 'unencrypted multipart destination')
        else:
            flow.read(i, key, b'old', identity=old)
    purge_versions(flow, cleanup)


def tags(flow):
    from protocol.s3.cycles import check_versions, purge_versions

    key = 'tagged'
    old, current = [version(flow.call(0, 'put_object', Key=key, Body=b, ServerSideEncryption='AES256'))
                    for b in (b'historical', b'current')]
    target = dict(Key=key, VersionId=old)
    actions = ['PutObjectTagging', 'PutObjectVersionTagging']
    policies = [grant(flow.bucket, actions, '/' + key)]
    choices = [[dict(Key='name', Value=name), dict(Key=name, Value='only')] for name in ('alpha', 'beta')]
    with clients(flow, ('alpha', policies), ('beta', policies)):
        flow.parallel(*[(i, 'put_object_tagging', dict(target, Tagging={'TagSet': values}))
                        for i, values in enumerate(choices, 1)])
        flow.call(1, 'get_object_attributes', Key=key, ObjectAttributes=['ETag', 'ObjectSize'], error=DENIED)
    winning = sorted(flow.call(0, 'get_object_tagging', **target)['TagSet'], key=lambda tag: tag['Key'])
    require(winning in [sorted(tags, key=lambda tag: tag['Key']) for tags in choices], 'concurrent tag updates mixed')
    for i in flow.indices:
        tags = flow.call(i, 'get_object_tagging', **target)['TagSet']
        require(sorted(tags, key=lambda t: t['Key']) == winning and flow.call(i, 'get_object_tagging', Key=key)['TagSet'] == [],
                'inconsistent or leaked historical tags')
        attrs = flow.call(i, 'get_object_attributes', Key=key, ObjectAttributes=['ETag', 'ObjectSize'])
        current_read = flow.read(i, key, b'current', identity=current)
        require(current_read['ServerSideEncryption'] == 'AES256' and attrs['ObjectSize'] == len(b'current')
                and etag(attrs).strip('"') == etag(current_read).strip('"'), 'encrypted object attributes differ')
        flow.read(i, key, b'historical', VersionId=old, identity=old)
    bucket_tags = flow.call(0, 'get_bucket_tagging')['TagSet']
    for i in (1, 2):
        flow.call(i, 'delete_object_tagging', **target, expected=204)
        require(flow.call(3, 'get_object_tagging', **target)['TagSet'] == []
                and flow.call(3, 'get_bucket_tagging')['TagSet'] == bucket_tags, 'tag cleanup changed bucket')
        check_versions(flow, key, [current, old])
        flow.read(3, key, b'historical', VersionId=old, identity=old)
        flow.read(3, key, b'current', identity=current)
    purge_versions(flow, [(key, old), (key, current)])


def query(flow):
    from protocol.s3.cycles import check_versions, purge_versions

    key = 'changing.csv'
    lines = 65536
    data = [b''.join(f'{i},{name}-{i:05d}\n'.encode() for i in range(1, lines + 1)) for name in ('old', 'new')]
    old, new = [b'id,name\n' + body for body in data]
    previous = version(flow.call(0, 'put_object', Key=key, Body=old))
    params = dict(Key=key, ExpressionType='SQL', Expression='SELECT * FROM S3Object WHERE id > 0',
                  InputSerialization={'CSV': {'FileHeaderInfo': 'USE'}}, OutputSerialization={'CSV': {}})
    response, replacement = flow.parallel((1, 'select_object_content', params), (2, 'put_object', dict(Key=key, Body=new)))
    events = response['events']
    require(events and 'Records' in events and events[-1] == 'End' and events.count('End') == 1
            and response['records_sha256'] in [checksum(body) for body in data] and response['row_count'] == lines,
            'select mixed rows from multiple versions')
    current = version(replacement)
    check_versions(flow, key, [current, previous])
    for i in flow.indices:
        flow.read(i, key, old, VersionId=previous, identity=previous)
        flow.read(i, key, new, identity=current)
    purge_versions(flow, [(key, current), (key, previous)])


def run(flow, step):
    from protocol.s3.cycles import enable_versions

    require(len(flow.endpoints) == 4, 'version races require four endpoints')
    if step not in ('conditional', 'transition'):
        enable_versions(flow)
    if step in ('copy', 'parts'):
        source_deletion(flow, step == 'parts')
    else:
        {'conditional': conditional, 'transition': transition, 'batch': batch, 'tags': tags, 'select': query}[step](flow)
    return []
