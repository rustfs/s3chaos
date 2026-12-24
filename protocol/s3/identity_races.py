"""Exercise S3 permissions and overlapping activity on a dedicated versioned bucket."""

from protocol.cross_node import require
from protocol.s3 import interruptions, restart
from protocol.s3.fixture import checksum, etag, version
from protocol.s3.sessions import DENIED, block, clients, grant


def access(flow):
    from protocol.s3.cycles import acl_owner, check_versions, purge_versions

    key = 'session/item'
    actions = ['GetObject', 'PutObject']
    rights = [grant(flow.bucket, actions, '/session/*'), grant(flow.bucket, ['ListBucket', 'GetBucketAcl'])]
    first = version(flow.call(0, 'put_object', Key=key, Body=b'first'))
    owner = acl_owner(flow.call(0, 'get_bucket_acl'))
    with clients(flow, ('existing', rights), shared=True):
        current = version(flow.call(1, 'put_object', Key=key, Body=b'current'))
        for phase in ('initial', 'restored'):
            for i in range(1, 4):
                flow.read(i, key, b'current', identity=current)
                require(acl_owner(flow.call(i, 'get_bucket_acl')) == owner, 'wrong owner in authorized ACL')
                listing = flow.call(i, 'list_objects_v2', Prefix='session/')
                require(listing['IsTruncated'] is False and [v['Key'] for v in listing['Contents']] == [key],
                        'unexpected listing for existing session')
                flow.call(i, 'get_object_acl', Key=key, VersionId=first, error=DENIED)
                flow.call(i, 'get_object', Key='outside', error=DENIED)
            if phase == 'initial':
                try:
                    block(flow, actions, keys=True)
                    for i in range(1, 4):
                        flow.call(i, 'put_object', Key=key, Body=b'blocked', error=DENIED)
                        flow.call(i, 'get_object', Key=key, error=DENIED)
                    block(flow, ['ListBucket', 'GetBucketAcl'])
                    for i in range(1, 4):
                        flow.call(i, 'get_bucket_acl', error=DENIED)
                        flow.call(i, 'list_objects_v2', Prefix='session/', error=DENIED)
                finally:
                    flow.call(0, 'delete_bucket_policy', expected=204)
        final = version(flow.call(3, 'put_object', Key=key, Body=b'restored'))
    check_versions(flow, key, [final, current, first])
    for i in flow.indices:
        flow.read(i, key, b'restored', identity=final)
    purge_versions(flow, [(key, v) for v in (first, current, final)])


def public(flow):
    from protocol.s3.cycles import policy, purge_versions

    key = 'public/a'
    target = version(flow.call(0, 'put_object', Key=key, Body=b'allowed'))
    rights = [grant(flow.bucket, ['GetObject'], '/' + key)]
    with clients(flow, ('independent', rights)):
        try:
            flow.call(0, 'put_bucket_policy', Policy=policy(flow, True), expected=204)
            flow.read(2, key, b'allowed', anonymous=True)
            flow.read(1, key, b'allowed', identity=target)
            try:
                flow.call(0, 'put_public_access_block', PublicAccessBlockConfiguration=restart.BLOCK)
                for i in (0, 2, 3):
                    require(flow.call(i, 'get_public_access_block')['PublicAccessBlockConfiguration'] == restart.BLOCK,
                            'peer missing public access block')
                    flow.call(i, 'get_object', Key=key, anonymous=True, error=DENIED)
                flow.read(1, key, b'allowed', identity=target)
            finally:
                flow.call(0, 'delete_public_access_block', expected=204)
            flow.read(3, key, b'allowed', anonymous=True)
        finally:
            flow.call(0, 'delete_bucket_policy', expected=204)
        for i in (2, 3):
            flow.call(i, 'get_bucket_policy', error=(404, 'NoSuchBucketPolicy'))
            flow.call(i, 'get_object', Key=key, anonymous=True, error=DENIED)
            flow.read(1, key, b'allowed', identity=target)
            if i == 2:
                flow.call(i, 'delete_bucket_policy', expected=204)
    purge_versions(flow, [(key, target)])


def policies(flow):
    from protocol.s3.cycles import canonical, purge_versions

    keys = ['alpha/item', 'beta/item']
    cleanup = [(k, version(flow.call(0, 'put_object', Key=k, Body=k.encode()))) for k in keys]
    rules = [dict(grant(flow.bucket, ['GetObject'], '/' + key), Principal='*') for key in keys]
    choices = [[dict(effect='Allow', actions=r['Action'], resources=[r['Resource']])] for r in rules]
    configs = [dict(Policy=canonical({'Version': '2012-10-17', 'Statement': [r]}), expected=204) for r in rules]
    rights = [grant(flow.bucket, ['PutBucketPolicy'])]
    with clients(flow, ('manager-a', rights), ('manager-b', rights)):
        try:
            flow.call(0, 'put_bucket_policy', **configs[0])
            for _ in range(3):
                _, _, one, two = flow.parallel((1, 'put_bucket_policy', configs[0]), (2, 'put_bucket_policy', configs[1]),
                                               (0, 'get_bucket_policy', {}), (3, 'get_bucket_policy', {}))
                require(one['statements'] in choices and two['statements'] in choices, 'incomplete policy during update')
                final = flow.call(0, 'get_bucket_policy')['statements']
                require(final in choices and flow.call(3, 'get_bucket_policy')['statements'] == final,
                        'managers left conflicting policies')
                for i in (0, 3):
                    for key, choice in zip(keys, choices):
                        if final == choice:
                            flow.read(i, key, key.encode(), anonymous=True)
                        else:
                            flow.call(i, 'get_object', Key=key, anonymous=True, error=DENIED)
        finally:
            flow.call(0, 'delete_bucket_policy', expected=204)
    purge_versions(flow, cleanup)


def owners(flow):
    from protocol.s3.cycles import acl_owner, purge_versions

    source, target = 'creator', 'copier'
    rights = ['GetObject', 'GetObjectAcl', 'PutObject']
    author = [grant(flow.bucket, rights, '/' + source), grant(flow.bucket, ['GetBucketNotification'])]
    copier = [grant(flow.bucket, rights, '/' + target), grant(flow.bucket, ['GetObject'], '/' + source)]
    with clients(flow, ('author', author), ('copier', copier)):
        old = version(flow.call(1, 'put_object', Key=source, Body=b'created'))
        before = acl_owner(flow.call(1, 'get_object_acl', Key=source))
        copy = flow.call(2, 'copy_object', Key=target, CopySource={'Bucket': flow.bucket, 'Key': source})
        require(copy['CopySourceVersionId'] == old, 'wrong version for cross-session copy')
        new = version(copy)
        after = acl_owner(flow.call(2, 'get_object_acl', Key=target))
        for i in (0, 3):
            require(acl_owner(flow.call(i, 'get_object_acl', Key=source, VersionId=old)) == before
                    and acl_owner(flow.call(i, 'get_object_acl', Key=target, VersionId=new)) == after,
                    'cross-session copy changed ACLs')
            flow.read(i, source, b'created', identity=old)
            flow.read(i, target, b'created', identity=new)
        flow.call(1, 'get_object_acl', Key=target, error=DENIED)
        flow.call(2, 'get_object_acl', Key=source, error=DENIED)
        try:
            flow.call(0, 'put_bucket_notification_configuration', NotificationConfiguration={'EventBridgeConfiguration': {}})
            flow.confirm(1, 'get_bucket_notification_configuration', 'EventBridgeConfiguration', {}, None)
            flow.call(2, 'get_bucket_notification_configuration', error=DENIED)
        finally:
            flow.call(0, 'put_bucket_notification_configuration', NotificationConfiguration={})
        flow.confirm(1, 'get_bucket_notification_configuration', 'EventBridgeConfiguration', None, {})
    purge_versions(flow, [(source, old), (target, new)])


def mixed(flow):
    from protocol.s3.cycles import check_versions, purge_versions

    keys = ['mixed/remove', 'mixed/held', 'private']
    normal, held, denied = [dict(Key=k, VersionId=version(flow.call(0, 'put_object', Key=k, Body=k.encode())))
                            for k in keys]
    absent = dict(Key='mixed/absent', VersionId=normal['VersionId'])
    rights = [grant(flow.bucket, ['DeleteObjectVersion', 'DeleteObject'], '/mixed/*')]
    with clients(flow, ('remover', rights)):
        flow.call(0, 'put_object_legal_hold', **held, LegalHold={'Status': 'ON'})
        try:
            reply = flow.call(1, 'delete_objects', Delete={'Objects': [normal, held, absent, denied]})
            by_key = lambda entry: entry['Key']
            expected = [dict(entry, Code='AccessDenied') for entry in (held, denied)]
            require(sorted(reply.get('Deleted', []), key=by_key) == [absent, normal]
                    and sorted(reply.get('Errors', []), key=by_key) == expected, 'mixed batch returned wrong entries')
            for removed in (normal, absent):
                page = flow.call(0, 'list_object_versions', Prefix=removed['Key'])
                require(page['IsTruncated'] is False and not page.get('Versions') and not page.get('DeleteMarkers'),
                        'batch left a deleted version or marker')
            for kept in (held, denied):
                flow.read(2, kept['Key'], kept['Key'].encode(), identity=kept['VersionId'])
            next_id = version(flow.call(0, 'put_object', Key=normal['Key'], Body=b'recreated'))
        finally:
            flow.call(0, 'put_object_legal_hold', **held, LegalHold={'Status': 'OFF'})
        retry = flow.call(1, 'delete_objects', Delete={'Objects': [held, denied]})
        require(retry.get('Deleted') == [held] and retry.get('Errors') == [dict(denied, Code='AccessDenied')],
                'retry removed a denied object or failed to remove the released version')
    check_versions(flow, held['Key'], [])
    check_versions(flow, absent['Key'], [])
    check_versions(flow, denied['Key'], [denied['VersionId']])
    check_versions(flow, normal['Key'], [next_id])
    flow.read(3, normal['Key'], b'recreated', identity=next_id)
    purge_versions(flow, [(normal['Key'], next_id), (denied['Key'], denied['VersionId'])])


def concurrent(flow):
    from protocol.s3.cycles import check_versions, purge_versions

    key, copy = 'concurrent', 'snapshot'
    old, new = b'first' * 65536, b'replaced' * 65537
    original = version(flow.call(0, 'put_object', Key=key, Body=old))
    written, observed, removed, copied = flow.parallel(
        (0, 'put_object', dict(Key=key, Body=new)), (1, 'get_object', dict(Key=key, allow=(404,))),
        (2, 'delete_object', dict(Key=key, expected=204)),
        (3, 'copy_object', dict(Key=copy, CopySource={'Bucket': flow.bucket, 'Key': key}, allow=(404,))))
    latest, marker = version(written), version(removed)
    require(len({original, latest, marker}) == 3 and removed['DeleteMarker'] is True, 'invalid mutation receipts')
    versions = {original: old, latest: new}
    cleanup = [(key, original), (key, latest)]
    if observed['http'] == 200:
        data = versions[version(observed)]
        require(observed['body_sha256'] == checksum(data) and observed['ContentLength'] == len(data),
                'concurrent read mixed versions')
    else:
        require(observed['code'] == 'NoSuchKey', 'read failed for unrelated reason')
    if copied['http'] == 200:
        data = versions[copied['CopySourceVersionId']]
        cleanup.append((copy, version(copied)))
        check_versions(flow, copy, [version(copied)])
        for i in flow.indices:
            flow.read(i, copy, data, identity=version(copied))
    else:
        require(copied['code'] == 'NoSuchKey', 'copy failed for unrelated reason')
        check_versions(flow, copy, [])
    baseline = None
    for i in flow.indices:
        listing = flow.call(i, 'list_object_versions', Prefix=key)
        entries, markers = listing['Versions'], listing['DeleteMarkers']
        removed_last = markers[0]['IsLatest']
        require(listing['IsTruncated'] is False and type(removed_last) is bool
                and [(r['Key'], r['VersionId']) for r in markers] == [(key, marker)]
                and [(r['Key'], r['VersionId'], r['IsLatest']) for r in entries] ==
                [(key, latest, not removed_last), (key, original, False)]
                and (baseline is None or removed_last == baseline), 'race left inconsistent history')
        baseline = removed_last
        if removed_last:
            flow.call(i, 'get_object', Key=key, error=(404, 'NoSuchKey'))
        else:
            flow.read(i, key, new, identity=latest)
        for identity, data in versions.items():
            flow.read(i, key, data, VersionId=identity, identity=identity)
    flow.call(0, 'delete_object', Key=key, VersionId=marker, expected=204)
    check_versions(flow, key, [latest, original])
    purge_versions(flow, cleanup)


def multipart(flow):
    from protocol.s3.cycles import check_versions, purge_versions, upload_start, verify_uploads
    from protocol.s3.write_crash import staged, upload

    key, source = 'same', 'copy-source'
    old = version(flow.call(0, 'put_object', Key=key, Body=b'original'))
    head, tail = b'first' * 1048576, interruptions.PAYLOAD
    identity = version(flow.call(0, 'put_object', Key=source, Body=head, ServerSideEncryption='AES256'))
    active, cancel = upload_start(flow, key, 1), upload_start(flow, key, 2)
    require(active['UploadId'] != cancel['UploadId'], 'upload IDs reused')
    copied = flow.call(1, 'upload_part_copy', **active, PartNumber=1,
                       CopySource={'Bucket': flow.bucket, 'Key': source, 'VersionId': identity})
    require(copied['CopySourceVersionId'] == identity, 'part copied from wrong version')
    first = dict(PartNumber=1, ETag=etag(copied['CopyPartResult']), ChecksumSHA256=checksum(head))
    other = upload(flow, cancel, 1, b'cancel')
    for task in (active, cancel):
        interruptions.interrupt(flow, 'upload_part', **task, PartNumber=2)
    verify_uploads(flow, key, [active, cancel])
    staged(flow, active, [first], [head])
    staged(flow, cancel, [other], [b'cancel'])
    flow.call(2, 'abort_multipart_upload', **cancel, expected=204)
    verify_uploads(flow, key, [active])
    for i in flow.indices:
        flow.call(i, 'list_parts', **cancel, error=(404, 'NoSuchUpload'))
        flow.call(i, 'get_part', **cancel, PartNumber=1, error=(404, 'NoSuchUpload'))
        flow.read(i, key, b'original', identity=old)
    second = upload(flow, active, 2, tail)
    parts = [first, second]
    staged(flow, active, parts, [head, tail])
    complete = flow.call(3, 'complete_multipart_upload', **active, MultipartUpload={'Parts': parts})
    verify_uploads(flow, key, [])
    current = version(complete)
    check_versions(flow, key, [current, old])
    for i in flow.indices:
        flow.read(i, key, head + tail, identity=current, tag=etag(complete))
    purge_versions(flow, [(key, old), (key, current), (source, identity)])


def select(flow):
    from protocol.s3.cycles import purge_versions

    key, count = 'resume.csv', 100000
    data = b''.join(f'{n},row-{n:06d}\n'.encode() for n in range(1, count + 1))
    source = b'id,name\n' + data
    identity = version(flow.call(0, 'put_object', Key=key, Body=source))
    params = dict(Key=key, ExpressionType='SQL', Expression='SELECT * FROM S3Object WHERE id > 0',
                  InputSerialization={'CSV': {'FileHeaderInfo': 'USE'}}, OutputSerialization={'CSV': {}})
    flow.interrupt_select = True
    try:
        partial = flow.call(1, 'select_object_content', **params)
    finally:
        flow.interrupt_select = False
    length = partial['closed_after_bytes']
    require(0 < length <= len(data) and partial['records_sha256'] == checksum(data[:length])
            and 'End' not in partial['events'] and partial['events'][-1] == 'Records',
            'query did not close during the response stream')
    full = flow.call(2, 'select_object_content', **params)
    require('closed_after_bytes' not in full and full['events'][-1] == 'End' and full['events'].count('End') == 1
            and full['row_count'] == count and full['records_sha256'] == checksum(data), 'incomplete Select retry')
    flow.read(3, key, source, identity=identity)
    purge_versions(flow, [(key, identity)])


def run(flow, step):
    require(len(flow.endpoints) == 4, 'this case requires four direct nodes')
    for i in flow.indices:
        require(flow.call(i, 'get_bucket_versioning')['Status'] == 'Enabled', 'expected versioned bucket')
    {'access': access, 'public': public, 'policies': policies, 'owners': owners, 'mixed': mixed,
     'concurrent': concurrent, 'multipart': multipart, 'select': select}[step](flow)
    return []
