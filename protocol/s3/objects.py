"""Object bytes, attributes, versions, range boundaries and ordered listings."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from io import BytesIO
from random import Random

from protocol.cross_node import require
from protocol.s3.conditional import enable_versioning, put, verify_history
from protocol.s3.fixture import assert_deleted, checksum, etag, expected_error, race, read, status, version

# Keep path components below the underlying filesystem's component limit.
BOUNDARY_KEY = ('a' * 127 + '/') * 7 + 'b' * 124 + '文c'
OBJECT_CASES = {
    'objects/empty': ('empty', 0),
    'objects/escaped': ('目录/ +?#%&= résumé.txt', 137),
    'objects/boundary': (BOUNDARY_KEY, 1024),
    'objects/stream': ('large/data', 8 * 1024 * 1024 + 13),
}


def objects(nodes, args, check):
    first, last = nodes[0], nodes[-1]
    require(len(BOUNDARY_KEY.encode()) == 1024, 'invalid boundary fixture')
    for name, (key, size) in OBJECT_CASES.items():
        with check(name) as evidence:
            label = name.removeprefix('objects/')
            data = Random(args.seed).randbytes(size)
            params = {'ContentType': 'application/octet-stream', 'ContentEncoding': 'identity',
                      'Metadata': {'source': label}}
            result = first.call('put_object', Key=key, Body=BytesIO(data), ContentLength=size,
                                ChecksumSHA256=checksum(data), **params)
            tag = etag(result)
            require(result.get('ChecksumSHA256') == checksum(data), 'put checksum mismatch')
            head = last.call('head_object', Key=key, ChecksumMode='ENABLED')
            require(etag(head) == tag and head.get('ContentLength') == size
                    and head.get('ChecksumSHA256') == checksum(data), 'HEAD differs from the write receipt')
            get = last.call('get_object', Key=key, IfMatch=tag, ChecksumMode='ENABLED')
            with closing(get['Body']) as stream:
                require(etag(get) == tag and get.get('ContentLength') == size
                        and get.get('ChecksumSHA256') == checksum(data), 'GET differs from the write receipt')
                offset = 0
                for chunk in stream.iter_chunks(chunk_size=65537):
                    require(chunk == data[offset:offset + len(chunk)], f'bad stream chunk at {offset}')
                    offset += len(chunk)
                require(offset == size, 'truncated stream')
            for reply in (get, head):
                require(all(reply.get(k) == v for k, v in params.items()), 'metadata mismatch')
            evidence.update(etag=tag, sha256=checksum(data), length=size)
    with check('objects/key-too-long') as evidence:
        reply = first.call('put_object', Key=BOUNDARY_KEY + 'a', Body=b'x', allow=(400,))
        expected_error(reply, (400, 'KeyTooLongError'))
        page = last.call('list_objects_v2', Prefix='a')
        keys = [row['Key'] for row in page.get('Contents', [])]
        evidence.update(listed=keys, truncated=page.get('IsTruncated'), key_count=page.get('KeyCount'))
        require(page.get('IsTruncated') is False and not page.get('NextContinuationToken')
                and type(page.get('KeyCount')) is int and page['KeyCount'] == 1 and keys == [BOUNDARY_KEY],
                'expected exactly the valid 1024-byte key after rejecting the oversized key')
    with check('objects/conditions'):
        key, body = 'conditions', b'initial'
        tag = etag(first.call('put_object', Key=key, Body=body))
        require(status(last.call('get_object', Key=key, IfNoneMatch=tag, allow=(304,))) == 304,
                'unchanged object failed conditional read')
        expected_error(last.call('get_object', Key=key, IfMatch='"outdated"', allow=(412,)),
                       (412, 'PreconditionFailed'))
        expected_error(last.call('get_object', Key=key, Range='bytes=7-', allow=(416,)), (416, 'InvalidRange'))
        for span, start, end in [('bytes=0-0', 0, 0), ('bytes=5-', 5, 6), ('bytes=-3', 4, 6)]:
            reply = last.call('get_object', Key=key, Range=span, expected=206)
            read(reply, body[start:end + 1], tag=tag)
            require(reply.get('ContentRange') == f'bytes {start}-{end}/7', 'invalid Content-Range')
        cancelled = last.call('get_object', Key='large/data')
        with closing(cancelled['Body']) as stream:
            require(len(stream.read(128)) == 128, 'incomplete first chunk')
        read(last.call('get_object', Key=key), body, tag=tag)
    with check('objects/copy'):
        source = {'Bucket': first.bucket, 'Key': 'escaped-source'}
        data = b'preserved source'
        tag = etag(first.call('put_object', **source, Body=data, Metadata={'name': 'source'}))
        reply = last.call('copy_object', Key='destination', CopySource=source, CopySourceIfMatch=tag,
                          MetadataDirective='REPLACE', Metadata={'name': 'destination'})
        copied = etag(reply['CopyObjectResult'])
        for node in nodes:
            before = read(node.call('get_object', Key=source['Key']), data, tag=tag)
            after = read(node.call('get_object', Key='destination'), data, tag=copied)
            require(before['Metadata'] == {'name': 'source'} and after['Metadata'] == {'name': 'destination'},
                    'copy changed source metadata or ignored replacement')
    with check('objects/tags-and-acl'):
        key = 'tags'
        first.call('put_object', Key=key, Body=b'private')
        tags = [{'Key': 'name', 'Value': 'example'}]
        first.call('put_object_tagging', Key=key, Tagging={'TagSet': tags})
        require(last.call('get_object_tagging', Key=key)['TagSet'] == tags, 'tag mismatch')
        first.call('delete_object_tagging', Key=key, expected=204)
        require(last.call('get_object_tagging', Key=key)['TagSet'] == [], 'tags survived deletion')
        first.call('put_object_acl', Key=key, ACL='private')
        check_acl(last.call('get_object_acl', Key=key))
    with check('objects/restore-and-torrent'):
        key = 'standard'
        first.call('put_object', Key=key, Body=b'standard')
        reply = last.call('restore_object', Key=key, RestoreRequest={'Days': 1}, allow=(403,))
        expected_error(reply, (403, 'InvalidObjectState'))
        expected_error(first.call('get_object_torrent', Key=key, allow=(404,)), (404, 'NoSuchKey'))
        read(last.call('get_object', Key=key), b'standard')


def check_acl(reply):
    grants = reply['Grants']
    owner = reply['Owner']['ID']
    require(owner and len(grants) == 1 and grants[0]['Permission'] == 'FULL_CONTROL'
            and grants[0]['Grantee']['ID'] == owner, 'private ACL does not grant only the owner full control')


def version_pages(nodes, key, expected):
    markers, cursor, entries = set(), {}, []
    for i in range(len(expected) + 1):
        page = nodes[i % len(nodes)].call('list_object_versions', Prefix=key, MaxKeys=1, **cursor)
        rows = [(v['Key'], v['VersionId'], marker, v['IsLatest'])
                for field, marker in [('Versions', False), ('DeleteMarkers', True)] for v in page.get(field, [])]
        require(len(rows) == 1 and isinstance(page.get('IsTruncated'), bool), 'missing version or invalid page size')
        entries.extend(rows)
        if not page['IsTruncated']:
            break
        token = (page.get('NextKeyMarker'), page.get('NextVersionIdMarker'))
        require(all(token) and token not in markers, 'missing or repeated version cursor')
        markers.add(token)
        cursor = dict(zip(('KeyMarker', 'VersionIdMarker'), token))
    require(entries == [(key, identity, marker, i == 0) for i, (identity, marker) in enumerate(expected)],
            'paginated version history differs')


def versioning(nodes, args, check):
    enable_versioning(nodes)
    first, last = nodes[0], nodes[-1]
    with check('versioning/markers') as evidence:
        key = 'versions'
        a, b = put(first, key, b'a'), put(last, key, b'b')
        marker = version(first.call('delete_object', Key=key, expected=204))
        for node in nodes:
            verify_history(node, key, [a, b], marker)
        version_pages(nodes, key, [(marker, True), (b[0], False), (a[0], False)])
        copy = last.call('copy_object', Key='copy', CopySource={'Bucket': first.bucket, 'Key': key, 'VersionId': a[0]})
        require(copy['CopySourceVersionId'] == a[0], 'copy selected wrong source version')
        read(first.call('get_object', Key='copy'), b'a', identity=version(copy))
        last.call('delete_object', Key=key, VersionId=marker, expected=204)
        first.call('delete_object', Key=key, VersionId=a[0], expected=204)
        expected_error(last.call('get_object', Key=key, VersionId=a[0], allow=(404,)), (404, 'NoSuchVersion'))
        verify_history(last, key, [b])
        evidence.update(versions=[a[0], b[0]], marker=marker)
    with check('versioning/suspended') as evidence:
        key = 'suspended'
        prior = put(first, key, b'prior')
        enable_versioning(nodes, 'Suspended')
        try:
            for payload in (b'first', b'replaced'):
                first.call('put_object', Key=key, Body=payload)
                read(last.call('get_object', Key=key, VersionId='null'), payload)
            version_pages(nodes, key, [('null', False), (prior[0], False)])
            reply = first.call('delete_object', Key=key, expected=204)
            require(reply.get('DeleteMarker') is True, 'missing suspended delete marker')
            assert_deleted(last.call('get_object', Key=key, allow=(404,)))
        finally:
            enable_versioning(nodes)
        fresh = put(first, key, b'fresh')
        version_pages(nodes, key, [(fresh[0], False), ('null', True), (prior[0], False)])
        read(last.call('get_object', Key=key, VersionId=prior[0]), b'prior', identity=prior[0])
        evidence['versions'] = [prior[0], fresh[0]]
    if len(nodes) >= 2:
        with check('versioning/concurrent-read-delete') as evidence:
            key = 'concurrent'
            old = put(first, key, b'old')
            result = race([(first, 'put_object', {'Key': key, 'Body': b'new'}),
                           (last, 'delete_object', {'Key': key, 'expected': 204}),
                           (first, 'get_object', {'Key': key, 'allow': (404,)})])
            new, marker = version(result[0]), version(result[1])
            require(result[1].get('DeleteMarker') is True and len({old[0], new, marker}) == 3,
                    'concurrent writes reused a version or lost the marker')
            if status(result[2]) == 404:
                assert_deleted(result[2])
            else:
                identity = version(result[2])
                require(identity in (old[0], new), 'concurrent read returned an uncommitted version')
                read(result[2], b'old' if identity == old[0] else b'new')
            heads = set()
            for node in nodes:
                listing = node.call('list_object_versions', Prefix=key)
                require(listing.get('IsTruncated') is False
                        and [v['VersionId'] for v in listing.get('Versions', [])] == [new, old[0]]
                        and [v['VersionId'] for v in listing.get('DeleteMarkers', [])] == [marker],
                        'concurrent version history mismatch')
                latest = [v['VersionId'] for v in listing['Versions'] + listing['DeleteMarkers'] if v['IsLatest']]
                require(latest in ([new], [marker]), 'uncommitted latest version')
                heads.add(latest[0])
                read(node.call('get_object', Key=key, VersionId=new), b'new', identity=new)
                read(node.call('get_object', Key=key, VersionId=old[0]), b'old', identity=old[0])
                if latest == [marker]:
                    assert_deleted(node.call('get_object', Key=key, allow=(404,)))
                else:
                    read(node.call('get_object', Key=key), b'new', identity=new)
            require(len(heads) == 1, 'current version differs across nodes')
            evidence.update(versions=[old[0], new], marker=marker, latest=next(iter(heads)))


def pages(nodes, prefix, count, v2, *, page_size, between=None):
    tokens, entries, params = set(), [], {}
    for index in range(count + 2):
        operation = 'list_objects_v2' if v2 else 'list_objects'
        page = nodes[index % len(nodes)].call(operation, Prefix=prefix, MaxKeys=page_size, **params)
        keys = [item['Key'] for item in page.get('Contents', [])]
        require(isinstance(page.get('IsTruncated'), bool) and len(keys) <= page_size and
                (not v2 or page.get('KeyCount') == len(keys)), 'bad page metadata')
        require(not page.get('CommonPrefixes') and all(key.startswith(prefix) for key in keys),
                'bad prefix selection')
        entries.extend(keys)
        if not page['IsTruncated']:
            require(not v2 or 'NextContinuationToken' not in page, 'terminal page has an extra cursor')
            require(entries == sorted(set(entries)), 'duplicate or out-of-order key')
            return entries
        require(keys, 'truncated empty page')
        token = page.get('NextContinuationToken') if v2 else page.get('NextMarker', keys[-1])
        require(token and token not in tokens, 'missing or repeated pagination token')
        tokens.add(token)
        params = {'ContinuationToken' if v2 else 'Marker': token}
        if index == 0 and between:
            between()
    raise ValueError('pagination exceeded fixture size')


def listing(nodes, args, check):
    size = 1003 if args.case == 'listing-large' else 9
    limit = 503 if size > 1000 else 2
    prefix = 'list/'
    keys = [f'{prefix}{i:04d}' for i in range(size)]

    def write(index):
        key = keys[index]
        nodes[index % len(nodes)].call('put_object', Key=key, Body=key.encode())

    with check('listing/ordered') as evidence:
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(write, reversed(range(size))))
        for v2 in (False, True):
            require(pages(nodes, prefix, size, v2, page_size=limit) == keys, 'listing omitted or changed keys')
            require(pages(nodes, 'empty/', 0, v2, page_size=1) == [], 'expected empty page')
        page = nodes[-1].call('list_objects_v2', Delimiter='/', MaxKeys=1)
        require(page.get('CommonPrefixes') == [{'Prefix': prefix}] and page.get('KeyCount') == 1
                and not page.get('Contents') and page.get('IsTruncated') is False, 'delimiter mismatch')
        evidence.update(keys=size, page_size=limit)
    with check('listing/mutation') as evidence:
        added = prefix + 'later'
        removed = keys[-1]

        def mutate():
            nodes[-1].call('put_object', Key=added, Body=b'added')
            nodes[0].call('delete_object', Key=removed, expected=204)

        observed = pages(nodes, prefix, size, True, page_size=limit, between=mutate)
        stable = keys[:-1]
        require([k for k in observed if k not in (removed, added)] == stable,
                'mutation changed unrelated keys')
        require(pages(nodes, prefix, size, True, page_size=limit) == stable + [added],
                'new listing did not reflect mutation')
        evidence.update(saw_added=added in observed, saw_removed=removed in observed, unchanged=len(stable))
