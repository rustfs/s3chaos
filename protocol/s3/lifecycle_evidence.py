"""Check extension, lifecycle and multipart observations against the request journal."""

from urllib.parse import quote

from protocol.s3.extensions import ENGINE, OBJECT_KEYS, OBJECTS, VERSIONS
from protocol.s3.fixture import checksum

CHECKS = {
    'extensions': 'objects versions private unbound',
    'version-lifecycle': 'overwrite deletion copy',
    'multipart-isolation': 'same-key copy-retry',
    'bucket-reuse': 'retire recreate',
}


def inventory(case, checks):
    first, second = checks[:2]
    if case == 's3-extensions':
        entries = list(zip(OBJECT_KEYS, first['initial'], strict=True))
        entries.append((OBJECT_KEYS[0], first['replacement'][0]))
        entries.extend(('history', second['versions'][i]) for i in (0, 2))
        entries.append(('sentinel', checks[3]['version']))
    elif case == 's3-version-lifecycle':
        entries = [('concurrent', v) for v in first['versions']]
        entries.extend(('replay', second['versions'][i]) for i in (0, 3))
        entries.append(('independent', checks[2]['version']))
    elif case == 's3-multipart-isolation':
        entries = [('same-key', v) for v in first['versions']] + [('joined', v) for v in second['versions']]
    else:
        entries = [('control', 'null')]
    return entries


SECONDARY_KEYS = {
    'version-lifecycle/copy': [],
    'multipart-isolation/copy-retry': ['external'],
    'bucket-reuse/retire': ['item'], 'bucket-reuse/recreate': ['item'],
}


def overlap(requests, endpoints):
    return (sorted(r['endpoint'] for r in requests) == sorted(endpoints)
            and max(r['sent_ns'] for r in requests) < min(r['finished_ns'] for r in requests))


def extension_checks(nodes, row, calls):
    name = row['name']
    n = len(nodes)

    def extension(r, op, endpoint, query, status=200, code=None):
        return (r['endpoint'] == endpoint and r['operation'] == op
                and r['method'] == ('POST' if op == ENGINE else 'GET')
                and r['params'] == dict(query, Bucket=r['params']['Bucket'], Anonymous=status == 403)
                and r['http_status'] == status and r['code'] == code and r['response']['body_sha256'])

    objects = {'metadata': 'true', 'list-type': '2'}
    versions = {'metadata': 'true', 'versions': ''}
    if name == 'extensions/private':
        return (len(calls) == 3*n
                and all(extension(calls[3*i], OBJECTS, node, objects, 403, 'AccessDenied')
                        and extension(calls[3*i+1], VERSIONS, node, versions, 403, 'AccessDenied')
                        and extension(calls[3*i+2], ENGINE, node, {'x-rustfs-engine-op': 'inspect'}, 403, 'AccessDenied')
                        for i, node in enumerate(nodes)))
    if name == 'extensions/unbound':
        return (len(calls) == 1 + 4*n and calls[0]['operation'] == 'put_object'
                and calls[0]['body_sha256'] == checksum(b'unbound') and calls[0]['response']['VersionId'] == row['version']
                and all(extension(calls[1+4*i], ENGINE, node, {'x-rustfs-engine-op': 'inspect'}, 501, 'NotImplemented')
                        and calls[2+4*i]['operation'] == 'list_object_versions'
                        and calls[2+4*i]['params']['Prefix'] == 'sentinel' and calls[2+4*i]['endpoint'] == node
                        and all(r['endpoint'] == node and r['operation'] == 'get_object'
                                and r['params']['Key'] == 'sentinel' and r['response']['VersionId'] == row['version']
                                for r in calls[3+4*i:5+4*i]) for i, node in enumerate(nodes)))
    writes = [(r['params']['Key'], r['response']['VersionId']) for r in calls if r['operation'] == 'put_object']
    if name == 'extensions/objects':
        op, query = OBJECTS, {**objects, 'prefix': 'objects/', 'max-keys': 2}
        pages = [nodes[i % n] for i in range(4)] * 2
        if (writes != list(zip(OBJECT_KEYS, row['initial'], strict=True)) + [(OBJECT_KEYS[0], row['replacement'][0])]
                or row['initial'][1:] != row['replacement'][1:] or row['initial'][0] == row['replacement'][0]):
            return False
        reads = [(nodes[(i+1) % n], key, None, ids[i])
                 for ids in (row['initial'], row['replacement']) for i, key in enumerate(OBJECT_KEYS)]
    else:
        op, query = VERSIONS, {**versions, 'prefix': 'history', 'max-keys': 1}
        pages = [nodes[i % n] for size in (4, 3, 2) for i in range(size)]
        a, b, c = row['versions']
        deletes = [r for r in calls if r['operation'] == 'delete_object']
        if (writes != [('history', v) for v in (a, b, c)] or len({a, b, c, row['marker']}) != 4
                or [r['params'].get('VersionId') for r in deletes] != [None, b, row['marker']]
                or deletes[0]['response']['VersionId'] != row['marker']):
            return False
        reads = [(nodes[(i+1) % n], 'history', v, v) for ids in ((c, b, a), (c, a), (c, a)) for i, v in enumerate(ids)]
    listings = [r for r in calls if r['operation'] == op]
    expected_count = len(writes) + len(pages) + 2 * len(reads) + (3 if op == VERSIONS else 0)
    if (len(calls) != expected_count or len(listings) != len(pages)
            or not all(extension(r, op, node, query) for r, node in zip(listings, pages))):
        return False
    for read_op in ('head_object', 'get_object'):
        actual = [(r['endpoint'], r['params']['Key'], r['params'].get('VersionId'), r['response']['VersionId'])
                  for r in calls if r['operation'] == read_op]
        if actual != reads:
            return False
    return True


def copy_requests(nodes, bucket, peer, versions, calls):
    first, last = nodes[0], nodes[-1]
    source = {'Bucket': peer, 'Key': 'source'}
    old, current = [{**source, 'VersionId': v} for v in versions]
    target = {'Bucket': bucket, 'Key': 'independent'}
    expected = [('put_object', first, {**source, 'ChecksumSHA256': checksum(b'historical')}, 200),
                ('put_object', first, {**source, 'ChecksumSHA256': checksum(b'latest')}, 200),
                ('put_object_tagging', first, old, 200), ('put_object_tagging', last, current, 200),
                ('copy_object', last, {**target, 'CopySource': old}, 200)]
    expected.extend(('get_object_tagging', node, obj, 200) for node in nodes for obj in (old, current, target))
    expected.extend([('put_object_tagging', first, target, 200), ('get_object_tagging', last, old, 200),
                     ('delete_object_tagging', first, old, 204), ('delete_object_tagging', last, old, 204)])
    for node in nodes:
        expected.extend((op, node, obj, 200) for op in ('get_object_tagging', 'get_object') for obj in (old, current))
    deleted = [{'Key': 'source', 'VersionId': v} for v in versions]
    expected.append(('delete_objects', first, {'Bucket': peer, 'Delete': {'Objects': deleted}}, 200))
    expected.append(('copy_object', first, {**target, 'CopySource': source}, 404))
    for node in nodes:
        expected.extend([('get_object', node, source, 404), ('get_object', node, target, 200),
                         ('get_object_tagging', node, target, 200)])
    operations = {entry[0] for entry in expected}
    actual = [(r['operation'], r['endpoint'], r['params'], r['http_status']) for r in calls
              if r['operation'] in operations]
    return actual == expected


def multipart_copy(nodes, bucket, peer, row, calls):
    first, last = nodes[0], nodes[-1]
    before, joined, after = row['versions']
    old, suffix = row['sources']
    upload = row['completed']
    external = {'Bucket': peer, 'Key': 'external', 'VersionId': old}
    local = {'Bucket': bucket, 'Key': 'suffix', 'VersionId': suffix}
    target = {'Bucket': bucket, 'Key': 'joined'}
    task = {**target, 'UploadId': upload}
    listing = {'Bucket': bucket, 'Prefix': 'joined'}
    initial = {'Bucket': peer, 'Key': 'external'}
    expected = []

    def expect(op, node, params, version=None, status=200, code=None):
        expected.append((op, node, params, version, status, code))

    expect('put_object', first, target, before)
    expect('put_object', first, initial, old)
    expect('put_object', first, initial)
    expect('put_object', first, {'Bucket': bucket, 'Key': 'suffix'}, suffix)
    expect('create_multipart_upload', first, target)
    expect('upload_part_copy', last, {**task, 'PartNumber': 1, 'CopySource': external})
    expect('delete_object', first, external, status=204)
    expect('upload_part_copy', first, {**task, 'PartNumber': 1, 'CopySource': {'Bucket': peer, 'Key': 'absent'}},
           status=404, code='NoSuchKey')
    expect('complete_multipart_upload', last, task, status=400, code='InvalidPart')
    for node in nodes:
        expect('list_object_versions', node, listing)
        expect('get_object', node, {**target, 'VersionId': before}, before)
        expect('get_object', node, target, before)
        expect('list_multipart_uploads', node, listing)
        expect('list_parts', node, task)
    expect('upload_part_copy', first, {**task, 'PartNumber': 2, 'CopySource': local})
    expect('delete_object', last, local, status=204)
    for node in nodes[:2]:
        expect('list_parts', node, task)
    expect('complete_multipart_upload', last, task, joined)
    for node in nodes:
        expect('list_multipart_uploads', node, listing)
        expect('get_object', node, target, joined)
    expect('put_object', first, target, after)
    for node in nodes:
        expect('get_object_attributes', node, target, after)
        expect('get_object_attributes', node, {**target, 'VersionId': joined}, joined)
        expect('get_object', node, {**target, 'VersionId': joined}, joined)

    # Source-bucket cleanup inventories are checked separately by cleanup_receipts.
    ops = {entry[0] for entry in expected}
    actual = [r for r in calls if r['operation'] in ops
              and not (r['params']['Bucket'] == peer and r['operation'].startswith('list_'))]
    if len(actual) != len(expected) or not upload or len({before, joined, after}) != 3:
        return False
    sources = []
    for r, (op, node, params, version, status, code) in zip(actual, expected):
        supplied = dict(r['params'])
        if op == 'put_object':
            digest = supplied.pop('ChecksumSHA256', None)
            if (params['Key'], version) in (('external', old), ('suffix', suffix)):
                if not digest or digest != r.get('body_sha256') or digest != r['response'].get('ChecksumSHA256'):
                    return False
                sources.append((len(sources) + 1, digest))
        if op == 'complete_multipart_upload':
            parts = supplied.pop('MultipartUpload', {}).get('Parts', [])
            if len(parts) != 2 or [(p.get('PartNumber'), p.get('ChecksumSHA256')) for p in parts] != sources:
                return False
        if (r['operation'] != op or r['endpoint'] != node or supplied != params or r['http_status'] != status
                or r.get('code') != code or version is not None and r['response'].get('VersionId') != version):
            return False
        if op == 'create_multipart_upload' and r['response'].get('UploadId') != upload:
            return False
        if op == 'put_object' and version is None and r['response'].get('VersionId') in (None, '', 'null', old):
            return False
    return True


def check_receipts(data, row, calls):
    name, nodes, bucket = row['name'], data['endpoints'], data['bucket']
    peer = row.get('secondary', {}).get('bucket')
    for r in calls:
        params = r['params']
        b = params.get('Bucket')
        path = '/' + b if b else '/'
        if 'Key' in params:
            path += '/' + quote(params['Key'])
        if ((b not in (bucket, peer) or not b) and r['operation'] != 'list_buckets'
                or r['path'] != path or r['retries'] != 0 or r['http_status'] not in r['expected_status']):
            return False

        if r['operation'] in ('get_object', 'head_object', 'get_object_attributes') and r['http_status'] == 200:
            identity = params.get('VersionId')
            if identity not in (None, 'null') and r['response'].get('VersionId') != identity:
                return False

    def ops(op):
        return [r for r in calls if r['operation'] == op]

    def across(op, status=200, **params):
        return [r['endpoint'] for r in ops(op) if r['http_status'] == status
                and all(r['params'].get(k) == v for k, v in params.items())] == nodes

    if name.startswith('extensions/'):
        return extension_checks(nodes, row, calls)
    if name == 'version-lifecycle/overwrite':
        writes = ops('put_object')
        ids = row['versions']
        return (overlap(writes[1:], nodes) and len(set(ids)) == len(nodes) + 1
                and ids[-1] == writes[0]['response']['VersionId']
                and sorted(r['response']['VersionId'] for r in writes) == sorted(ids)
                and row['latest'] == ids[0] and across('list_object_versions', Prefix='concurrent')
                and across('head_object', Key='concurrent') and across('get_object', Key='concurrent', VersionId=None)
                and all(r['response']['VersionId'] == ids[0] for r in ops('head_object') + ops('get_object')
                        if r['params'].get('VersionId') is None)
                and all(across('get_object_attributes', VersionId=v) and across('get_object', VersionId=v) for v in ids))
    if name == 'version-lifecycle/deletion':
        a, b, c, new = row['versions']
        deletes = ops('delete_object')
        return (len(set([a, b, c, new, *row['markers']])) == 6 and len(row['markers']) == 2
                and [r['response']['VersionId'] for r in ops('put_object')] == row['versions']
                and [r['params'].get('VersionId') for r in deletes] == [b, b, None, None]
                and [r['response']['VersionId'] for r in deletes[2:]] == row['markers']
                and [r['params']['Delete']['Objects'] for r in ops('delete_objects')] ==
                    [[{'Key': 'replay', 'VersionId': v} for v in [*row['markers'], c]]]
                and across('get_object', 404, VersionId=b) and across('get_object_attributes', 404)
                and across('get_object_attributes') and across('get_object', VersionId=new))
    if name == 'version-lifecycle/copy':
        a, b = row['source_versions']
        if a == b or not copy_requests(nodes, bucket, peer, (a, b), calls):
            return False
        copied, failed = ops('copy_object')
        return (copied['response']['VersionId'] == row['version'] and failed['code'] == 'NoSuchKey'
                and [r['response'].get('VersionId') for r in ops('put_object')] == [a, b]
                and all(r.get('body_sha256') == r['params']['ChecksumSHA256'] == r['response'].get('ChecksumSHA256')
                        for r in ops('put_object'))
                and all(r['response'].get('VersionId') == row['version'] for r in ops('get_object')
                        if r['params']['Bucket'] == bucket)
                and across('list_object_versions', Prefix='independent'))
    if name == 'multipart-isolation/same-key':
        a, b = row['completed'], row['aborted']
        uploads = ops('upload_part')
        original, completed = row['versions']
        final, = ops('complete_multipart_upload')
        winner, = [r for r in uploads[2:-1] if r['endpoint'] == row['winner']]
        part, = final['params']['MultipartUpload']['Parts']
        return (a != b and overlap(ops('create_multipart_upload'), [nodes[0], nodes[-1]])
                and [r['response']['VersionId'] for r in ops('put_object')] == [original]
                and final['response']['VersionId'] == completed and winner['params']['UploadId'] == a
                and part['ETag'] == winner['response']['ETag'] and part['ChecksumSHA256'] == winner['body_sha256']
                and {r['response']['UploadId'] for r in ops('create_multipart_upload')} == {a, b}
                and overlap(uploads[2:-1], nodes) and uploads[-1]['code'] == 'NoSuchUpload'
                and uploads[-1]['params']['UploadId'] == b and row['winner'] in nodes
                and [r['params']['UploadId'] for r in ops('abort_multipart_upload')] == [b]
                and final['params']['UploadId'] == a
                and across('get_part', 404, UploadId=b) and across('list_parts', 404, UploadId=b)
                and [r['endpoint'] for r in ops('get_part') if r['params']['UploadId'] == a] == nodes * 2
                and across('get_part', UploadId=b) and across('get_object', VersionId=completed)
                and [r['endpoint'] for r in ops('list_multipart_uploads')] == nodes * 3)
    if name == 'multipart-isolation/copy-retry':
        return multipart_copy(nodes, bucket, peer, row, calls)
    if not ([r['endpoint'] for r in ops('list_buckets') if r['params']['Prefix'] == peer] == nodes * 2
            and across('head_bucket', Bucket=peer) and across('get_bucket_location', Bucket=peer)
            and across('get_bucket_location', 404, Bucket=peer) and across('get_bucket_acl', Bucket=peer)):
        return False
    if name == 'bucket-reuse/retire':
        return ([r['code'] for r in ops('delete_bucket')] == ['BucketNotEmpty', 'BucketNotEmpty', None]
                and [r['response']['VersionId'] for r in ops('delete_object') if 'VersionId' not in r['params']] == [row['marker']]
                and across('get_object', Bucket=peer, VersionId='null') and across('get_bucket_policy', Bucket=peer))
    return (len(ops('put_bucket_tagging')) == 3
            and [r['endpoint'] for r in ops('get_bucket_tagging')] == [nodes[0]] + nodes * 2 + [nodes[0]]
            and across('get_bucket_policy', 404, Bucket=peer) and across('get_bucket_versioning', Bucket=peer)
            and across('get_object', 404, Bucket=peer)
            and all([r['endpoint'] for r in ops('get_object') if r['http_status'] == 200
                     and r['params']['Bucket'] == b] == nodes * 2 for b in (peer, bucket)))
