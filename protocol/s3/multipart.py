"""Multipart transitions and cross-part reads through different S3 clients."""

from random import Random

from protocol.cross_node import require
from protocol.s3.conditional import enable_versioning, part_checksum, prepare_part, put, receipt, verify_history
from protocol.s3.lifecycle import attributes, secondary
from protocol.s3.fixture import assert_deleted, checksum, etag, expected_error, race, read, status

MIB = 1024 * 1024


def check_part(reply, number, data):
    require(reply.get('ChecksumSHA256') == checksum(data),
            f'part {number} expected {checksum(data)}, got {reply.get("ChecksumSHA256")}')
    return {'PartNumber': number, 'ETag': etag(reply), 'ChecksumSHA256': checksum(data)}


def upload(node, target, number, data):
    response = node.call('upload_part', **target, PartNumber=number, Body=data, ChecksumSHA256=checksum(data))
    return check_part(response, number, data)


def read_part(node, target, number, data, state, tag):
    reply = node.call('get_part', **target, PartNumber=number, ChecksumMode='ENABLED')
    read(reply, data, tag=tag)
    require(reply.get('MultipartUploadStatus') == state and reply.get('ChecksumSHA256') == checksum(data),
            'GetPart state or checksum mismatch')


def verify_parts(nodes, target, parts, bodies):
    for i, (part, body) in enumerate(zip(parts, bodies)):
        params = {} if i == 0 else {'PartNumberMarker': i}
        reply = nodes[i % len(nodes)].call('list_parts', **target, **params, MaxParts=1)
        rows = reply.get('Parts', [])
        require(len(rows) == 1 and rows[0]['Size'] == len(body)
                and check_part(rows[0], rows[0]['PartNumber'], body) == part, 'ListParts entry mismatch')
        more = i + 1 < len(parts)
        require(reply.get('IsTruncated') is more and (not more or reply.get('NextPartNumberMarker') == i + 1),
                'ListParts pagination mismatch')


def verify_attributes(reply, bodies, whole):
    identity, tag, data, digest = whole
    # GetObjectAttributes reports the composite digest and the part count separately.
    require(digest == part_checksum(bodies), 'completion checksum differs from uploaded parts')
    sums = reply.get('Checksum', {})
    parts = reply.get('ObjectParts', {})
    fields = [('VersionId', reply.get('VersionId'), identity), ('ETag', reply.get('ETag', '').strip('"'), tag.strip('"')),
              ('ObjectSize', reply.get('ObjectSize'), len(data)), ('ChecksumType', sums.get('ChecksumType'), 'COMPOSITE'),
              ('ChecksumSHA256', sums.get('ChecksumSHA256'), digest.removesuffix(f'-{len(bodies)}')),
              ('TotalPartsCount', parts.get('TotalPartsCount'), len(bodies)),
              ('IsTruncated', parts.get('IsTruncated'), False), ('Parts count', len(parts.get('Parts', [])), len(bodies))]
    for field, actual, expected in fields:
        require(type(actual) is type(expected) and actual == expected,
                f'GetObjectAttributes {field} expected {expected!r}, received {actual!r}')
    for number, (part, body) in enumerate(zip(parts['Parts'], bodies), 1):
        for field, expected in [('PartNumber', number), ('Size', len(body)), ('ChecksumSHA256', checksum(body))]:
            actual = part.get(field)
            require(actual == expected, f'GetObjectAttributes part {number} {field} expected {expected!r}, received {actual!r}')


def multipart(nodes, args, check):
    enable_versioning(nodes)
    first, other = nodes[0], nodes[-1]
    key = 'multipart/content'
    with check('multipart/complete') as evidence:
        random = Random(args.seed)
        bodies = [random.randbytes(5 * MIB), random.randbytes(5 * MIB + 17), random.randbytes(513)]
        source = 'multipart/source'
        first.call('put_object', Key=source, Body=bodies[1], ChecksumSHA256=checksum(bodies[1]))
        upload_id = first.call('create_multipart_upload', Key=key, ChecksumAlgorithm='SHA256')['UploadId']
        target = {'Key': key, 'UploadId': upload_id}
        listing = other.call('list_multipart_uploads', Prefix=key)
        require(listing.get('IsTruncated') is False and
                [(p['Key'], p['UploadId']) for p in listing.get('Uploads', [])] == [(key, upload_id)],
                'missing or duplicate active upload')
        third = upload(other, target, 3, bodies[2])
        require(upload(first, target, 3, bodies[2]) == third, 'part retry changed its receipt')
        upload(other, target, 1, b'replace')
        copied = other.call('upload_part_copy', **target, PartNumber=2,
                            CopySource={'Bucket': first.bucket, 'Key': source})['CopyPartResult']
        parts = [upload(first, target, 1, bodies[0]), check_part(copied, 2, bodies[1]), third]
        with check('multipart/active-inventory'):
            verify_parts(nodes, target, parts, bodies)
        with check('multipart/active-read'):
            read_part(other, target, 1, bodies[0], 'IN_PROGRESS', parts[0]['ETag'])
        completed = other.call('complete_multipart_upload', **target, MultipartUpload={'Parts': parts})
        whole = receipt(completed, b''.join(bodies), part_checksum(bodies))
        evidence.update(versions=[whole[0]], parts=parts, sha256=checksum(whole[2]))
        for node in nodes:
            verify_history(node, key, [whole])
            start = len(bodies[0]) - 13
            end = start + 41
            ranged = node.call('get_object', Key=key, Range=f'bytes={start}-{end}', expected=206)
            read(ranged, whole[2][start:end + 1], identity=whole[0], tag=whole[1])
            require(ranged['ContentRange'] == f'bytes {start}-{end}/{len(whole[2])}', 'cross-part range mismatch')
        with check('multipart/completed-read'):
            read_part(first, target, 2, bodies[1], 'COMPLETED', parts[1]['ETag'])
        attrs = first.call('get_object_attributes', Key=key, VersionId=whole[0],
                           ObjectAttributes=['ETag', 'Checksum', 'ObjectParts', 'ObjectSize'])
        verify_attributes(attrs, bodies, whole)
        require(not other.call('list_multipart_uploads', Prefix=key).get('Uploads'), 'completed upload still listed')
    with check('multipart/boundaries') as evidence:
        key = 'multipart/boundary'
        target = {'Key': key, 'UploadId': first.call('create_multipart_upload', Key=key)['UploadId']}
        for invalid in (0, 10001):
            reply = other.call('upload_part', **target, Body=b'x', PartNumber=invalid, allow=(400,))
            expected_error(reply, (400, 'InvalidArgument'))
        parts = [{'PartNumber': i, 'ETag': etag(first.call('upload_part', **target, PartNumber=i, Body=b'x'))}
                 for i in (1, 2, 10000)]
        evidence['part_numbers'] = [part['PartNumber'] for part in parts]
        for requested, error in [(parts[1::-1], 'InvalidPartOrder'), (parts[:2], 'EntityTooSmall')]:
            reply = other.call('complete_multipart_upload', **target, MultipartUpload={'Parts': requested}, allow=(400,))
            expected_error(reply, (400, error))
        first.call('abort_multipart_upload', **target, expected=204)
        expected_error(other.call('abort_multipart_upload', **target, expected=204, allow=(404,)), (404, 'NoSuchUpload'))
        expected_error(other.call('list_parts', **target, allow=(404,)), (404, 'NoSuchUpload'))
        assert_deleted(other.call('get_object', Key=key, allow=(404,)))


def complete_abort(nodes, args, check):
    enable_versioning(nodes)
    for index in range(args.rounds):
        key = f'complete-abort/{index}/key'
        with check(key) as evidence:
            data = Random(args.seed + index).randbytes(4096)
            params = prepare_part(nodes[0], key, data)
            target = {'Key': key, 'UploadId': params['UploadId']}
            complete, abort = race([(nodes[0], 'complete_multipart_upload', {**params, 'allow': (404,)}),
                                    (nodes[1], 'abort_multipart_upload', {**target, 'expected': 204, 'allow': (404,)})])
            evidence['responses'] = [status(complete), status(abort)]
            if status(complete) == 200:
                expected_error(abort, (404, 'NoSuchUpload'))
                whole = receipt(complete, data, part_checksum([data]))
                evidence['versions'] = [whole[0]]
                for node in nodes:
                    verify_history(node, key, [whole])
            else:
                expected_error(complete, (404, 'NoSuchUpload'))
                require(status(abort) == 204, 'neither complete nor abort succeeded')
                for node in nodes:
                    assert_deleted(node.call('get_object', Key=key, allow=(404,)))
                    listing = node.call('list_object_versions', Prefix=key)
                    require(not listing.get('Versions') and not listing.get('DeleteMarkers')
                            and listing.get('IsTruncated') is False, 'abort left version history')
            for node in nodes:
                expected_error(node.call('list_parts', **target, allow=(404,)), (404, 'NoSuchUpload'))


def verify_part_read(reply, expected_body, expected_parts_count, *, expected_status,
                     expected_content_range=None, head=False):
    """Validate HEAD/GET ?partNumber=N status, ContentLength, ContentRange, PartsCount, and body."""
    require(status(reply) == expected_status,
            f'partNumber read returned HTTP {status(reply)}, expected {expected_status}')
    require(reply.get('PartsCount') == expected_parts_count,
            f'PartsCount mismatch: expected {expected_parts_count}, got {reply.get("PartsCount")}')
    require(reply.get('ContentLength') == len(expected_body),
            f'part ContentLength mismatch: expected {len(expected_body)}, got {reply.get("ContentLength")}')
    if expected_content_range is None:
        require(reply.get('ContentRange') is None,
                f'unexpected ContentRange header on 0-byte tail part: {reply.get("ContentRange")!r}')
    else:
        require(reply.get('ContentRange') == expected_content_range,
                f'ContentRange mismatch: expected {expected_content_range!r}, got {reply.get("ContentRange")!r}')
    if not head:
        read(reply, expected_body)


def sparse_tail_part_read(nodes, args, check):
    """Verify sparse [Part 2 (5 MiB), Part 5 (0B)] upload and uploaded-partNumber GET/HEAD integrity."""
    first, other = nodes[0], nodes[-1]
    key = 'multipart-sparse/zero-tail'
    with check('multipart-sparse/upload-and-part-reads') as evidence:
        part2_body = Random(args.seed).randbytes(5 * MIB)
        part2_range = f'bytes 0-{len(part2_body) - 1}/{len(part2_body)}'
        upload_id = first.call('create_multipart_upload', Key=key)['UploadId']
        target = {'Key': key, 'UploadId': upload_id}
        etag2 = etag(first.call('upload_part', **target, PartNumber=2, Body=part2_body))
        etag5 = etag(other.call('upload_part', **target, PartNumber=5, Body=b''))
        parts = [{'PartNumber': 2, 'ETag': etag2}, {'PartNumber': 5, 'ETag': etag5}]
        other.call('complete_multipart_upload', **target, MultipartUpload={'Parts': parts})
        for node in nodes:
            read(node.call('get_object', Key=key), part2_body)
            verify_part_read(node.call('head_object', Key=key, PartNumber=2, expected=206),
                             part2_body, 2, expected_status=206, expected_content_range=part2_range, head=True)
            verify_part_read(node.call('get_object', Key=key, PartNumber=2, expected=206),
                             part2_body, 2, expected_status=206, expected_content_range=part2_range)
            verify_part_read(node.call('head_object', Key=key, PartNumber=5, expected=200),
                             b'', 2, expected_status=200, expected_content_range=None, head=True)
            verify_part_read(node.call('get_object', Key=key, PartNumber=5, expected=200),
                             b'', 2, expected_status=200, expected_content_range=None)
            for missing in (1, 3, 999):
                reply = node.call('get_object', Key=key, PartNumber=missing, allow=(400, 416))
                expected_error(reply, (400, 'InvalidPart'), (400, 'InvalidPartNumber'),
                               (400, 'InvalidArgument'), (400, 'InvalidRequest'), (416, 'InvalidRange'))
        evidence.update(uploaded_parts=[2, 5], parts_count=2, part2_size=len(part2_body), part5_size=0,
                        part2_content_range=part2_range, sha256=checksum(part2_body))


def active_uploads(node, key, expected):
    page = node.call('list_multipart_uploads', Prefix=key)
    uploads = sorted((row['Key'], row['UploadId']) for row in page.get('Uploads', []))
    require(page.get('IsTruncated') is False and uploads == sorted((key, uid) for uid in expected),
            'missing or unexpected upload identity')


def same_key(nodes, seed, evidence):
    first, last = nodes[0], nodes[-1]
    key = 'same-key'
    original = put(first, key, b'original')
    created = race([(node, 'create_multipart_upload', {'Key': key, 'ChecksumAlgorithm': 'SHA256'})
                    for node in (first, last)])
    a, b = [dict(Key=key, UploadId=r['UploadId']) for r in created]
    require(a['UploadId'] and b['UploadId'] and a != b, 'reused upload ID')
    other_body = b'abort this upload'
    other_part = upload(first, b, 1, other_body)
    upload(last, a, 1, b'replace this part')
    rng = Random(seed)
    bodies = [rng.randbytes(16384 + i) for i in range(len(nodes))]
    replies = race([(node, 'upload_part', {**a, 'PartNumber': 1, 'Body': data, 'ChecksumSHA256': checksum(data)})
                    for node, data in zip(nodes, bodies)])
    candidates = [check_part(r, 1, data) for r, data in zip(replies, bodies)]
    part = first.call('list_parts', **a)['Parts'][0]
    matches = [i for i, candidate in enumerate(candidates) if candidate['ETag'] == part['ETag']]
    require(len(matches) == 1, 'replacement did not identify one acknowledged part')
    winner = matches[0]
    body, chosen = bodies[winner], candidates[winner]
    for node in nodes:
        active_uploads(node, key, [a['UploadId'], b['UploadId']])
        for task, data, receipt_part in ((a, body, chosen), (b, other_body, other_part)):
            verify_parts([node], task, [receipt_part], [data])
            read_part(node, task, 1, data, 'IN_PROGRESS', receipt_part['ETag'])
        verify_history(node, key, [original])
    last.call('abort_multipart_upload', **b, expected=204)
    expected_error(first.call('upload_part', **b, PartNumber=1, Body=b'late', allow=(404,)), (404, 'NoSuchUpload'))
    for node in nodes:
        expected_error(node.call('get_part', **b, PartNumber=1, allow=(404,)), (404, 'NoSuchUpload'))
        expected_error(node.call('list_parts', **b, allow=(404,)), (404, 'NoSuchUpload'))
        active_uploads(node, key, [a['UploadId']])
        verify_parts([node], a, [chosen], [body])
        verify_history(node, key, [original])
    completed = first.call('complete_multipart_upload', **a, MultipartUpload={'Parts': [chosen]})
    whole = receipt(completed, body, part_checksum([body]))
    for node in nodes:
        active_uploads(node, key, [])
        read_part(node, a, 1, body, 'COMPLETED', chosen['ETag'])
        verify_history(node, key, [original, whole])
    evidence.update(completed=a['UploadId'], aborted=b['UploadId'], winner=nodes[winner].endpoint,
                    versions=[original[0], whole[0]])


def copy_retry(nodes, source, seed, evidence):
    first, last = nodes[0], nodes[-1]
    key = 'joined'
    original = put(first, key, b'unchanged until completion')
    enable_versioning([source])
    bodies = [Random(seed).randbytes(5 * MIB), b'from second source']
    previous = put(source, 'external', bodies[0])
    put(source, 'external', b'later version')
    suffix = put(first, 'suffix', bodies[1])
    upload_id = first.call('create_multipart_upload', Key=key, ChecksumAlgorithm='SHA256')['UploadId']
    task = {'Key': key, 'UploadId': upload_id}
    external = {'Bucket': source.bucket, 'Key': 'external', 'VersionId': previous[0]}
    copied = last.call('upload_part_copy', **task, PartNumber=1, CopySource=external)
    require(copied.get('CopySourceVersionId') == previous[0], 'wrong source version on part copy')
    part = check_part(copied['CopyPartResult'], 1, bodies[0])
    source.call('delete_object', Key='external', VersionId=previous[0], expected=204)
    missing = {'Bucket': source.bucket, 'Key': 'absent'}
    expected_error(first.call('upload_part_copy', **task, PartNumber=1, CopySource=missing, allow=(404,)),
                   (404, 'NoSuchKey'))
    absent = {'PartNumber': 2, 'ETag': suffix[1], 'ChecksumSHA256': suffix[3]}
    failed = last.call('complete_multipart_upload', **task, MultipartUpload={'Parts': [part, absent]}, allow=(400,))
    expected_error(failed, (400, 'InvalidPart'))
    for node in nodes:
        verify_history(node, key, [original])
        active_uploads(node, key, [upload_id])
        verify_parts([node], task, [part], bodies[:1])
    second = {'Bucket': first.bucket, 'Key': 'suffix', 'VersionId': suffix[0]}
    copied = first.call('upload_part_copy', **task, PartNumber=2, CopySource=second)
    require(copied.get('CopySourceVersionId') == suffix[0], 'wrong second copy source')
    parts = [part, check_part(copied['CopyPartResult'], 2, bodies[1])]
    last.call('delete_object', Key='suffix', VersionId=suffix[0], expected=204)
    verify_parts(nodes, task, parts, bodies)
    completed = last.call('complete_multipart_upload', **task, MultipartUpload={'Parts': parts})
    joined = receipt(completed, b''.join(bodies), part_checksum(bodies))
    for node in nodes:
        active_uploads(node, key, [])
        read(node.call('get_object', Key=key), joined[2], identity=joined[0], tag=joined[1])
    replacement = put(first, key, b'single part replacement')
    for node in nodes:
        attributes(node, key, replacement, current=True)
        attrs = node.call('get_object_attributes', Key=key, VersionId=joined[0],
                          ObjectAttributes=['ETag', 'Checksum', 'ObjectParts', 'ObjectSize'])
        verify_attributes(attrs, bodies, joined)
        read(node.call('get_object', Key=key, VersionId=joined[0]), joined[2], identity=joined[0], tag=joined[1])
    evidence.update(completed=upload_id, versions=[original[0], joined[0], replacement[0]],
                    sources=[previous[0], suffix[0]])


def isolation(nodes, args, check):
    enable_versioning(nodes)
    with check('multipart-isolation/same-key') as evidence:
        same_key(nodes, args.seed, evidence)
    with check('multipart-isolation/copy-retry') as evidence, secondary(nodes[0], args.region, evidence) as source:
        copy_retry(nodes, source, args.seed, evidence)
