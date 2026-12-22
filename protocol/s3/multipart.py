"""Multipart transitions and cross-part reads through different S3 clients."""

from random import Random

from protocol.cross_node import require
from protocol.s3.conditional import enable_versioning, part_checksum, prepare_part, receipt, verify_history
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
    require(reply['VersionId'] == identity and reply['ETag'].strip('"') == tag.strip('"')
            and reply['ObjectSize'] == len(data) and reply['Checksum']['ChecksumSHA256'] == digest,
            'object attributes differ from completion')
    parts = reply['ObjectParts']
    rows = [(p['PartNumber'], p['Size'], p['ChecksumSHA256']) for p in parts['Parts']]
    require(parts['TotalPartsCount'] == len(bodies) and parts.get('IsTruncated') is False
            and rows == [(i + 1, len(body), checksum(body)) for i, body in enumerate(bodies)],
            'GetObjectAttributes part inventory mismatch')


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
