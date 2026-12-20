"""Replay conditional S3 receipts against the seeded writers and the version observations."""

from random import Random

from protocol.cross_node import require
from protocol.s3.conditional import part_checksum, receipt, resolve
from protocol.s3.fixture import checksum, etag, expected_error

MODES = ('create', 'match', 'complete', 'delete', 'lost-put', 'lost-complete')


def conditional_receipts(data, row, calls):
    key, bucket = row['name'], data['bucket']
    _, index, mode = key.split('/')
    nodes = data['endpoints']
    offset = int(index) % len(nodes)
    readers = nodes[offset:] + nodes[:offset]
    participants = readers[:2] if mode == 'delete' else readers
    lost = mode.startswith('lost-')
    multipart = mode in ('complete', 'lost-complete')
    seed = data['seed'] + int(index)
    if row['participants'] != participants or row['seed'] != seed or 'observations' in row:
        return False

    # All six checks share one random stream within a round.
    rng = Random(seed)
    for current in MODES:
        original = rng.randbytes(512) if current in ('match', 'complete', 'delete') else None
        count = 2 if current == 'delete' else len(nodes)
        payloads = ([rng.randbytes(2048)] if current.startswith('lost-') else
                    [rng.randbytes(4096 + i) for i in range(count)])
        if current == mode:
            break

    def check(r, node, op, method, status=200, **params):
        path = '/' + bucket
        if op != 'list_object_versions':
            path += '/' + key
            params['Key'] = key
        require(r['operation'] == op and r['endpoint'] == node and r['method'] == method and r['path'] == path
                and r['params'] == dict(Bucket=bucket, **params)
                and (status is None or r['http_status'] == status), 'conditional request differs')
        if op in ('put_object', 'upload_part'):
            require(r['body_sha256'] == params['ChecksumSHA256'], 'conditional content differs')
        return dict(r['response'], ResponseMetadata={'HTTPStatusCode': r['http_status']}, Error={'Code': r['code']})

    history, condition = [], {'IfNoneMatch': '*'}
    first = readers[0]
    if original is not None:
        base = check(calls[0], first, 'put_object', 'PUT', ChecksumSHA256=checksum(original))
        history.append(receipt(base, original))
        condition = {'IfMatch': etag(base)}
    if multipart:
        init, part = calls[len(history):len(history)+2]
        upload = check(init, first, 'create_multipart_upload', 'POST')['UploadId']
        digest = checksum(payloads[0])
        uploaded = check(part, first, 'upload_part', 'PUT', UploadId=upload, PartNumber=1, ChecksumSHA256=digest)
        if not upload or uploaded['ChecksumSHA256'] != digest:
            return False
        parts = {'Parts': [dict(PartNumber=1, ETag=etag(uploaded), ChecksumSHA256=digest)]}

    def write(r, i, node):
        if mode == 'delete' and i == 1:
            return check(r, node, 'delete_object', 'DELETE', 204)
        if multipart and i == 0:
            return check(r, node, 'complete_multipart_upload', 'POST', None, UploadId=upload,
                         MultipartUpload=parts, **({} if lost else condition))
        return check(r, node, 'put_object', 'PUT', None, ChecksumSHA256=checksum(payloads[i]), **condition)

    start = len(history) + (2 if multipart else 0)
    writers = readers[:1] if lost else participants
    stop = start + len(writers)
    race = calls[start:stop]
    # Journal order follows completion. Each concurrent writer must have been in flight
    # before the first response, while setup, reads and optional retry are sequential.
    if any(type(r[k]) is not int for r in calls for k in ('sent_ns', 'finished_ns')):
        return False
    if any(r['sent_ns'] >= r['finished_ns'] for r in calls):
        return False
    if max(r['sent_ns'] for r in race) >= min(r['finished_ns'] for r in race):
        return False
    if ((start and calls[start - 1]['finished_ns'] > min(r['sent_ns'] for r in race))
            or max(r['finished_ns'] for r in race) > calls[stop]['sent_ns']
            or any(a['finished_ns'] > b['sent_ns'] for phase in (calls[:start], calls[stop:])
                   for a, b in zip(phase, phase[1:]))):
        return False
    by_node = {r['endpoint']: r for r in race}
    results = [write(by_node[node], i, node) for i, node in enumerate(writers)]
    responses = [by_node[node]['http_status'] for node in writers]
    winners, marker = resolve('complete' if multipart else mode, results, payloads)
    history.extend(winners)
    ids = [item[0] for item in history]
    if (ids != row['versions'] or len(ids) != len(set(ids)) or marker in ids
            or row.get('marker') != marker or lost and row['verified_before_retry'] is not True):
        return False

    remaining = iter(calls[stop:])
    for attempt in range(2 if lost else 1):
        if attempt:
            retry = next(remaining)
            result = write(retry, 0, readers[1])
            responses.append(retry['http_status'])
            if multipart:
                if retry['http_status'] != 200 or receipt(result, payloads[0], part_checksum(payloads)) != history[0]:
                    return False
            else:
                expected_error(result, (412, 'PreconditionFailed'))
        for node in readers:
            check(next(remaining), node, 'list_object_versions', 'GET', Prefix=key)
            for identity, tag, body, digest in reversed(history):
                reply = check(next(remaining), node, 'get_object', 'GET', VersionId=identity)
                if reply['ContentLength'] != len(body) or receipt(reply, body, digest) != (identity, tag, body, digest):
                    return False
            if marker:
                expected_error(check(next(remaining), node, 'get_object', 'GET', 404), (404, 'NoSuchKey'))
            else:
                latest = check(next(remaining), node, 'get_object', 'GET')
                identity, tag, body, digest = history[-1]
                if latest['ContentLength'] != len(body) or receipt(latest, body, digest) != history[-1]:
                    return False
    return row['responses'] == responses and next(remaining, None) is None
