"""Probe hard bucket quota enforcement on four independent S3 clients."""

import json
import os
import re
import time
from urllib.parse import urlsplit

from protocol import bucket_quota
from protocol.cross_node import require
from protocol.s3.fixture import checksum, etag


LIMIT = 1024 * 1024
QUARTER = LIMIT // 4
REFUSAL = (400, 'InvalidRequest')


def admin(flow, method, resource='quota', *, etag=None, limit=None):
    stats = resource == 'quota-stats'
    historical = flow.calls is not None and 'quota_admin' not in flow.row
    if historical:
        endpoint = flow.endpoints[0]
        path = f'/rustfs/admin/v3/{resource}/{flow.bucket}'
        payload = {'quota': limit, 'quota_type': 'HARD'} if method == 'PUT' else None
    else:
        endpoint = bucket_quota.listener(flow.row['quota_admin'], flow.endpoints)
        path, payload = bucket_quota.request(flow.bucket, method, stats=stats, etag=etag, limit=limit)
    body = json.dumps(payload).encode() if payload is not None else b''
    expected = dict(endpoint=endpoint, method=method, path=path, body_sha256=checksum(body))
    if flow.calls is None:
        from protocol.oidc.access import signed

        record = dict(expected, sent_ns=time.monotonic_ns())
        flow.row.setdefault('probes', []).append(record)
        with signed(endpoint, flow.region, method, path, payload=payload) as response:
            request = response.request
            require(request.url == endpoint + path and request.method == method and (request.body or b'') == body,
                    'unexpected quota request')
            record.update(finished_ns=time.monotonic_ns(), http_status=response.status_code,
                          signed=request.headers.get('Authorization', '').startswith('AWS4-HMAC-SHA256 '))
            if response.status_code == 200:
                reply = response.json()
                record['response'] = bucket_quota.observe(reply, flow.bucket, stats)
    else:
        record = next(flow.probes)
    require(all(record[k] == v for k, v in expected.items()) and record['signed'] is True
            and flow.previous <= record['sent_ns'] < record['finished_ns'], 'invalid quota request evidence')
    flow.previous = record['finished_ns']
    status = record['http_status']
    if status == 503 and (method in ('PUT', 'PATCH') or stats):
        return None
    require(status == 200, f'{method} {resource} returned HTTP {status}')
    if historical:
        fields = {'bucket', 'quota_limit', 'current_usage', 'remaining_quota'} if stats else {'bucket', 'quota', 'quota_type'}
        reply = record['response']
        require(set(reply) == fields and reply['bucket'] == flow.bucket, 'wrong historical quota resource')
        return reply
    return bucket_quota.verify(record['response'], flow.bucket, stats)


def configure(flow, limit):
    historical = flow.calls is not None and 'quota_admin' not in flow.row
    etag = None if historical else admin(flow, 'GET')['etag']
    if limit is None:
        result = admin(flow, 'DELETE' if historical else 'POST', etag=etag)
    else:
        for _ in range(31):
            result = admin(flow, 'PUT' if historical else 'PATCH', etag=etag, limit=limit)
            if result is not None:
                break
            if flow.calls is None:
                time.sleep(1)
        require(result is not None, 'quota service unavailable')
    for receipt in (result, admin(flow, 'GET')):
        require(receipt['quota'] == limit and receipt['quota_type'] == ('HARD' if limit or historical else 'UNLIMITED'),
                'wrong hard quota configuration')


def usage(flow, expected):
    for _ in range(121):
        stats = admin(flow, 'GET', 'quota-stats')
        if stats is not None:
            used = stats['current_usage']
            require(stats['quota_limit'] == LIMIT and (used is None or type(used) is int and 0 <= used <= LIMIT),
                    'invalid usage or hard limit')
            if used == expected:
                require(type(stats['remaining_quota']) is int and stats['remaining_quota'] == LIMIT - used,
                        'remaining quota differs from object inventory')
                return
        if flow.calls is None:
            time.sleep(.25)
    require(False, f'quota usage did not reach {expected} bytes')


def rejected(result):
    require((result['http'], result['code']) == REFUSAL and result.get('quota_exceeded') is True,
            'expected a hard quota refusal')


def initial_put(flow, node, key, body):
    # A new quota revision can schedule its first ledger scan on the first PUT.
    for _ in range(46):
        result = flow.call(node, 'put_object', Key=key, Body=body, allow=(503,))
        if result['http'] == 200:
            return etag(result)
        require((result['http'], result['code']) == (503, 'SlowDown'), 'unexpected initial quota response')
        flow.call((node + 1) % 4, 'get_object', Key=key, error=(404, 'NoSuchKey'))
        if flow.calls is None:
            time.sleep(1)
    require(False, 'quota admission did not become ready')


def after_release(flow, node, op, **params):
    # RustFS may conservatively retain deleted bytes until its next quota reconciliation.
    for _ in range(46):
        result = flow.call(node, op, allow=(400,), **params)
        if result['http'] == 200:
            return result
        rejected(result)
        if flow.calls is None:
            time.sleep(1)
    require(False, f'{op} still refused after releasing quota')


def inventory(flow, objects, absent=()):
    expected = sorted((key, len(body), tag) for key, (body, tag) in objects.items())
    for i in flow.indices:
        page = flow.call(i, 'list_objects_v2')
        require(page['IsTruncated'] is False and page['KeyCount'] == len(expected)
                and [(r['Key'], r['Size'], etag(r)) for r in page.get('Contents', [])] == expected,
                'quota inventory differs from acknowledged writes')
        for key, (body, tag) in objects.items():
            head = flow.call(i, 'head_object', Key=key)
            require(head['ContentLength'] == len(body) and etag(head) == tag, 'quota changed object metadata')
            flow.read(i, key, body, tag=tag)
        for key in absent:
            flow.call(i, 'get_object', Key=key, error=(404, 'NoSuchKey'))


def remove(flow, *keys):
    result = flow.call(3, 'delete_objects', Delete={'Objects': [{'Key': key} for key in keys]})
    require(not result.get('Errors') and sorted(x['Key'] for x in result['Deleted']) == sorted(keys),
            'batch removal incomplete')
    inventory(flow, {}, absent=keys)


def limits(flow):
    old, filler = b'o' * QUARTER, b'f' * (3 * QUARTER)
    original = initial_put(flow, 0, 'original', old)
    large = etag(flow.call(1, 'put_object', Key='filler', Body=filler))
    usage(flow, LIMIT)
    rejected(flow.call(2, 'put_object', Key='overflow', Body=b'x', error=REFUSAL))
    rejected(flow.call(3, 'put_object', Key='original', Body=old + b'x', error=REFUSAL))
    source = {'Bucket': flow.bucket, 'Key': 'filler'}
    for destination in ('extra-copy', 'original'):
        rejected(flow.call(1, 'copy_object', Key=destination, CopySource=source, error=REFUSAL))
    inventory(flow, {'original': (old, original), 'filler': (filler, large)}, ('overflow', 'extra-copy'))
    usage(flow, LIMIT)
    flow.call(2, 'delete_object', Key='filler', expected=204)
    copied = after_release(flow, 3, 'copy_object', Key='extra-copy', CopySource={'Bucket': flow.bucket, 'Key': 'original'})
    inventory(flow, {'original': (old, original), 'extra-copy': (old, etag(copied['CopyObjectResult']))}, ('filler',))
    usage(flow, 2 * QUARTER)
    remove(flow, 'original', 'extra-copy')
    new = b'r' * LIMIT
    tag = etag(after_release(flow, 2, 'put_object', Key='restored', Body=new))
    inventory(flow, {'restored': (new, tag)})
    usage(flow, LIMIT)
    flow.call(0, 'delete_object', Key='restored', expected=204)
    inventory(flow, {}, ('restored',))


def race(flow):
    seed = b's' * (LIMIT // 2)
    base = initial_put(flow, 0, 'base', seed)
    usage(flow, len(seed))
    data = {f'writer-{i}': bytes([i]) * len(seed) for i in flow.indices}
    results = flow.parallel(*[(i, 'put_object', dict(Key=name, Body=body, allow=(400,)))
                              for i, (name, body) in enumerate(data.items())])
    winners, losers = {}, []
    for name, result in zip(data, results, strict=True):
        if result['http'] == 200:
            winners[name] = (data[name], etag(result))
        else:
            rejected(result)
            losers.append(name)
    require(len(winners) == 1 and len(losers) == 3, f'quota admitted {len(winners)} simultaneous writers')
    inventory(flow, {'base': (seed, base), **winners}, losers)
    usage(flow, LIMIT)
    winner = next(iter(winners))
    flow.call(2, 'delete_object', Key=winner, expected=204)
    retry = losers[0]
    tag = etag(after_release(flow, 1, 'put_object', Key=retry, Body=data[retry]))
    inventory(flow, {'base': (seed, base), retry: (data[retry], tag)}, [winner, *losers[1:]])
    usage(flow, LIMIT)
    remove(flow, 'base', retry)


def multipart(flow):
    from protocol.s3.cycles import upload_start, verify_uploads

    seed = b's' * QUARTER
    tag = initial_put(flow, 1, 'seed', seed)
    filler = etag(flow.call(2, 'put_object', Key='temporary', Body=seed))
    usage(flow, 2 * QUARTER)
    body = b'p' * (3 * QUARTER)
    task = upload_start(flow, 'multipart', 3)
    part = flow.call(0, 'upload_part', **task, PartNumber=1, Body=body, ChecksumSHA256=checksum(body))
    require(part['ChecksumSHA256'] == checksum(body), 'wrong staged checksum')
    manifest = {'Parts': [dict(PartNumber=1, ETag=etag(part), ChecksumSHA256=checksum(body))]}
    rejected(flow.call(1, 'complete_multipart_upload', **task, MultipartUpload=manifest, error=REFUSAL))
    inventory(flow, {'seed': (seed, tag), 'temporary': (seed, filler)}, ('multipart',))
    verify_uploads(flow, 'multipart', [task])
    saved = flow.call(2, 'list_parts', **task)
    require(saved['IsTruncated'] is False and saved['Parts'] == [dict(PartNumber=1, ETag=etag(part), Size=len(body))],
            'quota rejection changed staged part')
    staged = flow.call(3, 'get_part', **task, PartNumber=1, ChecksumMode='ENABLED')
    require(staged['body_sha256'] == checksum(body) and etag(staged) == etag(part), 'staged bytes changed')
    flow.call(2, 'delete_object', Key='temporary', expected=204)
    completed = after_release(flow, 3, 'complete_multipart_upload', **task, MultipartUpload=manifest)
    verify_uploads(flow, 'multipart', [])
    inventory(flow, {'seed': (seed, tag), 'multipart': (body, etag(completed))}, ('temporary',))
    usage(flow, LIMIT)
    remove(flow, 'seed', 'multipart')


def management_origin(endpoints):
    origin = os.environ.get('S3CHAOS_RUSTFS_ADMIN_ENDPOINT')
    if not origin:
        require(endpoints[0] == 'http://127.0.0.1:9000', 'set S3CHAOS_RUSTFS_ADMIN_ENDPOINT for this listener')
        origin = 'http://127.0.0.1:9001'
    return bucket_quota.listener(origin, endpoints)


def run(flow, step):
    require(len(flow.endpoints) == 4 and urlsplit(flow.endpoints[0]).hostname == '127.0.0.1'
            and re.fullmatch('qualification-[a-f0-9]{32}', flow.bucket),
            'quota-cycle requires four nodes, a loopback first node and an owned bucket')
    if flow.calls is None:
        flow.row['quota_admin'] = management_origin(flow.endpoints)
    try:
        configure(flow, LIMIT)
        {'limits': limits, 'race': race, 'multipart': multipart}[step](flow)
    finally:
        configure(flow, None)
    return []
