"""Four-node checks for the RustFS kv-cache bucket engine."""

from contextlib import contextmanager
import json
import struct

from protocol.cross_node import OWNER, require
from protocol.s3 import extensions
from protocol.s3.fixture import checksum, describe, expected_error, status

HEADER = 'x-rustfs-bucket-engine'
OP = 'x-rustfs-engine-op'
KEYS = [f'prompt/page-{i}' for i in range(4)]
VALUES = [b'first', b'second', b'third page', b'last']
PHASES = {
    'empty': (0, [False] * 4),
    'filled': (4, [True] * 4),
    'gap': (1, [True, False, True, True]),
    'restored': (4, [True] * 4),
}


def create(node, region):
    """Bind the engine before SigV4 and verify the signed header at the transport."""
    def bind(request, **kwargs):
        request.headers[HEADER] = 'kv-cache'

    def verify(request, **kwargs):
        signed = request.headers['Authorization'].split(b'SignedHeaders=')[1].split(b',')[0].split(b';')
        require(request.headers.get(HEADER) == b'kv-cache' and HEADER.encode() in signed,
                'missing signed kv-cache binding')
        node.local.record['engine'] = 'kv-cache'

    events = node.client.meta.events
    events.register('before-sign.s3.CreateBucket', bind)
    events.register_first('before-send.s3.CreateBucket', verify)
    try:
        config = {} if region == 'us-east-1' else {'CreateBucketConfiguration': {'LocationConstraint': region}}
        node.call('create_bucket', **config)
    finally:
        events.unregister('before-sign.s3.CreateBucket', bind)
        events.unregister('before-send.s3.CreateBucket', verify)


@contextmanager
def owned_bucket(node, result, region, *, lock=False, keys=KEYS):
    """Engine buckets support single-key deletion and have no version inventory."""
    require(not lock and status(node.call('head_bucket', allow=(404,))) == 404, 'expected a fresh cache bucket')
    result['cleanup'] = 'unresolved'
    create(node, region)
    expected_error(node.call('get_bucket_tagging', allow=(404,)), (404, 'NoSuchTagSet'))
    listing = node.call('list_objects_v2', MaxKeys=1)
    require(listing.get('IsTruncated') is False and listing.get('KeyCount') == 0 and not listing.get('Contents'),
            'cache bucket already contains data')
    tags = [{'Key': OWNER, 'Value': result['run_id']}]
    claimed = None
    try:
        node.call('put_bucket_tagging', Tagging={'TagSet': tags})
        claimed = node.call('get_bucket_tagging')['TagSet'] == tags
        require(claimed, 'cache bucket ownership mismatch')
        yield node
    finally:
        # A lost tagging response can leave an owned, empty bucket.
        # An explicit mismatch forbids all further mutations.
        if claimed is not False:
            try:
                require(node.call('get_bucket_tagging')['TagSet'] == tags, 'cache bucket ownership mismatch')
                if claimed:
                    for key in keys:
                        node.call('delete_object', Key=key, expected=204)
                node.call('delete_bucket', expected=204)
                require(status(node.call('head_bucket', allow=(404,))) == 404, 'cache bucket remains after deletion')
                result['cleanup'] = 'passed'
            except Exception as exc:
                result.update(cleanup='failed', cleanup_error=describe(exc))


def payload(operation, keys=KEYS, values=VALUES):
    if operation != 'batch-write':
        return json.dumps({'keys': keys}, separators=(',', ':')).encode()
    items = [{'key': k, 'size': len(v)} for k, v in zip(keys, values, strict=True)]
    header = json.dumps({'items': items}, separators=(',', ':')).encode()
    return struct.pack('<I', len(header)) + header + b''.join(values)


def decode_read(response, keys=KEYS):
    data = response.content
    require(len(data) >= 4, 'missing batch-read header length')
    start = 4 + struct.unpack_from('<I', data)[0]
    require(start <= len(data), 'truncated batch-read header')
    sizes = json.loads(data[4:start])['sizes']
    require(isinstance(sizes, list) and len(sizes) == len(keys), 'wrong batch-read item count')
    hashes = []
    for size in sizes:
        if size is None:
            hashes.append(None)
            continue
        require(type(size) is int and 0 <= size <= len(data) - start, 'invalid batch-read size')
        hashes.append(checksum(data[start:start + size]))
        start += size
    require(start == len(data), 'trailing batch-read data')
    return {'sizes': sizes, 'sha256': hashes}


def decode_prefix(response, keys=KEYS):
    reply = json.loads(response.content)
    hits, present = reply['hits'], reply['present']
    header = response.headers.get('x-rustfs-engine-hits')
    require(type(hits) is int and isinstance(present, list) and len(present) == len(keys)
            and all(type(v) is bool for v in present) and isinstance(header, str) and header.isdecimal(),
            'invalid prefix-query result')
    return {'hits': hits, 'present': present, 'header_hits': header}


def decode_write(response):
    items = json.loads(response.content)['results']
    require(isinstance(items, list) and len(items) == len(KEYS), 'wrong batch-write item count')
    results = [item['result'] for item in items]
    require(all(value in ('written', 'exists', 'cache-full', 'error') for value in results),
            'invalid batch-write result')
    return {'results': results}


def expected(phase, operation):
    hits, present = PHASES[phase]
    if operation == 'prefix-query':
        return {'hits': hits, 'present': present, 'header_hits': str(hits)}
    if operation == 'batch-write':
        return {'results': ['written'] * 4 if phase == 'filled' else ['exists', 'written', 'exists', 'exists']}
    return {'sizes': [len(v) if p else None for v, p in zip(VALUES, present, strict=True)],
            'sha256': [checksum(v) if p else None for v, p in zip(VALUES, present, strict=True)]}


def operation(node, phase, name):
    decoder = {'prefix-query': decode_prefix, 'batch-read': decode_read, 'batch-write': decode_write}[name]
    content_type = 'application/octet-stream' if name == 'batch-write' else 'application/json'
    result = extensions.request(node, extensions.ENGINE, {OP: name}, body=payload(name),
                                content_type=content_type, decode=decoder)
    for key, value in expected(phase, name).items():
        require(result[key] == value, f'{phase} {name} {key} mismatch')
    return result


def run(nodes, args, check):
    for phase in PHASES:
        with check(f'kv-cache/{phase}') as row:
            if phase == 'filled':
                operation(nodes[0], phase, 'batch-write')
            elif phase == 'gap':
                nodes[1].call('delete_object', Key=KEYS[1], expected=204)
            elif phase == 'restored':
                operation(nodes[2], phase, 'batch-write')
            for node in nodes:
                prefix = operation(node, phase, 'prefix-query')
                operation(node, phase, 'batch-read')
            if phase == 'gap':
                # A rejected write must not fill the gap. The signed restore must still write exactly that page.
                for node in nodes:
                    for name, mime in [('prefix-query', 'application/json'), ('batch-write', 'application/octet-stream')]:
                        extensions.request(node, extensions.ENGINE, {OP: name}, body=payload(name),
                                           content_type=mime, anonymous=True)
            row.update(hits=prefix['hits'], present=prefix['present'])
        if row['status'] != 'passed':
            break


def same_json(actual, expected_value):
    # JSON distinguishes a boolean presence marker from an integer hit count.
    return json.dumps(actual, sort_keys=True) == json.dumps(expected_value, sort_keys=True)


def cleanup_receipts(report, requests, bucket_call, *, keys=KEYS):
    checks, bucket = report['checks'], report['bucket']
    if (len(report['endpoints']) != 4 or report['requests'] != len(requests)
            or bucket != 'qualification-' + report['run_id'] or report['cleanup'] != 'passed'
            or checks[0]['request_start'] != 6 or requests[1]['engine'] != 'kv-cache'):
        return False
    previous = 0
    for r in requests:
        if (r['run_id'] != report['run_id'] or r['case'] != report['case'] or r['retries'] != 0
                or not previous <= r['sent_ns'] <= r['finished_ns']):
            return False
        previous = r['finished_ns']
    owner = [checksum(report['run_id'].encode())]
    listing = requests[3]
    tail = requests[checks[-1]['request_end']:]
    return (bucket_call(requests[2], 'get_bucket_tagging', 'GET', 404) and requests[2]['owner_sha256'] == []
            and bucket_call(listing, 'list_objects_v2', 'GET') and listing['params'] == {'Bucket': bucket, 'MaxKeys': 1}
            and same_json(listing['response'], {'IsTruncated': False, 'KeyCount': 0, 'entries': 0})
            and bucket_call(requests[4], 'put_bucket_tagging', 'PUT') and requests[4]['owner_sha256'] == owner
            and bucket_call(requests[5], 'get_bucket_tagging', 'GET') and requests[5]['owner_sha256'] == owner
            and len(tail) == len(keys) + 3 and bucket_call(tail[0], 'get_bucket_tagging', 'GET')
            and tail[0]['owner_sha256'] == owner
            and all(bucket_call(r, 'delete_object', 'DELETE', 204, key=k)
                    and r['params'] == {'Bucket': bucket, 'Key': k} for r, k in zip(tail[1:-2], keys, strict=True))
            and bucket_call(tail[-2], 'delete_bucket', 'DELETE', 204)
            and bucket_call(tail[-1], 'head_bucket', 'HEAD', 404))


def check_receipts(data, row, calls):
    phase = row['name'].partition('/')[2]
    nodes, bucket = data['endpoints'], data['bucket']
    if len(nodes) != 4 or not same_json([row['hits'], row['present']], PHASES[phase]):
        return False

    def engine(r, node, name):
        return (r['operation'] == extensions.ENGINE and r['method'] == 'POST' and r['http_status'] == 200
                and r['endpoint'] == node and r['path'] == '/' + bucket and r['outcome'] == 'acknowledged'
                and same_json(r['params'], {'Bucket': bucket, 'Anonymous': False, OP: name})
                and r['body_sha256'] == checksum(payload(name)) and same_json(r['response'], expected(phase, name)))

    if phase != 'empty':
        change, calls = calls[0], calls[1:]
        if phase == 'gap':
            if (change['operation'] != 'delete_object' or change['method'] != 'DELETE' or change['http_status'] != 204
                    or change['endpoint'] != nodes[1] or change['path'] != f'/{bucket}/{KEYS[1]}'
                    or change['params'] != {'Bucket': bucket, 'Key': KEYS[1]}):
                return False
        elif not engine(change, nodes[0] if phase == 'filled' else nodes[2], 'batch-write'):
            return False
    if phase == 'gap':
        calls, denied = calls[:2 * len(nodes)], calls[2 * len(nodes):]
        if len(denied) != 2 * len(nodes):
            return False
        for i, r in enumerate(denied):
            name = ('prefix-query', 'batch-write')[i % 2]
            if not (r['operation'] == extensions.ENGINE and r['method'] == 'POST' and r['http_status'] == 403
                    and r['code'] == 'AccessDenied' and r['outcome'] == 'rejected' and r['endpoint'] == nodes[i // 2]
                    and r['path'] == '/' + bucket and r['body_sha256'] == checksum(payload(name))
                    and same_json(r['params'], {'Bucket': bucket, 'Anonymous': True, OP: name})
                    and list(r['response']) == ['body_sha256'] and r['response']['body_sha256']):
                return False
    return (len(calls) == 2 * len(nodes)
            and all(engine(calls[2 * i], node, 'prefix-query') and engine(calls[2 * i + 1], node, 'batch-read')
                    for i, node in enumerate(nodes)))
