"""Check the subcases and request ranges recorded by each S3 worker."""

from random import Random
from urllib.parse import quote, urlsplit

from protocol.cross_node import SmokeFailure, origins
from protocol.s3.clients import CLIENTS
from protocol.s3.fixture import checksum
from protocol.s3.objects import BOUNDARY_KEY, OBJECT_CASES

CHECKS = {
    'bucket': 'identity cors website accelerate payment notification logging access lifecycle replication-absent tag-removal',
    'multipart': 'complete active-inventory active-read completed-read boundaries',
    'objects': 'empty escaped boundary stream key-too-long conditions copy tags-and-acl restore-and-torrent',
    'versioning': 'markers suspended concurrent-read-delete',
    'listing': 'ordered mutation',
    'retention': 'batch governance',
    'expiry': 'current',
    'presign': 'url post',
    'virtual': 'round-trip',
    'select': 'csv',
}


def check_names(data):
    case = data['case'].removeprefix('s3-')
    if case in ('multipart-race', 'conditional', 'bucket-race'):
        rounds = data['rounds']
        if type(rounds) is not int or not 0 < rounds <= len(data['checks']):
            return []
        if case == 'conditional':
            modes = ('create', 'match', 'complete', 'delete', 'lost-put', 'lost-complete')
            return [f'conditional/{i}/{mode}' for i in range(rounds) for mode in modes]
        if case == 'multipart-race':
            return [f'complete-abort/{i}/key' for i in range(rounds)]
        return [f'bucket-race/{i}' for i in range(rounds)]
    if case == 'clients':
        return ['clients/' + client for client in CLIENTS]
    if case in ('encryption', 'kms', 'sse-c'):
        return ['encryption/' + case]
    if case == 'listing-large':
        case = 'listing'
    names = [f'{case}/{sub}' for sub in CHECKS[case].split()]
    if case == 'expiry' and data.get('observe_noncurrent'):
        names.append('expiry/noncurrent-and-incomplete')
    return names


def cleanup_receipts(report, requests, remove):
    """The fixture removes one small version inventory and independently confirms bucket deletion."""
    setup, tail = requests[:3], requests[-7:]
    return ('cleanup_error' not in report and tail[3] is remove
            and all(r['code'] in ('404', 'NotFound', 'NoSuchBucket') and r['outcome'] == 'rejected'
                    for r in (setup[0], tail[-1]))
            and all(r['outcome'] == 'acknowledged' for r in setup[1:])
            and [(r['operation'], r['method'], r['http_status']) for r in setup] == [
                ('head_bucket', 'HEAD', 404), ('create_bucket', 'PUT', 200), ('put_bucket_tagging', 'PUT', 200)]
            and all(r['params']['Bucket'] == report['bucket'] and r['path'] == '/' + report['bucket']
                    and r['endpoint'] == report['endpoints'][0] for r in setup + tail)
            and [(r['operation'], r['method'], r['http_status']) for r in tail] == [
                ('get_bucket_tagging', 'GET', 200), ('list_multipart_uploads', 'GET', 200),
                ('list_object_versions', 'GET', 200), ('delete_objects', 'POST', 200),
                ('list_object_versions', 'GET', 200), ('delete_bucket', 'DELETE', 204),
                ('head_bucket', 'HEAD', 404)]
            and all(r['outcome'] == 'acknowledged' for r in tail[:-1]) and tail[-1]['outcome'] == 'rejected')


def client_readback(data, row, calls):
    client = row['client']
    bucket = data['bucket']
    key = f'interoperability/{client}'
    payload = f'{bucket}/{client}/payload'.encode()
    return (row['name'] == 'clients/' + client and row['exit_code'] == 0 and row['sha256'] == checksum(payload)
            and [r['endpoint'] for r in calls] == data['endpoints']
            and all(r['operation'] == 'get_object' and r['method'] == 'GET'
                    and r['params'] == {'Bucket': bucket, 'Key': key} and r['path'] == f'/{bucket}/{key}'
                    and r['http_status'] == 200 and r['outcome'] == 'acknowledged'
                    and r['response']['ContentLength'] == len(payload) and r['response']['ETag'] for r in calls))


def object_round_trip(data, row, calls):
    nodes, bucket = data['endpoints'], data['bucket']
    first = nodes[0]
    host = urlsplit(first).netloc
    virtual = data['case'] == 's3-virtual'
    key = 'style/data' if virtual else 'encrypted'

    def receipt(r, endpoint, method, body, tag, *, hosted=False):
        return (r['endpoint'] == endpoint and r['method'] == method
                and r['operation'] == ('put_object' if method == 'PUT' else 'get_object')
                and r['params'] == {'Bucket': bucket, 'Key': key}
                and r['host'] == (f'{bucket}.{host}' if hosted else urlsplit(endpoint).netloc)
                and r['path'] == ('/' + key if hosted else f'/{bucket}/{key}')
                and r['http_status'] == 200 and r['outcome'] == 'acknowledged'
                and tag and r['response']['ETag'] == tag
                and (r['body_sha256'] == checksum(body) if method == 'PUT' else r['response']['ContentLength'] == len(body)))

    if virtual:
        if len(calls) != 4 or row['host'] != f'{bucket}.{host}':
            return False
        for write, read, body, hosted in [(calls[0], calls[1], b'virtual', True), (calls[2], calls[3], b'path', False)]:
            tag = write['response']['ETag']
            if not (receipt(write, first, 'PUT', body, tag, hosted=hosted)
                    and receipt(read, first, 'GET', body, tag, hosted=not hosted)):
                return False
        return True
    if len(calls) != len(nodes) + 2 or not all(n.startswith('https://') for n in nodes):
        return False
    body, tag = b'round trip after server-side encryption', row['etag']
    denied = calls[1]
    return (receipt(calls[0], first, 'PUT', body, tag)
            and denied['endpoint'] == nodes[-1] and denied['method'] == 'GET' and denied['operation'] == 'get_object'
            and denied['params'] == {'Bucket': bucket, 'Key': key} and denied['path'] == f'/{bucket}/{key}'
            and denied['http_status'] == 400 and denied['code'] == 'InvalidRequest' and denied['outcome'] == 'rejected'
            and all(receipt(r, n, 'GET', body, tag) for r, n in zip(calls[2:], nodes)))


def check_nodes(data, row, calls):
    nodes, name = data['endpoints'], row['name']
    first, last = nodes[0], nodes[-1]

    def endpoints(op):
        return [r['endpoint'] for r in calls if r['operation'] == op]

    if name in ('objects/conditions', 'objects/restore-and-torrent'):
        bucket = data['bucket']
        if name == 'objects/conditions':
            expected = [('put_object', 'PUT', 200)] + [('get_object', 'GET', code)
                                                      for code in (304, 412, 416, 206, 206, 206, 200, 200)]
            targets = [first] + [last] * 8
            keys = ['conditions'] * 7 + ['large/data', 'conditions']
        else:
            expected = [('put_object', 'PUT', 200), ('restore_object', 'POST', 403),
                        ('get_object_torrent', 'GET', 404), ('get_object', 'GET', 200)]
            targets = [first, last, first, last]
            keys = ['standard'] * 4
        if ([(r['operation'], r['method'], r['http_status']) for r in calls] != expected
                or [r['endpoint'] for r in calls] != targets
                or any(r['params']['Bucket'] != bucket or r['params']['Key'] != k or r['path'] != f'/{bucket}/{k}'
                       for r, k in zip(calls, keys))):
            return False
        tag = calls[0]['response']['ETag']
        if not tag or calls[-1]['response']['ETag'] != tag:
            return False
        if name == 'objects/conditions':
            return ([r['response']['ContentLength'] for r in calls[4:]] == [1, 2, 3, OBJECT_CASES['objects/stream'][1], 7]
                    and all(r['response']['ETag'] == tag for r in calls[4:7])
                    and calls[1]['params']['IfNoneMatch'] == calls[0]['response']['ETag']
                    and calls[2]['params']['IfMatch'] == '"outdated"' and calls[2]['code'] == 'PreconditionFailed'
                    and calls[3]['code'] == 'InvalidRange'
                    and [r['params']['Range'] for r in calls[3:7]] == ['bytes=7-', 'bytes=0-0', 'bytes=5-', 'bytes=-3'])
        return (calls[-1]['response']['ContentLength'] == 8 and calls[1]['code'] == 'InvalidObjectState'
                and calls[2]['code'] == 'NoSuchKey')
    if name in OBJECT_CASES:
        bucket = data['bucket']
        key, size = OBJECT_CASES[name]
        expected = [(first, 'put_object', 'PUT'), (last, 'head_object', 'HEAD'), (last, 'get_object', 'GET')]
        return ([(r['endpoint'], r['operation'], r['method']) for r in calls] == expected
                and type(row['length']) is int and row['length'] == size and row['etag'] and type(data['seed']) is int
                and row['sha256'] == checksum(Random(data['seed']).randbytes(size))
                and calls[0]['params']['ChecksumSHA256'] == row['sha256']
                and calls[-1]['params']['IfMatch'] == row['etag']
                and all(r['params']['Bucket'] == bucket and r['params']['Key'] == key
                        and r['path'] == f'/{bucket}/{quote(key)}'
                        and r['http_status'] == 200 and r['outcome'] == 'acknowledged'
                        and r['response']['ETag'] == row['etag'] and r['response']['ChecksumSHA256'] == row['sha256']
                        for r in calls)
                and all(r['response']['ContentLength'] == size for r in calls[1:]))
    if name == 'objects/key-too-long':
        if len(calls) != 2:
            return False
        put, listing = calls
        bucket, key = data['bucket'], BOUNDARY_KEY + 'a'
        return (put['params'] == {'Bucket': bucket, 'Key': key} and put['path'] == f'/{bucket}/{quote(key)}'
                and endpoints('put_object') == [first] and put['method'] == 'PUT'
                and put['http_status'] == 400 and put['code'] == 'KeyTooLongError' and put['outcome'] == 'rejected'
                and endpoints('list_objects_v2') == [last] and listing['method'] == 'GET'
                and listing['http_status'] == 200 and listing['outcome'] == 'acknowledged'
                and listing['params'] == {'Bucket': bucket, 'Prefix': 'a'} and listing['path'] == f'/{bucket}'
                and row['truncated'] is False and type(row['key_count']) is int
                and row['key_count'] == 1 and row['listed'] == [BOUNDARY_KEY])
    if name in ('virtual/round-trip', 'encryption/sse-c'):
        return object_round_trip(data, row, calls)
    if name.startswith('presign/'):
        methods = ['PUT', 'GET'] if name == 'presign/url' else ['POST']
        return ([r['method'] for r in calls if r['operation'] == 'presigned'] == methods
                and endpoints('get_object') == [last])
    if name.startswith('conditional/'):
        _, index, mode = name.split('/')
        offset = int(index) % len(nodes)
        readers = nodes[offset:] + nodes[:offset]
        participants = readers[:2] if mode == 'delete' else readers
        lost = mode.startswith('lost-')
        writers = readers[:2] if lost else participants
        writes = [r for r in calls if r['operation'] in ('put_object', 'complete_multipart_upload', 'delete_object')
                  and (r['operation'] != 'put_object' or 'IfMatch' in r['params'] or 'IfNoneMatch' in r['params'])]
        # Race receipts are logged in completion order. Responses follow participant order.
        actual = sorted((r['endpoint'], r['http_status']) for r in writes)
        return (row['participants'] == participants and actual == sorted(zip(writers, row['responses'], strict=True))
                and endpoints('list_object_versions') == readers * (2 if lost else 1)
                and set(endpoints('get_object')) == set(nodes)
                and (mode != 'delete' or endpoints('delete_object') == [writers[1]])
                and (mode != 'complete' or endpoints('complete_multipart_upload') == [writers[0]])
                and (not lost or [r['endpoint'] for r in writes] == writers))
    if name.startswith('bucket-race/'):
        return (endpoints('create_bucket') == [first] and endpoints('delete_bucket') == [last]
                and endpoints('get_object') == nodes)
    if name.startswith('complete-abort/'):
        return (endpoints('complete_multipart_upload') == [first] and endpoints('abort_multipart_upload') == [nodes[1]]
                and endpoints('list_parts') == nodes and endpoints('list_object_versions') == nodes
                and set(endpoints('get_object')) == set(nodes))
    if name == 'multipart/active-inventory':
        return endpoints('list_parts') == [nodes[i % len(nodes)] for i in range(3)]
    if name in ('multipart/active-read', 'multipart/completed-read'):
        return endpoints('get_part') == [last if name == 'multipart/active-read' else first]
    if name == 'multipart/complete':
        return (endpoints('create_multipart_upload') == [first] and endpoints('complete_multipart_upload') == [last]
                and endpoints('upload_part_copy') == [last] and endpoints('list_object_versions') == nodes
                and set(endpoints('get_object')) == set(nodes))
    if name == 'multipart/boundaries':
        return endpoints('abort_multipart_upload') == [first, last] and endpoints('list_parts') == [last]
    if name == 'versioning/suspended':
        return endpoints('get_bucket_versioning') == nodes * 2
    if name.startswith('versioning/'):
        return (endpoints('list_object_versions')[:len(nodes)] == nodes and set(endpoints('get_object')) == set(nodes)
                and (name != 'versioning/concurrent-read-delete' or endpoints('delete_object') == [last]))
    if name.startswith('listing/'):
        size, limit = (1003, 503) if data['case'] == 's3-listing-large' else (9, 2)
        if name == 'listing/ordered':
            writes = sorted((r['params']['Key'], r['endpoint']) for r in calls if r['operation'] == 'put_object')
            if writes != [(f'list/{i:04d}', nodes[i % len(nodes)]) for i in range(size)]:
                return False
            for op in ('list_objects', 'list_objects_v2'):
                pages = [r['endpoint'] for r in calls if r['operation'] == op and r['params'].get('Prefix') == 'list/']
                if len(pages) * limit < size or any(n != nodes[i % len(nodes)] for i, n in enumerate(pages)):
                    return False
            return True
        # The two scans restart at node zero. A mutation can shorten the first scan by one key.
        pages = endpoints('list_objects_v2')
        if len(pages) > 2 * (size + 2):
            return False
        cycle = [nodes[i % len(nodes)] for i in range(len(pages))]
        first_min = (size - 1 + limit - 1) // limit
        last_min = (size + limit - 1) // limit
        return (endpoints('put_object') == [last] and endpoints('delete_object') == [first]
                and any(pages == cycle[:i] + cycle[:len(pages)-i] for i in range(first_min, len(pages)-last_min+1)))
    if name.startswith('encryption/') or name in ('objects/copy', 'retention/batch', 'expiry/current'):
        return set(endpoints('get_object')) == set(nodes)
    if name in ('bucket/logging', 'bucket/lifecycle', 'expiry/noncurrent-and-incomplete'):
        return {r['endpoint'] for r in calls} == set(nodes)
    return {first, last} <= {r['endpoint'] for r in calls}


def complete_checks(data, history):
    try:
        nodes = data['endpoints']
        if not 1 <= len(nodes) <= 4 or origins(nodes, len(nodes)) != nodes:
            return False
        if len(nodes) == 1 and data['case'] in ('s3-conditional', 's3-bucket-race', 's3-multipart-race', 's3-versioning'):
            return False
        hosts = {n: urlsplit(n).netloc for n in nodes}
        # Older journals predate per-request run and case fields. Never mix formats within a run.
        tagged = any('run_id' in r or 'case' in r for r in history)
        for i, r in enumerate(history):
            if r['endpoint'] not in hosts or (tagged and (r['run_id'] != data['run_id'] or r['case'] != data['case'])):
                return False
            host = hosts[r['endpoint']]
            if data['case'] == 's3-presign' and r['operation'] == 'presigned':
                # The URL worker checks the authority before sending but only journals its path.
                if r['endpoint'] != nodes[0] or r.get('host', host) != host:
                    return False
            elif r['host'] != host:
                if data['case'] != 's3-virtual' or i not in (data['checks'][0]['request_start'], data['checks'][0]['request_end'] - 1):
                    return False
                # The round-trip check verifies the bucket-prefixed authority and key-only path.
        return _complete_checks(data, history)
    except (SmokeFailure, KeyError, ValueError, TypeError, IndexError, AttributeError):
        return False


def _complete_checks(data, history):
    checks = data['checks']
    actual, expected = [c.get('name') for c in checks], check_names(data)
    if data['case'] == 's3-clients':
        actual, expected = sorted(actual), sorted(expected)
    if not checks or actual != expected:
        return False
    if data['case'] in ('s3-clients', 's3-objects'):
        for field in ('operation_id', 'request_id'):
            ids = [r.get(field) for r in history]
            if any(not isinstance(v, str) or not v.strip() for v in ids) or len(set(ids)) != len(ids):
                return False
        for r in history:
            status = r['http_status']
            if type(status) is not int or 'exception' in r:
                return False
            code = r.get('code')
            if 200 <= status < 300 or status == 304:
                accepted = (None, '304', 'NotModified') if status == 304 else (None,)
                if r['outcome'] != 'acknowledged' or code not in accepted:
                    return False
            elif not (400 <= status < 500 and status != 408 and r['outcome'] == 'rejected'
                      and isinstance(code, str) and code.strip()):
                return False
            if r['operation'] == 'head_bucket' and (status != 404 or code not in ('404', 'NotFound', 'NoSuchBucket')):
                return False
        deletes = [r for r in history if r['operation'] == 'delete_objects']
        if len(deletes) != 1 or checks[0]['request_start'] != 3 or not cleanup_receipts(data, history, deletes[0]):
            return False
        keys = [obj['Key'] for obj in deletes[0]['params']['Delete']['Objects']]
        if data['case'] == 's3-clients':
            inventory = ['interoperability/' + client for client in CLIENTS]
        else:
            inventory = [key for key, _ in OBJECT_CASES.values()]
            inventory.extend(['conditions', 'destination', 'escaped-source', 'standard', 'tags'])
        if sorted(keys) != sorted(inventory) or checks[-1]['request_end'] != len(history) - 7:
            return False
    previous = 0
    for row in checks:
        start, end = row['request_start'], row['request_end']
        if row['status'] != 'passed' or 'reason' in row or not previous <= start < end <= len(history):
            return False
        # The three multipart observations are nested in the completion interval.
        if row['name'] == 'multipart/complete':
            if not start < checks[1]['request_start'] or not checks[3]['request_end'] < end <= checks[4]['request_start']:
                return False
        else:
            previous = end
        calls = history[start:end]
        if not check_nodes(data, row, calls):
            return False
        if data['case'] == 's3-clients' and not client_readback(data, row, calls):
            return False
        if row['name'] == 'bucket/logging':
            dst = row['destination']
            if (dst['cleanup'] != 'passed' or dst['bucket'] != 'qualification-logs-' + dst['run_id']
                    or row['configuration'] != {'TargetBucket': dst['bucket'], 'TargetPrefix': 'access/' + dst['run_id'] + '/'}
                    or row['observed_log_objects'] < 0):
                return False
            updates = [i for i, r in enumerate(calls) if r['operation'] == 'put_bucket_logging']
            if len(updates) != 2:
                return False
            for i, (phase, suffix) in enumerate([('enabled', ''), ('disabled', '_deleted')]):
                expected = {'LoggingEnabled': row['configuration']} if not i else {}
                update = calls[updates[i]]
                if (not data['endpoints'] or update['endpoint'] != data['endpoints'][0] or update['http_status'] != 200
                        or update['params'] != {'Bucket': data['bucket'], 'BucketLoggingStatus': expected}
                        or [r['endpoint'] for r in row[phase]] != data['endpoints']):
                    return False
                after = calls[updates[i]+1:updates[1] if not i else None]
                for r in row[phase]:
                    reads = [op for op in after if op['operation'] == 'get_bucket_logging'
                             and op['endpoint'] == r['endpoint'] and op['params']['Bucket'] == data['bucket']]
                    stats = r['get_bucket_logging' + suffix]
                    if (r['status'] != 'passed' or 'reason' in r or not 0 <= stats['seconds'] <= 5
                            or not reads or len(reads) != stats['attempts']
                            or any(op['http_status'] != 200 for op in reads)
                            or reads[-1]['response'].get('LoggingEnabled') != expected.get('LoggingEnabled')):
                        return False
    return True
