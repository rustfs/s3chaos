"""Check the subcases and request ranges recorded by each S3 worker."""

from datetime import datetime, timedelta, timezone
from random import Random
from urllib.parse import quote, urlsplit

from protocol.cross_node import SmokeFailure, origins
from protocol.s3 import buckets, capacity, cycles, delivery, engine_recovery, kv_cache, lifecycle_evidence, member, protection, recreate, remote, restart
from protocol.s3.clients import CLIENTS
from protocol.s3.extensions import ENGINE
from protocol.s3.conditional_evidence import MODES, conditional_receipts
from protocol.s3.fixture import checksum
from protocol.s3.objects import BOUNDARY_KEY, OBJECT_CASES

CHECKS = {
    **lifecycle_evidence.CHECKS, **cycles.CHECKS,
    capacity.CASE: 'full', **remote.CHECKS, **delivery.CHECKS,
    'kv-cache': ' '.join(kv_cache.PHASES),
    'bucket': 'identity cors website accelerate payment notification logging access lifecycle replication-absent tag-removal',
    'delete-preconditions': 'mismatch-preserved mixed-and-matching',
    'multipart': 'complete active-inventory active-read completed-read boundaries',
    'multipart-sparse': 'upload-and-part-reads',
    'objects': 'empty escaped boundary stream key-too-long conditions copy tags-and-acl restore-and-torrent',
    'versioning': 'markers suspended concurrent-read-delete',
    'listing': 'ordered mutation',
    'retention': 'batch governance',
    'expiry': 'current',
    'presign': 'url post post-aged',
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
            return [f'conditional/{i}/{mode}' for i in range(rounds) for mode in MODES]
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


def log_cleanup_page(page, sizes):
    if not sizes:
        return page['entries'] == 0 and page['IsTruncated'] is False
    return (page['entries'] == sum(sizes) <= 1000 and all(size == 64 for size in sizes[:-1])
            and type(page['IsTruncated']) is bool)


def log_cleanup(report, keys):
    # Logs can arrive after the last observation and before cleanup lists the destination.
    prefix = 'access/' + report['run_id'] + '/'
    return (set(report['keys']).issubset(keys) and len(keys) == len(set(keys))
            and all(k.startswith(prefix) and k != prefix for k in keys))


def cleanup_receipts(report, requests, remove=None):
    """Match the owned bucket lifecycle, including aborted uploads and paged version removal."""
    first, bucket = report['endpoints'][0], report['bucket']
    if 'cleanup_error' in report or len(requests) < 8:
        return False

    def bucket_call(r, op, method, status=200, *, node=first, key=None):
        path = '/' + bucket + ('/' + quote(key) if key else '')
        absent = {'get_bucket_tagging': ('NoSuchTagSet',), 'get_bucket_policy': ('NoSuchBucketPolicy',)}.get(
            op, ('404', 'NotFound', 'NoSuchBucket'))
        return (r['operation'] == op and r['method'] == method and r['http_status'] == status
                and r['outcome'] == ('rejected' if status == 404 else 'acknowledged')
                and (status != 404 or r['code'] in absent)
                and r['params']['Bucket'] == bucket and r['params'].get('Key') == key
                and r['endpoint'] == node and r['path'] == path)

    if not (bucket_call(requests[0], 'head_bucket', 'HEAD', 404)
            and bucket_call(requests[1], 'create_bucket', 'PUT')):
        return False
    if report.get('case') == 's3-kv-cache':
        return kv_cache.cleanup_receipts(report, requests, bucket_call)
    if report.get('case') == 's3-' + engine_recovery.CASE:
        return kv_cache.cleanup_receipts(report, requests, bucket_call, keys=engine_recovery.KEYS)
    tag_index = 2
    if report.get('case') == 'secondary' and report['reused']:
        for request, operation in zip(requests[2:4], ('list_object_versions', 'list_multipart_uploads')):
            observed = request['response']
            if (not bucket_call(request, operation, 'GET') or request['params'] != {'Bucket': bucket}
                    or observed.get('IsTruncated') is not False or observed.get('entries') != 0):
                return False
        if not (bucket_call(requests[4], 'get_bucket_tagging', 'GET', 404)
                and bucket_call(requests[5], 'get_bucket_policy', 'GET', 404)
                and bucket_call(requests[6], 'get_bucket_versioning', 'GET')
                and requests[6]['response'].get('configured') is False):
            return False
        tag_index = 7
    if not bucket_call(requests[tag_index], 'put_bucket_tagging', 'PUT'):
        return False
    if remove is not None:
        # Member recovery supplies its own verified inventory and setup checks.
        if len(requests) < 10 or requests[-4] is not remove:
            return False
        case, end = 'member-recovery', len(requests) - 7
    elif report['case'] == 'secondary':
        case = 'secondary'
        end = max(i for i, r in enumerate(requests) if r['operation'] == 'get_bucket_tagging')
    elif report['case'] == 'logging-target':
        case = 'logging-target'
        end = next(i for i, r in enumerate(requests) if r['operation'] == 'get_bucket_tagging'
                   and r['params']['Bucket'] == bucket)
    else:
        case, checks = report['case'], report['checks']
        if report['cleanup'] != 'passed':
            return False
        setup = requests[3:checks[0]['request_start']]
        if case in ('s3-conditional', 's3-versioning', 's3-multipart', 's3-multipart-race',
                    's3-extensions', 's3-version-lifecycle', 's3-multipart-isolation'):
            if (not bucket_call(setup[0], 'put_bucket_versioning', 'PUT')
                    or setup[0]['params']['VersioningConfiguration'] != {'Status': 'Enabled'}
                    or not all(bucket_call(r, 'get_bucket_versioning', 'GET', node=n)
                               for r, n in zip(setup[1:], report['endpoints'], strict=True))):
                return False
        elif case == 's3-bucket-race':
            if len(setup) != 1 or not bucket_call(setup[0], 'put_object', 'PUT', key='sentinel'):
                return False
        elif setup or checks[0]['request_start'] != 3:
            return False

        end = checks[-1]['request_end']
        if case in ('s3-clients', 's3-objects') and any(r['operation'] == 'delete_objects' for r in requests[:end]):
            return False
    tail = requests[end:]
    if not (len(tail) >= 5 and bucket_call(tail[0], 'get_bucket_tagging', 'GET')
            and bucket_call(tail[1], 'list_multipart_uploads', 'GET')
            and bucket_call(tail[-2], 'delete_bucket', 'DELETE', 204)
            and bucket_call(tail[-1], 'head_bucket', 'HEAD', 404)):
        return False
    pending = {(r['params']['Key'], r['params']['UploadId']) for r in requests[:end]
               if r['operation'] == 'complete_multipart_upload' and r['http_status'] in (409, 412)}
    i = 2
    while tail[i]['operation'] == 'abort_multipart_upload':
        r = tail[i]
        pair = r['params']['Key'], r['params']['UploadId']
        if pair not in pending or not bucket_call(r, 'abort_multipart_upload', 'DELETE', 204, key=pair[0]):
            return False
        pending.remove(pair)
        i += 1
    entries = []
    # Each non-empty page has one or more batches. A final empty inventory precedes DELETE.
    while i < len(tail) - 2:
        if not bucket_call(tail[i], 'list_object_versions', 'GET') or 'Prefix' in tail[i]['params']:
            return False
        page = tail[i].get('response', {})
        i += 1
        if i == len(tail) - 2:
            if report.get('logging') and not log_cleanup_page(page, []):
                return False
            break
        if tail[i]['operation'] != 'delete_objects':
            return False
        sizes = []
        while tail[i]['operation'] == 'delete_objects':
            batch = tail[i]['params']['Delete']['Objects']
            if not bucket_call(tail[i], 'delete_objects', 'POST') or not 1 <= len(batch) <= 64:
                return False
            entries.extend((item['Key'], item.get('VersionId')) for item in batch)
            sizes.append(len(batch))
            i += 1
        if report.get('logging') and not log_cleanup_page(page, sizes):
            return False
    if tail[-3]['operation'] != 'list_object_versions' or len(entries) != len(set(entries)):
        return False
    if case == 'secondary':
        keys = sorted(k for k, _ in entries)
        return log_cleanup(report, keys) if report.get('logging') else keys == report['keys']
    if case == 's3-space-cycle':
        return sorted(entries) == sorted(map(tuple, checks[0]['inventory']))
    if case == 's3-notification-batch':
        return sorted(entries) == sorted(map(tuple, checks[0]['keys']))
    if case.removeprefix('s3-') in delivery.CHECKS:
        return sorted(entries) == sorted((key, 'null') for key in checks[0]['keys'])
    if case.removeprefix('s3-') in remote.CASES:
        owner = [checksum(report['run_id'].encode())]
        return (requests[2]['owner_sha256'] == tail[0]['owner_sha256'] == owner
                and sorted(entries) == sorted(remote.inventory(case, checks)))
    if case.removeprefix('s3-') in cycles.CHECKS:
        owner = [checksum(report['run_id'].encode())]
        return (requests[2]['owner_sha256'] == tail[0]['owner_sha256'] == owner
                and tail[1]['response'] == {'IsTruncated': False, 'entries': 0}
                and tail[-3]['response'] == {'IsTruncated': False, 'entries': 0}
                and sorted(entries) == sorted(map(tuple, checks[-1]['inventory'])))
    if case.removeprefix('s3-') in lifecycle_evidence.CHECKS:
        return sorted(entries) == sorted(lifecycle_evidence.inventory(case, checks))
    if case in ('s3-conditional', 's3-multipart-race'):
        expected = {(c['name'], v) for c in checks for v in c.get('versions', [])}
        expected.update((c['name'], c['marker']) for c in checks if c.get('marker'))
        return expected == set(entries)
    if case == 's3-clients':
        keys = ['interoperability/' + client for client in CLIENTS]
    elif case == 's3-objects':
        keys = [key for key, _ in OBJECT_CASES.values()]
        keys.extend(['conditions', 'destination', 'escaped-source', 'standard', 'tags'])
    elif case in ('s3-listing', 's3-listing-large'):
        size = 1003 if case == 's3-listing-large' else 9
        keys = [f'list/{i:04d}' for i in range(size - 1)] + ['list/later']
    elif case == 'member-recovery':
        return True
    elif case == 'logging-target':
        prefix = 'access/' + report['run_id'] + '/'
        keys = [k for k, _ in entries]
        owner = [checksum(report['run_id'].encode())]
        return (requests[tag_index]['owner_sha256'] == tail[0]['owner_sha256'] == owner
                and len(set(keys)) == len(keys) and 'sentinel' in keys
                and set(report['observed_keys']).issubset(keys)
                and all(k == 'sentinel' or (k.startswith(prefix) and k != prefix) for k in keys))
    else:
        keys = {
            's3-bucket': ['logging-sentinel'], 's3-bucket-race': ['sentinel'],
            's3-delete-preconditions': [],
            's3-expiry': ['keep/object'] + (['archive/object'] if report.get('observe_noncurrent') else []),
            's3-presign': ['signed/空间 +?#%', 'form/upload.txt', 'form/aged-upload.txt'], 's3-select': ['input.csv'],
            's3-virtual': ['style/data'], 's3-retention': ['held'],
            's3-multipart': ['multipart/content', 'multipart/source'],
            's3-multipart-sparse': ['multipart-sparse/zero-tail'],
            's3-versioning': ['versions', 'copy'] + ['suspended', 'concurrent'] * 3,
        }.get(case, ['encrypted'])
    return sorted(k for k, _ in entries) == sorted(keys)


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


def _parse_rfc3339(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt


def _verify_delete_batch_receipt(call_row, bucket, expected_deleted, expected_errors):
    if call_row['http_status'] != 200 or call_row['outcome'] != 'acknowledged':
        return None
    params = call_row.get('params', {})
    if params.get('Bucket') != bucket:
        return None
    delete_spec = params.get('Delete')
    objects = delete_spec.get('Objects') if isinstance(delete_spec, dict) else None
    if not isinstance(objects, list) or not objects:
        return None
    entries = {}
    for item in objects:
        if not isinstance(item, dict):
            return None
        key = item.get('Key')
        if not isinstance(key, str) or not key or key in entries:
            return None
        entries[key] = item
    resp = call_row.get('response', {})
    deleted_rows = resp.get('Deleted')
    error_rows = resp.get('Errors')
    if not isinstance(deleted_rows, list) or not isinstance(error_rows, list):
        return None
    if not all(isinstance(row, dict) and isinstance(row.get('Key'), str) for row in deleted_rows):
        return None
    if not all(isinstance(row, dict) and isinstance(row.get('Key'), str) and isinstance(row.get('Code'), str)
               for row in error_rows):
        return None
    actual_deleted = sorted(row['Key'] for row in deleted_rows)
    actual_errors = sorted((row['Key'], row['Code']) for row in error_rows)
    if actual_deleted != sorted(expected_deleted) or actual_errors != sorted(expected_errors):
        return None
    return entries


def _delete_preconditions_head_meta(calls, bucket, key_a, key_b):
    heads = [r for r in calls if r['operation'] == 'head_object']
    if len(heads) != 2:
        return None
    meta = {}
    for r in heads:
        if r['http_status'] != 200 or r['outcome'] != 'acknowledged':
            return None
        params = r.get('params', {})
        if params.get('Bucket') != bucket:
            return None
        key = params.get('Key')
        if key not in (key_a, key_b) or key in meta:
            return None
        resp = r.get('response', {})
        mtime = _parse_rfc3339(resp.get('LastModified'))
        size = resp.get('ContentLength')
        if mtime is None or type(size) is not int or size <= 0:
            return None
        meta[key] = (mtime, size)
    return meta if set(meta) == {key_a, key_b} else None


def _verify_delete_preconditions_cross_check(data, history):
    key_a, key_b = 'delete-preconditions/alpha', 'delete-preconditions/beta'
    bucket = data['bucket']
    by_name = {c['name']: history[c['request_start']:c['request_end']] for c in data['checks']}
    mismatch_calls = by_name.get('delete-preconditions/mismatch-preserved')
    mixed_calls = by_name.get('delete-preconditions/mixed-and-matching')
    if mismatch_calls is None or mixed_calls is None:
        return False
    head_meta = _delete_preconditions_head_meta(mismatch_calls, bucket, key_a, key_b)
    if head_meta is None:
        return False
    deletes = [r for r in mixed_calls if r['operation'] == 'delete_objects']
    if len(deletes) != 2:
        return False
    mixed_entries = _verify_delete_batch_receipt(deletes[0], bucket, [key_a], [(key_b, 'PreconditionFailed')])
    final_entries = _verify_delete_batch_receipt(deletes[1], bucket, [key_b], [])
    if mixed_entries is None or final_entries is None:
        return False
    if set(mixed_entries) != {key_a, key_b} or set(final_entries) != {key_b}:
        return False
    mtime_a, size_a = head_meta[key_a]
    mtime_b, size_b = head_meta[key_b]
    return (
        _parse_rfc3339(mixed_entries[key_a].get('LastModifiedTime')) == mtime_a
        and type(mixed_entries[key_a].get('Size')) is int
        and mixed_entries[key_a].get('Size') == size_a
        and _parse_rfc3339(mixed_entries[key_b].get('LastModifiedTime')) == mtime_b + timedelta(hours=1)
        and type(mixed_entries[key_b].get('Size')) is int
        and mixed_entries[key_b].get('Size') == size_b + 7
        and _parse_rfc3339(final_entries[key_b].get('LastModifiedTime')) == mtime_b
        and type(final_entries[key_b].get('Size')) is int
        and final_entries[key_b].get('Size') == size_b
    )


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


def bucket_logging_receipts(data, row, calls):
    nodes, source, dst = data['endpoints'], data['bucket'], row['destination']
    if (dst['cleanup'] != 'passed' or dst['bucket'] != 'qualification-logs-' + dst['run_id']
            or row['configuration'] != {'TargetBucket': dst['bucket'], 'TargetPrefix': 'access/' + dst['run_id'] + '/'}
            or type(row['observed_log_objects']) is not int):
        return False
    target = dst['bucket']
    objects = [(target, 'sentinel', b'destination'), (source, 'logging-sentinel', b'source')]
    config = [r for r in calls if r['operation'] in ('get_bucket_logging', 'put_bucket_logging')]
    begin = 5 + len(config)
    if calls[5:begin] != config:
        return False
    reads = calls[begin:begin + 2 * len(nodes)]
    for index, (bucket, key, payload) in enumerate(objects):
        write = calls[3 + index]
        params = {'Bucket': bucket, 'Key': key}
        path = '/' + bucket + '/' + key
        tag = write['response']['ETag']
        if (not tag or write['operation'] != 'put_object' or write['http_status'] != 200
                or write['method'] != 'PUT' or write['params'] != params or write['path'] != path
                or write['endpoint'] != nodes[0] or write['body_sha256'] != checksum(payload)):
            return False
        for node, read in zip(nodes, reads[1-index::2], strict=True):
            if (read['operation'] != 'get_object' or read['http_status'] != 200 or read['method'] != 'GET'
                    or read['params'] != params or read['path'] != path or read['endpoint'] != node
                    or read['response']['ContentLength'] != len(payload) or read['response']['ETag'] != tag):
                return False
    offset = begin + len(reads)
    inventory = cycles.Flow(nodes, target, row, calls=[calls[offset]]).call(0, 'list_objects_v2')
    keys = [item['Key'] for item in inventory['Contents']]
    if (inventory['IsTruncated'] is not False or inventory['KeyCount'] != len(keys)
            or len(set(keys)) != len(keys) or 'sentinel' not in keys
            or row['observed_log_objects'] != len(keys) - 1 or calls[offset+1]['operation'] != 'get_bucket_tagging'
            or not cleanup_receipts(dict(dst, case='logging-target', endpoints=nodes, observed_keys=keys), calls)):
        return False
    if any(r['http_status'] != 200 or r['path'] != '/' + source or r['retries'] != 0 or r['sent_ns'] > r['finished_ns']
           or (r['operation'] == 'get_bucket_logging' and (r['method'] != 'GET' or r['params'] != {'Bucket': source}))
           for r in config):
        return False
    enabled, disabled = [i for i, r in enumerate(config) if r['operation'] == 'put_bucket_logging']
    before = config[:enabled]
    if ([r['endpoint'] for r in before] != nodes or any('LoggingEnabled' in r['response']
            or r['finished_ns'] > config[enabled]['sent_ns'] for r in before)):
        return False
    active = {'LoggingEnabled': row['configuration']}
    for phase, suffix, start, end, expected, previous in (
            ('enabled', '', enabled, disabled, active, {}), ('disabled', '_deleted', disabled, len(config), {}, active)):
        update = config[start]
        if (update['endpoint'] != nodes[0] or update['method'] != 'PUT'
                or update['params'] != {'Bucket': source, 'BucketLoggingStatus': expected}
                or [r['endpoint'] for r in row[phase]] != nodes):
            return False
        for reader in row[phase]:
            reads = [r for r in config[start + 1:end] if r['endpoint'] == reader['endpoint']]
            stats = reader['get_bucket_logging' + suffix]
            if (reader['status'] != 'passed' or 'reason' in reader
                    or not reads or type(stats['attempts']) is not int or len(reads) != stats['attempts']
                    or reads[0]['sent_ns'] < update['finished_ns']
                    or any(a['finished_ns'] > b['sent_ns'] for a, b in zip(reads, reads[1:]))
                    or (end < len(config) and reads[-1]['finished_ns'] > config[end]['sent_ns'])
                    or not buckets.within_window(stats['seconds'], reads[-1]['finished_ns'] - reads[0]['sent_ns'])
                    or any(r['response'] != previous for r in reads[:-1]) or reads[-1]['response'] != expected):
                return False
    return True


_PRESIGN_AGED_KEY = 'form/aged-upload.txt'
_PRESIGN_FORBIDDEN_FIELDS = frozenset({
    'policy', 'signature', 'secret', 'token', 'credential',
    'x-amz-signature', 'x-amz-credential', 'x-amz-security-token',
})


def _parse_utc(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _aged_post_evidence_valid(row, post, read_call):
    if any(k in _PRESIGN_FORBIDDEN_FIELDS for k in (*row.keys(), *post.keys())):
        return False
    if (post.get('http_status') != 204 or post.get('outcome') != 'acknowledged'
            or post.get('code') is not None
            or read_call.get('http_status') != 200 or read_call.get('outcome') != 'acknowledged'
            or read_call.get('code') is not None):
        return False
    if row.get('key') != _PRESIGN_AGED_KEY or post.get('key') != _PRESIGN_AGED_KEY:
        return False
    params = read_call.get('params')
    if not isinstance(params, dict) or params.get('Key') != _PRESIGN_AGED_KEY:
        return False
    signed_raw = row.get('signed_at')
    exp_raw = row.get('policy_expiration')
    if post.get('signed_at') != signed_raw or post.get('policy_expiration') != exp_raw:
        return False
    signed_at = _parse_utc(signed_raw)
    policy_exp = _parse_utc(exp_raw)
    started_at = _parse_utc(post.get('started_at'))
    if not (signed_at and policy_exp and started_at):
        return False
    return (started_at - signed_at).total_seconds() > 900 and policy_exp > started_at


def _presign_check_valid(name, row, calls, last):
    presigned = [r for r in calls if r['operation'] == 'presigned']
    reads = [r for r in calls if r['operation'] == 'get_object']
    methods = ['PUT', 'GET'] if name == 'presign/url' else ['POST']
    if [r['method'] for r in presigned] != methods or [r['endpoint'] for r in reads] != [last]:
        return False
    if name == 'presign/post-aged':
        return len(calls) == 2 and _aged_post_evidence_valid(row, presigned[0], reads[0])
    return True


def check_nodes(data, row, calls):
    nodes, name = data['endpoints'], row['name']
    first, last = nodes[0], nodes[-1]

    def endpoints(op):
        return [r['endpoint'] for r in calls if r['operation'] == op]

    if name == 'space-cycle/full':
        return capacity.validate(data, row, calls)
    if name == 'bucket/logging':
        return bucket_logging_receipts(data, row, calls)
    if name.startswith('bucket/') and name.removeprefix('bucket/') in buckets.SETTINGS:
        if any('input_sha256' not in r or 'signed' not in r for r in calls):
            return False
        flow = cycles.Flow(nodes, data['bucket'], row, calls=calls)
        buckets.bucket_setting(flow, name.removeprefix('bucket/'))
        return next(flow.calls, None) is None
    if name.split('/')[0] in delivery.CHECKS:
        return delivery.validate(data, row, calls)
    if name.split('/')[0] in remote.CASES:
        return len(nodes) == 4 and remote.check_receipts(data, row, calls)
    if name.startswith('bucket-isolation/'):
        secondary = row['secondary']
        peer = secondary['bucket']
        if secondary['cleanup'] != 'passed' or peer != 'qualification-peer-' + secondary['run_id']:
            return False
        keys = ['copy'] if name == 'bucket-isolation/data' else []
        if name == 'bucket-isolation/logging':
            keys = row['log_keys']
        report = dict(secondary, endpoints=nodes, case='secondary', keys=keys, reused=False,
                      logging=name == 'bucket-isolation/logging')
        first_sdk = next(i for i, r in enumerate(calls) if 'input_sha256' in r)
        last_sdk = max(i for i, r in enumerate(calls) if 'input_sha256' in r)
        setup, tail = calls[:first_sdk], calls[last_sdk+1:]
        owner = [checksum(secondary['run_id'].encode())]
        if (len(setup) != 3 or len(tail) < 5
                or (not report['logging'] and len(tail) != (6 + (len(keys) + 63) // 64 if keys else 5))
                or setup[2]['owner_sha256'] != owner or tail[0]['owner_sha256'] != owner
                or not cleanup_receipts(report, setup + tail)):
            return False
        calls = calls[first_sdk:last_sdk+1]
    if name.partition('/')[0] in cycles.CHECKS:
        return cycles.check_receipts(data, row, calls)
    if name.startswith('kv-cache/'):
        return kv_cache.check_receipts(data, row, calls)
    if name.partition('/')[0] in lifecycle_evidence.CHECKS:
        if name in lifecycle_evidence.SECONDARY_KEYS:
            state = row['secondary']
            creator = data['checks'][0]['secondary'] if name == 'bucket-reuse/recreate' else state
            if (state['cleanup'] != 'passed' or state['bucket'] != 'qualification-peer-' + creator['run_id']
                    or state['bucket'] == data['bucket'] or (name == 'bucket-reuse/recreate' and state['run_id'] == creator['run_id'])):
                return False
            subset = [r for r in calls if r['params'].get('Bucket') == state['bucket']]
            end = max(i for i, r in enumerate(subset) if r['operation'] == 'delete_bucket')
            report = dict(state, endpoints=nodes, case='secondary', keys=lifecycle_evidence.SECONDARY_KEYS[name],
                          reused=name == 'bucket-reuse/recreate')
            if not cleanup_receipts(report, subset[:end + 2]):
                return False
        return lifecycle_evidence.check_receipts(data, row, calls)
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
        return _presign_check_valid(name, row, calls, last)
    if name.startswith('conditional/'):
        return conditional_receipts(data, row, calls)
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
    if name == 'multipart-sparse/upload-and-part-reads':
        bucket = data['bucket']
        key = 'multipart-sparse/zero-tail'
        part2_size = row.get('part2_size')
        seed = data.get('seed')
        if (type(part2_size) is not int or not 0 < part2_size <= 5 * 1024 * 1024
                or row.get('part5_size') != 0 or row.get('parts_count') != 2
                or row.get('uploaded_parts') != [2, 5] or type(seed) is not int):
            return False
        expected_range = f'bytes 0-{part2_size - 1}/{part2_size}'
        if row.get('part2_content_range') != expected_range:
            return False
        expected_part2_sha256 = checksum(Random(seed).randbytes(part2_size))
        expected_part5_sha256 = checksum(b'')
        if row.get('sha256') != expected_part2_sha256:
            return False
        creates = [(i, r) for i, r in enumerate(calls) if r['operation'] == 'create_multipart_upload']
        uploads = [(i, r) for i, r in enumerate(calls) if r['operation'] == 'upload_part']
        completes = [(i, r) for i, r in enumerate(calls) if r['operation'] == 'complete_multipart_upload']
        if len(creates) != 1 or len(uploads) != 2 or len(completes) != 1:
            return False
        create_idx, create = creates[0]
        complete_idx, complete = completes[0]
        if create_idx != 0 or complete_idx != 3:
            return False
        if (create['endpoint'] != first or create['http_status'] != 200 or create['outcome'] != 'acknowledged'
                or create.get('params', {}).get('Bucket') != bucket or create.get('params', {}).get('Key') != key):
            return False
        upload_id = create.get('response', {}).get('UploadId')
        if not isinstance(upload_id, str) or not upload_id.strip():
            return False
        expected_digests = {2: expected_part2_sha256, 5: expected_part5_sha256}
        uploaded_parts = {}
        for idx, r in uploads:
            if not (create_idx < idx < complete_idx):
                return False
            params = r.get('params', {})
            part_num = params.get('PartNumber')
            part_etag = r.get('response', {}).get('ETag')
            if (r['http_status'] != 200 or r['outcome'] != 'acknowledged'
                    or params.get('Bucket') != bucket or params.get('Key') != key
                    or params.get('UploadId') != upload_id
                    or part_num not in expected_digests or part_num in uploaded_parts
                    or r.get('body_sha256') != expected_digests[part_num]
                    or not isinstance(part_etag, str) or not part_etag.strip('" ')):
                return False
            uploaded_parts[part_num] = (r['endpoint'], part_etag)
        if set(uploaded_parts) != {2, 5} or uploaded_parts[2][0] != first or uploaded_parts[5][0] != last:
            return False
        complete_params = complete.get('params', {})
        multipart_spec = complete_params.get('MultipartUpload')
        completed_parts = multipart_spec.get('Parts') if isinstance(multipart_spec, dict) else None
        expected_parts = [
            {'PartNumber': 2, 'ETag': uploaded_parts[2][1]},
            {'PartNumber': 5, 'ETag': uploaded_parts[5][1]},
        ]
        if (complete['endpoint'] != last or complete['http_status'] != 200 or complete['outcome'] != 'acknowledged'
                or complete_params.get('Bucket') != bucket or complete_params.get('Key') != key
                or complete_params.get('UploadId') != upload_id
                or completed_parts != expected_parts):
            return False
        missing_part_errors = {
            (400, 'InvalidPart'), (400, 'InvalidPartNumber'),
            (400, 'InvalidArgument'), (400, 'InvalidRequest'), (416, 'InvalidRange'),
        }
        expected_read_keys = {
            ('get_object', None),
            ('head_object', 2), ('get_object', 2),
            ('head_object', 5), ('get_object', 5),
            ('get_object', 1), ('get_object', 3), ('get_object', 999),
        }
        node_set = set(nodes)
        post_complete = calls[complete_idx + 1:]
        grouped = {}
        for r in post_complete:
            params = r.get('params', {})
            has_part = 'PartNumber' in params
            part_num = params['PartNumber'] if has_part else None
            if (r['endpoint'] not in node_set
                    or params.get('Bucket') != bucket or params.get('Key') != key
                    or (has_part and type(part_num) is not int)
                    or (r['operation'], part_num) not in expected_read_keys):
                return False
            grouped.setdefault((r['endpoint'], r['operation'], part_num), []).append(r)
        for node in nodes:
            full_gets = grouped.get((node, 'get_object', None), [])
            if (not full_gets or not all(
                r['http_status'] == 200 and r['outcome'] == 'acknowledged'
                and r.get('response', {}).get('ContentLength') == part2_size
                for r in full_gets
            )):
                return False
            for op in ('head_object', 'get_object'):
                part2_reads = grouped.get((node, op, 2), [])
                if (not part2_reads or not all(
                    r['http_status'] == 206 and r['outcome'] == 'acknowledged'
                    and r.get('response', {}).get('ContentLength') == part2_size
                    and r.get('response', {}).get('ContentRange') == expected_range
                    and r.get('response', {}).get('PartsCount') == 2
                    for r in part2_reads
                )):
                    return False
                part5_reads = grouped.get((node, op, 5), [])
                if (not part5_reads or not all(
                    r['http_status'] == 200 and r['outcome'] == 'acknowledged'
                    and r.get('response', {}).get('ContentLength') == 0
                    and r.get('response', {}).get('ContentRange') is None
                    and r.get('response', {}).get('PartsCount') == 2
                    for r in part5_reads
                )):
                    return False
            for missing in (1, 3, 999):
                rejected = grouped.get((node, 'get_object', missing), [])
                if (not rejected or not all(
                    r['outcome'] == 'rejected'
                    and (r['http_status'], r.get('code')) in missing_part_errors
                    for r in rejected
                )):
                    return False
        return True
    if name == 'delete-preconditions/mismatch-preserved':
        bucket = data['bucket']
        key_a, key_b = 'delete-preconditions/alpha', 'delete-preconditions/beta'
        puts = [(i, r) for i, r in enumerate(calls) if r['operation'] == 'put_object']
        heads = [(i, r) for i, r in enumerate(calls) if r['operation'] == 'head_object']
        deletes = [(i, r) for i, r in enumerate(calls) if r['operation'] == 'delete_objects']
        if (len(puts) != 2 or [r['endpoint'] for _, r in puts] != [first, first]
                or any(r['http_status'] != 200 or r['outcome'] != 'acknowledged'
                       or r.get('params', {}).get('Bucket') != bucket for _, r in puts)
                or {r.get('params', {}).get('Key') for _, r in puts} != {key_a, key_b}):
            return False
        if len(heads) != 2 or [r['endpoint'] for _, r in heads] != [last, last]:
            return False
        head_meta = _delete_preconditions_head_meta(calls, bucket, key_a, key_b)
        if head_meta is None or len(deletes) != 1:
            return False
        del_idx, del_call = deletes[0]
        if del_call['endpoint'] != last or max(i for i, _ in heads) >= del_idx:
            return False
        entries = _verify_delete_batch_receipt(
            del_call, bucket, [], [(key_a, 'PreconditionFailed'), (key_b, 'PreconditionFailed')]
        )
        if entries is None or set(entries) != {key_a, key_b}:
            return False
        mtime_a, size_a = head_meta[key_a]
        mtime_b, size_b = head_meta[key_b]
        if (_parse_rfc3339(entries[key_a].get('LastModifiedTime')) != mtime_a - timedelta(hours=1)
                or type(entries[key_a].get('Size')) is not int or entries[key_a].get('Size') != size_a
                or _parse_rfc3339(entries[key_b].get('LastModifiedTime')) != mtime_b
                or type(entries[key_b].get('Size')) is not int or entries[key_b].get('Size') != size_b + 1):
            return False
        post_gets = [r for r in calls[del_idx + 1:] if r['operation'] == 'get_object']
        if (len([r for r in calls if r['operation'] == 'get_object']) != len(post_gets)
                or any(r.get('params', {}).get('Key') not in (key_a, key_b) for r in post_gets)):
            return False
        for node in nodes:
            for key, expected_size in ((key_a, size_a), (key_b, size_b)):
                reads = [r for r in post_gets if r['endpoint'] == node
                         and r.get('params', {}).get('Bucket') == bucket
                         and r.get('params', {}).get('Key') == key]
                if (not reads or any(r['http_status'] != 200 or r['outcome'] != 'acknowledged'
                                     or r.get('response', {}).get('ContentLength') != expected_size
                                     for r in reads)):
                    return False
        return True
    if name == 'delete-preconditions/mixed-and-matching':
        bucket = data['bucket']
        key_a, key_b = 'delete-preconditions/alpha', 'delete-preconditions/beta'
        deletes = [(i, r) for i, r in enumerate(calls) if r['operation'] == 'delete_objects']
        if len(deletes) != 2 or [r['endpoint'] for _, r in deletes] != [last, first]:
            return False
        (mixed_idx, mixed_call), (final_idx, final_call) = deletes
        mixed_entries = _verify_delete_batch_receipt(
            mixed_call, bucket, [key_a], [(key_b, 'PreconditionFailed')]
        )
        final_entries = _verify_delete_batch_receipt(final_call, bucket, [key_b], [])
        if (mixed_entries is None or final_entries is None
                or set(mixed_entries) != {key_a, key_b} or set(final_entries) != {key_b}):
            return False
        mixed_mtime_a = _parse_rfc3339(mixed_entries[key_a].get('LastModifiedTime'))
        mixed_size_a = mixed_entries[key_a].get('Size')
        mixed_mtime_b = _parse_rfc3339(mixed_entries[key_b].get('LastModifiedTime'))
        mixed_size_b = mixed_entries[key_b].get('Size')
        final_mtime_b = _parse_rfc3339(final_entries[key_b].get('LastModifiedTime'))
        final_size_b = final_entries[key_b].get('Size')
        if (mixed_mtime_a is None or type(mixed_size_a) is not int or mixed_size_a <= 0
                or mixed_mtime_b is None or type(mixed_size_b) is not int
                or final_mtime_b is None or type(final_size_b) is not int or final_size_b <= 0
                or mixed_mtime_b != final_mtime_b + timedelta(hours=1)
                or mixed_size_b != final_size_b + 7):
            return False
        mid_gets = [r for r in calls[mixed_idx + 1:final_idx] if r['operation'] == 'get_object']
        post_gets = [r for r in calls[final_idx + 1:] if r['operation'] == 'get_object']
        if (len([r for r in calls if r['operation'] == 'get_object']) != len(mid_gets) + len(post_gets)
                or any(r.get('params', {}).get('Key') not in (key_a, key_b) for r in mid_gets)
                or any(r.get('params', {}).get('Key') != key_b for r in post_gets)):
            return False
        for node in nodes:
            mid_a = [r for r in mid_gets if r['endpoint'] == node
                     and r.get('params', {}).get('Bucket') == bucket
                     and r.get('params', {}).get('Key') == key_a]
            mid_b = [r for r in mid_gets if r['endpoint'] == node
                     and r.get('params', {}).get('Bucket') == bucket
                     and r.get('params', {}).get('Key') == key_b]
            post_b = [r for r in post_gets if r['endpoint'] == node
                      and r.get('params', {}).get('Bucket') == bucket
                      and r.get('params', {}).get('Key') == key_b]
            if (not mid_a or any(r['http_status'] != 404 or r.get('code') != 'NoSuchKey'
                                 or r['outcome'] != 'rejected' for r in mid_a)):
                return False
            if (not mid_b or any(r['http_status'] != 200 or r['outcome'] != 'acknowledged'
                                 or r.get('response', {}).get('ContentLength') != final_size_b
                                 for r in mid_b)):
                return False
            if (not post_b or any(r['http_status'] != 404 or r.get('code') != 'NoSuchKey'
                                  or r['outcome'] != 'rejected' for r in post_b)):
                return False
        return True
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
    if name in ('bucket/lifecycle', 'expiry/noncurrent-and-incomplete'):
        return {r['endpoint'] for r in calls} == set(nodes)
    return {first, last} <= {r['endpoint'] for r in calls}


def complete_checks(data, history):
    try:
        nodes = data['endpoints']
        if not 1 <= len(nodes) <= 4 or origins(nodes, len(nodes)) != nodes:
            return False
        if len(nodes) == 1 and (data['case'] in ('s3-conditional', 's3-bucket-race', 's3-multipart-race', 's3-versioning')
                               or data['case'].removeprefix('s3-') in lifecycle_evidence.CHECKS):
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
    except (SmokeFailure, KeyError, ValueError, TypeError, IndexError, AttributeError, StopIteration):
        return False


def _complete_checks(data, history):
    checks = data['checks']
    actual, expected = [c.get('name') for c in checks], check_names(data)
    if data['case'] == 's3-clients':
        actual, expected = sorted(actual), sorted(expected)
    if not checks or actual != expected:
        return False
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
        elif status == 503 and data['case'] == 's3-kms-cycle' and r['operation'] == 'put_object':
            if code != 'ServiceUnavailable' or r['outcome'] != 'rejected' or r['expected_status'] != [200, 503]:
                return False
        elif status == 503 and data['case'] == 's3-quota-cycle' and r['operation'] == 'put_object':
            if code != 'SlowDown' or r['outcome'] != 'rejected' or r['expected_status'] != [200, 503]:
                return False
        elif status in (500, 503, 507) and data['case'] == 's3-space-cycle':
            if r['outcome'] != 'rejected' or status not in r['expected_status']:
                return False
        elif status == 501 and data['case'] == 's3-extensions' and r['operation'] == ENGINE:
            if code != 'NotImplemented' or r['outcome'] != 'rejected':
                return False
        elif not (400 <= status < 500 and status != 408 and r['outcome'] == 'rejected'
                  and isinstance(code, str) and code.strip()):
            return False
        if r['operation'] == 'head_bucket' and not (
                status == 404 and code in ('404', 'NotFound', 'NoSuchBucket')
                or status == 200 and data['case'] in ('s3-bucket', 's3-bucket-reuse')
                or data['case'] in ('s3-access-cycle', 's3-session-cycle') and status in (200, 403)):
            return False
    if data['case'].removeprefix('s3-') in ('restart-cycle', *delivery.CHECKS, *protection.CHECKS) and not restart.validate(data, history):
        return False
    if data['case'].removeprefix('s3-') in (member.CASE, recreate.CASE, engine_recovery.CASE) and not member.validate(data, history):
        return False
    if data['case'] == 's3-space-cycle' and not capacity.private_process(data, history):
        return False
    if not cleanup_receipts(data, history):
        return False
    # The three part observations are nested in the outer completion interval.
    outer = checks if data['case'] != 's3-multipart' else [checks[0], checks[4]]
    if any(a['request_end'] != b['request_start'] for a, b in zip(outer, outer[1:])):
        return False
    if data['case'] == 's3-multipart' and not (
            checks[0]['request_start'] < checks[1]['request_start']
            and checks[1]['request_end'] <= checks[2]['request_start']
            and checks[2]['request_end'] <= checks[3]['request_start']
            and checks[3]['request_end'] < checks[0]['request_end']):
        return False
    for row in checks:
        start, end = row['request_start'], row['request_end']
        if row['status'] != 'passed' or 'reason' in row or not 0 <= start < end <= len(history):
            return False
        calls = history[start:end]
        if not check_nodes(data, row, calls):
            return False
        if data['case'] == 's3-clients' and not client_readback(data, row, calls):
            return False
    if data['case'] == 's3-delete-preconditions' and not _verify_delete_preconditions_cross_check(data, history):
        return False
    return True
