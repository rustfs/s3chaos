"""Independent S3 writers, a version history oracle and lost-reply reconciliation."""

from base64 import b64encode
from contextlib import closing
from datetime import timedelta
from hashlib import sha256
from random import Random

from protocol.cross_node import require
from protocol.s3.fixture import assert_deleted, checksum, describe, etag, expected_error, race, read, status, version


def enable_versioning(nodes, mode='Enabled'):
    nodes[0].call('put_bucket_versioning', VersioningConfiguration={'Status': mode})
    for node in nodes:
        require(node.call('get_bucket_versioning').get('Status') == mode, 'bucket versioning state differs')


def part_checksum(parts):
    digests = b''.join(sha256(body).digest() for body in parts)
    return f'{b64encode(sha256(digests).digest()).decode()}-{len(parts)}'


def receipt(reply, data, digest=None):
    expected = digest or checksum(data)
    require(reply.get('ChecksumSHA256') == expected, 'write checksum mismatch')
    return version(reply), etag(reply), data, expected


def put(node, key, data):
    return receipt(node.call('put_object', Key=key, Body=data, ChecksumSHA256=checksum(data)), data)


def verify_history(node, key, history, marker=None):
    """History is ordered from the oldest write to the newest."""
    ids = [row[0] for row in history]
    require(len(set(ids)) == len(ids) and marker not in ids, 'duplicate version identity')
    response = node.call('list_object_versions', Prefix=key)
    versions = response.get('Versions', [])
    require(response.get('IsTruncated') is False and len(versions) == len(history),
            'incomplete or unexpected version history')
    for i, ((identity, tag, data, digest), item) in enumerate(zip(reversed(history), versions)):
        require(item['Key'] == key and item['VersionId'] == identity and item['ETag'] == tag
                and item['Size'] == len(data) and item['IsLatest'] is (not marker and i == 0),
                'version, ETag, size, order or IsLatest differs')
        get = node.call('get_object', Key=key, VersionId=identity, ChecksumMode='ENABLED')
        read(get, data, identity=identity, tag=tag)
        require(get.get('ChecksumSHA256') == digest, 'historical checksum mismatch')
    markers = response.get('DeleteMarkers', [])
    if marker:
        require(len(markers) == 1 and markers[0]['Key'] == key and markers[0]['VersionId'] == marker
                and markers[0]['IsLatest'] is True, 'invalid delete marker')
        assert_deleted(node.call('get_object', Key=key, allow=(404,)))
    else:
        require(not markers, 'unexpected delete marker')
        identity, tag, data, digest = history[-1]
        latest = node.call('get_object', Key=key, ChecksumMode='ENABLED')
        read(latest, data, identity=identity, tag=tag)
        require(latest.get('ChecksumSHA256') == digest, 'latest checksum mismatch')


def resolve(mode, replies, payloads):
    winners = []
    marker = None
    for i, reply in enumerate(replies):
        if mode == 'delete' and i == 1:
            require(status(reply) == 204 and reply.get('DeleteMarker') is True, 'delete was not acknowledged')
            marker = version(reply)
        elif status(reply) == 200:
            data = payloads[i]
            digest = part_checksum([data]) if mode == 'complete' and i == 0 else checksum(data)
            winners.append(receipt(reply, data, digest))
        elif mode == 'delete':
            expected_error(reply, (409, 'ConditionalRequestConflict'), (404, 'NoSuchKey'))
        else:
            expected_error(reply, (409, 'ConditionalRequestConflict'), (412, 'PreconditionFailed'))
    if mode == 'delete':
        require(marker is not None and len(winners) <= 1, 'inconsistent conditional delete result')
    else:
        require(len(winners) == 1, 'expected exactly one successful conditional write')
    return winners, marker


def prepare_part(node, key, body):
    upload = node.call('create_multipart_upload', Key=key, ChecksumAlgorithm='SHA256')
    target = {'Key': key, 'UploadId': upload['UploadId']}
    part = node.call('upload_part', **target, PartNumber=1, Body=body, ChecksumSHA256=checksum(body))
    require(part['ChecksumSHA256'] == checksum(body), 'upload part checksum mismatch')
    return {**target, 'MultipartUpload': {'Parts': [
        {'PartNumber': 1, 'ETag': etag(part), 'ChecksumSHA256': checksum(body)}]}}


def contest(nodes, mode, key, random):
    history = [] if mode == 'create' else [put(nodes[0], key, random.randbytes(512))]
    condition = {'IfMatch': history[0][1]} if history else {'IfNoneMatch': '*'}
    writers = nodes[:2] if mode == 'delete' else nodes
    payloads = [random.randbytes(4096 + i) for i in range(len(writers))]
    operations = []
    for i, (node, data) in enumerate(zip(writers, payloads)):
        if mode == 'delete' and i == 1:
            operations.append((node, 'delete_object', {'Key': key, 'expected': 204}))
        elif mode == 'complete' and i == 0:
            operations.append((node, 'complete_multipart_upload',
                               {**prepare_part(node, key, data), **condition, 'allow': (409, 412)}))
        else:
            operations.append((node, 'put_object',
                               {'Key': key, 'Body': data, 'ChecksumSHA256': checksum(data),
                                'allow': (404, 409) if mode == 'delete' else (409, 412), **condition}))
    replies = race(operations)
    winners, marker = resolve(mode, replies, payloads)
    history.extend(winners)
    for node in nodes:
        verify_history(node, key, history, marker)
    return {'participants': [node.endpoint for node in writers], 'versions': [row[0] for row in history],
            'marker': marker, 'responses': [status(reply) for reply in replies]}


def withheld(node, operation, **params):
    """Withhold the successful SDK response from the caller, preserving observer evidence."""
    evidence = {}

    def send():
        response = node.call(operation, **params)
        evidence.update(response)
        node.log({'operation_id': node.local.record['operation_id'], 'event': 'reply_withheld',
                  'outcome': 'unknown', 'operation': operation})
        raise TimeoutError('withheld response')

    try:
        send()
    except TimeoutError:
        if not evidence:
            raise
    return evidence


def lost_reply(nodes, key, random, *, multipart=False):
    data = random.randbytes(2048)
    operation, params = ('complete_multipart_upload', prepare_part(nodes[0], key, data)) if multipart else (
        'put_object', {'Key': key, 'Body': data, 'ChecksumSHA256': checksum(data), 'IfNoneMatch': '*'})
    observed = withheld(nodes[0], operation, **params)
    history = [receipt(observed, data, part_checksum([data]) if multipart else None)]
    for node in nodes:
        verify_history(node, key, history)
    if multipart:
        retry = nodes[1].call(operation, **params)
        require(receipt(retry, data, part_checksum([data])) == history[0], 'completion retry changed the receipt')
    else:
        retry = nodes[1].call(operation, **params, allow=(412,))
        expected_error(retry, (412, 'PreconditionFailed'))
    for node in nodes:
        verify_history(node, key, history)
    return {'participants': [n.endpoint for n in nodes], 'versions': [history[0][0]],
            'responses': [200, status(retry)], 'verified_before_retry': True}


def observe_after_failure(nodes, key):
    observations = []
    for node in nodes:
        row = {'endpoint': node.endpoint, 'versions': []}
        observations.append(row)
        try:
            page = node.call('list_object_versions', Prefix=key)
            row['markers'] = [v['VersionId'] for v in page.get('DeleteMarkers', []) if v['Key'] == key]
            require(page.get('IsTruncated') is False, 'truncated observation')
            for item in page.get('Versions', []):
                if item['Key'] != key:
                    continue
                response = node.call('get_object', Key=key, VersionId=item['VersionId'], ChecksumMode='ENABLED')
                with closing(response['Body']) as stream:
                    data = stream.read(8193)
                    require(len(data) == response['ContentLength'] <= 8192, 'unexpected conditional object length')
                row['versions'].append({'id': version(response), 'etag': etag(response), 'latest': item['IsLatest'],
                                        'sha256': checksum(data), 'checksum_header': response.get('ChecksumSHA256')})
        except Exception as exc:
            row['error'] = describe(exc)
    return observations


def run(nodes, args, check):
    enable_versioning(nodes)
    for iteration in range(args.rounds):
        seed = args.seed + iteration
        random = Random(seed)
        writers = nodes[iteration % len(nodes):] + nodes[:iteration % len(nodes)]
        for mode in ('create', 'match', 'complete', 'delete', 'lost-put', 'lost-complete'):
            key = f'conditional/{iteration}/{mode}'
            with check(key) as evidence:
                evidence['seed'] = seed
                try:
                    if mode.startswith('lost-'):
                        evidence.update(lost_reply(writers, key, random, multipart=mode == 'lost-complete'))
                    else:
                        evidence.update(contest(writers, mode, key, random))
                except Exception:
                    evidence['observations'] = observe_after_failure(nodes, key)
                    raise


def verify_delete_batch_preconditions(reply, expected_deleted, expected_precondition_failed):
    """Validate DeleteObjects <Deleted> and <Error> entries for conditional batch deletes."""
    require(status(reply) == 200, f'DeleteObjects returned unexpected HTTP {status(reply)}')
    deleted = sorted(row.get('Key') for row in reply.get('Deleted', []))
    errors = [(row.get('Key'), row.get('Code')) for row in reply.get('Errors', [])]
    require(deleted == sorted(expected_deleted),
            f'DeleteObjects Deleted mismatch: expected {sorted(expected_deleted)}, got {deleted}')
    expected_errors = sorted((key, 'PreconditionFailed') for key in expected_precondition_failed)
    require(sorted(errors) == expected_errors,
            f'DeleteObjects Errors mismatch: expected {expected_errors}, got {sorted(errors)}')


def delete_objects_preconditions(nodes, args, check):
    """Verify DeleteObjects <LastModifiedTime> and <Size> preconditions preserve on mismatch."""
    first, other = nodes[0], nodes[-1]
    key_a = 'delete-preconditions/alpha'
    key_b = 'delete-preconditions/beta'
    body_a = b'alpha-precondition-v1'
    body_b = b'beta-precondition-payload-v1'

    with check('delete-preconditions/mismatch-preserved') as evidence:
        first.call('put_object', Key=key_a, Body=body_a)
        first.call('put_object', Key=key_b, Body=body_b)
        meta_a = other.call('head_object', Key=key_a)
        meta_b = other.call('head_object', Key=key_b)
        require(meta_a.get('ContentLength') == len(body_a) and meta_b.get('ContentLength') == len(body_b),
                'HeadObject ContentLength did not match seeded payloads')
        mtime_a, mtime_b = meta_a['LastModified'], meta_b['LastModified']
        mismatch_reply = other.call('delete_objects', Delete={'Objects': [
            {'Key': key_a, 'LastModifiedTime': mtime_a - timedelta(hours=1), 'Size': len(body_a)},
            {'Key': key_b, 'LastModifiedTime': mtime_b, 'Size': len(body_b) + 1},
        ]})
        verify_delete_batch_preconditions(mismatch_reply, [], [key_a, key_b])
        for node in nodes:
            read(node.call('get_object', Key=key_a), body_a)
            read(node.call('get_object', Key=key_b), body_b)
        evidence.update(rejected=[key_a, key_b], preserved=[key_a, key_b])

    with check('delete-preconditions/mixed-and-matching') as evidence:
        mixed_reply = other.call('delete_objects', Delete={'Objects': [
            {'Key': key_a, 'LastModifiedTime': mtime_a, 'Size': len(body_a)},
            {'Key': key_b, 'LastModifiedTime': mtime_b + timedelta(hours=1), 'Size': len(body_b) + 7},
        ]})
        verify_delete_batch_preconditions(mixed_reply, [key_a], [key_b])
        for node in nodes:
            assert_deleted(node.call('get_object', Key=key_a, allow=(404,)))
            read(node.call('get_object', Key=key_b), body_b)
        final_reply = first.call('delete_objects', Delete={'Objects': [
            {'Key': key_b, 'LastModifiedTime': mtime_b, 'Size': len(body_b)},
        ]})
        verify_delete_batch_preconditions(final_reply, [key_b], [])
        for node in nodes:
            assert_deleted(node.call('get_object', Key=key_b, allow=(404,)))
        evidence.update(deleted=[key_a, key_b])
