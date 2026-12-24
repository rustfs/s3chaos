"""RustFS metadata listings and custom bucket operations."""

import os
from time import monotonic_ns
from urllib.parse import quote, urlencode
from uuid import uuid4
from xml.etree import ElementTree

from protocol.cross_node import require
from protocol.data_smoke import now
from protocol.s3.conditional import enable_versioning, put, verify_history
from protocol.s3.fixture import checksum, etag, read, version

OBJECTS = 'list_objects_v2_with_metadata'
VERSIONS = 'list_object_versions_with_metadata'
ENGINE = 'bucket_engine_operation'
DELETE_CONFIG = {'delete_bucket_logging': 'logging', 'delete_bucket_notification_configuration': 'notification'}
NS = '{http://s3.amazonaws.com/doc/2006-03-01/}'
OBJECT_KEYS = [f'objects/{i}' for i in range(8)]


def request(node, operation, query, *, anonymous=False, body=b'', content_type=None, decode=None):
    """Issue a single extension request. The SDK listing parser discards UserMetadata."""
    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    from botocore.httpsession import URLLib3Session

    method = 'POST' if operation == ENGINE else 'GET'
    expected, error = (403, 'AccessDenied') if anonymous else (
        (501, 'NotImplemented') if operation == ENGINE and decode is None else (200, None))
    if operation in DELETE_CONFIG:
        resource = DELETE_CONFIG[operation]
        require(query == {resource: ''} and not anonymous and not body and decode is None,
                'invalid configuration deletion')
        method, expected = 'DELETE', 204
    else:
        resource = urlencode(query, quote_via=quote)
    url = f'{node.endpoint}/{node.bucket}?' + resource
    req = AWSRequest(method=method, url=url, data=body, headers={'Content-Type': content_type} if content_type else {})
    if not anonymous:
        creds = Credentials(os.environ['AWS_ACCESS_KEY_ID'], os.environ['AWS_SECRET_ACCESS_KEY'],
                            os.environ.get('AWS_SESSION_TOKEN'))
        S3SigV4Auth(creds, 's3', node.client.meta.region_name).add_auth(req)
    prepared = req.prepare()
    params = {'Bucket': node.bucket, 'Anonymous': anonymous,
              **{k: v for k, v in query.items() if k not in ('continuation-token', 'key-marker', 'version-id-marker')}}
    record = node.local.record = {
        'operation_id': uuid4().hex, 'operation': operation, 'endpoint': node.endpoint, 'params': params,
        'started_at': now(), 'expected_status': [expected], 'retries': 0, 'outcome': 'unknown',
        'signed': 'Authorization' in prepared.headers,
    }
    if decode is not None and 'continuation-token' in query:
        record['input_cursor_sha256'] = checksum(query['continuation-token'].encode())
    if decode is not None or body:
        record['body_sha256'] = checksum(body)
    node.local.barrier = None
    start = monotonic_ns()
    session = URLLib3Session(timeout=(5, 30), verify=os.getenv('AWS_CA_BUNDLE') or True)
    try:
        node.before_send(prepared)
        response = session.send(prepared)
        record.update(finished_ns=monotonic_ns(), http_status=response.status_code,
                      request_id=response.headers.get('x-amz-request-id'))
        require(record['request_id'], f'{operation} missing request ID')
        if operation in DELETE_CONFIG:
            require(response.status_code == 204 and not response.content,
                    f'{operation} unexpected HTTP {response.status_code} or body')
            record.update(code=None, response={'body_sha256': checksum(response.content)}, outcome='acknowledged')
            return record['response']
        if decode is not None:
            require(response.status_code == 200, f"{query.get('x-rustfs-engine-op', operation)} unexpected HTTP {response.status_code}")
            record.update(code=None, response=decode(response), outcome='acknowledged')
            return record['response']
        root = ElementTree.fromstring(response.content)
        code = root.findtext('{*}Code')
        record.update(code=code, response={'body_sha256': checksum(response.content)})
        require(response.status_code == expected and code == error,
                f'{operation} unexpected HTTP {response.status_code} ({code})')
        if error:
            require(root.tag in ('Error', NS + 'Error') and root.find('.//{*}UserMetadata') is None,
                    'expected an error without metadata')
        record['outcome'] = 'rejected' if error else 'acknowledged'
        return root
    except Exception as exc:
        record['exception'] = type(exc).__name__
        raise
    finally:
        session.close()
        record.update(finished_at=now(), elapsed_ms=(monotonic_ns() - start) / 1e6)
        node.log(record)


def pages(nodes, operation, prefix, count, limit):
    versions = operation == VERSIONS
    root_name = 'ListVersionsResult' if versions else 'ListBucketResult'
    fields = ('NextKeyMarker', 'NextVersionIdMarker') if versions else ('NextContinuationToken',)
    params = ('key-marker', 'version-id-marker') if versions else ('continuation-token',)
    query = {'versions': ''} if versions else {'list-type': '2'}
    query.update({'metadata': 'true', 'prefix': prefix, 'max-keys': limit})
    entries, seen = [], set()
    for i in range(count + 1):
        node = nodes[i % len(nodes)]
        root = request(node, operation, query)
        require(root.tag == NS + root_name and root.findtext(NS + 'Name') == node.bucket
                and root.findtext(NS + 'Prefix') == prefix and not root.findall(NS + 'CommonPrefixes'),
                'wrong metadata listing scope')
        items = [r for r in root if r.tag in (NS + 'Contents', NS + 'Version', NS + 'DeleteMarker')]
        require(len(items) <= limit and (versions or root.findtext(NS + 'KeyCount') == str(len(items))),
                'wrong metadata page size')
        entries.extend(items)
        more = root.findtext(NS + 'IsTruncated')
        require(more in ('true', 'false'), 'missing truncation state')
        if more == 'false':
            require(len(entries) == count, 'incomplete metadata listing or unexpected entries')
            return entries
        cursor = tuple(root.findtext(NS + field) for field in fields)
        require(items and all(cursor) and cursor not in seen, 'missing or repeated metadata cursor')
        seen.add(cursor)
        query.update(zip(params, cursor))
    require(False, 'metadata pagination exceeded fixture size')


def write(node, key, label):
    data = f'{key}/{label}'.encode()
    metadata = {'revision': label, 'description': f'{label} <x> & y'}
    result = node.call('put_object', Key=key, Body=data, Metadata=metadata)
    return version(result), etag(result), data, metadata


def compare(node, item, key, expected, *, latest=None):
    identity, tag, data, metadata = expected
    target = {'Key': key}
    if latest is None:
        require(item.tag == NS + 'Contents', 'expected an object')
    else:
        require(item.tag == NS + 'Version' and item.findtext(NS + 'VersionId') == identity
                and item.findtext(NS + 'IsLatest') == str(latest).lower(), 'wrong version identity or order')
        target['VersionId'] = identity
    fields = item.findall(NS + 'UserMetadata')
    require(len(fields) == 1 and len(fields[0]) == len(metadata)
            and {field.tag: field.text for field in fields[0]} == {NS + k: v for k, v in metadata.items()},
            'missing, duplicate or stale user metadata')
    require(item.findtext(NS + 'Key') == key and item.findtext(NS + 'ETag') == tag
            and item.findtext(NS + 'Size') == str(len(data)), 'metadata listing differs from write')
    head = node.call('head_object', **target)
    require(version(head) == identity and etag(head) == tag and head['ContentLength'] == len(data)
            and head['Metadata'] == metadata, 'HEAD differs from metadata listing')
    get = read(node.call('get_object', **target), data, identity=identity, tag=tag)
    require(get['Metadata'] == metadata, 'GET returned metadata from a different version')


def check_versions(nodes, key, history, marker=None):
    entries = pages(nodes, VERSIONS, key, len(history) + int(marker is not None), 1)
    if marker:
        item = entries.pop(0)
        require(item.tag == NS + 'DeleteMarker' and item.findtext(NS + 'Key') == key
                and item.findtext(NS + 'VersionId') == marker and item.findtext(NS + 'IsLatest') == 'true'
                and all(item.find(NS + name) is None for name in ('UserMetadata', 'UserTags', 'Internal', 'ETag', 'Size')),
                'wrong delete marker or leaked version metadata')
    for i, (item, entry) in enumerate(zip(entries, reversed(history), strict=True)):
        compare(nodes[(i + 1) % len(nodes)], item, key, entry, latest=not marker and i == 0)


def run(nodes, args, check):
    enable_versioning(nodes)
    first, last = nodes[0], nodes[-1]
    with check('extensions/objects') as evidence:
        expected = [write(nodes[i % len(nodes)], key, f'initial-{i}') for i, key in enumerate(OBJECT_KEYS)]
        for phase in ('initial', 'replacement'):
            if phase == 'replacement':
                expected[0] = write(last, OBJECT_KEYS[0], phase)
            entries = pages(nodes, OBJECTS, 'objects/', len(expected), 2)
            for i, item in enumerate(entries):
                compare(nodes[(i + 1) % len(nodes)], item, OBJECT_KEYS[i], expected[i])
            evidence[phase] = [row[0] for row in expected]
    with check('extensions/versions') as evidence:
        key = 'history'
        a, b, c = [write(nodes[i % len(nodes)], key, f'revision-{i}') for i in range(3)]
        marker = version(last.call('delete_object', Key=key, expected=204))
        check_versions(nodes, key, [a, b, c], marker)
        first.call('delete_object', Key=key, VersionId=b[0], expected=204)
        check_versions(nodes, key, [a, c], marker)
        last.call('delete_object', Key=key, VersionId=marker, expected=204)
        check_versions(nodes, key, [a, c])
        evidence.update(versions=[a[0], b[0], c[0]], marker=marker)
    with check('extensions/private'):
        for node in nodes:
            request(node, OBJECTS, {'list-type': '2', 'metadata': 'true'}, anonymous=True)
            request(node, VERSIONS, {'versions': '', 'metadata': 'true'}, anonymous=True)
            request(node, ENGINE, {'x-rustfs-engine-op': 'inspect'}, anonymous=True)
    with check('extensions/unbound') as evidence:
        original = put(first, 'sentinel', b'unbound')
        for node in nodes:
            request(node, ENGINE, {'x-rustfs-engine-op': 'inspect'})
            verify_history(node, 'sentinel', [original])
        evidence['version'] = original[0]
