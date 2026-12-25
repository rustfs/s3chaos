"""Request evidence and ownership of the temporary bucket for an SDK case."""

from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
import signal
import threading
from time import monotonic_ns
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import OWNER, require
from protocol.data_smoke import now
from protocol.tables.smoke import SmokeFailure


def json_safe(value):
    """Normalize datetime objects inside logged S3 params/responses into RFC3339 strings."""
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            return value.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
        return value.isoformat()
    if isinstance(value, dict):
        return {k: json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    return value


REQUEST_FIELDS = ('Bucket', 'Key', 'VersionId', 'IfMatch', 'IfNoneMatch', 'Range', 'UploadId',
                  'PartNumber', 'Prefix', 'Delimiter', 'MaxKeys', 'ChecksumSHA256', 'CopySource', 'Delete',
                  'MultipartUpload', 'VersioningConfiguration', 'ServerSideEncryption', 'BucketLoggingStatus')


@contextmanager
def defer_cancellation():
    """Finish a bounded service transition or shutdown before delivering a pending cancellation."""
    pending = None
    previous = {}

    def defer(signum, frame):
        nonlocal pending
        pending = signum

    # The helper may start a long-lived service, which must inherit an unblocked signal mask.
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, defer)
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if pending is not None:
            signal.raise_signal(pending)


def checksum(data):
    return b64encode(sha256(data).digest()).decode()


def version(reply):
    value = reply.get('VersionId')
    require(isinstance(value, str) and value not in ('', 'null'), 'missing version identity')
    return value


def etag(reply):
    value = reply.get('ETag')
    require(isinstance(value, str) and value.strip('" '), 'missing ETag')
    return value


def status(reply):
    return reply['ResponseMetadata']['HTTPStatusCode']


def expected_error(reply, *pairs):
    require((status(reply), reply.get('Error', {}).get('Code')) in pairs,
            f'unexpected HTTP response, expected {pairs}')


def read(reply, expected, *, identity=None, tag=None):
    with closing(reply['Body']) as stream:
        require(reply.get('ContentLength') == len(expected), 'ContentLength mismatch')
        actual = stream.read(len(expected) + 1)
        require(actual == expected, f'expected SHA256 {checksum(expected)}, received {checksum(actual)}')
    if identity is not None:
        require(reply.get('VersionId') == identity, 'read returned a different VersionId')
    if tag is not None:
        require(etag(reply) == tag, 'read returned a different ETag')
    return reply


def assert_deleted(reply):
    if 'Body' in reply:
        reply['Body'].close()
    expected_error(reply, (404, 'NoSuchKey'))


def sdk(endpoint, region, style='path', *, credentials=None):
    import boto3
    from botocore.config import Config
    proxies = {} if urlsplit(endpoint).hostname in ('127.0.0.1', '::1', 'localhost') else None
    return boto3.client('s3', endpoint_url=endpoint, region_name=region, **(credentials or {}),
                        config=Config(connect_timeout=5, read_timeout=30, signature_version='s3v4', proxies=proxies,
                                      retries={'total_max_attempts': 1}, s3={'addressing_style': style}))


class Node:
    """One independent client per endpoint. Record only fields safe for a report."""

    def __init__(self, endpoint, bucket, region, log, style='path', *, credentials=None):
        self.endpoint, self.bucket, self.log = endpoint, bucket, log
        self.client = sdk(endpoint, region, style, credentials=credentials) if credentials else sdk(endpoint, region, style)
        self.temporary = bool(credentials and credentials.get('aws_session_token'))
        self.session_id = checksum((bucket + ':' + credentials['aws_access_key_id']).encode()) if credentials else None
        self.local = threading.local()
        self.client.meta.events.register('before-send.s3', self.before_send)

    def before_send(self, request, **kwargs):
        record = self.local.record
        require('sent_ns' not in record, 'SDK sent an unexpected retry')
        record.update(method=request.method, host=urlsplit(request.url).netloc,
                      path=urlsplit(request.url).path)
        if 'input_sha256' in record:
            record['signed'] = 'Authorization' in request.headers
            if self.session_id:
                auth = request.headers['Authorization']
                auth = auth.decode() if isinstance(auth, bytes) else auth
                key = auth.partition('Credential=')[2].partition('/')[0]
                require(bool(request.headers.get('X-Amz-Security-Token')) is self.temporary and
                        checksum((self.bucket + ':' + key).encode()) == self.session_id, 'wrong session signer')
                record['session_id'] = self.session_id
            origin = request.headers.get('Origin')
            if origin is not None:
                record['origin'] = origin.decode() if isinstance(origin, bytes) else origin
        if request.method in ('PUT', 'POST', 'DELETE'):
            self.log({**record, 'event': 'intent'})
        if self.local.barrier is not None:
            self.local.barrier.wait(timeout=15)
        record['sent_ns'] = monotonic_ns()

    def call(self, operation, *, allow=(), barrier=None, expected=200, capture=None, **args):
        from botocore.exceptions import ClientError
        if operation != 'list_buckets':
            args.setdefault('Bucket', self.bucket)
        expected_codes = expected if isinstance(expected, tuple) else (expected,)
        record = self.local.record = {
            'operation_id': uuid4().hex, 'operation': operation, 'endpoint': self.endpoint,
            'params': {k: json_safe(args[k]) for k in REQUEST_FIELDS if k in args},
            'expected_status': [*expected_codes, *allow], 'started_at': now(), 'outcome': 'unknown',
        }
        if capture is not None:
            record['input_sha256'] = capture.fingerprint(args)
        if isinstance(args.get('Body'), bytes):
            record['body_sha256'] = checksum(args['Body'])
        self.local.barrier = barrier
        start = monotonic_ns()
        try:
            try:
                reply = getattr(self.client, operation)(**args)
            except ClientError as exc:
                reply = exc.response
            record['finished_ns'] = monotonic_ns()
            meta = reply.get('ResponseMetadata', {})
            http = meta.get('HTTPStatusCode')
            code = reply.get('Error', {}).get('Code')
            record.update(http_status=http, code=code, request_id=meta.get('RequestId'),
                          retries=meta.get('RetryAttempts'),
                          response={k: json_safe(reply[k]) for k in ('VersionId', 'ETag', 'DeleteMarker', 'UploadId',
                                                                      'ChecksumSHA256', 'ObjectSize', 'Checksum',
                                                                      'ContentLength', 'ContentRange', 'PartsCount',
                                                                      'LastModified', 'LoggingEnabled') if k in reply})
            if operation == 'delete_objects' and 'Error' not in reply:
                record['response']['Deleted'] = [
                    {k: json_safe(row[k]) for k in ('Key', 'VersionId') if k in row}
                    for row in reply.get('Deleted', [])
                ]
                record['response']['Errors'] = [
                    {k: json_safe(row[k]) for k in ('Key', 'VersionId', 'Code') if k in row}
                    for row in reply.get('Errors', [])
                ]
            if operation == 'get_bucket_versioning':
                record['response']['configured'] = 'Status' in reply
            if operation == 'list_objects_v2' and args.get('MaxKeys') == 1:
                record['response'].update(IsTruncated=reply.get('IsTruncated'), KeyCount=reply.get('KeyCount'),
                                          entries=len(reply.get('Contents', [])))
            if operation in ('put_bucket_tagging', 'get_bucket_tagging'):
                tags = args.get('Tagging', reply).get('TagSet', [])
                record['owner_sha256'] = [checksum(t['Value'].encode()) for t in tags if t['Key'] == OWNER]
            if operation in ('list_object_versions', 'list_multipart_uploads') and 'Prefix' not in args:
                kinds = ('Versions', 'DeleteMarkers') if operation == 'list_object_versions' else ('Uploads',)
                record['response'].update(IsTruncated=reply.get('IsTruncated'),
                                          entries=sum(len(reply.get(k, [])) for k in kinds))
            if (http in expected_codes and 'Error' not in reply) or (http == 304 and http in allow):
                record['outcome'] = 'acknowledged'
            elif isinstance(http, int) and ((400 <= http < 500 and http != 408) or (http in allow and http in (500, 503, 507))):
                record['outcome'] = 'rejected'
            require((http in expected_codes and 'Error' not in reply) or (http in allow and 'Error' in reply),
                    f'{operation} unexpected HTTP {http} ({code})')
            require(record['retries'] == 0 and record['request_id'] and 'sent_ns' in record,
                    f'{operation} missing request evidence or retried')
            if capture is not None:
                record['response'].update(capture.observe(reply))
            return reply
        except BaseException as exc:
            if 'reply' in locals() and 'Body' in reply:
                reply['Body'].close()
            record['exception'] = type(exc).__name__
            raise
        finally:
            record.update(finished_at=now(), elapsed_ms=(monotonic_ns() - start) / 1e6)
            self.log(record)


def race(operations, *, receipts=False):
    """Require overlapping wire requests. A serial execution proves no race."""
    barrier = threading.Barrier(len(operations))

    def invoke(item):
        node, operation, params = item
        try:
            return node.call(operation, barrier=barrier, **params), node.local.record
        except BaseException:
            barrier.abort()
            raise

    with ThreadPoolExecutor(len(operations)) as pool:
        results = list(pool.map(invoke, operations))
    require(max(row['sent_ns'] for _, row in results) < min(row['finished_ns'] for _, row in results),
            'wire requests did not overlap')
    return [record for _, record in results] if receipts else [reply for reply, _ in results]


def delete_batch(node, entries, **params):
    reply = node.call('delete_objects', Delete={'Objects': entries}, **params)
    expected = sorted((x['Key'], x.get('VersionId')) for x in entries)
    actual = sorted((x['Key'], x.get('VersionId')) for x in reply.get('Deleted', []))
    require(actual == expected and not reply.get('Errors'), 'incomplete batch deletion')


def cleanup(node, run_id):
    tags = node.call('get_bucket_tagging')['TagSet']
    require({'Key': OWNER, 'Value': run_id} in tags, 'bucket ownership mismatch')
    uploads = node.call('list_multipart_uploads')
    require(uploads.get('IsTruncated') is False, 'unexpected upload count during cleanup')
    for item in uploads.get('Uploads', []):
        node.call('abort_multipart_upload', Key=item['Key'], UploadId=item['UploadId'], expected=204)
    # All workloads except listing create fewer than 1,000 versions.
    for _ in range(12):
        page = node.call('list_object_versions')
        entries = [{'Key': obj['Key'], 'VersionId': obj['VersionId']}
                   for obj in page.get('Versions', []) + page.get('DeleteMarkers', [])]
        if not entries:
            require(page.get('IsTruncated') is False, 'incomplete cleanup inventory')
            break
        for offset in range(0, len(entries), 64):
            delete_batch(node, entries[offset:offset + 64])
    else:
        raise SmokeFailure('cleanup exceeded the owned inventory')
    node.call('delete_bucket', expected=204)
    require(status(node.call('head_bucket', allow=(404,))) == 404, 'bucket remains after deletion')


@contextmanager
def owned_bucket(node, result, region, *, lock=False, reused=False):
    """Create a fresh tagged bucket and record its own cleanup, including on test failure."""
    require(status(node.call('head_bucket', allow=(404,))) == 404, 'bucket already exists')
    config = {} if region == 'us-east-1' else {'CreateBucketConfiguration': {'LocationConstraint': region}}
    if lock:
        config['ObjectLockEnabledForBucket'] = True
    result['cleanup'] = 'unresolved'
    node.call('create_bucket', **config)
    if reused:
        # A duplicate CreateBucket can succeed in us-east-1. Fail before claiming or cleaning the name.
        versions = node.call('list_object_versions')
        require(versions.get('IsTruncated') is False and not versions.get('Versions')
                and not versions.get('DeleteMarkers'), 'recreated bucket contains versions or delete markers')
        uploads = node.call('list_multipart_uploads')
        require(uploads.get('IsTruncated') is False and not uploads.get('Uploads'), 'recreated bucket contains uploads')
        expected_error(node.call('get_bucket_tagging', allow=(404,)), (404, 'NoSuchTagSet'))
        expected_error(node.call('get_bucket_policy', allow=(404,)), (404, 'NoSuchBucketPolicy'))
        require('Status' not in node.call('get_bucket_versioning'), 'recreated bucket has versioning settings')
    try:
        node.call('put_bucket_tagging', Tagging={'TagSet': [{'Key': OWNER, 'Value': result['run_id']}]})
        yield node
    finally:
        pending = {status for row in result.get('checks', ()) for status in row.get('pending_buckets', {}).values()}
        if 'failed' in pending:
            result['cleanup'] = 'failed'
        try:
            cleanup(node, result['run_id'])
            if not pending:
                result['cleanup'] = 'passed'
        except Exception as exc:
            result['cleanup'] = 'failed'
            result['cleanup_error'] = describe(exc)


@contextmanager
def fixture(result, directory, endpoints, *, lock=False, bucket_factory=None):
    bucket = result['bucket']
    region = result['region']
    guard = threading.Lock()

    def log(record):
        event = 'event' in record
        with guard, (directory / ('events.jsonl' if event else 'requests.jsonl')).open('a') as output:
            output.write(json.dumps(json_safe({**record, 'run_id': result['run_id'], 'case': result['case']})) + '\n')
            output.flush()
            os.fsync(output.fileno())
            if not event:
                result['requests'] += 1

    nodes = []
    try:
        for url in endpoints:
            nodes.append(Node(url, bucket, region, log))
        node = nodes[0]
        factory = bucket_factory or owned_bucket
        with factory(node, result, region, lock=lock):
            yield nodes
    finally:
        for n in nodes:
            n.client.close()


def describe(exc):
    if isinstance(exc, SmokeFailure):
        return str(exc)
    if isinstance(exc, KeyError) and exc.args and isinstance(exc.args[0], str) and exc.args[0].isidentifier():
        return f'missing field {exc.args[0]}'
    return type(exc).__name__
