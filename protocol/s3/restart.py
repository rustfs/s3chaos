"""Restart an isolated loopback RustFS process and verify reads, configuration and unfinished work."""

from contextlib import ExitStack, contextmanager
import hashlib
import os
from pathlib import Path
import re
import secrets
import signal
import socket
from tempfile import TemporaryDirectory
import time

from protocol.cross_node import OWNER, require
from protocol.s3.fixture import checksum, defer_cancellation, etag, version


def management_settings(data_addresses):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        address = f'127.0.0.1:{sock.getsockname()[1]}'
    require(address not in data_addresses, 'private listeners must be separate')
    return dict(RUSTFS_CONSOLE_ADDRESS=address, RUSTFS_ADMIN_LEGACY_ON_S3='false')


class Server:
    """Limit process signals and disk removal to children and directories created by this case."""

    def __init__(self, binary, root, address, result, settings):
        self.binary, self.root, self.address, self.result = binary, root, address, result
        self.disks = [root / f'disk{i}' for i in range(4)]
        for disk in self.disks:
            disk.mkdir()
        self.stack = ExitStack()
        key = 'default:' + checksum(secrets.token_bytes(32))
        self.settings = dict(RUSTFS_KMS_ENABLE='true', RUSTFS_KMS_BACKEND='static', RUSTFS_KMS_STATIC_SECRET_KEY=key)
        if callable(settings):
            self.settings = settings(root)
        else:
            self.settings.update(settings or {})
        self.processes = result['processes'] = []

    def start(self):
        from fault.local_process_recovery import server

        record = {'request_start': self.result['requests'], 'start_ns': time.monotonic_ns()}
        self.child = self.stack.enter_context(server(self.binary, self.root, self.address, self.disks, self.settings))
        record.update(ready_ns=time.monotonic_ns(), pid=self.child.pid)
        self.processes.append(record)

    def stop(self, abrupt=False):
        try:
            require(self.child.poll() is None, 'private process exited unexpectedly')
            if abrupt:
                self.child.kill()
            else:
                self.child.terminate()
            code = self.child.wait(timeout=30)
            self.processes[-1].update(returncode=code, stopped_ns=time.monotonic_ns())
            require(code == (-signal.SIGKILL if abrupt else 0), 'unexpected RustFS exit status')
        finally:
            self.stack.close()

    def restart(self):
        self.stop(abrupt=True)
        self.start()


@contextmanager
def private(args, result, settings=None, *, temp_parent=None, host_factory=Server, management=False):
    """Run with fresh credentials, four private drives and no connection to the supplied cluster."""
    import boto3

    require(args.binary and not args.endpoint, 'private server requires --binary or RUSTFS_BINARY and no endpoint')
    binary = Path(args.binary).resolve(strict=True)
    with binary.open('rb') as source:
        result['binary_sha256'] = hashlib.file_digest(source, 'sha256').hexdigest()
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        address = f'127.0.0.1:{probe.getsockname()[1]}'
    result.update(endpoints=['http://' + address], region='us-east-1')
    previous_env = dict(os.environ)
    previous_session = boto3.DEFAULT_SESSION
    try:
        boto3.DEFAULT_SESSION = None
        os.environ.update(AWS_ACCESS_KEY_ID=secrets.token_hex(10), AWS_SECRET_ACCESS_KEY=secrets.token_hex(24),
                          AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
                          AWS_EC2_METADATA_DISABLED='true', AWS_DEFAULT_REGION=result['region'], NO_PROXY='*', no_proxy='*')
        for key in ('AWS_PROFILE', 'AWS_SESSION_TOKEN', 'AWS_SECURITY_TOKEN', 'AWS_DEFAULT_PROFILE'):
            os.environ.pop(key, None)
        with ExitStack() as resources:
            directory = resources.enter_context(TemporaryDirectory(prefix='s3chaos-restart-', dir=temp_parent))
            host = host_factory(binary, Path(directory), address, result, settings)
            if management:
                host.settings.update(management_settings([address]))
            try:
                with defer_cancellation():
                    host.start()
                    resources.callback(host.stop)
                yield host
            finally:
                with defer_cancellation():
                    resources.close()
    finally:
        boto3.DEFAULT_SESSION = previous_session
        os.environ.clear()
        os.environ.update(previous_env)
        result['private_disks_removed'] = 'directory' in locals() and not Path(directory).exists()


def validate(data, calls):
    processes = data['processes']
    if (len(data['endpoints']) != 1 or not re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', data['endpoints'][0])
            or data['region'] != 'us-east-1' or not re.fullmatch('[a-f0-9]{64}', data['binary_sha256'])
            or data['private_disks_removed'] is not True or len(processes) != 2
            or processes[0]['pid'] == processes[1]['pid'] or processes[0]['request_start'] != 0
            or processes[1]['request_start'] != data['checks'][0]['boundary']):
        return False
    if data.get('case') == 's3-write-crash':
        row = data['checks'][0]
        if row['stopped_ns'] != processes[0]['stopped_ns'] or any(
                probe['closed_ns'] >= processes[1]['start_ns'] for probe in row['probes']):
            return False
    previous = 0
    for i, p in enumerate(processes):
        end = processes[1]['request_start'] if i == 0 else len(calls)
        if not (type(p['pid']) is int and p['pid'] > 0 and p['returncode'] == (-signal.SIGKILL if i == 0 else 0)
                and previous < p['start_ns'] < p['ready_ns'] <= calls[p['request_start']]['sent_ns']
                and calls[end-1]['finished_ns'] < p['stopped_ns']):
            return False
        previous = p['stopped_ns']
    return True


CORS = [{'AllowedMethods': ['GET'], 'AllowedOrigins': ['https://restart.qualification.test']}]
LIFECYCLE = [{'ID': 'future', 'Filter': {'Prefix': 'expires/'}, 'Status': 'Enabled', 'Expiration': {'Days': 30}}]
WEBSITE = {'IndexDocument': {'Suffix': 'home.html'}, 'ErrorDocument': {'Key': 'error.html'}}
TAG = {'Key': 'color', 'Value': 'green'}
LOCK = {'ObjectLockEnabled': 'Enabled'}
BLOCK = dict(BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)


def configuration(flow, tags):
    from protocol.s3.cycles import canonical, check_policy

    def check(operation, **wanted):
        result = flow.call(0, 'get_' + operation)
        require(all(result.get(k) == v for k, v in wanted.items()), f'{operation} changed across restart')

    check('bucket_location', LocationConstraint=None)
    check('bucket_versioning', Status='Enabled')
    check('bucket_cors', CORSRules=CORS)
    check('bucket_website', **WEBSITE)
    check('bucket_accelerate_configuration', Status='Enabled')
    check('bucket_request_payment', Payer='Requester')
    check('public_access_block', PublicAccessBlockConfiguration=BLOCK)
    check('object_lock_configuration', ObjectLockConfiguration=LOCK)
    check('bucket_notification_configuration', EventBridgeConfiguration={})
    check_policy(flow, False)
    rules = flow.call(0, 'get_bucket_lifecycle_configuration')['Rules']
    require(len(rules) == 1 and all(rules[0].get(k) == v for k, v in LIFECYCLE[0].items()), 'lifecycle changed')
    require(sorted(flow.call(0, 'get_bucket_tagging')['TagSet'], key=canonical) == sorted(tags, key=canonical),
            'bucket tags changed')
    rules = flow.call(0, 'get_bucket_encryption')['ServerSideEncryptionConfiguration']['Rules']
    require(len(rules) == 1 and rules[0]['ApplyServerSideEncryptionByDefault']['SSEAlgorithm'] == 'AES256',
            'lost default encryption')


def run(flow, step):
    from protocol.s3.cycles import DENIED, check_versions, default_encryption, policy, upload_start, verify_uploads

    tags = [TAG, {'Key': OWNER, 'Value': flow.bucket.removeprefix('qualification-')}]
    flow.call(0, 'put_bucket_tagging', Tagging={'TagSet': tags})
    flow.call(0, 'put_bucket_cors', CORSConfiguration={'CORSRules': CORS})
    flow.call(0, 'put_bucket_website', WebsiteConfiguration=WEBSITE)
    flow.call(0, 'put_bucket_accelerate_configuration', AccelerateConfiguration={'Status': 'Enabled'})
    flow.call(0, 'put_bucket_request_payment', RequestPaymentConfiguration={'Payer': 'Requester'})
    flow.call(0, 'put_bucket_notification_configuration', NotificationConfiguration={'EventBridgeConfiguration': {}})
    flow.call(0, 'put_bucket_lifecycle_configuration', LifecycleConfiguration={'Rules': LIFECYCLE})
    flow.call(0, 'put_bucket_policy', Policy=policy(flow, False), expected=204)
    flow.call(0, 'put_public_access_block', PublicAccessBlockConfiguration=BLOCK)
    flow.call(0, 'put_object_lock_configuration', ObjectLockConfiguration=LOCK)
    default_encryption(flow)
    key = 'persisted'
    versions = [version(flow.call(0, 'put_object', Key=key, Body=body)) for body in (b'original', b'replacement')]
    require(versions[0] != versions[1], 'missing history')
    old = {'Key': key, 'VersionId': versions[0]}
    flow.call(0, 'put_object_tagging', **old, Tagging={'TagSet': [TAG]})
    flow.call(0, 'put_object_legal_hold', **old, LegalHold={'Status': 'ON'})
    try:
        body = b'part uploaded before a process loss'
        task = upload_start(flow, 'incomplete')
        receipt = flow.call(0, 'upload_part', **task, PartNumber=1, Body=body, ChecksumSHA256=checksum(body))
        part = {'PartNumber': 1, 'ETag': etag(receipt), 'ChecksumSHA256': checksum(body)}
        for phase in ('before', 'after'):
            if phase == 'after':
                if flow.calls is None:
                    flow.row['boundary'] = flow.host.result['requests']
                    flow.host.restart()
                else:
                    require(flow.row['boundary'] == flow.row['request_start'] + flow.count, 'wrong restart boundary')
            configuration(flow, tags)
            check_versions(flow, key, versions[::-1])
            for op in ('list_objects', 'list_objects_v2'):
                listing = flow.call(0, op)
                require(listing['IsTruncated'] is False and [item['Key'] for item in listing['Contents']] == [key],
                        'unexpected object inventory')
            require(flow.read(0, key, b'replacement', identity=versions[1])['ServerSideEncryption'] == 'AES256',
                    'wrong encryption')
            flow.read(0, key, b'original', VersionId=versions[0], identity=versions[0])
            require(flow.call(0, 'get_object_tagging', **old)['TagSet'] == [TAG], 'lost version tags')
            require(flow.call(0, 'get_object_legal_hold', **old)['LegalHold'] == {'Status': 'ON'}, 'lost legal hold')
            flow.call(0, 'delete_object', **old, expected=204, error=DENIED)
            verify_uploads(flow, 'incomplete', [task])
            listed = flow.call(0, 'list_parts', **task)
            require(listed['IsTruncated'] is False and len(listed['Parts']) == 1
                    and listed['Parts'][0] == {'PartNumber': 1, 'ETag': etag(receipt), 'Size': len(body)},
                    'wrong part inventory')
            saved = flow.call(0, 'get_part', **task, PartNumber=1, ChecksumMode='ENABLED')
            require(saved['body_sha256'] == checksum(body) and saved['ContentLength'] == len(body)
                    and etag(saved) == etag(receipt), 'wrong staged bytes')
        result = flow.call(0, 'complete_multipart_upload', **task, MultipartUpload={'Parts': [part]})
        flow.read(0, task['Key'], body, identity=version(result), tag=etag(result))
        verify_uploads(flow, 'incomplete', [])
    finally:
        flow.call(0, 'put_object_legal_hold', **old, LegalHold={'Status': 'OFF'})
    return [[key, v] for v in versions] + [[task['Key'], version(result)]]
