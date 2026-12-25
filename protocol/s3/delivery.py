"""Verify delivery against private receivers and temporary RustFS disks."""

from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from threading import Condition, Thread
from time import monotonic_ns, sleep
from urllib.parse import unquote_plus
import re

from protocol.cross_node import require
from protocol.s3 import restart
from protocol.s3.cycles import Flow
from protocol.s3.fixture import version

CHECKS = {'notification-batch': 'versions', 'notification-delivery': 'events', 'log-delivery': 'access'}
EVENTS = ['s3:ObjectCreated:*', 's3:ObjectRemoved:*']
LOG_WINDOW_SECONDS = 30


class Receiver(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        size = int(self.headers.get('Content-Length', '0'))
        if size <= 0 or size > 1024 * 1024 or self.path not in ('/a', '/b'):
            self.send_error(400)
            return
        try:
            record, = json.loads(self.rfile.read(size))['Records']
            event = dict(target=self.path[1:], bucket=record['s3']['bucket']['name'],
                         key=unquote_plus(record['s3']['object']['key']), event=record['eventName'],
                         request_id=record['responseElements']['x-amz-request-id'])
            if 'versionId' in record['s3']['object']:
                event['version'] = record['s3']['object']['versionId']
        except (KeyError, ValueError, TypeError):
            self.send_error(400)
            return
        with self.server.changed:
            rejected = (event['key'] == 'retry' and event['target'] == 'b'
                        and not any(r['key'] == 'retry' for r in self.server.events))
            event['http'] = 503 if rejected else 200
            self.server.events.append(event)
            self.server.changed.notify_all()
        self.send_response(event['http'])
        self.send_header('Content-Length', '0')
        self.end_headers()


@contextmanager
def private(args, data):
    if args.case == 'log-delivery':
        with restart.private(args, data, {'RUSTFS_OBS_LOGGER_LEVEL': 'debug'}) as host:
            yield host
        return
    with ThreadingHTTPServer(('127.0.0.1', 0), Receiver) as server:
        server.changed = Condition()
        server.events = []
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        origin = f'http://127.0.0.1:{server.server_port}'
        try:
            with restart.private(args, data, {'RUSTFS_OUTBOUND_ALLOW_ORIGINS': origin, 'RUSTFS_NOTIFY_ENABLE': 'true'}) as host:
                host.receiver = server
                host.origin = origin
                yield host
        finally:
            server.shutdown()
            worker.join(timeout=5)


def register(host, endpoint, name):
    import requests
    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    queue = host.root / ('queue-' + name)
    queue.mkdir()
    body = json.dumps({'key_values': [{'key': 'endpoint', 'value': host.origin + '/' + name},
                                      {'key': 'queue_dir', 'value': str(queue)}]}).encode()
    url = endpoint + '/rustfs/admin/v3/target/notify_webhook/' + name
    credentials = Credentials(os.environ['AWS_ACCESS_KEY_ID'], os.environ['AWS_SECRET_ACCESS_KEY'])
    request = AWSRequest(method='PUT', url=url, data=body, headers={'Content-Type': 'application/json'})
    S3SigV4Auth(credentials, 's3', 'us-east-1').add_auth(request)
    with requests.Session() as session:
        session.trust_env = False
        with session.put(url, headers=dict(request.headers), data=body, timeout=20, allow_redirects=False) as response:
            require(response.status_code == 200, f'webhook registration HTTP {response.status_code}')


def log_matches(content, bucket, requests):
    """Read the fixed prefix of S3 server access logs, including quoted request lines."""
    found = []
    for raw in content.decode('utf-8').splitlines():
        fields = re.match(r'^\S+ (\S+) \[[^\]]+\] \S+ \S+ (\S+) (\S+) (\S+) "(?:[^"\\]|\\.)*" (\d{3}) ', raw)
        if not fields:
            continue
        source, rid, action, encoded_key, code = fields.groups()
        if rid in requests:
            require(source == bucket and requests[rid] == (unquote_plus(encoded_key), action, int(code)),
                    'access record did not match the original request')
            found.append([rid, source, action, unquote_plus(encoded_key), int(code)])
    return found


class Delivery(Flow):
    def verify(self, record, *args):
        reply = super().verify(record, *args)
        self.request_id = record['request_id']
        return reply

    def reboot(self):
        if self.nodes:
            self.row['boundary'] = self.host.result['requests']
            self.host.restart()
        else:
            require(self.row['boundary'] == self.row['request_end'] - self.remaining(),
                    'wrong restart boundary')

    def remaining(self):
        calls = list(self.calls)
        self.calls = iter(calls)
        return len(calls)

    def observe(self, reply):
        records = None
        if 'Body' in reply and getattr(self, 'read_log', False):
            with reply['Body'] as stream:
                content = stream.read(16 * 1024 * 1024 + 1)
            reply['Body'] = io.BytesIO(content)
            records = log_matches(content, self.bucket, self.log_requests)
        result = super().observe(reply)
        if records is not None:
            result['records'] = records
        return result


def notifications(flow):
    if flow.nodes:
        for name in 'ab':
            register(flow.host, flow.endpoints[0], name)
        flow.row['events'] = flow.host.receiver.events
        sleep(2)
    wanted = []

    def expect(targets, key, action):
        for name in targets:
            wanted.append((name, key, 's3:Object' + action, flow.request_id))
        if flow.nodes:
            server = flow.host.receiver
            with server.changed:
                require(server.changed.wait_for(lambda: all(any(row['http'] == 200 and row['key'] == key
                        and row['target'] == name and row['bucket'] == flow.bucket and row['request_id'] == flow.request_id
                        for row in server.events)
                        for name in targets), 40), 'missing webhook for ' + key)

    def configure(targets, reboot=False):
        rules = [{'Id': name, 'QueueArn': 'arn:rustfs:sqs:us-east-1:' + name + ':webhook', 'Events': EVENTS}
                 for name in targets]
        flow.call(0, 'put_bucket_notification_configuration', NotificationConfiguration={'QueueConfigurations': rules})
        if reboot:
            flow.reboot()
        saved = flow.call(0, 'get_bucket_notification_configuration')
        require(not saved.get('TopicConfigurations') and
                sorted(saved.get('QueueConfigurations', []), key=lambda r: r['Id']) == rules, 'wrong event targets')

    configure('a')
    flow.call(0, 'put_object', Key='first', Body=b'original')
    expect('a', 'first', 'Created:Put')
    flow.call(0, 'copy_object', Key='copy', CopySource={'Bucket': flow.bucket, 'Key': 'first'})
    expect('a', 'copy', 'Created:Copy')
    flow.call(0, 'delete_object', Key='first', expected=204)
    expect('a', 'first', 'Removed:Delete')
    configure('ab')
    task = flow.call(0, 'create_multipart_upload', Key='parts')['UploadId']
    part = flow.call(0, 'upload_part', Key='parts', UploadId=task, PartNumber=1, Body=b'last part')
    flow.call(0, 'complete_multipart_upload', Key='parts', UploadId=task,
              MultipartUpload={'Parts': [{'ETag': part['ETag'], 'PartNumber': 1}]})
    expect('ab', 'parts', 'Created:CompleteMultipartUpload')
    configure('b', reboot=True)
    flow.call(0, 'put_object', Key='retry', Body=b'retry')
    expect('b', 'retry', 'Created:Put')
    configure('')
    flow.call(0, 'put_object', Key='disabled', Body=b'no event')
    configure('a')
    flow.call(0, 'put_object', Key='enabled', Body=b'new event')
    expect('a', 'enabled', 'Created:Put')
    flow.delete_configuration('delete_bucket_notification_configuration')
    cleared = flow.call(0, 'get_bucket_notification_configuration')
    require(not any(cleared.get(key) for key in ('QueueConfigurations', 'TopicConfigurations')),
            'notification configuration survived deletion')
    flow.call(0, 'put_object', Key='native-disabled', Body=b'no subscriber')
    configure('b')
    flow.call(0, 'put_object', Key='retargeted', Body=b'only the new receiver')
    expect('b', 'retargeted', 'Created:Put')
    configure('')
    if flow.nodes:
        sleep(1)
        with flow.host.receiver.changed:
            flow.row['events'] = list(flow.host.receiver.events)
    received = flow.row['events']
    require(all(r['bucket'] == flow.bucket and r['request_id'] for r in received), 'foreign or uncorrelated event')
    actual = [(r['target'], r['key'], r['event'], r['request_id']) for r in received if r['http'] == 200]
    retry = [r for r in received if r['key'] == 'retry']
    require(sorted(actual) == sorted(wanted) and len(received) == len(wanted) + 1 and
            [r['http'] for r in retry] == [503, 200] and retry[0] | {'http': 200} == retry[1],
            'unexpected event delivery, retries or request IDs')
    return ['copy', 'parts', 'retry', 'disabled', 'enabled', 'native-disabled', 'retargeted']


def batch(flow):
    if flow.nodes:
        register(flow.host, flow.endpoints[0], 'a')
    config = {'QueueConfigurations': [{'Id': 'a', 'QueueArn': 'arn:rustfs:sqs:us-east-1:a:webhook',
                                       'Events': ['s3:ObjectRemoved:*']}]}
    flow.call(0, 'put_bucket_notification_configuration', NotificationConfiguration=config)
    flow.reboot()
    require(flow.call(0, 'get_bucket_notification_configuration')['QueueConfigurations'] == config['QueueConfigurations'],
            'batch receiver not active')
    flow.call(0, 'put_bucket_versioning', VersioningConfiguration={'Status': 'Enabled'})
    saved, removed = [], []
    for key in ('batch-one', 'batch-two'):
        for group, payload in ((removed, b'original'), (saved, b'current')):
            identity = flow.call(0, 'put_object', Key=key, Body=payload)['VersionId']
            require(identity and identity != 'null', 'batch requires versioned objects')
            group.append({'Key': key, 'VersionId': identity})
    response = flow.call(0, 'delete_objects', Delete={'Objects': removed})
    rid = flow.request_id
    require(not response.get('Errors') and sorted(response['Deleted'], key=lambda r: r['Key']) == removed,
            'batch removal response differs from requested versions')
    held = dict(Key='batch-z', VersionId=version(flow.call(0, 'put_object', Key='batch-z', Body=b'current')))
    extra = dict(Key='batch-three', VersionId=version(flow.call(0, 'put_object', Key='batch-three', Body=b'remove')))
    saved.append(held)
    flow.call(0, 'put_object_legal_hold', **held, LegalHold={'Status': 'ON'})
    try:
        mixed = flow.call(0, 'delete_objects', Delete={'Objects': [held, extra]})
        mixed_rid = flow.request_id
        require(mixed.get('Deleted') == [extra] and mixed.get('Errors') == [dict(held, Code='AccessDenied')],
                'mixed deletion did not preserve the held version')
        flow.read(0, held['Key'], b'current', identity=held['VersionId'])
    finally:
        flow.call(0, 'put_object_legal_hold', **held, LegalHold={'Status': 'OFF'})
    page = flow.call(0, 'list_object_versions')
    require(not page['IsTruncated'] and not page.get('DeleteMarkers')
            and all(r['IsLatest'] for r in page['Versions'])
            and [dict(Key=r['Key'], VersionId=r['VersionId']) for r in page['Versions']] == saved,
            'unexpected surviving versions')
    for obj in saved:
        flow.read(0, obj['Key'], b'current', identity=obj['VersionId'])
    if flow.nodes:
        server = flow.host.receiver
        with server.changed:
            server.changed.wait_for(lambda: len(server.events) >= len(removed) + 1, 40)
        sleep(1)
        with server.changed:
            flow.row['events'] = list(server.events)
    expected = [dict(bucket=flow.bucket, target='a', key=r['Key'], version=r['VersionId'],
                     request_id=rid, event='s3:ObjectRemoved:Delete', http=200) for r in removed]
    expected.append(dict(bucket=flow.bucket, target='a', key=extra['Key'], version=extra['VersionId'],
                         request_id=mixed_rid, event='s3:ObjectRemoved:Delete', http=200))
    require(sorted(flow.row['events'], key=lambda e: e['key']) == sorted(expected, key=lambda e: e['key']),
            'missing or mismatched batch event')
    flow.call(0, 'put_bucket_notification_configuration', NotificationConfiguration={})
    return [[obj['Key'], obj['VersionId']] for obj in saved]


def delivery_error(event, source, target, requests):
    """Keep only correlated access-log delivery errors from RustFS JSON diagnostics."""
    if not isinstance(event, dict) or event.get('level') not in ('WARN', 'ERROR'):
        return None
    if isinstance(event.get('fields'), dict):
        event = dict(event['fields'], level=event['level'])
    rid = event.get('source_request_id', event.get('request_id'))
    if (not isinstance(rid, str) or rid not in requests or event.get('source_bucket') != source
            or event.get('target_bucket') != target or event.get('error_code', event.get('error')) != 'NoSuchBucket'):
        return None
    # A target probe or a source GET can also return 404. Require a delivery-specific operation.
    operation = re.search(r'\b(?:(?:access|bucket)[ _-]?logs?[ _-]?(?:delivery|write)|'
                          r'(?:deliver|write)[ _-]?(?:access|bucket)[ _-]?logs?)\b',
                          str(event.get('operation') or event.get('message', '')), re.I)
    if operation:
        return dict(level=event['level'], operation=operation[0], source_bucket=source, target_bucket=target,
                    source_request_id=rid, error_code='NoSuchBucket')


def log_offsets(directory):
    return {path.stat().st_ino: path.stat().st_size for path in directory.glob('*')
            if path.is_file() and not path.is_symlink()}


def read_diagnostics(directory, offsets, source, target, requests):
    result = dict(files=0, events=0, failures=[])
    for path in directory.glob('*'):
        if not path.is_file() or path.is_symlink():
            continue
        result['files'] += 1
        with path.open('rb') as stream:
            stream.seek(offsets.get(path.stat().st_ino, 0))
            for line in stream:
                try:
                    event = json.loads(line)
                except (ValueError, UnicodeError):
                    continue
                if not isinstance(event, dict):
                    continue
                result['events'] += 1
                error = delivery_error(event, source, target, requests)
                if error:
                    result['failures'].append(dict(error, line_sha256=sha256(line).hexdigest()))
    return result


def outage(flow, target, access):
    flow.call(0, 'delete_bucket', Bucket=target, expected=204)
    flow.call(0, 'head_bucket', Bucket=target, error=(404, '404'))
    setting = {'TargetBucket': target, 'TargetPrefix': 'access/'}
    require(flow.call(0, 'get_bucket_logging').get('LoggingEnabled') == setting, 'lost log target during outage')
    if flow.nodes:
        directory = flow.host.root / 'logs'
        offsets = log_offsets(directory)
    access('unavailable')
    requests = [rid for rid, (key, _, _) in flow.log_requests.items() if key == 'unavailable']
    require(len(requests) == 3, 'missing outage request identities')
    flow.call(0, 'get_object', Key='unavailable', error=(404, 'NoSuchKey'))
    deleted = flow.previous
    if flow.nodes:
        # Keep the destination absent for a full delivery observation window before recreating it.
        sleep(LOG_WINDOW_SECONDS)
        proof = read_diagnostics(directory, offsets, flow.bucket, target, requests)
        flow.row['outage'] = dict(proof, source=flow.bucket, target=target, requests=requests,
                                  pid=flow.host.child.pid, observed_ns=monotonic_ns())
    flow.call(0, 'head_bucket', Bucket=target, error=(404, '404'))
    proof = flow.row.get('outage')
    if not proof or not proof['failures']:
        return False
    require(proof['source'] == flow.bucket and proof['target'] == target and proof['requests'] == requests
            and proof['files'] > 0 and proof['events'] >= len(proof['failures'])
            and deleted + LOG_WINDOW_SECONDS * 10**9 <= proof['observed_ns'] <= flow.last_sent,
            'invalid log outage observation')
    for error in proof['failures']:
        require(re.fullmatch('[0-9a-f]{64}', error['line_sha256'])
                and delivery_error(error, flow.bucket, target, requests)
                == {k: v for k, v in error.items() if k != 'line_sha256'}, 'uncorrelated log delivery error')
    return True


def logs(flow):
    # All destinations are disposed with the four private drives.
    destinations = [flow.bucket + suffix for suffix in ('-a', '-b')]
    for bucket in destinations:
        flow.call(0, 'create_bucket', Bucket=bucket)
    flow.log_requests = {}

    def configure(bucket, reboot=False):
        setting = {'TargetBucket': bucket, 'TargetPrefix': 'access/'} if bucket else None
        config = {'LoggingEnabled': setting} if bucket else {}
        flow.call(0, 'put_bucket_logging', BucketLoggingStatus=config)
        if reboot:
            flow.reboot()
        require(flow.call(0, 'get_bucket_logging').get('LoggingEnabled') == setting, 'wrong log target')

    def access(key):
        def remember(action, status):
            require(flow.request_id and flow.request_id not in flow.log_requests, 'missing or reused access request ID')
            flow.log_requests[flow.request_id] = (key, action, status)

        flow.call(0, 'put_object', Key=key, Body=b'logged')
        remember('REST.PUT.OBJECT', 200)
        flow.read(0, key, b'logged')
        remember('REST.GET.OBJECT', 200)
        flow.call(0, 'delete_object', Key=key, expected=204)
        remember('REST.DELETE.OBJECT', 204)

    def collect(target, earliest):
        listing = flow.call(0, 'list_objects_v2', Bucket=target, Prefix='access/')
        require(flow.last_sent >= earliest, 'final log inventory started too early')
        keys = [entry['Key'] for entry in listing.get('Contents', [])]
        require(listing['IsTruncated'] is False and listing['KeyCount'] == len(keys) == len(set(keys))
                and all(key.startswith('access/') and key != 'access/' for key in keys), 'invalid log inventory')
        found = set()
        flow.read_log = True
        for key in keys:
            reply = flow.call(0, 'get_object', Bucket=target, Key=key)
            require(reply['ContentLength'] > 0 and reply['body_sha256'], 'empty log object')
            for rid, source, action, source_key, code in reply['records']:
                require(source == flow.bucket and flow.log_requests[rid] == (source_key, action, code),
                        'wrong log entry for request')
                found.add(rid)
        flow.read_log = False
        return found

    first, second = destinations
    configure(first, reboot=True)
    access('first')
    configure(second)
    access('second')
    configure(None)
    access('disabled')
    configure(first)
    access('reenabled')
    flow.delete_configuration('delete_bucket_logging')
    require(not flow.call(0, 'get_bucket_logging').get('LoggingEnabled'), 'logging survived deletion')
    access('native-disabled')
    configure(second)
    access('retargeted')
    temporary = flow.bucket + '-outage'
    flow.call(0, 'create_bucket', Bucket=temporary)
    configure(temporary)
    traced = outage(flow, temporary, access)
    flow.call(0, 'create_bucket', Bucket=temporary)
    require(flow.call(0, 'get_bucket_logging').get('LoggingEnabled') ==
            {'TargetBucket': temporary, 'TargetPrefix': 'access/'}, 'lost log target after recovery')
    access('restored')
    configure(None)
    expected = {}
    for target, keys in ((first, ('first', 'reenabled')), (second, ('second', 'retargeted')), (temporary, ('restored',))):
        expected[target] = {rid for rid, v in flow.log_requests.items() if v[0] in keys}
        require(len(expected[target]) == 3 * len(keys), 'missing log request identities')
    delayed = {rid for rid, v in flow.log_requests.items() if v[0] == 'unavailable'}

    def scan(earliest=0):
        missing = set()
        for target, required in expected.items():
            records = collect(target, earliest)
            allowed = required | delayed if target == temporary else required
            require(records <= allowed, 'logs delivered after disable or to a stale target')
            missing.update(flow.log_requests[rid][0] for rid in required - records)
        return missing

    for _ in range(60):
        pending = scan()
        if not pending:
            # An old destination may still receive a queued write after all expected logs arrive.
            earliest = flow.previous + LOG_WINDOW_SECONDS * 10**9
            if flow.nodes:
                sleep(LOG_WINDOW_SECONDS)
            pending = scan(earliest)
            break
        if flow.nodes:
            sleep(.5)
    failures = []
    if not traced:
        failures.append('missing correlated RustFS log delivery error for unavailable target (NoSuchBucket)')
    if pending:
        failures.append('missing log records for ' + ', '.join(sorted(pending)))
    require(not failures, ' / '.join(failures))
    return []


WORKERS = {'notification-batch': batch, 'notification-delivery': notifications, 'log-delivery': logs}


def run(nodes, args, check):
    with check(args.case + '/' + CHECKS[args.case]) as row:
        flow = Delivery([nodes[0].endpoint], nodes[0].bucket, row, nodes=nodes)
        flow.host = args.host
        row['keys'] = WORKERS[args.case](flow)


def validate(data, row, calls):
    flow = Delivery(data['endpoints'], data['bucket'], row, calls=calls)
    case = data['case'].removeprefix('s3-')
    if case == 'log-delivery' and row['outage']['pid'] != data['processes'][-1]['pid']:
        return False
    return (data['bucket'] == 'qualification-' + data['run_id'] and row['keys'] == WORKERS[case](flow)
            and next(flow.calls, None) is None)
