"""Verify bucket-tag authorization over RustFS's actual OPA HTTP callback."""

from collections import deque
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
from threading import Thread
import time

from protocol.cross_node import OWNER, require
from protocol.s3 import accounts, protection, restart
from protocol.s3.fixture import Node, checksum


PATH = '/v1/data/rustfs/authz/allow'


def policy_event(data, account, available):
    identity = data['identity']
    if identity.get('account') != account or data['action'] != 's3:GetObject':
        return None
    resource = data['resource']
    values = data['context']['conditions'].get('ExistingBucketTag/department')
    if values is not None and (not isinstance(values, list) or len(values) != 1 or values[0] not in ('finance', 'engineering')):
        raise ValueError('invalid department')
    allowed = identity['is_owner'] is False and values == ['finance'] and available
    return dict(action=data['action'], owner=identity['is_owner'], account_sha256=checksum(account.encode()),
                bucket=resource['bucket'], key=resource['object'], department=values, allow=allowed,
                http_status=200 if available else 503)


class Receiver(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != PATH or not secrets.compare_digest(self.headers.get('Authorization', ''), self.server.auth):
            self.send_error(401)
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 <= length <= 1024 * 1024:
                raise ValueError('invalid length')
            event = None
            if length:
                data = json.loads(self.rfile.read(length))['input']
                event = policy_event(data, self.server.account, self.server.available)
                allow = event['allow'] if event else data['identity'].get('is_owner') is True
            else:
                allow = True
        except (KeyError, ValueError, TypeError, AttributeError):
            self.send_error(400)
            return
        code = 200
        if event:
            event['received_ns'] = time.monotonic_ns()
            self.server.events.append(event)
            code = event['http_status']
        body = json.dumps({'result': {'allow': allow}}).encode() if code == 200 else b''
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def private(args, result):
    with ThreadingHTTPServer(('127.0.0.1', 0), Receiver) as server:
        secret = secrets.token_hex(24)
        server.auth = 'Bearer ' + secret
        server.events = deque()
        server.available = True
        server.account = 's3tag' + result['run_id'][:12]
        origin = f'http://127.0.0.1:{server.server_port}'
        settings = {'RUSTFS_POLICY_PLUGIN_URL': origin + PATH, 'RUSTFS_POLICY_PLUGIN_AUTH_TOKEN': secret,
                    'RUSTFS_OUTBOUND_ALLOW_ORIGINS': origin}
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with restart.private(args, result, settings, management=True) as host:
                host.opa = server
                yield host
        finally:
            server.shutdown()
            worker.join(timeout=5)


def access(flow, account, bucket, department, *, available=True):
    allowed = available and department == 'finance'
    if flow.calls is None:
        flow.host.opa.available = available
    try:
        if allowed:
            flow.read(1, 'report', bucket.encode(), Bucket=bucket)
        else:
            flow.call(1, 'get_object', Bucket=bucket, Key='report', error=protection.DENIED)
    finally:
        if flow.calls is None:
            flow.host.opa.available = True
    if flow.calls is None:
        events = list(flow.host.opa.events)
        flow.host.opa.events.clear()
        flow.row.setdefault('probes', []).append({'decisions': events})
    else:
        events = next(flow.probes)['decisions']
    require(1 <= len(events) <= (1 if available else 5), 'missing or unexpected OPA request count')
    for event in events:
        require(event['action'] == 's3:GetObject' and event['bucket'] == bucket and event['key'] == 'report'
                and event['account_sha256'] == checksum(account.encode()) and event['owner'] is False
                and event['department'] == ([department] if department else None) and event['allow'] is allowed
                and event['http_status'] == (200 if available else 503)
                and flow.last_sent <= event['received_ns'] <= flow.previous, 'stale or mismatched bucket tag decision')


def run(flow):
    run_id = flow.bucket.removeprefix('qualification-')
    account = 's3tag' + run_id[:12]
    peer = flow.bucket + '-control'
    initial = {'Key': OWNER, 'Value': run_id}
    finance = {'Key': 'department', 'Value': 'finance'}
    flow.call(0, 'get_bucket_location', Bucket=peer, error=(404, 'NoSuchBucket'))
    flow.call(0, 'create_bucket', Bucket=peer)
    accounts.claim(flow, peer)
    flow.call(0, 'put_bucket_tagging', Bucket=peer, Tagging={'TagSet': [initial, finance]})
    for name in (flow.bucket, peer):
        flow.call(0, 'put_object', Bucket=name, Key='report', Body=name.encode())
    secret = secrets.token_hex(24) if flow.calls is None else None
    accounts.admin(flow, 'add-user', account, secret=secret)
    original, endpoints = flow.nodes, flow.endpoints
    try:
        flow.endpoints = endpoints * 2
        flow.sessions[1] = checksum((flow.bucket + ':' + account).encode())
        if original:
            actor = Node(endpoints[0], flow.bucket, flow.region, original[0].log,
                         credentials=dict(aws_access_key_id=account, aws_secret_access_key=secret))
            flow.nodes = [*original, actor]
        try:
            access(flow, account, flow.bucket, None)
            for value in ('finance', 'engineering', 'finance', None, 'finance'):
                if value:
                    tags = [initial, dict(finance, Value=value)]
                    flow.call(0, 'put_bucket_tagging', Tagging={'TagSet': tags})
                    require(sorted(flow.call(0, 'get_bucket_tagging')['TagSet'], key=lambda t: t['Key'])
                            == sorted(tags, key=lambda t: t['Key']), 'wrong effective bucket tags')
                else:
                    flow.call(0, 'delete_bucket_tagging', expected=204)
                    flow.call(0, 'get_bucket_tagging', error=(404, 'NoSuchTagSet'))
                access(flow, account, flow.bucket, value)
                access(flow, account, peer, 'finance')
            protection.reboot(flow)
            access(flow, account, flow.bucket, 'finance')
            access(flow, account, flow.bucket, 'finance', available=False)
            access(flow, account, flow.bucket, 'finance')
            access(flow, account, peer, 'finance')
        finally:
            if original:
                actor.client.close()
    finally:
        flow.nodes, flow.endpoints = original, endpoints
        flow.sessions.clear()
        accounts.admin(flow, 'remove-user', account)
        flow.call(0, 'put_bucket_tagging', Tagging={'TagSet': [initial]})
    flow.read(0, 'report', flow.bucket.encode())
    flow.read(0, 'report', peer.encode(), Bucket=peer)
    flow.call(0, 'delete_object', Bucket=peer, Key='report', expected=204)
    flow.call(0, 'delete_bucket', Bucket=peer, expected=204)
    flow.call(0, 'get_bucket_location', Bucket=peer, error=(404, 'NoSuchBucket'))
    return [['report', 'null']]
