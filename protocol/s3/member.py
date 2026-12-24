"""Recover a transfer on surviving members of an isolated four-process deployment."""

from contextlib import ExitStack, closing
from http.client import RemoteDisconnected
import re
from select import select
import signal
import socket
import subprocess
import time
from urllib.parse import urlencode

from protocol.cross_node import OWNER, require
from protocol.s3 import restart, write_crash
from protocol.s3.fixture import checksum, etag, version
from protocol.s3.interruptions import PARTIAL, PAYLOAD


CASE = 'member-cycle'
TERMINAL = ('ResponseStreamingError', 'IncompleteReadError', 'ConnectionResetError')


class Cluster:
    def __init__(self, binary, root, address, result, settings):
        from fault.local_cluster import Node

        self.binary, self.result, self.settings = binary, result, settings
        self.members = []
        with ExitStack() as reservations:
            for i in range(4):
                probe = reservations.enter_context(socket.socket())
                probe.bind(('127.0.0.1', 0))
                path = root / f'node-{i}'
                (path / 'disk').mkdir(parents=True)
                self.members.append(Node(i, path, f'127.0.0.1:{probe.getsockname()[1]}'))
        self.volumes = [f'{node.endpoint}{node.root}/disk' for node in self.members]
        self.result['endpoints'] = [node.endpoint for node in self.members]
        self.processes = self.result['processes'] = []
        self.address = self.members[3].address

    @property
    def child(self):
        return self.members[3].process

    def launch(self, node):
        from fault.local_cluster import start_node

        start = time.monotonic_ns()
        start_node(node, self.binary, self.volumes, settings=self.settings)
        self.processes.append(dict(index=node.index, endpoint=node.endpoint, start_ns=start, pid=node.process.pid))

    def start(self):
        from fault.local_cluster import erasure_set, wait_ready

        try:
            for member in self.members:
                self.launch(member)
            wait_ready(self.members)
            self.result['layout'] = erasure_set(self.members)
            self.result['ready_ns'] = time.monotonic_ns()
        except BaseException:
            self.stop(require_all=False)
            raise

    def shutdown_peer(self):
        require(all(n.process.poll() is None for n in self.members), 'unexpected exit before peer interruption')
        self.child.kill()
        code = self.child.wait(timeout=15)
        stopped = time.monotonic_ns()
        self.processes[3].update(returncode=code, stopped_ns=stopped)
        require(code == -signal.SIGKILL, 'member was not killed')
        return stopped

    def recover(self):
        from fault.local_cluster import erasure_set, wait_ready

        require(all(n.process.poll() is None for n in self.members[:3]), 'another peer failed')
        self.launch(self.members[3])
        wait_ready(self.members)
        self.result['restored_layout'] = erasure_set(self.members)
        require(self.result['restored_layout'] == self.result['layout'], 'cluster identity changed')
        self.result['recovered_ns'] = time.monotonic_ns()

    def stop(self, *, require_all=True):
        live = [n.process for n in self.members if n.process is not None and n.process.poll() is None]
        for child in live:
            child.terminate()
        for child in live:
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=10)
            row = next(p for p in self.processes if p['pid'] == child.pid and 'stopped_ns' not in p)
            row.update(returncode=child.returncode, stopped_ns=time.monotonic_ns())
        if require_all:
            require(len(live) == 4 and all(child.returncode == 0 for child in live), 'unclean private cluster shutdown')


def private(args, result):
    return restart.private(args, result, host_factory=Cluster)


def validate(data, calls):
    endpoints, processes = data['endpoints'], data['processes']
    layout = data['layout']
    row, = data['checks']
    before, after = row['before_loss'], row['after_recovery']
    if not (len(endpoints) == 4 and len(set(endpoints)) == 4
            and all(re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', n) for n in endpoints)
            and re.fullmatch('[a-f0-9]{64}', data['binary_sha256']) and data['private_disks_removed'] is True
            and data['restored_layout'] == layout and layout['deployment'] and len(layout['erasure_set']) == 4
            and len(set(layout['disks_in_node_order'])) == len(layout['disks_in_node_order']) == 4
            and sorted(layout['disks_in_node_order']) == sorted(layout['erasure_set'])
            and [p['index'] for p in processes] == [0, 1, 2, 3, 3]
            and len({p['pid'] for p in processes}) == 5 and all(p['pid'] > 0 for p in processes)
            and 0 < before < after < len(calls) and data['ready_ns'] < calls[0]['sent_ns']
            and calls[before-1]['finished_ns'] < row['stopped_ns'] == processes[3]['stopped_ns'] < calls[before]['sent_ns']
            and calls[after-1]['finished_ns'] < processes[4]['start_ns'] < data['recovered_ns'] < calls[after]['sent_ns']
            and all(r['endpoint'] != endpoints[3] for r in calls[before:after])):
        return False
    for i, process in enumerate(processes):
        if (process['endpoint'] != endpoints[process['index']] or process['returncode'] != (-signal.SIGKILL if i == 3 else 0)
                or (i != 4 and not 0 < process['start_ns'] < data['ready_ns'])
                or (i != 3 and process['stopped_ns'] <= calls[-1]['finished_ns'])):
            return False
    return True


def drain(stream, prefix):
    from botocore.exceptions import IncompleteReadError, ResponseStreamingError

    data = bytearray(prefix)
    try:
        for chunk in stream.iter_chunks(65536):
            data.extend(chunk)
            require(len(data) <= 16 * 1024 * 1024, 'oversized download')
    except (ResponseStreamingError, IncompleteReadError, ConnectionResetError) as exc:
        return dict(error=type(exc).__name__, received=len(data), prefix_sha256=checksum(data), ended_ns=time.monotonic_ns())
    require(False, 'the transfer finished before interruption was observed')


def loss(flow, task, key, body, identity):
    with ExitStack() as stack:
        query = urlencode({'partNumber': 2, 'uploadId': task['UploadId']})
        conn, probe = write_crash.pending(flow, stack, 'upload_part', 'PUT', '/' + flow.bucket + '/' + task['Key'],
                                          query, PAYLOAD, index=3)
        flow.deferred = True
        try:
            reply = flow.call(3, 'get_object', Key=key)
        finally:
            flow.deferred = False
        require(version(reply) == identity and reply['ContentLength'] == len(body), 'wrong in-flight download')
        if flow.calls is None:
            stream = stack.enter_context(closing(flow.stream))
            prefix = stream.read(PARTIAL)
            require(prefix == body[:PARTIAL] and not select([conn.sock], [], [], 0)[0],
                    'missing download prefix or upload already closed')
            started = time.monotonic_ns()
            flow.row['before_loss'] = flow.host.result['requests']
            flow.row['stopped_ns'] = flow.host.shutdown_peer()
            try:
                response = conn.getresponse()
            except (ConnectionResetError, RemoteDisconnected):
                probe.update(closed_ns=time.monotonic_ns(), final_status=None)
                flow.nodes[3].log({**probe, 'event': 'connection_closed'})
            else:
                response.close()
                require(False, 'unexpected response to incomplete part')
            flow.row['download'] = dict(first_ns=started, **drain(stream, prefix))
    proof = flow.row['download']
    require(flow.row['before_loss'] == flow.row['request_start'] + flow.count
            and flow.previous < proof['first_ns'] < flow.row['stopped_ns'] < probe['closed_ns'] <= proof['ended_ns']
            and probe['final_status'] is None and proof['error'] in TERMINAL
            and PARTIAL <= proof['received'] < len(body) and proof['prefix_sha256'] == checksum(body[:proof['received']]),
            'missing or inconsistent interrupted transfer evidence')
    flow.previous = proof['ended_ns']


def settings(flow):
    from protocol.s3.cycles import canonical

    owner = dict(Key=OWNER, Value=flow.bucket.removeprefix('qualification-'))
    tags = [[owner, dict(Key='label', Value=label), dict(Key=label, Value='active')] for label in ('first', 'second')]
    flow.parallel(*[(i, 'put_bucket_tagging', dict(Tagging={'TagSet': group})) for i, group in enumerate(tags)])
    stored = sorted(flow.call(2, 'get_bucket_tagging')['TagSet'], key=canonical)
    require(stored in [sorted(group, key=canonical) for group in tags], 'merged bucket tags')
    origins = ['https://initial.qualification.test', 'https://allowed.qualification.test']
    for i, origin in enumerate(origins):
        rules = [{'AllowedOrigins': [origin], 'AllowedMethods': ['GET']}]
        flow.call(i, 'put_bucket_cors', CORSConfiguration={'CORSRules': rules})
        require(flow.call(3, 'get_bucket_cors')['CORSRules'] == rules, 'wrong CORS state before interruption')
    return stored, rules, origins


def run(flow, step):
    from protocol.s3.cycles import canonical, check_versions, enable_versions, upload_start, verify_uploads

    require(step == 'resume' and len(flow.endpoints) == 4, 'four isolated nodes required')
    key, body = 'download', bytes(range(256)) * 65536
    enable_versions(flow)
    tags, rules, origins = settings(flow)
    identity = version(flow.call(2, 'put_object', Key=key, Body=body))
    first = b'first' * 1048576
    active = upload_start(flow, 'in-flight', 3)
    queued = upload_start(flow, 'pending', 3)
    parts = [write_crash.upload(flow, active, 1, first)]
    queued_part = write_crash.upload(flow, queued, 1, b'queued')
    try:
        loss(flow, active, key, body, identity)
        flow.read(1, key, body, identity=identity)
        write_crash.staged(flow, active, parts, [first])
        parts.append(write_crash.upload(flow, active, 2, PAYLOAD))
        write_crash.staged(flow, active, parts, [first, PAYLOAD])
        done = flow.call(2, 'complete_multipart_upload', **active, MultipartUpload={'Parts': parts})
        latest = version(flow.call(1, 'put_object', Key=key, Body=b'after'))
        flow.read(0, active['Key'], first + PAYLOAD, identity=version(done), tag=etag(done))
    finally:
        if flow.calls is None and 'stopped_ns' in flow.row:
            flow.row['after_recovery'] = flow.host.result['requests']
            flow.host.recover()
    require(flow.row['after_recovery'] == flow.row['request_start'] + flow.count, 'wrong recovery boundary')
    verify_uploads(flow, active['Key'], [])
    verify_uploads(flow, queued['Key'], [queued])
    write_crash.staged(flow, queued, [queued_part], [b'queued'])
    final = flow.call(3, 'complete_multipart_upload', **queued, MultipartUpload={'Parts': [queued_part]})
    verify_uploads(flow, queued['Key'], [])
    check_versions(flow, key, [latest, identity])
    for i in flow.indices:
        flow.read(i, key, body, VersionId=identity, identity=identity)
        flow.read(i, active['Key'], first + PAYLOAD, identity=version(done))
        flow.read(i, queued['Key'], b'queued', identity=version(final))
        require(sorted(flow.call(i, 'get_bucket_tagging')['TagSet'], key=canonical) == tags,
                'concurrent tag replacement did not survive member restart')
        require(flow.call(i, 'get_bucket_cors')['CORSRules'] == rules, 'CORS configuration did not survive restart')
        for origin in origins:
            result = flow.read(i, key, b'after', identity=latest, origin=origin)
            require(result.get('AllowedOrigin') == (origin if origin == origins[-1] else None), 'CORS rule not enforced')
    return [[key, identity], [key, latest], [active['Key'], version(done)], [queued['Key'], version(final)]]
