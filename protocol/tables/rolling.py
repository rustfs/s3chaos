"""Keep a queued worker, a partial directory build and an open upload across four member upgrades."""

from contextlib import closing, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import time
from uuid import uuid4

from fault import local_cluster
from protocol.cross_node import require
from protocol.s3 import member, restart as private_server
from protocol.s3.cycles import Flow, enable_versions
from protocol.s3.fixture import Node, etag, version
from . import discovery, restart
from .evidence import http_receipts
from .smoke import SmokeFailure


def digest(path):
    with path.open('rb') as binary:
        return hashlib.file_digest(binary, 'sha256').hexdigest()


class RollingCluster(member.Cluster):
    def __init__(self, binary, root, address, result, settings):
        super().__init__(binary, root, address, result, settings)
        self.previous = Path(os.environ['OLD_RUSTFS_BINARY']).resolve(strict=True)
        result['previous_sha256'] = digest(self.previous)
        require(result['binary_sha256'] != result['previous_sha256'], 'Two distinct RustFS builds are required')

    def launch(self, node):
        old = len(self.processes) < 4
        path = self.previous if old else self.binary
        start = time.monotonic_ns()
        local_cluster.start_node(node, path, self.volumes, directory_index=True)
        entry = dict(index=node.index, endpoint=node.endpoint, start_ns=start, pid=node.process.pid)
        self.processes.append(entry)
        actual = Path('/proc') / str(node.process.pid) / 'exe'
        require(actual.samefile(path), 'Unexpected member binary')
        entry['binary_sha256'] = digest(actual)
        require(entry['binary_sha256'] == self.result['previous_sha256' if old else 'binary_sha256'],
                'Member executable changed')

    def upgrade(self, index):
        node = self.members[index]
        require(all(n.process.poll() is None for n in self.members), 'Member failed before upgrade')
        node.process.terminate()
        code = node.process.wait(timeout=30)
        self.processes[index].update(returncode=code, stopped_ns=time.monotonic_ns())
        require(code == 0, 'Unclean stop before switching builds')
        self.launch(node)
        local_cluster.wait_ready(self.members)
        layout = local_cluster.erasure_set(self.members)
        require(layout == self.result['layout'], 'Deployment or disk membership changed')
        return dict(index=index, layout=layout, ready_ns=time.monotonic_ns())


def objects(flow, stage, task):
    key = 'rolling'
    first, last = b'a' * (5 << 20), b'end'
    if stage == 0:
        flow.call(0, 'create_bucket')
        enable_versions(flow)
        ids = [version(flow.call(i, 'put_object', Key=key, Body=value)) for i, value in enumerate((b'old', b'recent'))]
        policy = {'Version': '2012-10-17', 'Statement': [
            dict(Effect='Allow', Principal='*', Action=['s3:GetObject'], Resource='arn:aws:s3:::' + flow.bucket + '/rolling')]}
        flow.call(0, 'put_bucket_policy', expected=204, Policy=json.dumps(policy))
        upload = flow.call(0, 'create_multipart_upload', Key=key)['UploadId']
        part = etag(flow.call(1, 'upload_part', Key=key, UploadId=upload, PartNumber=1, Body=first))
        task = (ids, upload, part)
    ids, upload, part = task
    node = (stage - 1) % 4
    page = flow.call(node, 'list_parts', Key=key, UploadId=upload)
    saved, = page['Parts']
    require(not page['IsTruncated'] and saved['PartNumber'] == 1 and saved['Size'] == len(first)
            and etag(saved) == part, 'Upload changed across member transition')
    flow.read(node, key, b'recent', identity=ids[1], anonymous=True)
    flow.call(node, 'get_object', Key='other', anonymous=True, error=(403, 'AccessDenied'))
    for i, body in enumerate((b'old', b'recent')):
        flow.read(node, key, body, identity=ids[i], VersionId=ids[i])
    if stage == 4:
        second = etag(flow.call(2, 'upload_part', Key=key, UploadId=upload, PartNumber=2, Body=last))
        parts = [dict(PartNumber=n, ETag=value) for n, value in enumerate((part, second), 1)]
        final = version(flow.call(3, 'complete_multipart_upload', Key=key, UploadId=upload, MultipartUpload={'Parts': parts}))
        require(len(set(ids + [final])) == 3, 'Version identity reused')
        for i in flow.indices:
            flow.read(i, key, first + last, identity=final)
            inventory = flow.call(i, 'list_object_versions')
            require(not inventory['IsTruncated'] and not inventory.get('DeleteMarkers')
                    and [version(obj) for obj in inventory['Versions']] == [final, ids[1], ids[0]], 'Lost object version')
    return task


def run(args, state):
    require(not args.endpoint and not args.warehouse, 'rolling requires two private binaries')
    tag = uuid4().hex
    name = 'restart-' + tag
    local = dict(requests=0)
    state.update(run_id=tag, namespace='s3chaos_' + tag, warehouse=name, prefix=f'test-{tag}/',
                 location=f's3://{name}/test-{tag}/events', history=[], requests=restart.Exchanges(),
                 status='running', phase='boot', cleanup='pending', checks=[], milestones=[], s3_calls=[])

    def log(record):
        if 'event' not in record:
            state['s3_calls'].append(record)

    try:
        with private_server.private(args, local, host_factory=RollingCluster) as cluster, ExitStack() as stack:
            state.update(endpoints=local['endpoints'], region=local['region'])
            nodes = [Node(endpoint, 'upload-' + tag, state['region'], log) for endpoint in state['endpoints']]
            for node in nodes:
                stack.enter_context(closing(node.client))
            flow = Flow(state['endpoints'], nodes[0].bucket, state, nodes=nodes)
            restart.bucket(state, True)
            task = None
            for stage, index in enumerate((0, 0, 1, 2, 3)):
                marker = cluster.upgrade(index) if stage else dict(index=0, layout=local['layout'], ready_ns=local['ready_ns'])
                state['milestones'].append(marker)
                marker['start'] = len(state['requests'])
                marker['s3_start'] = flow.count
                with closing(discovery.connect(state['endpoints'][index], state, state['requests'])) as node:
                    if not stage:
                        intent = restart.setup(node, state)
                    checked = restart.inspect(node, state)
                    marker['observed'] = checked
                    if not stage:
                        state['checks'].append(checked)
                    else:
                        require(checked == state['checks'][0], 'Catalog changed during rolling upgrade')
                marker['end'] = len(state['requests'])
                task = objects(flow, stage, task)
                marker['s3_end'] = flow.count
            state['checks'].append(checked)
            restart.bucket(state, False)
            with closing(discovery.connect(state['endpoints'][0], state, state['requests'])) as node:
                restart.resume(node, state, intent)
    finally:
        state.update({k: v for k, v in local.items() if k != 'requests'})
        state['cleanup'] = 'passed' if local.get('private_disks_removed') else 'failed'
    state.update(status='passed', phase='finished')


def complete(data, history):
    try:
        if (data['case'] != 'rolling' or data['status'] != data['cleanup'] or data['status'] != 'passed'
                or data['phase'] != 'finished' or not data['private_disks_removed']
                or any(data.get(k) for k in ('failure', 'error', 'cleanup_failure', 'primary_failure'))
                or data['requests'] != history or not http_receipts(history)
                or not all(r['request_id'] and r['latency_us'] > 0 for r in history)
                or len({r['request_id'] for r in history}) != len(history)
                or any(a['monotonic_end_ns'] >= b['monotonic_end_ns'] for a, b in zip(history, history[1:]))):
            return False
        restart.validate_state(data, read_nodes=[0, 0, 1, 2, 3, 0])
        processes, layout, endpoints = data['processes'], data['layout'], data['endpoints']
        calls = data['s3_calls']
        if (len({p['pid'] for p in processes}) != 8 or len(processes) != 8 or len(set(endpoints)) != 4
                or not all(re.fullmatch(r'http://127\.0\.0\.1:[0-9]+', u) for u in endpoints)
                or not layout['deployment'] or len(set(layout['erasure_set'])) != 4
                or sorted(layout['erasure_set']) != sorted(layout['disks_in_node_order'])
                or data['binary_sha256'] == data['previous_sha256']
                or not all(r['request_id'] and r['retries'] == 0 for r in calls)):
            return False
        for i, proc in enumerate(processes):
            expected = data['previous_sha256' if i < 4 else 'binary_sha256']
            require(proc['index'] == i % 4 and proc['endpoint'] == endpoints[i % 4] and proc['returncode'] == 0
                    and proc['binary_sha256'] == expected and re.fullmatch('[a-f0-9]{64}', expected)
                    and 0 < proc['start_ns'] < proc['stopped_ns'], 'Invalid process identity')
        flow = Flow(endpoints, 'upload-' + data['run_id'], data, calls=calls)
        task, cursor = None, 0
        for i, (marker, index) in enumerate(zip(data['milestones'], [0, 0, 1, 2, 3], strict=True)):
            rows = history[cursor:marker['end']]
            if i:
                old, new = processes[index], processes[index+4]
                require(flow.previous < old['stopped_ns'] < new['start_ns'] < marker['ready_ns'], 'Wrong switch order')
            else:
                require(max(p['start_ns'] for p in processes[:4]) < marker['ready_ns'], 'Invalid baseline')
            require(marker['layout'] == layout and marker['index'] == index and marker['observed'] == data['checks'][0]
                    and marker['start'] == cursor and marker['s3_start'] == flow.count
                    and 0 <= cursor < marker['end'] <= len(history)
                    and marker['ready_ns'] < rows[0]['monotonic_end_ns'] - 1000 * rows[0]['latency_us']
                    and rows[-1]['monotonic_end_ns'] < calls[flow.count]['sent_ns'], 'Invalid upgrade evidence')
            restart.verify_catalog_session(data, rows, index, setup=(i == 0))
            task = objects(flow, i, task)
            require(flow.count == marker['s3_end'], 'Unexpected object requests')
            cursor = marker['end']
        restart.verify_catalog_session(data, history[cursor:], 0, inspect=False, resume=True)
        first = history[cursor]
        return (len(calls) == flow.count and flow.previous < first['monotonic_end_ns'] - 1000 * first['latency_us']
                and history[-1]['monotonic_end_ns'] < min(p['stopped_ns'] for p in processes[4:]))
    except (AttributeError, KeyError, IndexError, StopIteration, ValueError, TypeError, SmokeFailure):
        return False
