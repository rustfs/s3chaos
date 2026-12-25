"""Check per-key write acknowledgements while one kv-cache owner is offline."""

from functools import partial
import json
import time
from urllib.parse import urlsplit

from protocol.cross_node import require
from protocol.s3 import extensions, kv_cache
from protocol.s3.fixture import checksum


CASE = 'engine-recovery'
KEYS = [f'owner-loss/page-{i:02d}' for i in range(64)]
VALUES = [f'content for {key}'.encode() for key in KEYS]
owned_bucket = partial(kv_cache.owned_bucket, keys=KEYS)


def writes(response, owner):
    items = json.loads(response.content)['results']
    require(isinstance(items, list) and len(items) == len(KEYS), 'incomplete engine write response')
    results = []
    for item in items:
        result = item['result']
        if result == 'error':
            require(item['message'].startswith('owner ' + owner + ': '), 'failure did not identify the offline owner')
            results.append({'result': result, 'owner': owner})
        else:
            require(result in ('written', 'exists'), 'cache write failed for another reason')
            results.append({'result': result})
    return {'results': results}


def request(flow, index, operation):
    args = {kv_cache.OP: operation}
    body = b'' if operation == 'placement-view' else kv_cache.payload(operation, KEYS, VALUES)
    if flow.calls is None:
        owner = urlsplit(flow.endpoints[3]).netloc
        decoder = {'placement-view': lambda response: json.loads(response.content),
                   'batch-write': partial(writes, owner=owner), 'batch-read': partial(kv_cache.decode_read, keys=KEYS),
                   'prefix-query': partial(kv_cache.decode_prefix, keys=KEYS)}[operation]
        node = flow.nodes[index]
        mime = 'application/octet-stream' if operation == 'batch-write' else 'application/json'
        extensions.request(node, extensions.ENGINE, args, body=body, content_type=mime, decode=decoder)
        record = node.local.record
    else:
        record = next(flow.calls)
    require(record['operation'] == extensions.ENGINE and record['method'] == 'POST' and record['http_status'] == 200
            and record['path'] == '/' + flow.bucket and record['endpoint'] == flow.endpoints[index]
            and record['params'] == {'Bucket': flow.bucket, 'Anonymous': False, **args}
            and record['expected_status'] == [200] and record['body_sha256'] == checksum(body)
            and record['signed'] is True and flow.previous <= record['sent_ns'] <= record['finished_ns'],
            f'wrong {operation} receipt')
    flow.previous = record['finished_ns']
    flow.count += 1
    return record['response']


def placement(flow, index):
    view = request(flow, index, 'placement-view')
    nodes = view['nodes']
    require(type(view['version']) is int and view['replicas'] == 1 and view['hash'] == 'xxh3-64-rendezvous-v1'
            and sorted(n['node'] for n in nodes) == sorted(urlsplit(url).netloc for url in flow.endpoints)
            and all(n['drives'] == 1 for n in nodes), 'wrong kv-cache placement')
    return view['version']


def prefix_result(present):
    hits = present.index(False) if False in present else len(present)
    return {'hits': hits, 'present': present, 'header_hits': str(hits)}


def verify(flow, index, present, *, reconnecting=None):
    expected = {'sizes': [len(v) if ok else None for v, ok in zip(VALUES, present, strict=True)],
                'sha256': [checksum(v) if ok else None for v, ok in zip(VALUES, present, strict=True)]}
    for _ in range(81):
        actual = request(flow, index, 'prefix-query')
        if kv_cache.same_json(actual, prefix_result(present)):
            break
        # A survivor that contacted the failed peer may still have a disconnected channel.
        require(reconnecting is not None and kv_cache.same_json(actual, prefix_result(reconnecting)),
                'wrong per-key presence or prefix length')
        if flow.calls is None:
            time.sleep(.25)
    else:
        require(False, 'peer failed to reconnect to the recovered cache owner')
    require(kv_cache.same_json(request(flow, index, 'batch-read'), expected), 'readback differs from confirmed writes')


def accepted(results, owner):
    success, error = {'result': 'written'}, {'result': 'error', 'owner': owner}
    require(len(results) == len(KEYS) and success in results and error in results
            and all(item in (success, error) for item in results), 'missing mixed write results for the offline owner')
    return [item == success for item in results]


def run(flow, step):
    require(len(flow.endpoints) == 4 and step == 'owner', 'four kv-cache nodes required')
    initial = placement(flow, 3)
    verify(flow, 1, [False] * len(KEYS))
    if flow.calls is None:
        flow.row['before_loss'] = flow.host.result['requests']
        flow.row['stopped_ns'] = flow.host.shutdown_peer()
    try:
        require(flow.row['before_loss'] == flow.row['request_start'] + flow.count and flow.previous < flow.row['stopped_ns'],
                'wrong owner interruption boundary')
        flow.previous = flow.row['stopped_ns']
        results = request(flow, 0, 'batch-write')['results']
        present = accepted(results, urlsplit(flow.endpoints[3]).netloc)
        verify(flow, 2, present)
    finally:
        if flow.calls is None:
            flow.row['after_recovery'] = flow.host.result['requests']
            flow.host.recover()
    require(flow.row['after_recovery'] == flow.row['request_start'] + flow.count and placement(flow, 3) == initial,
            'wrong recovery boundary or placement changed')
    verify(flow, 3, present)
    expected = [{'result': 'exists' if ok else 'written'} for ok in present]
    require(request(flow, 1, 'batch-write')['results'] == expected, 'retry did not write exactly the missed keys')
    for index in (1, 3, 0, 2):
        verify(flow, index, [True] * len(KEYS), reconnecting=present if index in (0, 2) else None)
    return KEYS
