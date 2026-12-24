"""Cancel real HTTP uploads mid-body and mutate objects while responses are being consumed."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection, HTTPSConnection
import os
import ssl
import time
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import require
from protocol.s3.fixture import checksum, etag, version


PAYLOAD = b'incomplete-data-' * 131072
PARTIAL = 131072


def cancel_request(node, op, params, record):
    """Wait for HTTP 100 Continue, send a file prefix, then close without a final response."""
    import requests

    headers = {}
    if op == 'post_object':
        form = node.client.generate_presigned_post(**params, ExpiresIn=120)
        prepared = requests.Request('POST', form['url'], data=form['fields'], files={'file': ('file', PAYLOAD)}).prepare()
        address = urlsplit(prepared.url)
        headers['Content-Type'] = prepared.headers['Content-Type']
        data = prepared.body
    else:
        signed = dict(params)
        if op == 'upload_part':
            signed['ChecksumSHA256'] = headers['x-amz-checksum-sha256'] = checksum(PAYLOAD)
        address = urlsplit(node.client.generate_presigned_url(op, Params=signed, ExpiresIn=120))
        data = PAYLOAD
    require(f'{address.scheme}://{address.netloc}' == node.endpoint and address.path.rstrip('/') == record['path'],
            'interrupted request outside fixture')
    prefix = data.index(PAYLOAD)
    require(prefix < 16384 and len(data) > prefix + PARTIAL, 'bad upload fixture')
    if address.scheme == 'https':
        context = ssl.create_default_context(cafile=os.getenv('AWS_CA_BUNDLE'))
        conn = HTTPSConnection(address.hostname, address.port, timeout=10, context=context)
    else:
        conn = HTTPConnection(address.hostname, address.port, timeout=10)
    with closing(conn):
        conn.putrequest(record['method'], address.path + ('?' + address.query if address.query else ''))
        for name, value in headers.items():
            conn.putheader(name, value)
        conn.putheader('Content-Length', str(len(data)))
        conn.putheader('Expect', '100-continue')
        conn.putheader('Connection', 'close')
        node.log({**record, 'event': 'intent'})
        record['sent_ns'] = time.monotonic_ns()
        conn.endheaders()
        response = bytearray()
        while not response.endswith(b'\r\n\r\n') and len(response) < 8192:
            chunk = conn.sock.recv(8192)
            require(chunk, 'server closed before accepting the upload body')
            response.extend(chunk)
        require(response.startswith(b'HTTP/1.1 100 ') and response.endswith(b'\r\n\r\n'),
                'server did not request the upload body')
        record.update(interim_status=100, accepted_ns=time.monotonic_ns(), content_length=len(data))
        conn.send(data[:prefix + PARTIAL])
        record.update(file_bytes_sent=PARTIAL, file_bytes_expected=len(PAYLOAD), body_bytes_sent=prefix + PARTIAL,
                      partial_sha256=checksum(PAYLOAD[:PARTIAL]))
    record.update(closed_ns=time.monotonic_ns(), outcome='interrupted')
    node.log({**record, 'event': 'connection_closed'})


def interrupt(flow, op, **params):
    params['Bucket'] = flow.bucket
    method = 'POST' if op == 'post_object' else 'PUT'
    path = '/' + flow.bucket + ('' if method == 'POST' else '/' + params['Key'])
    if flow.calls is None:
        probe = {'operation_id': uuid4().hex, 'endpoint': flow.endpoints[0], 'operation': op, 'params': params,
                 'method': method, 'path': path}
        flow.row.setdefault('probes', []).append(probe)
        cancel_request(flow.nodes[0], op, params, probe)
    else:
        probe = next(flow.probes)
    require(probe['operation'] == op and probe['operation_id'] and probe['method'] == method and probe['path'] == path
            and probe['endpoint'] == flow.endpoints[0] and probe['params'] == params
            and flow.previous <= probe['sent_ns'] < probe['accepted_ns'] < probe['closed_ns']
            and probe['interim_status'] == 100 and probe['outcome'] == 'interrupted'
            and probe['file_bytes_sent'] == PARTIAL and probe['file_bytes_expected'] == len(PAYLOAD)
            and probe['partial_sha256'] == checksum(PAYLOAD[:PARTIAL])
            and PARTIAL <= probe['body_bytes_sent'] < PARTIAL + 16384
            and probe['content_length'] >= len(PAYLOAD) > probe['body_bytes_sent'], 'missing interrupted transfer proof')
    flow.previous = probe['closed_ns']


def download(flow, key, remove):
    # Start the GET before issuing a conflicting request. The last byte must arrive after mutation dispatch.
    body = b'download-payload' * 524288
    old = version(flow.call(-1, 'put_object', Key=key, Body=body))
    flow.deferred = True
    try:
        reply = flow.call(0, 'get_object', Key=key)
    finally:
        flow.deferred = False

    def change():
        if remove:
            return flow.call(-1, 'delete_object', Key=key, expected=204)
        return flow.call(-1, 'put_object', Key=key, Body=b'replacement')

    if flow.calls is None:
        with closing(flow.stream) as stream, ThreadPoolExecutor(1) as pool:
            first = stream.read(PARTIAL)
            require(len(first) == PARTIAL and first == body[:PARTIAL], 'missing first download segment')
            proof = {'key': key, 'first_ns': time.monotonic_ns(), 'first_sha256': checksum(first)}
            flow.row.setdefault('probes', []).append(proof)
            future = pool.submit(change)
            chunks = [first]
            for chunk in stream.iter_chunks(131072):
                chunks.append(chunk)
                time.sleep(.003)
            proof.update(last_ns=time.monotonic_ns(), received_sha256=checksum(b''.join(chunks)))
            result = future.result()
    else:
        proof = next(flow.probes)
        result = change()
    require(version(reply) == old and reply['ContentLength'] == len(body) and proof['key'] == key
            and proof['first_sha256'] == checksum(body[:PARTIAL]) and proof['received_sha256'] == checksum(body)
            and proof['first_ns'] < flow.last_sent < proof['last_ns'], 'download mixed versions or did not overlap')
    flow.previous = max(flow.previous, proof['last_ns'])
    changed = version(result)
    require(changed != old, 'mutation reused the original version')
    if remove:
        require(result.get('DeleteMarker') is True, 'missing deletion marker')
    for i in flow.indices:
        flow.read(i, key, body, VersionId=old, identity=old)
        if remove:
            flow.call(i, 'get_object', Key=key, error=(404, 'NoSuchKey'))
        else:
            flow.read(i, key, b'replacement', identity=changed)
    for identity in (changed, old):
        flow.call(0, 'delete_object', Key=key, VersionId=identity, expected=204)


def run(flow, step):
    from protocol.s3.cycles import check_versions, enable_versions, purge_versions, upload_start, verify_uploads

    enable_versions(flow)
    if step == 'download':
        download(flow, 'overwrite', False)
        download(flow, 'remove', True)
        return []

    key, original = step, b'original payload'
    old = version(flow.call(0, 'put_object', Key=key, Body=original))
    if step == 'part':
        task = upload_start(flow, key)
        interrupt(flow, 'upload_part', **task, PartNumber=1)
    else:
        interrupt(flow, 'post_object' if step == 'post' else 'put_object', Key=key)
    for attempt in range(2):
        if attempt and flow.calls is None:
            time.sleep(.5)
        for i in flow.indices:
            flow.read(i, key, original, identity=old)
            if step == 'part':
                listing = flow.call(i, 'list_parts', **task)
                require(listing['IsTruncated'] is False and not listing.get('Parts'), 'cancelled part was published')
        check_versions(flow, key, [old])
    if step == 'part':
        verify_uploads(flow, key, [task])
        digest = checksum(PAYLOAD)
        part = flow.call(-1, 'upload_part', **task, PartNumber=1, Body=PAYLOAD, ChecksumSHA256=digest)
        require(part['ChecksumSHA256'] == digest, 'retransmission changed part digest')
        manifest = {'Parts': [{'PartNumber': 1, 'ETag': etag(part), 'ChecksumSHA256': digest}]}
        new = version(flow.call(0, 'complete_multipart_upload', **task, MultipartUpload=manifest))
        verify_uploads(flow, key, [])
    else:
        new = version(flow.call(-1, 'put_object', Key=key, Body=PAYLOAD))
    require(new != old, 'retry replaced an existing version')
    for i in flow.indices:
        flow.read(i, key, PAYLOAD, identity=new)
        flow.read(i, key, original, VersionId=old, identity=old)
    check_versions(flow, key, [new, old])
    purge_versions(flow, [(key, new), (key, old)])
    return []
