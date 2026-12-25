"""Kill only the owned loopback process with authenticated HTTP requests still open."""

from contextlib import ExitStack, closing
from http.client import HTTPConnection, RemoteDisconnected
import os
from select import select
import time
from urllib.parse import urlencode
from uuid import uuid4
from xml.sax.saxutils import escape

from protocol.cross_node import OWNER, require
from protocol.s3.fixture import checksum, etag, version
from protocol.s3.interruptions import PARTIAL, PAYLOAD


def send(flow, stack, probe, query, body):
    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    require(probe['endpoint'] == 'http://' + flow.host.address and flow.host.child.poll() is None,
            'expected the live private process')
    path = probe['path'] + ('?' + query if query else '')
    headers = {'Content-Length': str(len(body)), 'Connection': 'close'}
    if body:
        headers['Expect'] = '100-continue'
        headers['Content-Type'] = 'application/xml' if body.startswith(b'<') else 'application/octet-stream'
        headers['x-amz-checksum-sha256'] = checksum(body)
    request = AWSRequest(method=probe['method'], url=probe['endpoint'] + path, data=body, headers=headers)
    creds = Credentials(os.environ['AWS_ACCESS_KEY_ID'], os.environ['AWS_SECRET_ACCESS_KEY'])
    S3SigV4Auth(creds, 's3', flow.region).add_auth(request)
    conn = stack.enter_context(closing(HTTPConnection(flow.host.address, timeout=10)))
    conn.putrequest(request.method, path)
    for name, value in request.headers.items():
        conn.putheader(name, value)
    probe.update(operation_id=uuid4().hex, signed=request.headers['Authorization'].startswith('AWS4-HMAC-SHA256 '))
    flow.nodes[0].log({**probe, 'event': 'intent'})
    probe['sent_ns'] = time.monotonic_ns()
    conn.endheaders()
    if body:
        interim = bytearray()
        while not interim.endswith(b'\r\n\r\n') and len(interim) < 8192:
            chunk = conn.sock.recv(8192)
            require(chunk, 'connection closed before 100 Continue')
            interim.extend(chunk)
        require(interim.startswith(b'HTTP/1.1 100 ') and interim.endswith(b'\r\n\r\n'),
                f"{probe['operation']} did not request the body")
        probe.update(accepted_ns=time.monotonic_ns(), interim_status=100)
        conn.send(body[:probe['sent_bytes']])
    probe['dispatched_ns'] = time.monotonic_ns()
    return conn


def pending(flow, stack, op, method, path, query='', body=b'', *, index=0):
    sent = min(PARTIAL, len(body) // 2)
    expected = dict(endpoint=flow.endpoints[index], operation=op, method=method, path=path,
                    query_sha256=checksum(query.encode()), content_length=len(body), sent_bytes=sent,
                    body_sha256=checksum(body), partial_sha256=checksum(body[:sent]))
    conn = None
    if flow.calls is None:
        probe = expected.copy()
        flow.row.setdefault('probes', []).append(probe)
        conn = send(flow, stack, probe, query, body)
    else:
        probe = next(flow.probes)
    require(all(probe[key] == value for key, value in expected.items()) and probe['operation_id']
            and probe['signed'] is True and flow.previous <= probe['sent_ns'] < probe['dispatched_ns'],
            'invalid pending request')
    if body:
        require(0 < sent < len(body) and probe['interim_status'] == 100
                and probe['sent_ns'] < probe['accepted_ns'] < probe['dispatched_ns'], 'missing partial upload')
    flow.previous = probe['dispatched_ns']
    return conn, probe


def interrupt(flow, requests):
    if flow.calls is None:
        sockets = [conn.sock for conn, probe in requests if probe['content_length']]
        require(not select(sockets, [], [], 0)[0], 'a partial request ended before the process was stopped')
        flow.row['boundary'] = flow.host.result['requests']
        flow.host.stop(abrupt=True)
        flow.row['stopped_ns'] = flow.host.processes[0]['stopped_ns']
        try:
            for conn, probe in requests:
                try:
                    response = conn.getresponse()
                except (ConnectionResetError, RemoteDisconnected):
                    status = None
                else:
                    status = response.status
                    response.close()
                probe.update(closed_ns=time.monotonic_ns(), final_status=status)
                flow.nodes[0].log({**probe, 'event': 'connection_closed'})
        finally:
            flow.host.start()
    require(flow.row['boundary'] == flow.row['request_start'] + flow.count and flow.previous < flow.row['stopped_ns'],
            'restart did not follow the staged requests')
    require(len({probe['operation_id'] for _, probe in requests}) == len(requests), 'duplicate pending requests')
    flow.previous = flow.row['stopped_ns']
    for _, probe in requests:
        require(flow.previous < probe['closed_ns']
                and (probe['final_status'] is None or (probe['method'] == 'DELETE' and probe['final_status'] == 204)),
                f"{probe['operation']} was rejected or a partial body was accepted")
        flow.previous = probe['closed_ns']


def upload(flow, task, number, data):
    receipt = flow.call(0, 'upload_part', **task, PartNumber=number, Body=data, ChecksumSHA256=checksum(data))
    return dict(PartNumber=number, ChecksumSHA256=checksum(data), ETag=etag(receipt))


def staged(flow, task, parts, bodies):
    page = flow.call(0, 'list_parts', **task)
    expected = [dict(PartNumber=p['PartNumber'], Size=len(body), ETag=p['ETag']) for p, body in zip(parts, bodies)]
    require(page['IsTruncated'] is False and page['Parts'] == expected, 'incorrect part inventory')
    for item, data in zip(expected, bodies):
        read = flow.call(0, 'get_part', **task, PartNumber=item['PartNumber'], ChecksumMode='ENABLED')
        require(etag(read) == item['ETag'] and read['ContentLength'] == len(data)
                and read['body_sha256'] == checksum(data), 'incorrect staged bytes')


def recover(flow):
    from protocol.s3.cycles import check_versions, enable_versions, upload_start, verify_uploads

    key, peer = 'item', flow.bucket + '-pending'
    root = '/' + flow.bucket
    flow.call(0, 'get_bucket_location', Bucket=peer, error=(404, 'NoSuchBucket'))
    flow.call(0, 'put_object', Key=key, Body=b'original')
    enable_versions(flow)
    current = version(flow.call(0, 'put_object', Key=key, Body=b'confirmed'))
    first = b'first' * 1048576
    tasks, manifests, originals = {}, {}, {}
    for name in ('parts', 'publish', 'cancel'):
        originals[name] = version(flow.call(0, 'put_object', Key=name, Body=b'old'))
        tasks[name] = upload_start(flow, name)
        manifests[name] = upload(flow, tasks[name], 1, first)
    doomed = version(flow.call(0, 'put_object', Key='remove', Body=b'old'))
    kept = version(flow.call(0, 'put_object', Key='remove', Body=b'keep'))
    manifest = manifests['publish']
    complete = ('<CompleteMultipartUpload><Part><PartNumber>1</PartNumber>'
                f'<ETag>{escape(manifest["ETag"])}</ETag><ChecksumSHA256>{manifest["ChecksumSHA256"]}</ChecksumSHA256>'
                '</Part></CompleteMultipartUpload>').encode()
    with ExitStack() as stack:
        def issue(op, method, path, query='', body=b''):
            return pending(flow, stack, op, method, path, query, body)

        requests = [
            issue('put_object', 'PUT', root + '/item', body=PAYLOAD),
            issue('upload_part', 'PUT', root + '/parts',
                  urlencode({'partNumber': 2, 'uploadId': tasks['parts']['UploadId']}), PAYLOAD),
            issue('complete_multipart_upload', 'POST', root + '/publish',
                  urlencode({'uploadId': tasks['publish']['UploadId']}), complete),
            issue('put_bucket_versioning', 'PUT', root, 'versioning',
                  b'<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>'),
            issue('create_bucket', 'PUT', '/' + peer, body=(
                b'<CreateBucketConfiguration><LocationConstraint>us-east-1</LocationConstraint></CreateBucketConfiguration>')),
        ]
        for _ in range(2):
            staged(flow, tasks['parts'], [manifests['parts']], [first])
        removed = issue('delete_object', 'DELETE', root + '/remove', urlencode({'versionId': doomed}))
        aborted = issue('abort_multipart_upload', 'DELETE', root + '/cancel',
                        urlencode({'uploadId': tasks['cancel']['UploadId']}))
        interrupt(flow, requests + [removed, aborted])

    require(flow.call(0, 'get_bucket_versioning')['Status'] == 'Enabled', 'incomplete change altered versioning')
    check_versions(flow, key, [current, 'null'])
    flow.read(0, key, b'original', VersionId='null')
    flow.read(0, key, b'confirmed', identity=current)
    new = version(flow.call(0, 'put_object', Key=key, Body=PAYLOAD))
    flow.read(0, key, PAYLOAD, identity=new)
    check_versions(flow, key, [new, current, 'null'])
    history = flow.call(0, 'list_object_versions', Prefix='remove')
    if any(v['VersionId'] == doomed for v in history['Versions']):
        require(removed[1]['final_status'] is None, 'acknowledged deletion was lost')
        check_versions(flow, 'remove', [kept, doomed])
        flow.read(0, 'remove', b'old', VersionId=doomed, identity=doomed)
        flow.call(0, 'delete_object', Key='remove', VersionId=doomed, expected=204)
    check_versions(flow, 'remove', [kept])
    flow.call(0, 'get_object', Key='remove', VersionId=doomed, error=(404, 'NoSuchVersion'))
    flow.read(0, 'remove', b'keep', identity=kept)
    inventory = [[key, v] for v in ('null', current, new)] + [['remove', kept]]
    for name, task in tasks.items():
        check_versions(flow, name, [originals[name]])
        flow.read(0, name, b'old', identity=originals[name])
        inventory.append([name, originals[name]])
        if name == 'cancel':
            page = flow.call(0, 'list_multipart_uploads', Prefix=name)
            require(page['IsTruncated'] is False, 'incomplete list after interrupted abort')
            if page.get('Uploads'):
                require(aborted[1]['final_status'] is None, 'acknowledged abort was lost')
                verify_uploads(flow, name, [task])
                staged(flow, task, [manifests[name]], [first])
                flow.call(0, 'abort_multipart_upload', **task, expected=204)
            flow.call(0, 'list_parts', **task, error=(404, 'NoSuchUpload'))
            flow.call(0, 'get_part', **task, PartNumber=1, error=(404, 'NoSuchUpload'))
        else:
            verify_uploads(flow, name, [task])
            parts, bodies = [manifests[name]], [first]
            staged(flow, task, parts, bodies)
            if name == 'parts':
                parts.append(upload(flow, task, 2, PAYLOAD))
                bodies.append(PAYLOAD)
                staged(flow, task, parts, bodies)
            result = flow.call(0, 'complete_multipart_upload', **task, MultipartUpload={'Parts': parts})
            check_versions(flow, name, [version(result), originals[name]])
            flow.read(0, name, b''.join(bodies), identity=version(result), tag=etag(result))
            inventory.append([name, version(result)])
        verify_uploads(flow, name, [])

    # The peer name exists only in this private process and belongs to this run.
    flow.call(0, 'get_bucket_location', Bucket=peer, error=(404, 'NoSuchBucket'))
    flow.call(0, 'create_bucket', Bucket=peer)
    ownership = [{'Key': OWNER, 'Value': flow.bucket.removeprefix('qualification-')}]
    flow.call(0, 'put_bucket_tagging', Bucket=peer, Tagging={'TagSet': ownership})
    require(flow.call(0, 'get_bucket_tagging', Bucket=peer)['TagSet'] == ownership, 'peer ownership mismatch')
    require(flow.call(0, 'list_buckets')['names'].count(peer) == 1, 'missing or duplicate peer')
    flow.call(0, 'put_object', Bucket=peer, Key=key, Body=b'peer')
    flow.read(0, key, b'peer', Bucket=peer)
    flow.call(0, 'delete_object', Bucket=peer, Key=key, expected=204)
    flow.call(0, 'delete_bucket', Bucket=peer, expected=204)
    require(peer not in flow.call(0, 'list_buckets')['names'], 'peer was not removed')
    return inventory
