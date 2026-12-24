"""Compare direct and shared listings with metadata on more than one thousand objects."""

from contextlib import closing, contextmanager
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import re
import ssl
from threading import Thread
import time
from urllib.parse import parse_qs, urlsplit
from xml.etree import ElementTree

from protocol.cross_node import require
from protocol.s3 import extensions, pages
from protocol.s3.fixture import Node, checksum, etag, version


PREFIX = 'bulk/'
LIMIT = 73


def permitted(path, bucket, authorization):
    url = urlsplit(path)
    query = parse_qs(url.query, keep_blank_values=True)
    return (not url.scheme and not url.netloc and url.path == '/' + bucket and not url.fragment
            and authorization.startswith('AWS4-HMAC-SHA256 ') and query.get('list-type') == ['2']
            and query.get('prefix') == [PREFIX] and query.get('max-keys') == [str(LIMIT)]
            and set(query) <= {'list-type', 'prefix', 'max-keys', 'encoding-type', 'continuation-token'})


class Gateway(BaseHTTPRequestHandler):
    """The private listener forwards only this bucket's signed GET to a supplied node."""
    def log_message(self, *args):
        pass

    def do_GET(self):
        state = self.server
        if (self.headers.get('Host') != state.host or not permitted(
                self.path, state.bucket, self.headers.get('Authorization', ''))):
            self.send_error(403)
            return
        route = state.nodes[len(state.routes) % len(state.nodes)]
        target = urlsplit(route)
        if target.scheme == 'https':
            context = ssl.create_default_context(cafile=os.getenv('AWS_CA_BUNDLE'))
            upstream = HTTPSConnection(target.hostname, target.port, context=context, timeout=15)
        else:
            upstream = HTTPConnection(target.hostname, target.port, timeout=15)
        headers = {k: self.headers[k] for k in self.headers
                   if k.lower() in ('host', 'authorization', 'accept-encoding') or k.lower().startswith('x-amz-')}
        started = time.monotonic_ns()
        with closing(upstream):
            upstream.request('GET', self.path, headers=headers)
            with upstream.getresponse() as response:
                body = response.read(2 * 1024 * 1024 + 1)
                if len(body) > 2 * 1024 * 1024:
                    self.send_error(502)
                    return
                state.routes.append(dict(endpoint=route, request_id=response.getheader('x-amz-request-id'),
                                         status=response.status, sent_ns=started, finished_ns=time.monotonic_ns()))
                self.send_response(response.status)
                for key in ('Content-Type', 'Content-Encoding', 'x-amz-request-id'):
                    if value := response.getheader(key):
                        self.send_header(key, value)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)


@contextmanager
def shared(flow):
    from protocol.s3.cycles import Flow

    if flow.calls is not None:
        report = flow.row['shared']
        require(re.fullmatch('http://127[.]0[.]0[.]1:[1-9][0-9]{0,4}', report['url']), 'invalid loopback listener')
        replay = Flow([report['url']], flow.bucket, {}, calls=report['calls'])
        yield replay
        require(next(replay.calls, None) is None, 'extra shared listing receipt')
        return
    with ThreadingHTTPServer(('127.0.0.1', 0), Gateway) as gateway:
        gateway.host = f'127.0.0.1:{gateway.server_port}'
        gateway.bucket, gateway.nodes, gateway.routes = flow.bucket, flow.endpoints, []
        url = 'http://' + gateway.host
        report = flow.row['shared'] = dict(url=url, calls=[], routes=gateway.routes)
        client = Node(url, flow.bucket, flow.region, report['calls'].append)
        worker = Thread(target=gateway.serve_forever, daemon=True)
        worker.start()
        try:
            with closing(client.client):
                yield Flow([url], flow.bucket, {}, nodes=[client])
        finally:
            gateway.shutdown()
            worker.join(timeout=5)


def via_gateway(flow, expected):
    with shared(flow) as proxy:
        proxy.previous = flow.previous
        pages.object_pages(proxy, 'list_objects_v2', expected)
        flow.previous = proxy.previous
    routes, calls = flow.row['shared']['routes'], flow.row['shared']['calls']
    require(len(routes) == len(calls) >= 4 and len({r['request_id'] for r in routes}) == len(routes),
            'missing shared listing requests')
    for i, (route, record) in enumerate(zip(routes, calls)):
        require(route['endpoint'] == flow.endpoints[i % 4] and route['request_id'] == record['request_id']
                and route['request_id'] and route['status'] == record['http_status'] == 200
                and record['outcome'] == 'acknowledged' and record['code'] is None
                and record['sent_ns'] < route['sent_ns'] < route['finished_ns'] < record['finished_ns'],
                'shared request did not round-trip through the intended node')


def metadata(flow, expected):
    ns = extensions.NS
    seen, cursor, digest, position = set(), None, None, 0
    for page_index in range(len(expected)):
        endpoint = page_index % 4
        query = {'list-type': '2', 'metadata': 'true', 'prefix': PREFIX, 'max-keys': LIMIT}
        if flow.calls is None:
            def decode(response):
                nonlocal cursor
                root = ElementTree.fromstring(response.content)
                require(root.tag == ns + 'ListBucketResult' and not root.findall(ns + 'CommonPrefixes'),
                        'unexpected metadata response')
                entries = []
                for item in root.findall(ns + 'Contents'):
                    fields, = item.findall(ns + 'UserMetadata')
                    tags = {field.tag.removeprefix(ns): field.text for field in fields}
                    require(len(fields) == len(tags) and all(field.tag.startswith(ns) for field in fields),
                            'duplicate or malformed metadata')
                    entries.append(dict(key=item.findtext(ns + 'Key'), etag=item.findtext(ns + 'ETag'),
                                        size=int(item.findtext(ns + 'Size')), metadata=tags))
                cursor = root.findtext(ns + 'NextContinuationToken')
                return dict(bucket=root.findtext(ns + 'Name'), prefix=root.findtext(ns + 'Prefix'),
                            count=int(root.findtext(ns + 'KeyCount')), more=root.findtext(ns + 'IsTruncated'),
                            entries=entries, next_token=checksum(cursor.encode()) if cursor else None)

            node = flow.nodes[endpoint]
            params = dict(query, **{'continuation-token': cursor}) if cursor else query
            extensions.request(node, extensions.OBJECTS, params, decode=decode)
            record = node.local.record
        else:
            record = next(flow.calls)
        require(record['operation'] == extensions.OBJECTS and record['endpoint'] == flow.endpoints[endpoint]
                and record['method'] == 'GET' and record['path'] == '/' + flow.bucket and record['signed'] is True
                and record['params'] == dict(query, Bucket=flow.bucket, Anonymous=False)
                and record.get('input_cursor_sha256') == digest and record['http_status'] == 200
                and record['retries'] == 0 and flow.previous <= record['sent_ns'] <= record['finished_ns'],
                'wrong metadata request or continuation')
        flow.previous = record['finished_ns']
        flow.count += 1
        page = record['response']
        count = page['count']
        require(page['bucket'] == flow.bucket and page['prefix'] == PREFIX and type(count) is int
                and 0 < count <= LIMIT and len(page['entries']) == count
                and page['entries'] == expected[position:position + count],
                'listing contains a stale, missing or repeated metadata entry')
        position += count
        digest = page['next_token']
        if position == len(expected):
            require(page['more'] == 'false' and digest is None, 'metadata listing did not terminate')
            return
        require(page['more'] == 'true' and digest and digest not in seen, 'missing or repeated metadata cursor')
        seen.add(digest)
    require(False, 'incomplete metadata listing')


def run(flow, step):
    from protocol.s3.cycles import check_versions, enable_versions

    require(step == 'inventory' and len(flow.endpoints) == 4, 'metadata pages need four nodes')
    enable_versions(flow)
    latest, inventory = {}, []
    for i in [*range(1003), 12, 731, 1002]:
        key = PREFIX + f'{i:04d}'
        revision = 'updated' if key in latest else 'original'
        body = f'{key} {revision}'.encode()
        tags = {'revision': revision, 'label': f'row {i} <a> & b'}
        reply = flow.call(i % 4, 'put_object', Key=key, Metadata=tags, Body=body)
        latest[key] = dict(key=key, etag=etag(reply), size=len(body), metadata=tags)
        inventory.append([key, version(reply)])
    for i in (0, 1, 2, 3):
        key = PREFIX + f'{i:04d}'
        flow.call(i, 'put_object', Key=key, Body=b'rejected', Metadata={'revision': 'bad'}, IfNoneMatch='*',
                  error=(412, 'PreconditionFailed'))
        check_versions(flow, key, [inventory[i][1]])
    expected = {key: (key, entry['etag'], entry['size']) for key, entry in latest.items()}
    pages.object_pages(flow, 'list_objects_v2', expected)
    via_gateway(flow, expected)
    metadata(flow, list(latest.values()))
    identities = dict(inventory)
    for i, (key, entry) in enumerate(latest.items()):
        info = flow.call((i+1) % 4, 'head_object', Key=key)
        require(info['Metadata'] == entry['metadata'] and info['ContentLength'] == entry['size']
                and etag(info) == entry['etag'] and version(info) == identities[key], 'HEAD differs from listed metadata')
        if i < 4 or entry['metadata']['revision'] == 'updated':
            body = f"{key} {entry['metadata']['revision']}".encode()
            flow.read((i+2) % 4, key, body, identity=identities[key], tag=entry['etag'])
    return inventory
