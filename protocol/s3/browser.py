"""Check S3 bucket CORS with two real Chromium origins and replay the saved evidence."""

from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import re
from threading import Thread
from time import monotonic_ns
from urllib.parse import parse_qs, urlsplit

from protocol.cross_node import origins, require
from protocol.s3 import external
from protocol.s3.cycles import DENIED, Flow
from protocol.s3.evidence import cleanup_receipts
from protocol.s3.fixture import checksum, etag


CASE = 's3-browser-cors'
KEY = 'protected.txt'
FETCH = """async url => {
    try {
        const response = await fetch(url, {mode: 'cors', credentials: 'omit', cache: 'no-store',
                                           redirect: 'error', signal: AbortSignal.timeout(15000)});
        return {origin: location.origin, status: response.status, type: response.type,
                etag: response.headers.get('etag'), body: await response.text()};
    } catch (error) {
        return {origin: location.origin, error: error.name};
    }
}"""


class LocalPage(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(b'<!doctype html><title>S3 CORS</title><link rel="icon" href="data:,">')

    def log_message(self, *args):
        pass


def start_driver(stack, manager):
    # The CLI starts the driver before any HTTP or SDK threads. Protocol debug
    # output can include an entire presigned URL.
    hidden = {k: v for k, v in os.environ.items() if k.startswith('AWS_') or k in ('DEBUG', 'PWDEBUG', 'NODE_DEBUG')}
    try:
        for key in hidden:
            os.environ.pop(key)
        return stack.enter_context(manager())
    finally:
        os.environ.update(hidden)


@contextmanager
def chromium(row):
    from playwright.sync_api import sync_playwright

    with ExitStack() as stack:
        driver = start_driver(stack, sync_playwright)
        browser = driver.chromium.launch(headless=True, executable_path=os.getenv('S3CHAOS_CHROMIUM'),
                                         env={k: os.environ[k] for k in ('PATH', 'HOME', 'TMPDIR', 'LANG') if k in os.environ})
        stack.callback(browser.close)
        row.update(chromium=browser.version, origins=[])
        pages = []
        for _ in range(2):
            server = stack.enter_context(ThreadingHTTPServer(('127.0.0.1', 0), LocalPage))
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)
            origin = f'http://127.0.0.1:{server.server_port}'
            page = browser.new_page()
            require(page.goto(origin, timeout=10000).status == 200 and page.evaluate('location.origin') == origin,
                    'failed to load loopback page')
            row['origins'].append(origin)
            pages.append(page)
        yield pages


def fetch(page, url):
    """Correlate a fetch with its HTTP response even when Chromium hides the body from the page."""
    cdp = page.context.new_cdp_session(page)
    try:
        events = {key: [] for key in ('requestWillBeSent', 'requestWillBeSentExtraInfo',
                                      'responseReceivedExtraInfo', 'loadingFailed', 'loadingFinished')}
        for key, rows in events.items():
            cdp.on('Network.' + key, rows.append)
        cdp.send('Network.enable')
        result = page.evaluate(FETCH, url)
        for _ in range(100):
            if (events['responseReceivedExtraInfo'] and events['requestWillBeSentExtraInfo']
                    and (events['loadingFailed'] or events['loadingFinished'])):
                break
            page.wait_for_timeout(20)
        sent, = [r for r in events['requestWillBeSent'] if r['type'] == 'Fetch']
        request = sent['request']
        target = urlsplit(request['url'])
        expected = urlsplit(url)
        require((target.scheme, target.hostname, target.port or (443 if target.scheme == 'https' else 80),
                 target.path, target.query) ==
                (expected.scheme, expected.hostname, expected.port or (443 if expected.scheme == 'https' else 80),
                 expected.path, expected.query), 'browser changed signed target')

        def event(name):
            row, = [r for r in events[name] if r['requestId'] == sent['requestId']]
            return row

        headers = {k.lower(): v for k, v in event('requestWillBeSentExtraInfo')['headers'].items()}
        response = event('responseReceivedExtraInfo')
        reply = {k.lower(): v for k, v in response['headers'].items()}
        if 'error' in result:
            result['cors_error'] = event('loadingFailed').get('corsErrorStatus', {}).get('corsError')
        else:
            event('loadingFinished')
            result['body_sha256'] = checksum(result.pop('body').encode())
        return dict(method=request['method'], path=target.path, origin=headers.get('origin'),
                    http_status=response['statusCode'], allowed=reply.get('access-control-allow-origin'),
                    request_id=reply.get('x-amz-request-id'), javascript=result)
    finally:
        cdp.detach()


def exercise(flow, pages=None):
    row = flow.row
    sites = row['origins']
    require(len(sites) == 2 and len(set(sites)) == 2 and flow.endpoints[0] not in sites
            and all(re.fullmatch(r'http://127\.0\.0\.1:[1-9]\d{0,4}', s) and urlsplit(s).port for s in sites)
            and re.fullmatch(r'\d+(?:\.\d+)+', row['chromium']), 'invalid Chromium origins or version')
    body = ('private-' + flow.bucket).encode()
    tag = etag(flow.call(0, 'put_object', Key=KEY, Body=body))
    path = f'/{flow.bucket}/{KEY}'
    if pages is not None:
        url = flow.nodes[0].client.generate_presigned_url('get_object', Params=dict(Bucket=flow.bucket, Key=KEY),
                                                        ExpiresIn=300)
        target = urlsplit(url)
        require(target.path == path and origins([f'{target.scheme}://{target.netloc}'], count=1) == flow.endpoints
                and 'X-Amz-Signature' in parse_qs(target.query), 'invalid signed object URL')
    for allowed in [*sites, None]:
        if allowed:
            rules = [{'AllowedMethods': ['GET'], 'AllowedOrigins': [allowed], 'ExposeHeaders': ['ETag']}]
            flow.call(0, 'put_bucket_cors', CORSConfiguration={'CORSRules': rules})
            require(flow.call(0, 'get_bucket_cors').get('CORSRules') == rules, 'wrong CORS configuration')
        else:
            flow.call(0, 'delete_bucket_cors', expected=204)
            flow.call(0, 'get_bucket_cors', error=(404, 'NoSuchCORSConfiguration'))
        flow.call(0, 'get_object', Key=KEY, origin=allowed or sites[0], anonymous=True, error=DENIED)
        for i, origin in enumerate(sites):
            if pages is not None:
                probe = dict(sent_ns=monotonic_ns(), endpoint=flow.endpoints[0], url_sha256=checksum(url.encode()))
                row.setdefault('probes', []).append(probe)
                probe.update(fetch(pages[i], url), finished_ns=monotonic_ns())
            else:
                probe = next(flow.probes)
            require(probe['method'] == 'GET' and probe['path'] == path and probe['endpoint'] == flow.endpoints[0]
                    and probe['origin'] == origin and probe['http_status'] == 200 and probe['request_id']
                    and flow.previous <= probe['sent_ns'] < probe['finished_ns'], 'invalid browser GET evidence')
            flow.previous = probe['finished_ns']
            if origin == allowed:
                expected = dict(origin=origin, status=200, type='cors', etag=tag, body_sha256=checksum(body))
            else:
                expected = dict(origin=origin, error='TypeError', cors_error='MissingAllowOriginHeader')
            require(probe['allowed'] == (origin if origin == allowed else None)
                    and probe['javascript'] == expected, 'browser CORS decision or content differs')
        flow.read(0, KEY, body, tag=tag)
    digest, = {probe['url_sha256'] for probe in row['probes']}
    require(re.fullmatch('[A-Za-z0-9+/]{43}=', digest), 'invalid signed URL digest')


def verify(directory):
    external.verify(directory, validate)


def validate(data, history):
    row, = data['checks']
    run_id = data['run_id']
    require(data['status'] == data['cleanup'] == row['status'] == 'passed' and data['case'] == CASE
            and re.fullmatch('[a-f0-9]{32}', run_id)
            and data['bucket'] == 'qualification-' + run_id and origins(data['endpoints'], 1) == data['endpoints']
            and data['requests'] == len(history) and row['name'] == 'browser/cors'
            and row['request_start'] == 3 and row['request_end'] == len(history) - 7, 'invalid browser run')
    for r in history:
        require(r['run_id'] == run_id and r['case'] == CASE and r['retries'] == 0 and 'exception' not in r
                and r['host'] == urlsplit(r['endpoint']).netloc and r['sent_ns'] <= r['finished_ns']
                and r['http_status'] in r['expected_status']
                and r['outcome'] == ('acknowledged' if r['http_status'] < 300 else 'rejected')
                and (r['code'] is None) == (r['http_status'] < 300), 'invalid SDK receipt')
    operations = [r['operation_id'] for r in history]
    require(all(operations) and len(set(operations)) == len(history), 'missing or reused operation ID')
    ids = [r['request_id'] for r in history + row['probes']]
    require(all(ids) and len(set(ids)) == len(ids), 'missing or reused request ID')
    owner = [checksum(run_id.encode())]
    require(history[2]['owner_sha256'] == history[-7]['owner_sha256'] == owner
            and history[-6]['response'] == history[-3]['response'] == {'IsTruncated': False, 'entries': 0}
            and history[-5]['response'] == {'IsTruncated': False, 'entries': 1}
            and cleanup_receipts(dict(data, case='secondary', keys=[KEY], reused=False), history),
            'invalid bucket ownership or cleanup evidence')
    flow = Flow(data['endpoints'], data['bucket'], row, calls=history[3:-7])
    flow.previous = history[2]['finished_ns']
    exercise(flow)
    require(flow.previous <= history[-7]['sent_ns'] and next(flow.calls, None) is None
            and next(flow.probes, None) is None, 'extra browser or SDK request')


def run(output):
    return external.run(output, CASE, 'browser/cors', 1, exercise, validate, resource=chromium)


if __name__ == '__main__':
    raise SystemExit(external.main(__doc__, run, validate))
