"""Validate Chromium CORS receipts and owned cleanup without starting a browser or S3 server."""

from contextlib import ExitStack, contextmanager
from copy import deepcopy
from io import BytesIO
import json
import os
import signal
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit
from uuid import uuid4
from xml.etree import ElementTree

from botocore.awsrequest import AWSResponse

from protocol.cross_node import SmokeFailure
from protocol.s3 import browser
from protocol.s3.fixture import checksum


class Raw(BytesIO):
    def stream(self):
        yield self.read()


class BrowserTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, dict(NODE_1='http://s3.test:9000', AWS_ACCESS_KEY_ID='fake-id',
                                                      AWS_SECRET_ACCESS_KEY='fake-secret', AWS_SESSION_TOKEN='fake-token',
                                                      AWS_SHARED_CREDENTIALS_FILE=os.devnull, AWS_CONFIG_FILE=os.devnull),
                                     clear=True))
        self.enterContext(patch('boto3.DEFAULT_SESSION', None))
        self.enterContext(patch('botocore.httpsession.URLLib3Session.send', side_effect=self.send))
        self.enterContext(patch.object(browser, 'chromium', self.pages))
        self.allowed = self.body = None
        self.origins = ['http://127.0.0.1:13579', 'http://127.0.0.1:24680']
        self.key = browser.KEY
        self.deleted = False

    @contextmanager
    def pages(self, row):
        row.update(origins=self.origins, chromium='131.0.0.0')
        yield self.origins

    def send(self, request):
        target = urlsplit(request.url)
        method = request.method
        headers = {'x-amz-request-id': uuid4().hex}
        status, body = 200, b''
        if method == 'HEAD':
            status = 404
        elif 'tagging' in target.query:
            if method == 'PUT':
                self.tags = request.body
            else:
                body = self.tags
        elif 'cors' in target.query:
            if method == 'PUT':
                self.rules = request.body
                self.allowed = ElementTree.fromstring(self.rules).find('.//{*}AllowedOrigin').text
            elif method == 'DELETE':
                status, self.allowed = 204, None
            elif self.allowed:
                body = self.rules
            else:
                status, body = 404, b'<Error><Code>NoSuchCORSConfiguration</Code></Error>'
        elif 'uploads' in target.query:
            body = b'<ListMultipartUploadsResult><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>'
        elif 'versions' in target.query:
            version = f'<Version><Key>{self.key}</Key><VersionId>null</VersionId></Version>' if self.body else ''
            body = f'<ListVersionsResult><IsTruncated>false</IsTruncated>{version}</ListVersionsResult>'.encode()
        elif method == 'POST':
            self.assertIn(self.key.encode(), request.body)
            self.body = None
            body = f'<DeleteResult><Deleted><Key>{self.key}</Key><VersionId>null</VersionId></Deleted></DeleteResult>'.encode()
        elif method == 'DELETE':
            self.assertIsNone(self.body)
            self.deleted, status = True, 204
        elif target.path.endswith('/' + self.key):
            if 'Authorization' not in request.headers:
                status, body = 403, b'<Error><Code>AccessDenied</Code></Error>'
            else:
                headers['ETag'] = '"tag"'
                if method == 'PUT':
                    self.body = request.body.read()
                else:
                    body = self.body
        headers['Content-Length'] = str(len(body))
        return AWSResponse(request.url, status, headers, Raw(body))

    def fetch(self, origin, url):
        self.assertIn('X-Amz-Signature=', url)
        allowed = origin == self.allowed
        result = (dict(origin=origin, status=200, type='cors', etag='"tag"', body_sha256=checksum(self.body))
                  if allowed else dict(origin=origin, error='TypeError', cors_error='MissingAllowOriginHeader'))
        return dict(method='GET', path=urlsplit(url).path, origin=origin, allowed=origin if allowed else None,
                    http_status=200, request_id=uuid4().hex, javascript=result)

    def test_driver_does_not_inherit_credentials_or_debug_settings(self):
        @contextmanager
        def driver():
            self.assertFalse(any(k.startswith('AWS_') or k in ('DEBUG', 'PWDEBUG', 'NODE_DEBUG') for k in os.environ))
            yield 'started'

        with patch.dict(os.environ, DEBUG='pw:protocol', PWDEBUG='1', NODE_DEBUG='http'), ExitStack() as stack:
            original = dict(os.environ)
            self.assertEqual(browser.start_driver(stack, driver), 'started')
            self.assertEqual(original, dict(os.environ))

    def test_cancellation_during_tagging_and_cleanup_is_deferred(self):
        send = self.send
        for method in ('PUT', 'GET'):
            def cancel(request, *args, **kwargs):
                if request.method == method and 'tagging' in urlsplit(request.url).query:
                    signal.raise_signal(signal.SIGINT)
                return send(request)

            self.deleted = False
            with self.subTest(method=method), patch('botocore.httpsession.URLLib3Session.send', side_effect=cancel), \
                    patch.object(browser, 'fetch', side_effect=self.fetch):
                result = browser.run(self.root)
                self.assertEqual((result['status'], result['cleanup']), ('interrupted', 'passed'))
                self.assertTrue(self.deleted)

    def test_replay_requires_browser_decisions_configuration_private_data_and_cleanup(self):
        with patch.object(browser, 'fetch', side_effect=self.fetch):
            data = browser.run(self.root)
        self.assertEqual(data.get('error'), None, data)
        self.assertTrue(self.deleted)
        directory = Path(data['evidence_path'])
        self.assertEqual(data['status'], 'passed')
        browser.verify(directory)
        for file in directory.iterdir():
            for secret in ('X-Amz-', 'fake-id', 'fake-secret', 'fake-token'):
                self.assertNotIn(secret, file.read_text())
        probes = data['checks'][0]['probes']
        self.assertEqual([r['allowed'] for r in probes], [self.origins[0], None, None, self.origins[1], None, None])
        for index, change in [(0, dict(javascript=dict(probes[0]['javascript'], body_sha256='wrong'))),
                              (1, dict(javascript=dict(probes[1]['javascript'], cors_error=None))),
                              (2, dict(http_status=403)), (3, dict(origin=self.origins[0])),
                              (4, dict(request_id=probes[3]['request_id'])), (5, dict(url_sha256='other'))]:
            changed = deepcopy(data)
            changed['checks'][0]['probes'][index].update(change)
            (directory / 'summary.json').write_text(json.dumps(changed))
            with self.subTest(index=index), self.assertRaises((SmokeFailure, ValueError)):
                browser.verify(directory)
        (directory / 'summary.json').write_text(json.dumps(data))
        requests = directory / 'requests.jsonl'
        history = list(map(json.loads, requests.read_text().splitlines()))
        for op, change in [('get_bucket_cors', dict(response={})), ('get_object', dict(signed=True)),
                           ('delete_bucket_cors', dict(http_status=200)), ('get_bucket_tagging', dict(owner_sha256=[])),
                           ('delete_bucket', dict(http_status=500)), ('put_object', dict(host='other:9000')),
                           ('put_object', dict(operation_id=history[0]['operation_id'])),
                           ('put_object', dict(sent_ns=1))]:
            altered = deepcopy(history)
            next(r for r in altered if r['operation'] == op).update(change)
            requests.write_text(''.join(json.dumps(r) + '\n' for r in altered))
            with self.subTest(op=op), self.assertRaises(SmokeFailure):
                browser.verify(directory)

    def test_network_evidence_uses_the_fetch_response_even_when_cors_hides_it(self):
        page = Mock()
        cdp = page.context.new_cdp_session.return_value
        listeners = {}
        cdp.on.side_effect = listeners.__setitem__
        origin = self.origins[0]
        target = 'https://s3.test/key?X-Amz-Signature=private'

        def evaluate(script, url):
            self.assertEqual(script, browser.FETCH)
            self.assertEqual(url, target)
            for name, row in [
                    ('requestWillBeSent', dict(type='Fetch', request=dict(method='GET', url=url))),
                    ('requestWillBeSentExtraInfo', dict(headers={'Origin': origin})),
                    ('responseReceivedExtraInfo', dict(statusCode=200, headers={'X-Amz-Request-Id': 'id'})),
                    ('loadingFailed', dict(corsErrorStatus={'corsError': 'MissingAllowOriginHeader'}))]:
                listeners['Network.' + name](dict(requestId='fetch', **row))
            return dict(origin=origin, error='TypeError')

        page.evaluate.side_effect = evaluate
        result = browser.fetch(page, target)
        self.assertEqual(result, dict(method='GET', path='/key', origin=origin, http_status=200, allowed=None,
                                      request_id='id', javascript=dict(origin=origin, error='TypeError',
                                                                     cors_error='MissingAllowOriginHeader')))
        cdp.detach.assert_called_once()

    def test_fetch_failure_cleans_up_and_does_not_report_urls(self):
        with patch.object(browser, 'fetch', side_effect=RuntimeError('X-Amz-Signature=private')):
            data = browser.run(self.root)
        self.assertTrue(self.deleted)
        self.assertEqual((data['status'], data['cleanup'], data['error']), ('failed', 'passed', 'RuntimeError'))
        self.assertNotIn('X-Amz-Signature', json.dumps(data))


if __name__ == '__main__':
    unittest.main()
