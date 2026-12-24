"""S3 listing isolation with a signed in-memory STS and S3 transport."""

from contextlib import ExitStack, closing
from datetime import datetime, timedelta, timezone
import json
import os
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4
from unittest import TestCase
from unittest.mock import patch

from botocore.awsrequest import AWSResponse

from protocol.s3.test_cycles import Raw
from . import boundaries
from .test_operators import report


class BoundaryTests(TestCase):
    def setUp(self):
        self.data = d = report()
        history = d['requests']
        d.update(case='boundaries', requests=history[8:16] + history[-11:], readbacks=d['readbacks'][:1],
                 metadata_location=d['bridge']['before'], operator_cleanup={}, s3_calls=[])
        d['expected_files'] = {path: dict(size_bytes=100, request_id=uuid4().hex, sha256=uuid4().hex * 2)
                               for path in boundaries.scope.file_locations(d)}
        self.files = [urlsplit(p).path[1:] for p in d['history'][-1]['files']]
        self.uploads = {}

    def send(self, request):
        d = self.data
        url = urlsplit(request.url)
        key = url.path.partition('/warehouse/')[2]
        args = parse_qs(url.query, keep_blank_values=True)
        code, body = 200, b''
        headers = {'x-amz-request-id': uuid4().hex}
        scoped = 'X-Amz-Security-Token' in request.headers
        if url.path == '/':
            expires = (datetime.now(timezone.utc) + timedelta(seconds=900)).isoformat()
            body = ('<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>session-test</AccessKeyId>'
                    '<SecretAccessKey>test-secret</SecretAccessKey><SessionToken>fixture-token</SessionToken>'
                    f'<Expiration>{expires}</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>').encode()
        elif request.method == 'POST':
            self.uploads[key] = uuid4().hex
            body = ('<InitiateMultipartUploadResult><UploadId>' + self.uploads[key]
                    + '</UploadId></InitiateMultipartUploadResult>').encode()
        elif request.method == 'DELETE':
            self.assertEqual(self.uploads.pop(key), args['uploadId'][0])
            code = 204
        elif request.method == 'PUT':
            self.assertEqual(request.body.read(), d['run_id'].encode())
            headers['etag'] = '"ordinary"'
        elif key == d['control']:
            body = d['run_id'].encode()
            headers.update({'x-amz-meta-boundary': d['run_id'], 'etag': '"ordinary"'})
        elif key:
            code, body = 403, b'<Error><Code>AccessDenied</Code></Error>'
        else:
            kind = 'Upload' if 'uploads' in args else ('Version' if 'versions' in args else 'Contents')
            tag = {'Upload': 'ListMultipartUploadsResult', 'Version': 'ListVersionsResult',
                   'Contents': 'ListBucketResult'}[kind]
            targets = list(self.uploads) if kind == 'Upload' else [*self.files, d['control']]
            rows = []
            for name in sorted(targets):
                if not name.startswith(args['prefix'][0]) or scoped and '/events/' in name:
                    continue
                fields = (f'<UploadId>{self.uploads[name]}</UploadId>' if kind == 'Upload' else
                          '<Size>32</Size><ETag>"ordinary"</ETag>')
                if kind == 'Version':
                    fields += '<VersionId>null</VersionId><IsLatest>true</IsLatest>'
                if args.get('metadata') == ['true']:
                    fields += f"<UserMetadata><boundary>{d['run_id']}</boundary></UserMetadata>"
                rows.append(f'<{kind}><Key>{name}</Key>{fields}</{kind}>')
            body = (f'<{tag} xmlns="{boundaries.NS[1:-1]}"><IsTruncated>false</IsTruncated>'
                    f'<KeyCount>{len(rows)}</KeyCount>' + ''.join(rows) + f'</{tag}>').encode()
        headers['content-length'] = str(len(body))
        return AWSResponse(request.url, code, headers, Raw(body))

    def run_listing(self):
        d = self.data
        env = dict(AWS_ACCESS_KEY_ID='fixture-owner', AWS_SECRET_ACCESS_KEY='fixture-secret',
                   AWS_SHARED_CREDENTIALS_FILE=os.devnull, AWS_CONFIG_FILE=os.devnull)
        with ExitStack() as stack, patch.dict(os.environ, env, clear=True), patch('boto3.DEFAULT_SESSION', None), \
                patch('botocore.httpsession.URLLib3Session.send', side_effect=self.send):
            def log(row):
                if 'event' not in row:
                    d['s3_calls'].append(row)

            def make_nodes(credentials=None):
                nodes = []
                for endpoint in d['endpoints']:
                    node = boundaries.ListingNode(endpoint, d['warehouse'], 'us-east-1', log, credentials=credentials)
                    stack.enter_context(closing(node.client))
                    nodes.append(node)
                return nodes
            flow = boundaries.BoundaryFlow(d['endpoints'], d['warehouse'], d, nodes=make_nodes())
            boundaries.exercise(flow, make_nodes)

    def test_every_receipt_and_all_four_prefixes_are_required(self):
        self.run_listing()
        self.assertFalse(self.uploads)
        wire = json.dumps(self.data)
        for value in ('test-secret', 'fixture-token', 'session-test', 'fixture-secret'):
            self.assertNotIn(value, wire)
        data = json.loads(wire)
        self.assertTrue(boundaries.complete(data, data['requests']))
        for group in ('requests', 'probes', 's3_calls'):
            sequence = data[group]
            for i in range(len(sequence)):
                entry = sequence.pop(i)
                with self.subTest(group=group, index=i):
                    self.assertFalse(boundaries.complete(data, data['requests']))
                sequence.insert(i, entry)

    def test_hidden_names_versions_cursors_uploads_and_metadata_must_be_absent(self):
        self.run_listing()
        d = self.data
        pages = [r for r in d['s3_calls'] if 'xml' in r and r.get('session_id')]
        self.assertEqual(len(pages), 24)
        for row in pages:
            for key, value in [('keys', self.files), ('groups', 1), ('cursors', ['NextMarker']),
                               ('metadata', [[['hidden', 'foreign']]])]:
                with self.subTest(op=row['operation'], key=key), patch.dict(row['xml'], {key: value}):
                    self.assertFalse(boundaries.complete(d, d['requests']))
        for entry, updates in [(pages[0], dict(session_id=None)), (pages[-1], dict(query={})),
                               (pages[8]['response'], dict(DeleteMarkers=[dict(Key=self.files[0])])),
                               (pages[12]['response']['Uploads'][0], dict(UploadId='other')),
                               (d['operator_cleanup'], dict(uploads='pending'))]:
            with self.subTest(update=updates), patch.dict(entry, updates):
                self.assertFalse(boundaries.complete(d, d['requests']))

    def test_rejection_during_listing_still_aborts_both_owned_uploads(self):
        with patch.object(boundaries, 'reader', side_effect=RuntimeError('fixture failure')), self.assertRaises(RuntimeError):
            self.run_listing()
        self.assertFalse(self.uploads)
        self.assertEqual(self.data['operator_cleanup'], {'uploads': 'passed'})

    def test_lost_upload_reply_keeps_cleanup_pending(self):
        from botocore.exceptions import ReadTimeoutError
        send = self.send

        def lost(request):
            if request.method == 'POST' and '/events/' in request.url:
                raise ReadTimeoutError(endpoint_url='http://n0:9000')
            return send(request)
        with patch.object(self, 'send', side_effect=lost), self.assertRaises(OSError):
            self.run_listing()
        self.assertFalse(self.uploads)
        self.assertEqual(self.data['operator_cleanup'], {'uploads': 'pending'})
