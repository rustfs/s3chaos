"""Exercise the four-client exchange with in-memory HTTP and command transports."""

from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import MagicMock, patch
from urllib.parse import urlsplit
from uuid import uuid4

from botocore.awsrequest import AWSResponse

from protocol.cross_node import OWNER, SmokeFailure
from protocol.s3 import interoperability as interop


class Raw(BytesIO):
    def stream(self):
        yield self.read()


class InteroperabilityTests(TestCase):
    def setUp(self):
        self.objects = {}
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.env = {f'NODE_{i}': f'http://node{i}.test:9000' for i in range(1, 5)}
        self.env.update(AWS_ACCESS_KEY_ID='test-access', AWS_SECRET_ACCESS_KEY='test-secret',
                        AWS_SESSION_TOKEN='test-session', RCLONE_LOG_FILE='untrusted')

    def form(self, method, url, **options):
        self.assertEqual(method, 'POST')
        self.assertEqual(options['data']['x-amz-security-token'], 'test-session')
        self.objects[options['data']['key']] = options['files']['file'][1]
        reply = MagicMock()
        reply.__enter__.return_value = MagicMock(status_code=204, headers={'x-amz-request-id': uuid4().hex}, content=b'')
        return reply

    def command(self, args, **options):
        env = options['env']
        self.assertNotIn('RCLONE_LOG_FILE', env)
        self.assertEqual(env['AWS_SESSION_TOKEN'], 'test-session')
        self.assertEqual(options['stderr'], subprocess.DEVNULL)
        self.assertNotIn('test-', ' '.join(args))
        result = subprocess.CompletedProcess(args, 0)
        if args[0] == 'aws':
            self.assertEqual(args[2], self.env['NODE_2'])
            key = args[args.index('--key') + 1]
            if 'copy-object' in args:
                self.objects[key] = self.objects[args[-1].split('/')[1]]
            else:
                self.assertIn('delete-object', args)
                del self.objects[key]
        else:
            self.assertEqual(env['RCLONE_CONFIG_TRIAL_ENDPOINT'], self.env['NODE_3'])
            key = args[-1].split('/')[1]
            if args[-2] == 'cat':
                self.assertEqual(options['stdout'], subprocess.PIPE)
                result.stdout = self.objects[key]
            else:
                self.assertEqual(args[-2], 'deletefile')
                del self.objects[key]
        if result.stdout is None:
            self.assertEqual(options['stdout'], subprocess.DEVNULL)
        return result

    def send(self, request):
        url = urlsplit(request.url)
        bucket, _, key = url.path.lstrip('/').partition('/')
        status, body = 200, b''
        if request.method == 'HEAD':
            status = 404
        elif request.method == 'DELETE':
            status = 204
        elif request.method == 'PUT':
            if key:
                self.objects[key] = request.body.read()
        elif 'tagging' in url.query:
            owner = bucket.removeprefix('qualification-')
            body = (f'<Tagging><TagSet><Tag><Key>{OWNER}</Key><Value>{owner}</Value></Tag></TagSet></Tagging>').encode()
        elif 'list-type=2' in url.query:
            self.assertFalse(self.objects)
            body = b'<ListBucketResult><IsTruncated>false</IsTruncated><KeyCount>0</KeyCount></ListBucketResult>'
        elif not key:
            tag = 'ListMultipartUploadsResult' if 'uploads' in url.query else 'ListVersionsResult'
            body = f'<{tag}><IsTruncated>false</IsTruncated></{tag}>'.encode()
        elif 'Authorization' not in request.headers:
            status, body = 403, b'<Error><Code>AccessDenied</Code></Error>'
        elif key in self.objects:
            body = self.objects[key]
        else:
            status, body = 404, b'<Error><Code>NoSuchKey</Code></Error>'
        headers = {'x-amz-request-id': uuid4().hex, 'content-length': str(len(body))}
        return AWSResponse(request.url, status, headers, Raw(body))

    def exchange(self, command):
        with patch.dict(os.environ, self.env, clear=True), patch('boto3.DEFAULT_SESSION', None), \
                patch('requests.Session.request', side_effect=self.form), \
                patch('botocore.httpsession.URLLib3Session.send', side_effect=self.send), \
                patch('subprocess.run', side_effect=command):
            return interop.run(Path(self.temp.name))

    def test_failed_command_still_cleans_up_and_discards_diagnostics(self):
        def command(args, **options):
            result = self.command(args, **options)
            if 'deletefile' in args:
                result.returncode, result.stderr = 1, b'test-secret'
            return result

        data = self.exchange(command)
        self.assertEqual((data['status'], data['cleanup']), ('failed', 'passed'))
        self.assertIn('rclone deletefile', data['error'])
        self.assertNotIn('test-secret', json.dumps(data))
        with self.assertRaises(SmokeFailure):
            interop.verify(Path(data['evidence_path']))

    def test_offline_replay_binds_client_results_and_owned_cleanup(self):
        data = self.exchange(self.command)
        self.assertEqual(data['status'], 'passed', data.get('error'))
        directory = Path(data['evidence_path'])
        interop.verify(directory)
        for file in directory.iterdir():
            for secret in ('test-secret', 'test-access', 'test-session', 'x-amz-signature'):
                self.assertNotIn(secret, file.read_text().lower())
        history = [json.loads(line) for line in (directory / 'requests.jsonl').read_text().splitlines()]
        probes = data['checks'][0]['probes']
        denied = next(r for r in history if r['http_status'] == 403)
        missing = next(r for r in history if r['code'] == 'NoSuchKey')
        for item, name, bad in [(history[3], 'issued_ns', history[-1]['finished_ns'] + 1),
                                (probes[0], 'source', 'other'), (probes[1], 'body_sha256', 'wrong'),
                                (probes[2], 'body_sha256', probes[1]['body_sha256']), (probes[3], 'exit_code', 1),
                                (probes[4], 'sent_ns', 1), (denied, 'signed', True), (missing, 'code', 'NoSuchBucket'),
                                (history[-6]['response'], 'KeyCount', 1), (history[-5], 'owner_sha256', [])]:
            with self.subTest(field=name), patch.dict(item, {name: bad}), self.assertRaises(SmokeFailure):
                interop.validate(data, history)
