"""Verify signed and anonymous sibling access on each side of removal."""

from copy import deepcopy
import os
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from botocore.awsrequest import AWSResponse

from protocol.s3.test_cycles import Raw
from . import conflicts
from .smoke import SmokeFailure


class ConflictTests(TestCase):
    def test_ambiguous_namespace_creation_keeps_cleanup_pending(self):
        for status in (None, 408, 504):
            state = dict(run_id=uuid4().hex, contests={})
            args = dict(side_effect=TimeoutError()) if status is None else dict(return_value=[{'status': status}])
            with self.subTest(status=status), patch.object(conflicts.commits, 'overlap', **args):
                with self.assertRaises((SmokeFailure, TimeoutError)):
                    with conflicts.operators.managed_resource(state, 'peer', lambda: None) as mutate:
                        conflicts.peer_namespace([], state, 'peer', mutate)
                self.assertEqual(state['operator_cleanup']['peer'], 'pending')

    def test_retained_sibling_requires_unchanged_anonymous_and_signed_reads(self):
        location = 's3://warehouse/test-owned/events'
        uri = location + '/data/event.parquet'
        state = dict(warehouse='warehouse', region='us-east-1', endpoints=['http://one.test:9000'] * 4,
                     history=[dict(files={uri: 1})], location=location, write_move=dict(before=[], after=[]))

        def send(request):
            self.assertEqual(request.url, 'http://one.test:9000/warehouse/test-owned/events/data/event.parquet')
            signed = request.headers.get('Authorization')
            body = b'file' if signed else b'<Error><Code>AccessDenied</Code></Error>'
            fields = {'x-amz-request-id': uuid4().hex, 'content-length': str(len(body)), 'etag': '"data"'}
            return AWSResponse(request.url, 200 if signed else 403, fields, Raw(body))

        env = dict(AWS_ACCESS_KEY_ID='id', AWS_SECRET_ACCESS_KEY='secret', AWS_SHARED_CREDENTIALS_FILE=os.devnull,
                   AWS_CONFIG_FILE=os.devnull)
        with patch.dict(os.environ, env, clear=True), patch('boto3.DEFAULT_SESSION', None), \
                patch('botocore.httpsession.URLLib3Session.send', side_effect=send):
            for case in ('before', 'after'):
                conflicts.verify_sibling(state, case, live=True)
                conflicts.verify_sibling(state, case, live=False)
        duplicate = deepcopy(state['write_move']['before'])
        with patch.dict(state['write_move'], after=duplicate), self.assertRaises(SmokeFailure):
            conflicts.verify_sibling(state, 'after', live=False)
        for index, attr, new in ((0, 'http_status', 200), (0, 'signed', True), (1, 'signed', False),
                                 (1, 'path', '/warehouse/other'), (1, 'response', dict(ContentLength=4, body_sha256='bad'))):
            forged = deepcopy(state)
            forged['write_move']['after'][index][attr] = new
            with self.subTest(attr=attr), self.assertRaises(SmokeFailure):
                conflicts.verify_sibling(forged, 'after', live=False)
