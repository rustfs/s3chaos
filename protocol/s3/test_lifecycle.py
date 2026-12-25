"""Corruption controls for cross-node metadata, version and upload checks."""

from contextlib import contextmanager
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from xml.etree import ElementTree

from protocol.cross_node import SmokeFailure
from protocol.s3 import __main__ as cli, evidence, extensions, fixture, lifecycle, lifecycle_evidence, multipart
from protocol.s3.test_cases import fake, get, reply
from protocol.s3.test_evidence import NODES


def document(xml):
    return ElementTree.fromstring(xml.replace(' xmlns="s3"', ' xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'))


class ExtensionTests(unittest.TestCase):
    def test_wire_request_signing_resource_and_private_evidence(self):
        log = []
        with patch.object(fixture, 'sdk'):
            node = fixture.Node(NODES[0], 'bucket', 'us-east-1', log.append)
        node.client.meta.region_name = 'us-east-1'

        def response(status, xml):
            return SimpleNamespace(status_code=status, headers={'x-amz-request-id': 'receipt'}, content=xml.encode())

        with patch.dict(os.environ, AWS_ACCESS_KEY_ID='access', AWS_SECRET_ACCESS_KEY='secret', AWS_SESSION_TOKEN='token'), \
                patch('botocore.httpsession.URLLib3Session.send') as send:
            send.return_value = response(200, '<ListBucketResult/>')
            query = {'list-type': '2', 'metadata': 'true', 'continuation-token': 'opaque+/='}
            extensions.request(node, extensions.OBJECTS, query)
            req = send.call_args.args[0]
            self.assertIn('continuation-token=opaque%2B%2F%3D', req.url)
            self.assertIn('Authorization', req.headers)
            self.assertIn('X-Amz-Security-Token', req.headers)
            send.return_value = response(403, '<Error><Code>AccessDenied</Code></Error>')
            extensions.request(node, extensions.VERSIONS, {'versions': '', 'metadata': 'true'}, anonymous=True)
            self.assertNotIn('Authorization', send.call_args.args[0].headers)
            send.return_value = response(501, '<Error><Code>NotImplemented</Code></Error>')
            extensions.request(node, extensions.ENGINE, {'x-rustfs-engine-op': 'inspect'})
            self.assertEqual(send.call_args.args[0].method, 'POST')
            self.assertEqual(log[-2]['event'], 'intent')
            self.assertEqual(log[-2]['operation_id'], log[-1]['operation_id'])
            for secret in ('opaque', 'Authorization', 'secret', 'token'):
                self.assertNotIn(secret, json.dumps(log))
            for status, code in ((501, 'InternalError'), (500, 'NotImplemented'), (200, 'NotImplemented')):
                send.return_value = response(status, f'<Error><Code>{code}</Code></Error>')
                with self.assertRaises(SmokeFailure):
                    extensions.request(node, extensions.ENGINE, {'x-rustfs-engine-op': 'inspect'})

    def test_metadata_pages_cross_nodes_and_require_complete_cursors(self):
        nodes = [SimpleNamespace(bucket='bucket', endpoint=n) for n in NODES]

        def page(more='true', token='next'):
            return document(f'<ListBucketResult xmlns="s3"><Name>bucket</Name><Prefix>logs/</Prefix>'
                            f'<Contents/><KeyCount>1</KeyCount><IsTruncated>{more}</IsTruncated>'
                            f'<NextContinuationToken>{token}</NextContinuationToken></ListBucketResult>')

        with patch.object(extensions, 'request', side_effect=[page(), page('false')]) as request:
            items = extensions.pages(nodes, extensions.OBJECTS, 'logs/', 2, 1)
            self.assertEqual(len(items), 2)
            self.assertEqual([r.args[0].endpoint for r in request.call_args_list], NODES[:2])
            self.assertEqual(request.call_args.args[2]['continuation-token'], 'next')
        for broken in ([page(), page()], [page(token='')], [page('false')], [page('wrong')]):
            with patch.object(extensions, 'request', side_effect=broken), self.assertRaises(SmokeFailure):
                extensions.pages(nodes, extensions.OBJECTS, 'logs/', 2, 1)

    def test_versions_require_their_own_metadata_and_unadorned_markers(self):
        marker = '<DeleteMarker xmlns="s3"><Key>k</Key><VersionId>m</VersionId><IsLatest>true</IsLatest></DeleteMarker>'
        version = ('<Version xmlns="s3"><VersionId>v</VersionId><Key>k</Key><IsLatest>false</IsLatest>'
                   '<Size>6</Size><ETag>"v"</ETag><UserMetadata><label>one</label></UserMetadata></Version>')
        entry = ('v', '"v"', b'object', {'label': 'one'})

        def run(first, second, head='one', body=b'object'):
            node = fake(reply(VersionId='v', ETag='"v"', ContentLength=6, Metadata={'label': head}),
                        {**get('v', body), 'Metadata': entry[3]})
            with patch.object(extensions, 'pages', return_value=[document(first), document(second)]):
                extensions.check_versions([node], 'k', [entry], 'm')
            self.assertTrue(all(r.kwargs['VersionId'] == 'v' for r in node.call.call_args_list))

        run(marker, version)
        for xml in ('<UserTags>private</UserTags>', '<UserMetadata/>', '<Internal/>'):
            with self.assertRaises(SmokeFailure):
                run(marker.replace('</DeleteMarker>', xml + '</DeleteMarker>'), version)
        for altered in (version.replace('one', 'old'), version.replace('>v<', '>other<'),
                        version.replace('false', 'true'), version.replace('</label>', '</label><label>one</label>')):
            with self.assertRaises(SmokeFailure):
                run(marker, altered)
        with self.assertRaises(SmokeFailure):
            run(marker, version, head='stale')
        with self.assertRaises(SmokeFailure):
            run(marker, version, body=b'broken')


class LifecycleTests(unittest.TestCase):
    def test_names_and_entry_points(self):
        for case, checks in lifecycle_evidence.CHECKS.items():
            self.assertIn(case, cli.CASES)
            self.assertIn(case, cli.DISTRIBUTED)
            self.assertEqual(evidence.check_names(dict(case='s3-' + case)), [case + '/' + s for s in checks.split()])

    def test_secondary_failure_preserves_cleanup_result(self):
        @contextmanager
        def owned(node, state, region, *, reused):
            try:
                yield node
            finally:
                state['cleanup'] = 'failed'

        state = {}
        with patch.object(lifecycle, 'Node') as factory, patch.object(lifecycle, 'owned_bucket', owned):
            with self.assertRaisesRegex(SmokeFailure, 'secondary bucket cleanup'):
                with lifecycle.secondary(Mock(), 'us-east-1', state):
                    pass
            factory.return_value.client.close.assert_called_once()
        self.assertEqual(state['secondary']['cleanup'], 'failed')

    def test_duplicate_create_never_claims_or_cleans_existing_resources(self):
        absent, empty = reply(404, 'NoSuchBucket'), reply(IsTruncated=False)
        existing = [
            [reply(IsTruncated=False, Versions=[{'Key': 'existing'}])],
            [reply(IsTruncated=False, DeleteMarkers=[{'Key': 'deleted'}])],
            [reply(IsTruncated=True)],
            [empty, reply(IsTruncated=False, Uploads=[{'UploadId': 'pending'}])],
            [empty, reply(IsTruncated=True)],
            [empty, empty, reply(TagSet=[{'Key': 's3chaos-owner', 'Value': 'other'}])],
            [empty, empty, reply(404, 'NoSuchBucket')],
            [empty, empty, reply(404, 'NoSuchTagSet'), reply(Policy='existing')],
            [empty, empty, reply(404, 'NoSuchTagSet'), reply(404, 'NoSuchBucketPolicy'), reply(Status='Enabled')],
            [empty, empty, reply(404, 'NoSuchTagSet'), reply(404, 'NoSuchBucketPolicy'), reply(Status='Suspended')],
        ]
        for responses in existing:
            peer = fake(absent, reply(), *responses)
            peer.client = Mock()
            state = {}
            with self.subTest(responses=responses), patch.object(lifecycle, 'Node', return_value=peer), \
                    patch.object(fixture, 'cleanup') as cleanup:
                with self.assertRaises(SmokeFailure):
                    with lifecycle.secondary(Mock(), 'us-east-1', state, 'qualification-peer-previous'):
                        self.fail('unsafe reused fixture was exposed')
                cleanup.assert_not_called()
                self.assertEqual(state['secondary']['cleanup'], 'unresolved')
                self.assertNotIn('put_bucket_tagging', [r.args[0] for r in peer.call.call_args_list])
                peer.client.close.assert_called_once()

    def test_reuse_checks_inventory_and_prior_tags_before_claim_and_cleanup(self):
        empty = reply(IsTruncated=False)
        peer = fake(reply(404, 'NoSuchBucket'), reply(), empty, empty, reply(404, 'NoSuchTagSet'),
                    reply(404, 'NoSuchBucketPolicy'), reply(), reply())
        peer.client = Mock()
        state = {}
        with patch.object(lifecycle, 'Node', return_value=peer), patch.object(fixture, 'cleanup') as cleanup:
            with lifecycle.secondary(Mock(), 'us-east-1', state, 'qualification-peer-previous'):
                self.assertEqual([r.args[0] for r in peer.call.call_args_list], [
                    'head_bucket', 'create_bucket', 'list_object_versions', 'list_multipart_uploads',
                    'get_bucket_tagging', 'get_bucket_policy', 'get_bucket_versioning', 'put_bucket_tagging'])
                cleanup.assert_not_called()
            cleanup.assert_called_once_with(peer, state['secondary']['run_id'])
            self.assertEqual(state['secondary']['cleanup'], 'passed')

    def test_attributes_reject_stale_parts_and_identity_after_overwrite(self):
        response = reply(VersionId='v', ETag='tag', ObjectSize=3)
        entry = ('v', '"tag"', b'abc', fixture.checksum(b'abc'))
        lifecycle.attributes(fake(response), 'k', entry)
        for corruption in [dict(VersionId='old'), dict(ETag='wrong'), dict(ObjectSize=4),
                           dict(ObjectParts={'TotalPartsCount': 2})]:
            with self.assertRaises(SmokeFailure):
                lifecycle.attributes(fake({**response, **corruption}), 'k', entry)

    def test_upload_inventory_rejects_stale_or_duplicate_tasks(self):
        a = {'Key': 'k', 'UploadId': 'one'}
        b = {'Key': 'k', 'UploadId': 'two'}
        page = reply(Uploads=[b, a], IsTruncated=False)
        multipart.active_uploads(fake(page), 'k', ['one', 'two'])
        for broken in [dict(Uploads=[b]), dict(Uploads=[a, a]), dict(IsTruncated=True),
                       dict(Uploads=[a, {**b, 'Key': 'other'}])]:
            with self.assertRaises(SmokeFailure):
                multipart.active_uploads(fake({**page, **broken}), 'k', ['one', 'two'])

    def test_unbound_evidence_requires_exact_refusal_and_readback_on_every_node(self):
        row = {'name': 'extensions/unbound', 'version': 'v'}
        calls = [dict(operation='put_object', response=dict(VersionId='v'), body_sha256=fixture.checksum(b'unbound'))]
        for n in NODES:
            calls.append(dict(operation=extensions.ENGINE, endpoint=n, method='POST', http_status=501,
                              code='NotImplemented', response={'body_sha256': 'hash'},
                              params={'Bucket': 'b', 'Anonymous': False, 'x-rustfs-engine-op': 'inspect'}))
            calls.append(dict(operation='list_object_versions', endpoint=n, params=dict(Prefix='sentinel')))
            calls.extend(dict(operation='get_object', endpoint=n, params=dict(Key='sentinel'),
                              response=dict(VersionId='v')) for _ in range(2))
        check = lifecycle_evidence.extension_checks
        self.assertTrue(check(NODES, row, calls))
        self.assertFalse(check(NODES, row, calls[:-1]))
        for receipt, change in [(calls[1], dict(code='InternalError')), (calls[1], dict(http_status=200)),
                                (calls[1], dict(endpoint=NODES[1])), (calls[-1], dict(response=dict(VersionId='old')))]:
            with patch.dict(receipt, change):
                self.assertFalse(check(NODES, row, calls))


class EvidenceTests(unittest.TestCase):
    def test_listing_evidence_requires_each_page_and_matching_version_reads(self):
        ids = [str(i) for i in range(len(extensions.OBJECT_KEYS))]
        row = dict(name='extensions/objects', initial=ids, replacement=['fresh', *ids[1:]])
        calls = []
        for phase in ('initial', 'replacement'):
            for key, identity in zip(extensions.OBJECT_KEYS, row[phase] if phase == 'initial' else ['fresh']):
                calls.append(dict(operation='put_object', params={'Key': key}, response={'VersionId': identity}))
            for node in NODES:
                calls.append(dict(operation=extensions.OBJECTS, method='GET', endpoint=node, http_status=200,
                                  code=None, response={'body_sha256': 'hash'},
                                  params={'Bucket': 'b', 'Anonymous': False, 'prefix': 'objects/',
                                          'metadata': 'true', 'list-type': '2', 'max-keys': 2}))
            for i, key in enumerate(extensions.OBJECT_KEYS):
                for op in ('head_object', 'get_object'):
                    calls.append(dict(operation=op, endpoint=NODES[(i+1) % 4], params={'Key': key},
                                      response={'VersionId': row[phase][i]}))
        check = lifecycle_evidence.extension_checks
        self.assertTrue(check(NODES, row, calls))
        self.assertFalse(check(NODES, row, calls[:9] + calls[10:]))
        with patch.dict(calls[-1]['response'], VersionId='wrong'):
            self.assertFalse(check(NODES, row, calls))
        with patch.dict(calls[8], endpoint=NODES[1]):
            self.assertFalse(check(NODES, row, calls))

    def test_overwrite_requires_overlapping_writes_and_each_peer_to_read_every_version(self):
        data = dict(bucket='b', endpoints=NODES)
        row = dict(name='version-lifecycle/overwrite', versions=['a', 'b', 'c', 'd', 'base'], latest='a')
        calls = []

        def record(op, node, identity, **params):
            calls.append(dict(operation=op, endpoint=node, sent_ns=1, finished_ns=2,
                              http_status=200, retries=0, expected_status=[200],
                              params=dict(Bucket='b', **params), response={'VersionId': identity},
                              path='/b/concurrent' if 'Key' in params else '/b'))

        record('put_object', NODES[0], 'base', Key='concurrent')
        for node, v in zip(NODES, 'abcd'):
            record('put_object', node, v, Key='concurrent')
        for node in NODES:
            record('list_object_versions', node, None, Prefix='concurrent')
            for v in row['versions']:
                record('get_object_attributes', node, v, Key='concurrent', VersionId=v)
                record('get_object', node, v, Key='concurrent', VersionId=v)
            record('head_object', node, 'a', Key='concurrent')
            record('get_object', node, 'a', Key='concurrent')
        check = lifecycle_evidence.check_receipts
        self.assertTrue(check(data, row, calls))
        self.assertFalse(check(data, row, calls[:-1]))
        for pos, change in ((1, dict(sent_ns=2)), (8, dict(endpoint=NODES[-1])),
                            (-2, dict(response=dict(VersionId='base'))), (-1, dict(response=dict(VersionId='base'))),
                            (3, dict(path='/wrong'))):
            with patch.dict(calls[pos], change):
                self.assertFalse(check(data, row, calls))

    def test_tagged_copy_requires_version_scoped_reads_and_writes_on_the_right_nodes(self):
        data = dict(bucket='target', endpoints=NODES)
        row = dict(name='version-lifecycle/copy', secondary={'bucket': 'peer'},
                   source_versions=['old', 'current'], version='copy')
        calls = []
        first, last = NODES[0], NODES[-1]
        old = {'Bucket': 'peer', 'Key': 'source', 'VersionId': 'old'}
        current = {**old, 'VersionId': 'current'}
        target = {'Bucket': 'target', 'Key': 'independent'}
        missing = {'Bucket': 'peer', 'Key': 'source'}

        def record(op, node, params, status=200):
            path = '/' + params['Bucket'] + ('/' + params['Key'] if 'Key' in params else '')
            calls.append(dict(operation=op, endpoint=node, http_status=status, retries=0, expected_status=[status],
                              params=dict(params), response={'VersionId': params.get('VersionId', 'copy')},
                              code='NoSuchKey' if status == 404 else None, path=path))

        for source, body in ((old, b'historical'), (current, b'latest')):
            digest = fixture.checksum(body)
            record('put_object', first, {**missing, 'ChecksumSHA256': digest})
            calls[-1].update(body_sha256=digest, response={'VersionId': source['VersionId'], 'ChecksumSHA256': digest})
        record('put_object_tagging', first, old)
        record('put_object_tagging', last, current)
        record('copy_object', last, {**target, 'CopySource': old})
        for node in NODES:
            for params in (old, current, target):
                record('get_object_tagging', node, params)
        record('put_object_tagging', first, target)
        record('get_object_tagging', last, old)
        for node in (first, last):
            record('delete_object_tagging', node, old, 204)
        for node in NODES:
            for op in ('get_object_tagging', 'get_object'):
                record(op, node, old)
                record(op, node, current)
        deleted = [{'Key': 'source', 'VersionId': v} for v in row['source_versions']]
        record('delete_objects', first, {'Bucket': 'peer', 'Delete': {'Objects': deleted}})
        batch = calls[-1]
        record('copy_object', first, {**target, 'CopySource': missing}, 404)
        for node in NODES:
            record('get_object', node, missing, 404)
            record('get_object', node, target)
            record('get_object_tagging', node, target)
            record('list_object_versions', node, {'Bucket': 'target', 'Prefix': 'independent'})
        check = lifecycle_evidence.check_receipts
        self.assertTrue(check(data, row, calls))
        for i, call in enumerate(calls):
            if call['operation'] in ('copy_object', 'list_object_versions'):
                continue
            with self.subTest(i=i):
                self.assertFalse(check(data, row, calls[:i] + calls[i+1:]))
                if call['operation'] == 'put_object' or call['operation'] == 'get_object' and call['http_status'] == 200:
                    with patch.dict(call['response'], VersionId='stale'):
                        self.assertFalse(check(data, row, calls))
                if call['operation'] == 'get_object' and call['params'] == target:
                    with patch.dict(call['params'], Key='other'), patch.dict(call, path='/target/other'):
                        self.assertFalse(check(data, row, calls))
                with patch.dict(call, endpoint=last if call['endpoint'] != last else first):
                    self.assertFalse(check(data, row, calls))
                with patch.dict(call['params'], VersionId='foreign'):
                    self.assertFalse(check(data, row, calls))
                with patch.dict(call['params'], Bucket='target' if call['params']['Bucket'] == 'peer' else 'peer'):
                    self.assertFalse(check(data, row, calls))
        for changed in (deleted[:1], [deleted[0], deleted[0]], [deleted[0], {**deleted[1], 'VersionId': 'stale'}]):
            with patch.dict(batch['params'], Delete={'Objects': changed}):
                self.assertFalse(check(data, row, calls))
        calls[2], calls[3] = calls[3], calls[2]
        self.assertFalse(check(data, row, calls))

    def test_copy_retry_requires_every_phase_and_version(self):
        data = dict(bucket='b', endpoints=NODES)
        row = dict(name='multipart-isolation/copy-retry', secondary={'bucket': 'peer'}, completed='upload',
                   versions=['before', 'joined', 'after'], sources=['previous', 'suffix'])
        calls = []
        first, last = NODES[0], NODES[-1]
        old = dict(Bucket='peer', Key='external', VersionId='previous')
        local = dict(Bucket='b', Key='suffix', VersionId='suffix')

        def record(op, node, identity=None, *, status=200, code=None, **params):
            params.setdefault('Bucket', 'b')
            if op in ('list_object_versions', 'list_multipart_uploads'):
                params['Prefix'] = 'joined'
            else:
                params.setdefault('Key', 'joined')
            if op in ('upload_part_copy', 'complete_multipart_upload', 'list_parts'):
                params['UploadId'] = 'upload'
            path = '/' + params['Bucket'] + ('/' + params['Key'] if 'Key' in params else '')
            response = {'UploadId': 'upload'} if op == 'create_multipart_upload' else {'VersionId': identity}
            calls.append(dict(operation=op, endpoint=node, http_status=status, retries=0, expected_status=[status],
                              params=params, code=code, response=response, path=path))

        parts = [{'PartNumber': i, 'ChecksumSHA256': fixture.checksum(body), 'ETag': f'"etag-{i}"'}
                 for i, body in enumerate((b'first source', b'from second source'), 1)]

        def source(identity, number, **params):
            digest = parts[number - 1]['ChecksumSHA256']
            record('put_object', first, identity, ChecksumSHA256=digest, **params)
            calls[-1]['body_sha256'] = calls[-1]['response']['ChecksumSHA256'] = digest

        record('put_object', first, 'before')
        source('previous', 1, Bucket='peer', Key='external')
        record('put_object', first, 'later', Bucket='peer', Key='external')
        source('suffix', 2, Key='suffix')
        record('create_multipart_upload', first)
        record('upload_part_copy', last, CopySource=old, PartNumber=1)
        record('delete_object', first, status=204, **old)
        record('upload_part_copy', first, status=404, code='NoSuchKey', PartNumber=1,
               CopySource={'Bucket': 'peer', 'Key': 'absent'})
        record('complete_multipart_upload', last, status=400, code='InvalidPart', MultipartUpload={'Parts': parts})
        failed = calls[-1]
        for node in NODES:
            record('list_object_versions', node)
            record('get_object', node, 'before', VersionId='before')
            record('get_object', node, 'before')
            record('list_multipart_uploads', node)
            record('list_parts', node)
        record('upload_part_copy', first, CopySource=local, PartNumber=2)
        record('delete_object', last, status=204, **local)
        for node in NODES[:2]:
            record('list_parts', node)
        record('complete_multipart_upload', last, 'joined', MultipartUpload={'Parts': parts})
        complete = calls[-1]
        for node in NODES:
            record('list_multipart_uploads', node)
            record('get_object', node, 'joined')
        record('put_object', first, 'after')
        for node in NODES:
            record('get_object_attributes', node, 'after')
            record('get_object_attributes', node, 'joined', VersionId='joined')
            record('get_object', node, 'joined', VersionId='joined')
        check = lifecycle_evidence.check_receipts
        self.assertTrue(check(data, row, calls))
        for i, call in enumerate(calls):
            with self.subTest(i=i, operation=call['operation']):
                self.assertFalse(check(data, row, calls[:i] + calls[i+1:]))
                with patch.dict(call, endpoint=last if call['endpoint'] != last else first):
                    self.assertFalse(check(data, row, calls))
                if call['operation'] in ('get_object_attributes', 'get_object'):
                    with patch.dict(call['response'], VersionId='stale'):
                        self.assertFalse(check(data, row, calls))
        with patch.dict(complete['params'], UploadId='different'):
            self.assertFalse(check(data, row, calls))
        for request in (failed, complete):
            for changed in ([], parts[:1], parts[::-1], [parts[0], {**parts[1], 'PartNumber': 1}],
                            [{**parts[0], 'ChecksumSHA256': 'stale'}, parts[1]]):
                with patch.dict(request['params'], MultipartUpload={'Parts': changed}):
                    self.assertFalse(check(data, row, calls))
        for index in (1, 3):
            with patch.dict(calls[index], body_sha256='wrong'):
                self.assertFalse(check(data, row, calls))
        with patch.dict(calls[8], code='InternalError'):
            self.assertFalse(check(data, row, calls))
        calls[6], calls[7] = calls[7], calls[6]
        self.assertFalse(check(data, row, calls))
