"""Exercise S3 listing isolation inside a live Iceberg warehouse."""

from contextlib import ExitStack, closing, contextmanager
import re
from urllib.parse import parse_qs, unquote, urlsplit
from xml.etree import ElementTree

from protocol.cross_node import require
from protocol.s3 import sessions
from protocol.s3.cycles import Flow
from protocol.s3.extensions import NS
from protocol.s3.fixture import Node, etag
from . import catalog, commits, operators, scope
from .buckets import finish_mutation
from .evidence import seeded_table_complete
from .smoke import SmokeFailure, step
from .warehouse_trace import WarehouseTrace


LISTINGS = ('list_objects', 'list_objects_v2', 'list_object_versions', 'list_multipart_uploads')
FIELDS = ('Contents', 'Contents', 'Versions', 'Uploads')


class ListingNode(Node):
    """Record the actual query and XML elements omitted by the SDK listing models."""

    metadata = False

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.client.meta.events.register('before-sign.s3', self.extend)
        self.client.meta.events.register('before-parse.s3', self.parse)

    def extend(self, request, **kwargs):
        if self.metadata:
            request.url += '&metadata=true'

    def before_send(self, request, **kwargs):
        super().before_send(request, **kwargs)
        if self.local.record['operation'] in LISTINGS:
            query = parse_qs(urlsplit(request.url).query, keep_blank_values=True)
            self.local.record['query'] = {k: v for k, v in query.items() if k != 'encoding-type'}

    def parse(self, response_dict, **kwargs):
        record = self.local.record
        if record['operation'] not in LISTINGS or response_dict['status_code'] != 200:
            return
        root = ElementTree.fromstring(response_dict['body'])
        tag = {'list_object_versions': 'ListVersionsResult', 'list_multipart_uploads': 'ListMultipartUploadsResult'
               }.get(record['operation'], 'ListBucketResult')
        require(root.tag == NS + tag, 'wrong listing response type')
        record['xml'] = dict(keys=[unquote(k.text) for k in root.iter(NS + 'Key')],
                             groups=len(list(root.iter(NS + 'CommonPrefixes'))),
                             metadata=[[(f.tag.removeprefix(NS), f.text) for f in item]
                                       for item in root.iter(NS + 'UserMetadata')],
                             cursors=[f.tag for f in root if f.tag.startswith(NS + 'Next') and f.text])


class BoundaryFlow(Flow):
    metadata = False

    def verify(self, record, index, op, params, *args):
        reply = super().verify(record, index, op, params, *args)
        require(record['request_id'] and not record.get('exception') and
                record['outcome'] == ('acknowledged' if reply['http'] < 300 else 'rejected'), 'incomplete S3 receipt')
        if op in LISTINGS:
            query = {'prefix': [params['Prefix']]}
            if 'Delimiter' in params:
                query['delimiter'] = [params['Delimiter']]
            if op == 'list_objects_v2':
                query['list-type'] = ['2']
            elif op in ('list_object_versions', 'list_multipart_uploads'):
                query['versions' if op == 'list_object_versions' else 'uploads'] = ['']
            if self.metadata:
                query['metadata'] = ['true']
            require(record['query'] == query, 'listing sent a different query')
            reply['xml'] = record['xml']
        return reply

    def listing(self, index, op, prefix, expected, *, metadata=False, delimiter=False):
        self.metadata = metadata
        if self.nodes:
            self.nodes[index].metadata = metadata
        try:
            page = self.call(index, op, Prefix=prefix, **({'Delimiter': '/'} if delimiter else {}))
        finally:
            self.metadata = False
            if self.nodes:
                self.nodes[index].metadata = False
        field = FIELDS[LISTINGS.index(op)]
        entries = page.get(field, [])
        xml = page['xml']
        require(page['IsTruncated'] is False and not page.get('DeleteMarkers') and not page.get('CommonPrefixes')
                and not xml['cursors']
                and not xml['groups'] and xml['keys'] == [e['Key'] for e in entries] == sorted(expected)
                and all(not page.get(k) for k in set(FIELDS) - {field}), f'{op} disclosed or omitted a key or prefix')
        if op == 'list_objects_v2':
            require(page['KeyCount'] == len(entries), 'wrong visible key count')
        if op == 'list_object_versions':
            require(all(e['IsLatest'] is True and e['VersionId'] for e in entries), 'wrong visible history')
        if op == 'list_multipart_uploads':
            require({e['Key']: e['UploadId'] for e in entries} == expected, 'wrong visible uploads')
        elif expected and self.sessions:
            item, = entries
            require(etag(item) == expected[item['Key']] and item['Size'] == len(self.row['run_id']),
                    'listing returned different ordinary data')
        values = [[list(pair) for pair in entry] for entry in xml['metadata']]
        require(values == ([[['boundary', self.row['run_id']]]] if metadata and entries else []),
                'wrong or leaked listing metadata')


@contextmanager
def reader(flow, make_nodes):
    rights = [sessions.grant(flow.bucket, ['ListBucket', 'ListBucketVersions', 'ListBucketMultipartUploads']),
              sessions.grant(flow.bucket, ['GetObject', 'GetObjectVersion'], '/' + flow.row['control'])]
    identity, credentials = sessions.assume(flow, 1, 'tables', rights)
    original = flow.nodes
    try:
        if original:
            flow.nodes = make_nodes(credentials)
        flow.sessions = dict.fromkeys(flow.indices, identity)
        yield
    finally:
        flow.sessions.clear()
        flow.nodes = original


def exercise(flow, make_nodes):
    state = flow.row
    prefix, key = state['prefix'], state['control']
    protected = prefix + 'events/'
    data = sorted(urlsplit(uri).path[1:] for uri in state['history'][-1]['files'])
    internal = urlsplit(state['metadata_location']).path[1:]
    payload = state['run_id'].encode()
    metadata = {'boundary': state['run_id']}
    uploads = {}

    def write(*args, **kwargs):
        if not flow.nodes:
            return flow.call(*args, **kwargs)
        from botocore.exceptions import BotoCoreError
        try:
            return flow.call(*args, **kwargs)
        except BotoCoreError as exc:
            raise OSError('S3 write outcome unknown') from exc

    def create(i, target):
        result = write(i, 'create_multipart_upload', Key=target)
        uploads[target] = result['UploadId']
        require(uploads[target] and len(set(uploads.values())) == len(uploads), 'invalid upload identity')

    def release():
        with ExitStack() as aborts:
            for target, identifier in reversed(uploads.items()):
                aborts.callback(write, 3, 'abort_multipart_upload', Key=target, UploadId=identifier, expected=204)
        flow.listing(0, 'list_multipart_uploads', prefix, {})

    # Cleanup is also replayed. Keep the saved cleanup status immutable during verification.
    cleanup = state if flow.nodes else {}
    with operators.managed_resource(cleanup, 'uploads', release) as mutate:
        tag = etag(mutate(write, 0, 'put_object', Key=key, Body=payload, Metadata=metadata))
        mutate(create, 1, prefix + 'upload')
        mutate(create, 2, protected + 'data/pending.parquet')
        flow.listing(3, 'list_multipart_uploads', prefix, uploads)
        for index, op in enumerate(LISTINGS[:3]):
            flow.listing(index, op, protected + 'data/', data)
        with reader(flow, make_nodes):
            require(flow.read(2, key, payload, tag=tag)['Metadata'] == metadata, 'ordinary metadata changed')
            for i, target in enumerate([*data, internal]):
                flow.call(i, 'get_object', Key=target, error=sessions.DENIED)
            for i, op in enumerate((*LISTINGS, *LISTINGS[1:3])):
                extension = i >= len(LISTINGS)
                visible = ({prefix + 'upload': uploads[prefix + 'upload']} if op == LISTINGS[3] else {key: tag})
                flow.listing(0, op, prefix, visible, metadata=extension)
                flow.listing(1, op, prefix, visible, metadata=extension, delimiter=True)
                flow.listing(2, op, protected, {}, metadata=extension)
                flow.listing(3, op, internal.rsplit('/', 1)[0] + '/', {}, metadata=extension)
    flow.read(3, key, payload, tag=tag)


def run(nodes, state):
    with step('prepare the table and verify its data and metadata'), finish_mutation():
        catalog.seed(nodes[0], state, capture_revision=scope.capture)
        state['metadata_location'] = catalog.owned_metadata(catalog.load(nodes[0], state), state)
    with step('list ordinary and protected files with a restricted S3 session'), ExitStack() as stack:
        calls = state['s3_calls'] = []

        def log(item):
            if 'event' not in item:
                calls.append(item)

        def make_nodes(credentials=None):
            result = []
            for endpoint in state['endpoints']:
                node = ListingNode(endpoint, state['warehouse'], state['region'], log, credentials=credentials)
                stack.enter_context(closing(node.client))
                result.append(node)
            return result

        flow = BoundaryFlow(state['endpoints'], state['warehouse'], state, nodes=make_nodes())
        exercise(flow, make_nodes)
    with step('verify every snapshot after S3 access'):
        commits.readback(nodes, state)


def complete(data, history):
    try:
        if (data['requests'] != history or not seeded_table_complete(data, history, 'boundaries', 1)
                or data['operator_cleanup'] != {'uploads': 'passed'} or data['control'] != data['prefix'] + 'control'):
            return False
        trace = WarehouseTrace(data, history)
        trace.seed()
        trace.call(0, 'GET', trace.table)
        trace.readback()
        trace.cleanup()
        files = data['expected_files']
        pointer = data['metadata_location']
        if (trace.at != len(history) or not pointer.startswith('s3://' + data['warehouse'] + '/')
                or '/' + data['namespace'] + '/tables/events/metadata/' not in pointer or '..' in pointer
                or set(scope.file_locations(data)) != set(files) or len(files) != 3
                or not all(f['size_bytes'] > 8 and f['request_id'] and re.fullmatch('[0-9a-f]{64}', f['sha256'])
                           for f in files.values())):
            return False
        calls = data['s3_calls']
        ids = [r['request_id'] for r in calls] + [f['request_id'] for f in files.values()]
        if len(set(ids)) != len(ids) or len({r['operation_id'] for r in calls}) != len(calls):
            return False
        flow = BoundaryFlow(data['endpoints'], data['warehouse'], data, calls=calls)
        exercise(flow, None)
        return next(flow.calls, None) is None and next(flow.probes, None) is None
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, SmokeFailure, StopIteration):
        return False
