"""Business checks with the same assertions over live calls and saved request receipts."""

from contextlib import closing
from datetime import datetime, timedelta
import json
import os
import re
import time
from urllib.parse import quote, urlsplit
from xml.etree import ElementTree
from uuid import uuid4

from protocol.cross_node import OWNER, require
from protocol.data_smoke import now
from protocol.s3.fixture import REQUEST_FIELDS, checksum, etag, race, version
from protocol.s3 import engine_recovery, identity_races, interruptions, isolation, member, metadata_pages, pages, protection, quota, recreate, restart, sessions, version_races

CHECKS = {
    'website-cycle': 'delete reconfigure pages cross-node',
    'bucket-controls': 'settings tags cors lifecycle accelerate payment',
    'object-history': 'revisions overwrite interleaving',
    'access-cycle': 'private grant block',
    'encryption-cycle': 'defaults',
    'lock-cycle': 'governance',
    'transfer-cycle': 'post signed select',
    'upload-cycle': 'copies concurrent',
    'stream-interruption': 'put post part download',
    'bucket-isolation': 'configuration data logging',
    'restart-cycle': 'persistence',
    member.CASE: 'resume',
    recreate.CASE: 'recreated',
    engine_recovery.CASE: 'owner',
    'session-cycle': 'prefixes revocation uploads',
    'page-cycle': 'buckets uploads objects',
    'metadata-pages': 'inventory',
    'quota-cycle': 'limits race multipart',
    'identity-races': 'access public policies owners mixed concurrent multipart select',
    'version-races': 'conditional transition batch copy parts tags select',
    **protection.CHECKS,
}


def encode(value):
    if isinstance(value, bytes):
        return {'sha256': checksum(value)}
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(type(value).__name__)


def as_list(value):
    return value if isinstance(value, list) else [value]


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), default=encode)


class Flow:
    """Replay without credentials or a network. Persist only selected response fields and body digests."""

    def __init__(self, endpoints, bucket, row, *, nodes=None, calls=None):
        self.endpoints = endpoints
        self.indices = range(len(endpoints))
        self.bucket, self.row = bucket, row
        self.nodes = nodes
        self.calls = iter(calls) if calls is not None else None
        self.probes = iter(row.get('probes', []))
        self.previous = 0
        self.count = 0
        self.sessions = {}
        self.deferred = False
        self.interrupt_select = False

    def fingerprint(self, params):
        if 'ContinuationToken' in params and self.calls is None:
            params = dict(params, ContinuationToken=checksum(params['ContinuationToken'].encode()))
        return checksum(canonical(params).encode())

    def observe(self, reply):
        fields = ('LastModified', 'Restore', 'StorageClass', 'ReplicationConfiguration', 'ReplicationStatus',
                  'IndexDocument', 'ErrorDocument', 'RedirectAllRequestsTo', 'RoutingRules', 'Status', 'Payer',
                  'QueueConfigurations', 'TopicConfigurations', 'EventBridgeConfiguration',
                  'Metadata', 'ServerSideEncryption', 'ServerSideEncryptionConfiguration', 'TagSet', 'CORSRules',
                  'Rules', 'ObjectLockConfiguration', 'LegalHold', 'Retention', 'PolicyStatus',
                  'PublicAccessBlockConfiguration', 'IsTruncated', 'KeyCount', 'LocationConstraint',
                  'NextMarker', 'NextKeyMarker', 'NextUploadIdMarker', 'NextVersionIdMarker')
        observed = {key: reply[key] for key in fields if key in reply}
        if (self.row.get('name', '').startswith('quota-cycle/') and
                (reply.get('Error', {}).get('Message') or '').startswith('Bucket quota exceeded')):
            observed['quota_exceeded'] = True
        if self.row.get('name') == 'kms-cycle/rotation' and 'SSEKMSKeyId' in reply:
            observed['kms_id_sha256'] = checksum(reply['SSEKMSKeyId'].encode())
        if 'Buckets' in reply:
            observed['names'] = [bucket['Name'] for bucket in reply['Buckets']]
        continuation = 'ContinuationToken' if 'Buckets' in reply else 'NextContinuationToken'
        if continuation in reply:
            self.cursor = reply[continuation]
            observed['cursor_sha256'] = checksum(self.cursor.encode())
        headers = reply['ResponseMetadata'].get('HTTPHeaders', {})
        if 'access-control-allow-origin' in headers:
            observed['AllowedOrigin'] = headers['access-control-allow-origin']
        for group in ('Contents', 'Versions', 'DeleteMarkers', 'Parts', 'Uploads', 'Errors', 'Deleted'):
            if group in reply:
                names = ('Key', 'VersionId', 'Size', 'ETag', 'IsLatest', 'UploadId', 'PartNumber', 'Code',
                         'DeleteMarker', 'DeleteMarkerVersionId')
                if group == 'Parts' and self.row.get('name') == 'version-races/parts':
                    names += ('ChecksumSHA256',)
                observed[group] = [{k: item[k] for k in names if k in item} for item in reply[group]]
        for group in ('CopyObjectResult', 'CopyPartResult'):
            if group in reply:
                observed[group] = {'ETag': etag(reply[group])}
                if group == 'CopyPartResult' and self.row.get('name') == 'version-races/parts':
                    observed[group]['ChecksumSHA256'] = reply[group]['ChecksumSHA256']
        for field in ('CopySourceVersionId', 'ObjectParts', 'PartsCount'):
            if field in reply:
                observed[field] = reply[field]
        if 'Grants' in reply:
            observed['owner_hash'] = checksum(reply['Owner']['ID'].encode())
            observed['grants'] = [[grant['Permission'], checksum(grant['Grantee']['ID'].encode())]
                                  for grant in reply['Grants']]
        if 'Policy' in reply:
            observed['statements'] = [dict(effect=s['Effect'], actions=sorted(as_list(s['Action'])),
                                           resources=sorted(as_list(s['Resource'])))
                                      for s in json.loads(reply['Policy'])['Statement']]
            if self.row.get('name') == 'account-cycle/users':
                observed['principal_ids'] = [[checksum(name.encode()) for name in as_list(s['Principal']['AWS'])]
                                             for s in json.loads(reply['Policy'])['Statement']]
        if 'Payload' in reply:
            records = bytearray()
            events = []
            with closing(reply['Payload']) as stream:
                for event in stream:
                    events.extend(event)
                    if 'Records' in event:
                        records.extend(event['Records']['Payload'])
                        require(len(records) <= 4 * 1024 * 1024, 'oversized Select response')
                        if self.interrupt_select and records:
                            observed['closed_after_bytes'] = len(records)
                            break
            observed.update(events=events, records_sha256=checksum(records), row_count=len(records.splitlines()))
        if self.deferred and 'Body' in reply:
            self.stream = reply['Body']
        elif 'Body' in reply:
            with closing(reply['Body']) as stream:
                body = stream.read(16 * 1024 * 1024 + 1)
                require(len(body) == reply['ContentLength'] and len(body) <= 16 * 1024 * 1024, 'bad download length')
                observed['body_sha256'] = checksum(body)
        return json.loads(canonical(observed))

    def call(self, index, op, *, expected=200, error=None, allow=(), anonymous=False, origin=None,
             withhold=False, **params):
        if op != 'list_buckets':
            params.setdefault('Bucket', self.bucket)
        if error:
            allow = (error[0],)
        if self.calls is None:
            node = self.nodes[index]
            from botocore.handlers import disable_signing

            def add_origin(request, **kwargs):
                request.headers['Origin'] = origin

            events = node.client.meta.events
            if anonymous:
                events.register_first('choose-signer.s3', disable_signing)
            if origin:
                events.register('before-sign.s3', add_origin)
            try:
                if withhold:
                    from protocol.s3.conditional import withheld
                    withheld(node, op, expected=expected, allow=allow, capture=self, **params)
                else:
                    node.call(op, expected=expected, allow=allow, capture=self, **params)
                record = node.local.record
            finally:
                if anonymous:
                    events.unregister('choose-signer.s3', disable_signing)
                if origin:
                    events.unregister('before-sign.s3', add_origin)
        else:
            record = next(self.calls)
        if withhold:
            proof = {'event': 'reply_withheld', 'operation_id': record['operation_id'], 'operation': op}
            if self.calls is None:
                self.row.setdefault('probes', []).append(proof)
            else:
                require(next(self.probes) == proof, 'missing withheld response')
        require(self.previous <= record['sent_ns'], 'out of order SDK request')
        self.previous = record['finished_ns']
        self.last_sent = record['sent_ns']
        if self.row.get('name') == 'retention-cycle/expiry':
            self.started_at = datetime.fromisoformat(record['started_at'])
            self.finished_at = datetime.fromisoformat(record['finished_at'])
            require(self.finished_at >= self.started_at, 'retention request timestamps reversed')
        self.count += 1
        return self.verify(record, index, op, params, expected, error, allow, anonymous, origin)

    def verify(self, record, index, op, params, expected, error, allow, anonymous, origin):
        method = {'create_bucket': 'PUT', 'restore_object': 'POST', 'delete_objects': 'POST',
                  'create_multipart_upload': 'POST', 'complete_multipart_upload': 'POST',
                  'abort_multipart_upload': 'DELETE', 'select_object_content': 'POST'}.get(
                      op, {'list': 'GET', 'copy': 'PUT', 'upload': 'PUT'}.get(op.split('_')[0], op.split('_')[0].upper()))
        path = '/' + params.get('Bucket', '') + ('/' + quote(params['Key']) if 'Key' in params else '')
        require(record['operation'] == op and record['method'] == method and record['path'] == path
                and record['endpoint'] == self.endpoints[index] and record['signed'] is (not anonymous)
                and record.get('origin') == origin
                and record.get('session_id') == self.sessions.get(index)
                and record['params'] == {k: params[k] for k in REQUEST_FIELDS if k in params}
                and record['input_sha256'] == self.fingerprint(params) and record['retries'] == 0
                and record['expected_status'] == [expected, *allow] and record['http_status'] in [expected, *allow]
                and record['sent_ns'] <= record['finished_ns'], f'invalid {op} receipt')
        if 'Body' in params:
            require(record['body_sha256'] == checksum(params['Body']), f'{op} payload differs')
        if error:
            require((record['http_status'], record['code']) == error, f'wrong {op} refusal')
        return dict(record['response'], code=record['code'], http=record['http_status'])

    def parallel(self, *operations):
        # All participants must overlap on the wire. Completion order is independent of submission order.
        calls = []
        for i, op, params in operations:
            calls.append((i, op, {'Bucket': self.bucket, **params}))
        if self.calls is None:
            rows = race([(self.nodes[i], op, dict(params, capture=self)) for i, op, params in calls], receipts=True)
        else:
            rows = [next(self.calls) for _ in calls]
        require(min(r['sent_ns'] for r in rows) >= self.previous
                and max(r['sent_ns'] for r in rows) < min(r['finished_ns'] for r in rows), 'no wire overlap')
        self.previous = max(r['finished_ns'] for r in rows)
        self.count += len(rows)
        results = []
        for i, op, params in calls:
            selected, = [r for r in rows if r['operation'] == op and r['endpoint'] == self.endpoints[i]
                         and r.get('session_id') == self.sessions.get(i)]
            expected, allow = params.pop('expected', 200), params.pop('allow', ())
            results.append(self.verify(selected, i, op, params, expected, None, allow, False, None))
            rows.remove(selected)
        return results

    def read(self, i, key, body, *, identity=None, tag=None, **params):
        reply = self.call(i, 'get_object', Key=key, **params)
        require(reply['ContentLength'] == len(body) and reply['body_sha256'] == checksum(body),
                'download differs from expected bytes')
        if identity is not None:
            require(version(reply) == identity, 'wrong object version')
        if tag is not None:
            require(etag(reply) == tag, 'wrong object ETag')
        return reply

    def delete_configuration(self, operation):
        from protocol.s3 import extensions

        resource = extensions.DELETE_CONFIG[operation]
        if self.nodes:
            node = self.nodes[0]
            extensions.request(node, operation, {resource: ''})
            row = node.local.record
        else:
            row = next(self.calls)
        require(row['operation'] == operation and row['method'] == 'DELETE' and row['http_status'] == 204
                and row['path'] == '/' + self.bucket and row['endpoint'] == self.endpoints[0]
                and row['params'] == {'Bucket': self.bucket, 'Anonymous': False, resource: ''}
                and row['response'] == {'body_sha256': checksum(b'')} and row['expected_status'] == [204]
                and row['signed'] is True and row['retries'] == 0 and row['request_id']
                and self.previous <= row['sent_ns'] < row['finished_ns'], 'invalid configuration deletion')
        self.previous = row['finished_ns']
        self.count += 1

    def confirm(self, index, op, field, value, previous, missing=None):
        for _ in range(51):
            reply = self.call(index, op, allow=(404,) if missing else ())
            if reply['http'] == 404:
                require(reply['code'] == missing, f'wrong missing configuration for {op}')
            else:
                require(not missing or field in reply, f'missing {field}')
            if reply.get(field) == value:
                return reply
            require(reply.get(field) == previous, f'unexpected {op} configuration')
            if self.calls is None:
                time.sleep(0.1)
        require(False, f'{op} did not converge')


def run(nodes, args, check):
    for step in CHECKS[args.case].split():
        with check(f'{args.case}/{step}') as row:
            flow = Flow([node.endpoint for node in nodes], nodes[0].bucket, row, nodes=nodes)
            flow.region = args.region
            if args.case in ('restart-cycle', member.CASE, recreate.CASE, engine_recovery.CASE, *protection.CHECKS):
                flow.host = args.host
            if args.case == 'bucket-isolation':
                from protocol.s3.lifecycle import secondary
                with secondary(nodes[0], args.region, row):
                    row['inventory'] = SCENARIOS[args.case](flow, step)
            else:
                row['inventory'] = SCENARIOS[args.case](flow, step)


def check_receipts(data, row, calls):
    case, step = row['name'].split('/')
    if ((len(data['endpoints']) < 2 and case not in ('restart-cycle', *protection.CHECKS)) or data['bucket'] != 'qualification-' + data['run_id']
            or data['case'] != 's3-' + case or not all(r['run_id'] == data['run_id'] for r in calls)):
        return False
    flow = Flow(data['endpoints'], data['bucket'], row, calls=calls)
    flow.region = data.get('region', 'us-east-1')
    expected = SCENARIOS[case](flow, step)
    return (next(flow.calls, None) is None and next(flow.probes, None) is None
            and canonical(row['inventory']) == canonical(expected))


WEBSITE = {'index.html': b'first home', 'new.html': b'second home', 'error.html': b'missing', 'private.txt': b'private'}


def website_read(flow, i, path, status, expected=None):
    # Website responses are HTML, including errors. They have no S3 XML error code or required request ID.
    host = f"{flow.bucket}.{flow.row['domain']}"
    endpoint = flow.endpoints[i]
    if flow.calls is None:
        import requests
        probe = {'operation_id': uuid4().hex, 'endpoint': endpoint, 'host': host, 'path': path, 'method': 'GET',
                 'sent_ns': time.monotonic_ns()}
        flow.row.setdefault('probes', []).append(probe)
        with requests.Session() as session:
            session.trust_env = False
            with session.get(endpoint + path, headers={'Host': host}, allow_redirects=False, timeout=(5, 15),
                             verify=os.getenv('AWS_CA_BUNDLE') or True) as reply:
                probe.update(http_status=reply.status_code, body_sha256=checksum(reply.content),
                             finished_ns=time.monotonic_ns(), request_id=reply.headers.get('x-amz-request-id'))
    else:
        probe = next(flow.probes)
    require(probe['host'] == host and probe['path'] == path and probe['method'] == 'GET'
            and probe['operation_id'] and probe['endpoint'] == endpoint and probe['http_status'] == status
            and flow.previous <= probe['sent_ns'] <= probe['finished_ns'], 'unexpected website response')
    flow.previous = probe['finished_ns']
    if expected is not None:
        require(probe['body_sha256'] == checksum(expected), 'website served the wrong page')
    else:
        require(probe['body_sha256'] not in {checksum(b) for b in [*WEBSITE.values(), b'updated home']}, 'website still serves objects')


def check_all_nodes(flow, op, field, expected, previous, *, missing=None, record_stale=False):
    # Read the entire cluster on each pass, retaining stale responses even when one peer never catches up.
    for attempt in range(11):
        lagging = []
        for i in flow.indices:
            result = flow.call(i, op, allow=(404,) if missing else ())
            if missing:
                require((result['http'] == 404 and result['code'] == missing)
                        or result['http'] == 200 and field in result, f'invalid {op} reply')
            if result.get(field) != expected:
                require(result.get(field) in previous, f'unknown {field} value')
                lagging.append(i + 1)
        if not lagging:
            return []
        if attempt < 10 and flow.calls is None:
            time.sleep(.5)
    if record_stale:
        return lagging
    require(False, f'{op} stale on nodes {lagging} after 11 observations')


def website(flow, step):
    original = {'IndexDocument': {'Suffix': 'index.html'}, 'ErrorDocument': {'Key': 'error.html'}}
    new = dict(original, IndexDocument={'Suffix': 'new.html'})
    missing = 'NoSuchWebsiteConfiguration'
    if step == 'delete':
        for key, body in WEBSITE.items():
            flow.call(0, 'put_object', Key=key, Body=body)
        flow.call(0, 'put_bucket_website', WebsiteConfiguration=original)
        flow.call(0, 'delete_bucket_website', expected=204)
        for i in flow.indices:
            flow.confirm(i, 'get_bucket_website', 'IndexDocument', None, original['IndexDocument'], missing)
            for key, body in WEBSITE.items():
                flow.read(i, key, body)
    elif step == 'reconfigure':
        flow.call(-1, 'put_bucket_website', WebsiteConfiguration=new)
        reply = flow.call(-1, 'get_bucket_website')
        require(reply['IndexDocument'] == new['IndexDocument'] and reply['ErrorDocument'] == new['ErrorDocument'],
                'wrong website configuration on re-enable')
        for i in flow.indices:
            for key, body in WEBSITE.items():
                flow.read(i, key, body)
    elif step == 'cross-node':
        flow.call(-1, 'put_bucket_website', WebsiteConfiguration=new)
        require(flow.call(-1, 'get_bucket_website')['IndexDocument'] == new['IndexDocument'],
                'website update missing on writer')
        check_all_nodes(flow, 'get_bucket_website', 'IndexDocument', new['IndexDocument'],
                        (None, original['IndexDocument']), missing=missing)
        flow.call(0, 'delete_bucket_website', expected=204)
        check_all_nodes(flow, 'get_bucket_website', 'IndexDocument', None, (new['IndexDocument'],), missing=missing)
    else:
        flow.call(0, 'put_bucket_website', WebsiteConfiguration=new)
        if flow.calls is None:
            flow.row['domain'] = os.getenv('S3CHAOS_WEBSITE_DOMAIN', 'website.qualification.test')
        require(re.fullmatch(r'[a-z0-9.-]+', flow.row['domain']), 'invalid website domain')
        grant = {'Effect': 'Allow', 'Principal': '*', 'Action': 's3:GetObject',
                 'Resource': [f'arn:aws:s3:::{flow.bucket}/{k}' for k in ('index.html', 'new.html', 'error.html', 'missing')]}
        flow.call(0, 'put_bucket_policy', Policy=canonical({'Version': '2012-10-17', 'Statement': [grant]}), expected=204)
        try:
            website_read(flow, 0, '/', 200, WEBSITE['new.html'])
            website_read(flow, 0, '/missing', 404, WEBSITE['error.html'])
            website_read(flow, 0, '/private.txt', 403, WEBSITE['error.html'])
            flow.call(0, 'put_bucket_website', WebsiteConfiguration=original)
            require(flow.call(0, 'get_bucket_website')['IndexDocument'] == original['IndexDocument'],
                    'wrong index document after switching homepage')
            website_read(flow, 0, '/', 200, WEBSITE['index.html'])
            flow.read(-1, 'new.html', WEBSITE['new.html'])
            flow.call(0, 'put_object', Key='index.html', Body=b'updated home')
            website_read(flow, 0, '/', 200, b'updated home')
            website_read(flow, 0, '/private.txt', 403, WEBSITE['error.html'])
            flow.call(0, 'delete_bucket_website', expected=204)
            flow.call(0, 'get_bucket_website', error=(404, missing))
            website_read(flow, 0, '/', 404)
            for i in flow.indices:
                flow.read(i, 'index.html', b'updated home')
        finally:
            flow.call(0, 'delete_bucket_policy', expected=204)
    return [[key, 'null'] for key in WEBSITE]


DENIED = (403, 'AccessDenied')
SETTINGS = (
    ('bucket_accelerate_configuration', 'AccelerateConfiguration', 'Status', [None, 'Enabled', 'Suspended', 'Enabled']),
    ('bucket_request_payment', 'RequestPaymentConfiguration', 'Payer',
     ['BucketOwner', 'Requester', 'BucketOwner', 'Requester', 'BucketOwner']),
)


def acl_owner(reply):
    owner = reply['owner_hash']
    require(owner != checksum(b'') and reply['grants'] == [['FULL_CONTROL', owner]], 'private ACL is not owner-only')
    return owner


def bucket_controls(flow, step):
    key, body = 'control', b'preserve me'
    if step == 'settings':
        flow.call(0, 'put_object', Key=key, Body=body)
        owner = acl_owner(flow.call(0, 'get_bucket_acl'))
        for writer in (0, -1):
            flow.call(writer, 'put_bucket_acl', ACL='private')
            for i in flow.indices:
                require(acl_owner(flow.call(i, 'get_bucket_acl')) == owner, 'bucket owner changed')
                flow.read(i, key, body)
                flow.call(i, 'get_object', Key=key, anonymous=True, error=DENIED)
        flow.call(-1, 'get_object_lock_configuration', error=(404, 'ObjectLockConfigurationNotFoundError'))
        for op, field, setting, states in SETTINGS:
            for i in flow.indices:
                require(flow.call(i, 'get_' + op).get(setting) == states[0], f'unexpected default for {op}')
            for previous, value in zip(states, states[1:]):
                flow.call(0, 'put_' + op, **{field: {setting: value}})
                flow.call(-1, 'put_' + op, anonymous=True, error=DENIED, **{field: {setting: previous or 'Suspended'}})
                require(flow.call(0, 'get_' + op).get(setting) == value, f'{op} state changed on writer')
                for i in flow.indices:
                    flow.read(i, key, body)
        op = 'put_bucket_accelerate_configuration'
        flow.parallel((0, op, {'AccelerateConfiguration': {'Status': 'Suspended'}}),
                      (-1, op, {'AccelerateConfiguration': {'Status': 'Enabled'}}))
        flow.call(0, op, AccelerateConfiguration={'Status': 'Enabled'})
        require(flow.call(0, 'get_bucket_accelerate_configuration')['Status'] == 'Enabled', 're-enable failed')
        flow.read(-1, key, body)
    elif step in ('accelerate', 'payment'):
        op, field, setting, states = SETTINGS[0 if step == 'accelerate' else 1]
        for j, value in enumerate(states[1:]):
            writer = j % len(flow.indices)
            flow.call(writer, 'put_' + op, **{field: {setting: value}})
            require(flow.call(writer, 'get_' + op)[setting] == value, f'{op} missing on writer')
            check_all_nodes(flow, 'get_' + op, setting, value, states)
            for i in flow.indices:
                flow.read(i, key, body)
    elif step == 'tags':
        tags = [{'Key': 'object', 'Value': 'kept'}]
        owner = {'Key': OWNER, 'Value': flow.bucket.removeprefix('qualification-')}
        require(flow.call(0, 'get_bucket_tagging')['TagSet'] == [owner], 'ownership mismatch')
        flow.call(0, 'put_object_tagging', Key=key, Tagging={'TagSet': tags})
        for i, tag in enumerate(('old', 'new')):
            group = [owner, {'Key': tag, 'Value': 'value'}]
            flow.call(i, 'put_bucket_tagging', Tagging={'TagSet': group})
            for node in flow.indices:
                result = flow.call(node, 'get_bucket_tagging')
                require(sorted(result['TagSet'], key=canonical) == sorted(group, key=canonical),
                        'bucket tags were merged instead of replaced')
        flow.call(-1, 'get_bucket_tagging', anonymous=True, error=DENIED)
        try:
            for i in (0, -1):
                flow.call(i, 'delete_bucket_tagging', expected=204)
                for node in flow.indices:
                    flow.call(node, 'get_bucket_tagging', error=(404, 'NoSuchTagSet'))
                    require(flow.call(node, 'get_object_tagging', Key=key)['TagSet'] == tags,
                            'object tags changed after bucket tag removal')
        finally:
            flow.read(0, key, body)
            flow.call(0, 'get_bucket_tagging', error=(404, 'NoSuchTagSet'))
            flow.call(0, 'put_bucket_tagging', Tagging={'TagSet': [owner]})
    elif step == 'cors':
        origins = ['https://a.qualification.test', 'https://b.qualification.test']
        for j in (0, 1, None, 0):
            if j is None:
                flow.call(-1, 'delete_bucket_cors', expected=204)
            else:
                rules = [{'AllowedMethods': ['GET'], 'AllowedOrigins': [origins[j]], 'ExposeHeaders': ['ETag']}]
                flow.call(0, 'put_bucket_cors', CORSConfiguration={'CORSRules': rules})
            for i in flow.indices:
                if j is None:
                    flow.call(i, 'get_bucket_cors', error=(404, 'NoSuchCORSConfiguration'))
                    flow.read(i, key, body)
                else:
                    require(flow.call(i, 'get_bucket_cors')['CORSRules'] == rules, 'unexpected CORS rules')
                for index, origin in enumerate(origins):
                    result = flow.read(i, key, body, origin=origin)
                    require(result.get('AllowedOrigin') == (origin if index == j else None), 'wrong origin grant')
                if j is not None:
                    flow.call(i, 'get_object', Key=key, anonymous=True, origin=origins[j], error=DENIED)
    else:
        def rule(label, days):
            return {'ID': label, 'Filter': {'Prefix': label + '/'}, 'Status': 'Enabled', 'Expiration': {'Days': days}}

        for rules in ([rule('control', 20)], [rule('control', 31), rule('second', 39)], [], [rule('third', 16)]):
            if rules:
                flow.call(0, 'put_bucket_lifecycle_configuration', LifecycleConfiguration={'Rules': rules})
            else:
                flow.call(0, 'delete_bucket_lifecycle', expected=204)
            for i in flow.indices:
                if rules:
                    actual = flow.call(i, 'get_bucket_lifecycle_configuration')['Rules']
                    require(len(rules) == len(actual) and all(all(observed.get(k) == v for k, v in wanted.items())
                            for wanted, observed in zip(rules, actual)), 'wrong lifecycle rules after replacement')
                else:
                    flow.call(i, 'get_bucket_lifecycle_configuration', error=(404, 'NoSuchLifecycleConfiguration'))
                flow.read(i, key, body)
    return [[key, 'null']]


def enable_versions(flow):
    flow.call(0, 'put_bucket_versioning', VersioningConfiguration={'Status': 'Enabled'})
    for i in flow.indices:
        flow.confirm(i, 'get_bucket_versioning', 'Status', 'Enabled', None)


def purge_versions(flow, keys):
    entries = [{'Key': key, 'VersionId': identity} for key, identity in keys]
    reply = flow.call(0, 'delete_objects', Delete={'Objects': entries})
    require(not reply.get('Errors') and sorted(reply.get('Deleted', []), key=canonical) == sorted(entries, key=canonical),
            'incomplete version deletion')


def check_versions(flow, key, ids):
    for i in flow.indices:
        page = flow.call(i, 'list_object_versions', Prefix=key)
        require(page['IsTruncated'] is False and not page.get('DeleteMarkers') and
                [(r['Key'], r['VersionId'], r['IsLatest']) for r in page.get('Versions', [])]
                == [(key, identity, j == 0) for j, identity in enumerate(ids)], 'wrong version history')


def revisions(flow):
    key = 'revisions'
    old = version(flow.call(0, 'put_object', Key=key, Body=b'original'))
    owner = acl_owner(flow.call(-1, 'get_object_acl', Key=key))
    new = version(flow.call(-1, 'put_object', Key=key, Body=b'replacement'))
    require(old != new, 'overwrite did not create a new version')
    tags = {identity: [{'Key': 'label', 'Value': label}] for identity, label in ((old, 'first'), (new, 'second'))}
    for identity in (new, old):
        flow.call(0, 'put_object_tagging', Key=key, VersionId=identity, Tagging={'TagSet': tags[identity]})
    flow.call(-1, 'put_object_acl', Key=key, VersionId=old, ACL='private')
    for i in flow.indices:
        for identity, body in ((old, b'original'), (new, b'replacement')):
            require(acl_owner(flow.call(i, 'get_object_acl', Key=key, VersionId=identity)) == owner, 'wrong owner')
            require(flow.call(i, 'get_object_tagging', Key=key, VersionId=identity)['TagSet'] == tags[identity],
                    'incorrect version tags')
            flow.read(i, key, body, identity=identity, VersionId=identity)
        require(acl_owner(flow.call(i, 'get_object_acl', Key=key)) == owner, 'current owner changed')
    marker = version(flow.call(0, 'delete_object', Key=key, expected=204))
    for i in flow.indices:
        flow.call(i, 'get_object_tagging', Key=key, error=(404, 'NoSuchKey'))
        flow.call(i, 'head_object', Key=key, error=(404, '404'))
        for identity in (old, new):
            require(flow.call(i, 'get_object_tagging', Key=key, VersionId=identity)['TagSet'] == tags[identity],
                    'delete marker changed historical tags')
    flow.call(-1, 'delete_object', Key=key, VersionId=marker, expected=204)
    for i in (0, -1):
        flow.call(i, 'delete_object_tagging', Key=key, VersionId=old, expected=204)
        require(flow.call(i, 'get_object_tagging', Key=key, VersionId=old)['TagSet'] == []
                and flow.call(i, 'get_object_tagging', Key=key)['TagSet'] == tags[new], 'tags removed on other version')
    flow.call(-1, 'delete_object', Key=key, VersionId=new, expected=204)
    for i in flow.indices:
        head = flow.call(i, 'head_object', Key=key)
        require(version(head) == old and head['ContentLength'] == len(b'original'), 'old version did not become current')
        flow.read(i, key, b'original', identity=old, tag=etag(head))
    purge_versions(flow, [(key, old)])


def overwrite(flow):
    key, source = 'target', 'source'
    old = version(flow.call(0, 'put_object', Key=key, Body=b'old', Metadata={'label': 'old'}))
    body = b'cross-node replacement'
    src = version(flow.call(-1, 'put_object', Key=source, Body=body, Metadata={'label': 'new'}))
    result = flow.call(0, 'copy_object', Key=key, CopySource={'Bucket': flow.bucket, 'Key': source, 'VersionId': src})
    new, tag = version(result), etag(result['CopyObjectResult'])
    require(result['CopySourceVersionId'] == src and new != old, 'copy identity mismatch')
    purge_versions(flow, [(source, src)])
    for i in flow.indices:
        head = flow.call(i, 'head_object', Key=key)
        require(head['ContentLength'] == len(body) and head['Metadata'] == {'label': 'new'} and version(head) == new
                and etag(head) == tag, 'copy changed HEAD metadata')
        flow.read(i, key, body, identity=new, tag=tag)
        flow.read(i, key, b'old', identity=old, VersionId=old)
        flow.call(i, 'get_object', Key=source, error=(404, 'NoSuchKey'))
        for op in ('list_objects', 'list_objects_v2'):
            objects = flow.call(i, op)
            require(objects['IsTruncated'] is False and objects['Contents'] == [{'Key': key, 'Size': len(body), 'ETag': tag}],
                    'copied target inventory mismatch')
        for name in (key, source):
            flow.call(i, 'get_object_torrent', Key=name, error=(404, 'NoSuchKey'))
        flow.read(i, key, body, identity=new, tag=tag)
    check_versions(flow, key, [new, old])
    purge_versions(flow, [(key, old), (key, new)])


def interleaving(flow):
    key = 'racing'
    old, new = b'a' * 131072, b'b' * 131073
    original = version(flow.call(0, 'put_object', Key=key, Body=old))
    copied, changed, observed = flow.parallel(
        (-1, 'copy_object', {'Key': 'raced-copy', 'CopySource': {'Bucket': flow.bucket, 'Key': key}}),
        (0, 'put_object', {'Key': key, 'Body': new}),
        (1, 'get_object', {'Key': key}))
    current = version(changed)
    versions = {original: old, current: new}
    require(current != original and observed['body_sha256'] == checksum(versions[version(observed)]),
            'concurrent read returned an unknown revision')
    source = versions[copied['CopySourceVersionId']]
    for i in flow.indices:
        flow.read(i, 'raced-copy', source, identity=version(copied))
        flow.read(i, key, new, identity=current)
    check_versions(flow, key, [current, original])
    purge_versions(flow, [(key, original), (key, current), ('raced-copy', version(copied))])


def history(flow, step):
    enable_versions(flow)
    {'revisions': revisions, 'overwrite': overwrite, 'interleaving': interleaving}[step](flow)
    return []


def private_access(flow):
    key, body = 'public/a', b'allowed only by policy'
    flow.call(0, 'put_object', Key=key, Body=body)
    flow.call(0, 'put_object', Key='public/b', Body=b'next')
    flow.call(0, 'put_object', Key='private', Body=b'still private')
    owner = acl_owner(flow.call(0, 'get_bucket_acl'))
    for i in flow.indices:
        for op, params in [
                ('get_bucket_acl', {}), ('put_bucket_acl', {'ACL': 'private'}),
                ('get_object_acl', {'Key': key}), ('put_object_acl', {'Key': key, 'ACL': 'private'}),
                ('get_object', {'Key': key}), ('get_object_attributes', {'Key': key, 'ObjectAttributes': ['ETag']}),
                ('get_bucket_notification_configuration', {}), ('list_multipart_uploads', {}),
                ('create_multipart_upload', {'Key': key})]:
            flow.call(i, op, anonymous=True, error=DENIED, **params)
        flow.call(i, 'head_object', Key=key, anonymous=True, error=(403, '403'))
        require(acl_owner(flow.call(i, 'get_bucket_acl')) == owner
                and acl_owner(flow.call(i, 'get_object_acl', Key=key)) == owner, 'refused ACL mutation changed the owner')
        flow.read(i, key, body)
        uploads = flow.call(i, 'list_multipart_uploads')
        require(uploads['IsTruncated'] is False and not uploads.get('Uploads'), 'denied request created an upload')


def policy(flow, grant):
    bucket = f'arn:aws:s3:::{flow.bucket}'
    statements = [{'Effect': 'Allow' if grant else 'Deny', 'Principal': '*',
                   'Action': 's3:GetObject', 'Resource': bucket + ('/public/*' if grant else '/unpublished/*')}]
    if grant:
        statements.append({'Effect': 'Allow', 'Principal': '*', 'Action': 's3:ListBucket', 'Resource': bucket})
    return canonical({'Version': '2012-10-17', 'Statement': statements})


def check_policy(flow, grant):
    statements = [dict(effect=s['Effect'], actions=[s['Action']], resources=[s['Resource']])
                  for s in json.loads(policy(flow, grant))['Statement']]
    for i in flow.indices:
        require(sorted(flow.call(i, 'get_bucket_policy')['statements'], key=canonical)
                == sorted(statements, key=canonical), 'policy changed across nodes')
        require(flow.call(i, 'get_bucket_policy_status')['PolicyStatus']['IsPublic'] is grant,
                'policy status differs from configured grant')


def check_access(flow, granted):
    key, body = 'public/a', b'allowed only by policy'
    for i in flow.indices:
        if granted:
            flow.call(i, 'head_bucket', anonymous=True)
            head = flow.call(i, 'head_object', Key=key, anonymous=True)
            flow.read(i, key, body, anonymous=True, tag=etag(head))
            for op in ('list_objects', 'list_objects_v2'):
                listed = flow.call(i, op, anonymous=True, Prefix='public/')
                require(listed['IsTruncated'] is False and [x['Key'] for x in listed['Contents']] == [key, 'public/b'],
                        'public prefix list differs')
        else:
            flow.call(i, 'head_bucket', anonymous=True, error=(403, '403'))
            flow.call(i, 'head_object', Key=key, anonymous=True, error=(403, '403'))
            flow.call(i, 'get_object', Key=key, anonymous=True, error=DENIED)
            flow.call(i, 'list_objects_v2', anonymous=True, Prefix='public/', error=DENIED)
        flow.call(i, 'get_object', Key='private', anonymous=True, error=DENIED)
        flow.read(i, key, body)
        flow.read(i, 'private', b'still private')


def grants(flow):
    try:
        flow.call(0, 'put_bucket_policy', Policy=policy(flow, True), expected=204)
        check_policy(flow, True)
        check_access(flow, True)
        flow.call(-1, 'get_bucket_policy', anonymous=True, error=DENIED)
        flow.call(-1, 'delete_bucket_policy', anonymous=True, error=DENIED)
        flow.call(-1, 'put_bucket_policy', Policy=policy(flow, False), anonymous=True, error=DENIED)
        flow.call(-1, 'copy_object', Key='private', CopySource={'Bucket': flow.bucket, 'Key': 'public/a'},
                  anonymous=True, error=DENIED)
        check_policy(flow, True)
        first = flow.call(0, 'list_objects_v2', Prefix='public/', MaxKeys=1, anonymous=True)
        require(first['IsTruncated'] is True and first['KeyCount'] == 1 and first['Contents'][0]['Key'] == 'public/a'
                and first['cursor_sha256'], 'expected a second page')
        flow.call(-1, 'put_bucket_policy', Policy=policy(flow, False), expected=204)
        check_policy(flow, False)
        check_access(flow, False)
        token = flow.cursor if flow.calls is None else first['cursor_sha256']
        flow.call(-1, 'list_objects_v2', Prefix='public/', MaxKeys=1, ContinuationToken=token, anonymous=True, error=DENIED)
        flow.call(0, 'put_bucket_policy', Policy=policy(flow, True), expected=204)
        check_access(flow, True)
    finally:
        flow.call(0, 'delete_bucket_policy', expected=204)
    for i in flow.indices:
        flow.call(i, 'get_bucket_policy', error=(404, 'NoSuchBucketPolicy'))
    check_access(flow, False)
    flow.call(-1, 'delete_bucket_policy', expected=204)
    flow.read(0, 'private', b'still private')


def public_block(flow):
    block = dict.fromkeys(('BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets'), True)
    try:
        flow.call(0, 'put_bucket_policy', Policy=policy(flow, True), expected=204)
        check_access(flow, True)
        for grant in (True, False):
            flow.call(0, 'put_public_access_block', PublicAccessBlockConfiguration=block)
            flow.call(-1, 'delete_public_access_block', anonymous=True, error=DENIED)
            flow.call(0, 'put_bucket_policy', Policy=policy(flow, True), error=DENIED)
            for i in flow.indices:
                require(flow.call(i, 'get_public_access_block')['PublicAccessBlockConfiguration'] == block,
                        'public access limits changed')
            check_access(flow, False)
            flow.call(-1, 'delete_public_access_block', expected=204)
            for i in flow.indices:
                flow.call(i, 'get_public_access_block', error=(404, 'NoSuchPublicAccessBlockConfiguration'))
            check_policy(flow, grant)
            check_access(flow, grant)
            if grant:
                flow.call(0, 'put_bucket_policy', Policy=policy(flow, False), expected=204)
    finally:
        flow.call(0, 'delete_bucket_policy', expected=204)


def access(flow, step):
    {'private': private_access, 'grant': grants, 'block': public_block}[step](flow)
    return [['public/a', 'null'], ['public/b', 'null'], ['private', 'null']]


def default_encryption(flow):
    rules = [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256'}}]
    flow.call(0, 'put_bucket_encryption', ServerSideEncryptionConfiguration={'Rules': rules})
    for i in flow.indices:
        result = flow.call(i, 'get_bucket_encryption')['ServerSideEncryptionConfiguration']['Rules']
        require(len(result) == 1 and result[0]['ApplyServerSideEncryptionByDefault'] == rules[0]['ApplyServerSideEncryptionByDefault'],
                'wrong default encryption')


def encryption(flow, step):
    missing = (400, 'ServerSideEncryptionConfigurationNotFoundError')
    flow.call(0, 'get_bucket_encryption', error=missing)
    original = b'existing plain content'
    flow.call(0, 'put_object', Key='before', Body=original)
    before = flow.read(-1, 'before', original)
    require('ServerSideEncryption' not in before, 'deployment has implicit encryption')
    default_encryption(flow)
    flow.call(-1, 'get_bucket_encryption', error=DENIED, anonymous=True)
    flow.call(-1, 'delete_bucket_encryption', error=DENIED, anonymous=True)
    encrypted = b'inherit AES256'
    flow.call(-1, 'put_object', Key='encrypted', Body=encrypted)
    flow.call(0, 'copy_object', Key='copy', CopySource={'Bucket': flow.bucket, 'Key': 'before'})
    upload = flow.call(0, 'create_multipart_upload', Key='multipart')['UploadId']
    part = flow.call(-1, 'upload_part', Key='multipart', UploadId=upload, PartNumber=1, Body=encrypted)
    flow.call(0, 'complete_multipart_upload', Key='multipart', UploadId=upload,
              MultipartUpload={'Parts': [{'PartNumber': 1, 'ETag': etag(part)}]})
    objects = {'before': original, 'copy': original, 'encrypted': encrypted, 'multipart': encrypted}
    for stage in ('enabled', 'removed'):
        if stage == 'removed':
            flow.call(0, 'delete_bucket_encryption', expected=204)
            for i in flow.indices:
                flow.call(i, 'get_bucket_encryption', error=missing)
            objects['after'] = b'no default'
            flow.call(-1, 'put_object', Key='after', Body=objects['after'])
        for i in flow.indices:
            for key, body in objects.items():
                reply = flow.read(i, key, body)
                algorithm = None if key in ('before', 'after') else 'AES256'
                require(reply.get('ServerSideEncryption') == algorithm, f'wrong encryption on {key}')
                attrs = flow.call(i, 'get_object_attributes', Key=key, ObjectAttributes=['ETag', 'ObjectSize'])
                require(attrs['ObjectSize'] == len(body) and etag(attrs).strip('"') == etag(reply).strip('"'),
                        f'wrong encrypted attributes on {key}')
    return [[key, 'null'] for key in objects]


def governance(flow, step):
    key = 'retained'
    base = {'ObjectLockEnabled': 'Enabled'}
    initial = flow.call(0, 'get_object_lock_configuration')['ObjectLockConfiguration']
    require(initial['ObjectLockEnabled'] == 'Enabled', 'bucket lock not enabled')
    flow.call(-1, 'put_object_lock_configuration', ObjectLockConfiguration=base, anonymous=True, error=DENIED)
    flow.call(0, 'put_bucket_versioning', VersioningConfiguration={'Status': 'Suspended'},
              error=(409, 'InvalidBucketState'))
    owned = []
    held = None
    try:
        for days in (1, 2):
            rule = dict(base, Rule={'DefaultRetention': {'Mode': 'GOVERNANCE', 'Days': days}})
            flow.call(0, 'put_object_lock_configuration', ObjectLockConfiguration=rule)
            for i in flow.indices:
                require(flow.call(i, 'get_object_lock_configuration')['ObjectLockConfiguration'] == rule
                        and flow.call(i, 'get_bucket_versioning')['Status'] == 'Enabled', 'wrong default lock rule')
            body = f'protected for {days} day(s)'.encode()
            identity = version(flow.call(-1, 'put_object', Key=key, Body=body))
            target = {'Key': key, 'VersionId': identity}
            owned.append(target)
            modified = datetime.fromisoformat(flow.read(0, key, body, identity=identity)['LastModified'])
            actual = flow.call(0, 'get_object_retention', **target)['Retention']
            until = datetime.fromisoformat(actual['RetainUntilDate'])
            require(actual['Mode'] == 'GOVERNANCE' and abs((until - modified).total_seconds() - 86400 * days) < 60,
                    'default retention not applied to uploaded version')
            if days == 1:
                previous = actual
                held = target
                flow.call(0, 'put_object_legal_hold', **target, LegalHold={'Status': 'ON'})
            else:
                flow.call(-1, 'put_object_legal_hold', **target, LegalHold={'Status': 'OFF'})
        old, new = owned
        require(old != new, 'retention revisions reused an identity')
        flow.call(0, 'put_object_lock_configuration', ObjectLockConfiguration=base)
        for i in flow.indices:
            for target, policy, hold in ((old, previous, 'ON'), (new, actual, 'OFF')):
                require(flow.call(i, 'get_object_retention', **target)['Retention'] == policy,
                        'a later rule changed existing object retention')
                require(flow.call(i, 'get_object_legal_hold', **target)['LegalHold'] == {'Status': hold},
                        'legal hold changed on another version')
        extended = (until + timedelta(hours=1)).replace(microsecond=0)
        flow.call(0, 'put_object_retention', **old, Retention={'Mode': 'GOVERNANCE', 'RetainUntilDate': extended})
        flow.call(-1, 'put_object_retention', **old, anonymous=True, error=DENIED,
                  Retention={'Mode': 'GOVERNANCE', 'RetainUntilDate': until})
        for i in flow.indices:
            require(flow.call(i, 'get_object_retention', **old)['Retention']
                    == {'Mode': 'GOVERNANCE', 'RetainUntilDate': extended.isoformat()},
                    'unauthorized request shortened protection')
            flow.call(i, 'delete_object', **old, expected=204, error=DENIED)
        batch = flow.call(-1, 'delete_objects', Delete={'Objects': [new, old]}, BypassGovernanceRetention=True)
        require(batch.get('Deleted') == [new] and batch.get('Errors') == [dict(old, Code='AccessDenied')],
                'governance bypass must not bypass a legal hold')
        owned.remove(new)
        for i in flow.indices:
            flow.call(i, 'get_object', **new, error=(404, 'NoSuchVersion'))
            flow.read(i, key, b'protected for 1 day(s)', identity=old['VersionId'])
        flow.call(0, 'put_object_legal_hold', **old, LegalHold={'Status': 'OFF'})
        held = None
        flow.call(-1, 'delete_object', **old, expected=204, error=DENIED)
        retry = flow.call(-1, 'delete_objects', Delete={'Objects': [old]}, BypassGovernanceRetention=True)
        require(retry.get('Deleted') == [old] and not retry.get('Errors'), 'retry of protected version failed')
        owned.remove(old)
        check_versions(flow, key, [])
    finally:
        if held:
            flow.call(0, 'put_object_legal_hold', **held, LegalHold={'Status': 'OFF'})
        for target in owned:
            flow.call(0, 'delete_object', **target, BypassGovernanceRetention=True, expected=204)
    return []


def upload_start(flow, key, index=0):
    result = flow.call(index, 'create_multipart_upload', Key=key, ChecksumAlgorithm='SHA256')
    require(isinstance(result['UploadId'], str) and result['UploadId'], 'missing upload ID')
    return {'Key': key, 'UploadId': result['UploadId']}


def verify_uploads(flow, key, tasks):
    expected = sorted((key, t['UploadId']) for t in tasks)
    for i in flow.indices:
        page = flow.call(i, 'list_multipart_uploads', Prefix=key)
        require(page['IsTruncated'] is False and sorted((x['Key'], x['UploadId']) for x in page.get('Uploads', []))
                == expected, 'active uploads differ from remaining tasks')


def copy_parts(flow):
    key = 'from-copies'
    a, b = b'first' * 1048576, b'last encrypted bytes'
    source = 'encrypted'
    old = version(flow.call(0, 'put_object', Key=source, Body=a, ServerSideEncryption='AES256'))
    suffix = version(flow.call(-1, 'put_object', Key='suffix', Body=b, ServerSideEncryption='AES256'))
    task = upload_start(flow, key)
    params = dict(task, PartNumber=1, CopySource={'Bucket': flow.bucket, 'Key': source, 'VersionId': old})
    first, changed = flow.parallel(
        (-1, 'upload_part_copy', params),
        (0, 'put_object', {'Key': source, 'Body': b'replaced', 'ServerSideEncryption': 'AES256'}))
    second = flow.call(0, 'upload_part_copy', **task, PartNumber=2,
                       CopySource={'Bucket': flow.bucket, 'Key': 'suffix', 'VersionId': suffix})
    require(first['CopySourceVersionId'] == old and second['CopySourceVersionId'] == suffix,
            'part copied from another source version')
    parts = [{'PartNumber': n, 'ETag': etag(result['CopyPartResult']), 'ChecksumSHA256': checksum(body)}
             for n, (result, body) in enumerate(((first, a), (second, b)), 1)]
    for i in flow.indices:
        require(flow.read(i, source, a, VersionId=old, identity=old)['ServerSideEncryption'] == 'AES256'
                and flow.read(i, 'suffix', b, identity=suffix)['ServerSideEncryption'] == 'AES256',
                'copy source encryption mismatch')
        flow.read(i, source, b'replaced', identity=version(changed))
        listed = flow.call(i, 'list_parts', **task)
        require(listed['IsTruncated'] is False and listed['Parts'] ==
                [dict(PartNumber=n, Size=len(body), ETag=part['ETag'])
                 for n, (body, part) in enumerate(zip((a, b), parts), 1)], 'copied parts differ')
    result = flow.call(-1, 'complete_multipart_upload', **task, MultipartUpload={'Parts': parts})
    for i in flow.indices:
        flow.read(i, key, a + b, identity=version(result), tag=etag(result))
    verify_uploads(flow, key, [])
    purge_versions(flow, [(key, version(result)), (source, old), (source, version(changed)), ('suffix', suffix)])


def duplicate_complete(flow):
    key, body = 'concurrent', b'completed once'
    old = version(flow.call(0, 'put_object', Key=key, Body=b'old'))
    tasks = [upload_start(flow, key, i) for i in (0, -1, 0)]
    require(len({task['UploadId'] for task in tasks}) == 3, 'shared upload identity')
    verify_uploads(flow, key, tasks)
    completing, aborted, active = tasks
    for i in flow.indices:
        flow.read(i, key, b'old', identity=old)
    part = flow.call(-1, 'upload_part', **completing, PartNumber=1, Body=body, ChecksumSHA256=checksum(body))
    require(part['ChecksumSHA256'] == checksum(body), 'unexpected part checksum')
    entry = {'PartNumber': 1, 'ETag': etag(part), 'ChecksumSHA256': checksum(body)}
    params = dict(completing, MultipartUpload={'Parts': [entry]})
    receipts = flow.parallel(*[(i, 'complete_multipart_upload', params) for i in flow.indices])
    require(len({(version(reply), etag(reply)) for reply in receipts}) == 1,
            'duplicate completion created multiple results')
    completed = version(receipts[0])
    require(completed != old, 'completed upload did not create a new version')
    late = b'cancelled'
    _, result = flow.parallel(
        (0, 'abort_multipart_upload', dict(aborted, expected=204)),
        (-1, 'upload_part', dict(aborted, Body=late, PartNumber=1, ChecksumSHA256=checksum(late), allow=(404,))))
    if result['http'] == 404:
        require(result['code'] == 'NoSuchUpload', 'wrong late part refusal')
    else:
        require(result['ChecksumSHA256'] == checksum(late), 'wrong late part checksum')
    verify_uploads(flow, key, [active])
    for i in flow.indices:
        flow.call(i, 'list_parts', **aborted, error=(404, 'NoSuchUpload'))
        flow.call(i, 'get_part', **aborted, PartNumber=1, error=(404, 'NoSuchUpload'))
        flow.read(i, key, body, identity=completed, tag=etag(receipts[0]))
        flow.read(i, key, b'old', VersionId=old, identity=old)
    flow.call(0, 'abort_multipart_upload', **active, expected=204)
    verify_uploads(flow, key, [])
    check_versions(flow, key, [completed, old])
    purge_versions(flow, [(key, old), (key, completed)])


def uploads(flow, step):
    enable_versions(flow)
    {'copies': copy_parts, 'concurrent': duplicate_complete}[step](flow)
    return []


def signed_request(flow, method, key, body, *, expired=False, replay_form=False):
    """Dispatch a signed browser form or URL without persisting signatures, URLs or form fields."""
    endpoint = flow.endpoints[0]
    path = '/' + flow.bucket + ('' if method == 'POST' else '/' + key)
    op = {'POST': 'post_object', 'GET': 'get_object', 'PUT': 'put_object'}[method]
    ttl = 3 if replay_form else (1 if expired else 120)
    expected = 403 if expired else (204 if method == 'POST' else 200)
    params = {'Bucket': flow.bucket, 'Key': key}
    if flow.calls is None:
        import requests
        node = flow.nodes[0]
        if method == 'POST':
            fields = {'success_action_status': '204'}
            if replay_form and expired:
                form = flow.form
            else:
                form = node.client.generate_presigned_post(**params, Fields=fields, Conditions=[fields.copy()], ExpiresIn=ttl)
                if replay_form:
                    flow.form = form
            url = form['url']
            kwargs = {'data': form['fields'], 'files': {'file': ('payload', body)}}
        else:
            url = node.client.generate_presigned_url(op, Params=params, ExpiresIn=ttl)
            kwargs = {'data': body} if method == 'PUT' else {}
        address = urlsplit(url)
        require(f'{address.scheme}://{address.netloc}' == endpoint and address.path.rstrip('/') == path,
                'signed request outside fixture')
        record = {'operation': op, 'operation_id': uuid4().hex, 'endpoint': endpoint, 'host': address.netloc,
                  'method': method, 'path': address.path, 'params': params, 'expected_status': [expected],
                  'started_at': now(), 'retries': 0, 'outcome': 'unknown', 'lifetime': ttl, 'issued_ns': time.monotonic_ns()}
        if replay_form:
            if expired:
                record['issued_ns'] = flow.form_created
            record['form_digest'] = checksum(canonical(form['fields']).encode())
        if expired:
            time.sleep(ttl + 1)
        if method in ('PUT', 'POST'):
            record['body_sha256'] = checksum(body)
            node.log({**record, 'event': 'intent'})
        try:
            with requests.Session() as session:
                session.trust_env = False
                record['sent_ns'] = time.monotonic_ns()
                with session.request(method, url, allow_redirects=False, timeout=(5, 30),
                                     verify=os.getenv('AWS_CA_BUNDLE') or True, **kwargs) as response:
                    record.update(finished_ns=time.monotonic_ns(), http_status=response.status_code,
                                  request_id=response.headers.get('x-amz-request-id'),
                                  response={'body_sha256': checksum(response.content)}, code=None)
                    require(record['request_id'] and response.status_code == expected, f'wrong signed {method} response')
                    if expired:
                        record['code'] = ElementTree.fromstring(response.content).findtext('{*}Code')
                    record['outcome'] = 'rejected' if expired else 'acknowledged'
        finally:
            record.update(finished_at=now(), elapsed_ms=(time.monotonic_ns() - record['sent_ns']) / 1e6)
            node.log(record)
    else:
        record = next(flow.calls)
    if replay_form:
        if expired:
            require(record['issued_ns'] == flow.form_created and record['form_digest'] == flow.form_digest,
                    'POST policy was not reused')
        else:
            flow.form_created, flow.form_digest = record['issued_ns'], record['form_digest']
            require(flow.form_digest and flow.form_created >= flow.previous, 'invalid initial POST')
    age = (record['sent_ns'] - record['issued_ns']) / 1e9
    # The RustFS browser-form admission gate reports an expired policy as InvalidAccessKeyId.
    permission_error = 'InvalidAccessKeyId' if replay_form else 'AccessDenied'
    require(record['operation'] == op and record['endpoint'] == endpoint and record['params'] == params
            and record['path'].rstrip('/') == path and record['method'] == method and record['lifetime'] == ttl
            and record['expected_status'] == [expected] and record['http_status'] == expected
            and record['code'] == (permission_error if expired else None) and record['retries'] == 0
            and flow.previous <= record['sent_ns'] <= record['finished_ns']
            and (age >= ttl if expired else age < ttl), 'signed request authorization or expiry mismatch')
    flow.previous = record['finished_ns']
    if method in ('POST', 'PUT'):
        require(record['body_sha256'] == checksum(body), 'wrong signed upload body')
    elif not expired:
        require(record['response']['body_sha256'] == checksum(body), 'wrong signed download body')


def browser_post(flow):
    key = 'form'
    default_encryption(flow)
    old = version(flow.call(-1, 'put_object', Key=key, Body=b'old'))
    signed_request(flow, 'POST', key, b'form replacement')
    current = version(flow.call(-1, 'head_object', Key=key))
    require(current != old, 'POST replaced the historical version')
    for i in flow.indices:
        flow.read(i, key, b'old', identity=old, VersionId=old)
        require(flow.read(i, key, b'form replacement', identity=current)['ServerSideEncryption'] == 'AES256',
                'POST did not inherit bucket encryption')
    replica = flow.call(0, 'copy_object', Key='after-post', CopySource={'Bucket': flow.bucket, 'Key': key})
    require(replica['CopySourceVersionId'] == current, 'copy selected wrong POST version')
    purge_versions(flow, [(key, current)])
    for i in flow.indices:
        flow.read(i, key, b'old', identity=old)
        flow.read(i, 'after-post', b'form replacement', identity=version(replica))
    purge_versions(flow, [(key, old), ('after-post', version(replica))])
    flow.call(0, 'delete_bucket_encryption', expected=204)


def expired_authorizations(flow):
    key = 'expired'
    identity = version(flow.call(0, 'put_object', Key=key, Body=b'protected'))
    signed_request(flow, 'GET', key, b'protected')
    for method in ('GET', 'PUT'):
        signed_request(flow, method, key, b'forbidden', expired=True)
        for i in flow.indices:
            flow.read(i, key, b'protected', identity=identity)
        check_versions(flow, key, [identity])
    signed_request(flow, 'POST', key, b'valid form data', replay_form=True)
    created = version(flow.call(-1, 'head_object', Key=key))
    require(created != identity, 'control POST did not create a version')
    check_versions(flow, key, [created, identity])
    signed_request(flow, 'POST', key, b'valid form data', expired=True, replay_form=True)
    for i in flow.indices:
        flow.read(i, key, b'valid form data', identity=created)
        flow.read(i, key, b'protected', identity=identity, VersionId=identity)
    check_versions(flow, key, [created, identity])
    purge_versions(flow, [(key, identity), (key, created)])


def select_data(flow):
    key = 'sample.csv'
    lines = [f'{i},record-{i:05d}\n'.encode() for i in range(1, 65537)]
    body = b'id,name\n' + b''.join(lines)
    uploaded = version(flow.call(0, 'put_object', Key=key, Body=body, ServerSideEncryption='AES256'))
    require(flow.read(-1, key, body, identity=uploaded)['ServerSideEncryption'] == 'AES256',
            'expected encrypted query fixture')
    for threshold in (65536, 65000):
        params = dict(Key=key, ExpressionType='SQL', Expression=f'SELECT * FROM S3Object WHERE id > {threshold}',
                      InputSerialization={'CSV': {'FileHeaderInfo': 'USE'}}, OutputSerialization={'CSV': {}})
        result = flow.call(-1, 'select_object_content', **params)
        events = result['events']
        require(events and events[-1] == 'End' and events.count('End') == 1
                and result['records_sha256'] == checksum(b''.join(lines[threshold:]))
                and result['row_count'] == len(lines) - threshold,
                'incomplete Select stream or incorrect matched rows')
        if threshold < len(lines):
            require('Records' in events, 'missing Select records')
        flow.call(0, 'select_object_content', anonymous=True, error=DENIED, **params)
    flow.read(0, key, body, identity=uploaded)
    purge_versions(flow, [(key, uploaded)])


def transfers(flow, step):
    enable_versions(flow)
    {'post': browser_post, 'signed': expired_authorizations, 'select': select_data}[step](flow)
    return []


SCENARIOS = {
    'website-cycle': website,
    'bucket-controls': bucket_controls,
    'object-history': history,
    'access-cycle': access,
    'encryption-cycle': encryption,
    'lock-cycle': governance,
    'transfer-cycle': transfers,
    'upload-cycle': uploads,
    'stream-interruption': interruptions.run,
    'bucket-isolation': isolation.run,
    'restart-cycle': restart.run,
    member.CASE: member.run,
    recreate.CASE: recreate.run,
    engine_recovery.CASE: engine_recovery.run,
    'session-cycle': sessions.run,
    'page-cycle': pages.run,
    'metadata-pages': metadata_pages.run,
    'quota-cycle': quota.run,
    'version-races': version_races.run,
    'identity-races': identity_races.run,
    **dict.fromkeys(protection.CHECKS, protection.run),
}
