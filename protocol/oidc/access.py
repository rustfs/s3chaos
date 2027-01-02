"""Resource-scoped authorization checks with disposable identities and direct node origins."""

from base64 import urlsafe_b64encode
from contextlib import closing
from hashlib import sha256
import json
import os
from time import time_ns
from uuid import uuid4
from urllib.parse import urlencode, urlsplit
from xml.etree import ElementTree

import boto3
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from protocol import cross_node as fixture
from protocol.cross_node import require
from protocol.tables import buckets
from protocol.tables.smoke import http_observation
from protocol.vectors.smoke import check_vectors, vector
from .provider import browser_session, send


def principal(issuer, subject):
    # Same opaque parent identifier as RustfsWebIdentityStsClient::cleanup_parent.
    data = bytearray(b'openid:')
    for value in (subject.encode(), issuer.encode()):
        data += len(value).to_bytes(8, 'big') + value
    return urlsafe_b64encode(sha256(data).digest()).decode().rstrip('=')


def signed(endpoint, region, method, path, *, payload=None, query=None, actor=None):
    creds = (Credentials(actor['aws_access_key_id'], actor['aws_secret_access_key'], actor['aws_session_token'])
             if actor else Credentials(os.environ['AWS_ACCESS_KEY_ID'], os.environ['AWS_SECRET_ACCESS_KEY'],
                                       os.environ.get('AWS_SESSION_TOKEN')))
    url = endpoint + path + ('?' + urlencode(query) if query else '')
    data = json.dumps(payload).encode() if payload is not None else b''
    req = AWSRequest(method=method, url=url, data=data, headers={'Content-Type': 'application/json'})
    S3SigV4Auth(creds, 's3', region).add_auth(req)
    with browser_session() as http:
        return http.request(method, url, data=data, headers=dict(req.headers), timeout=(5, 20), allow_redirects=False)


def admin(state, method, resource, query=None, payload=None):
    with signed(state['management'][0], state['region'], method, '/rustfs/admin/v5/' + resource,
                query=query, payload=payload) as reply:
        require(reply.status_code == 200, f'admin {resource}: {http_observation(reply)}')
        return reply.json() if reply.content else {}


def revoke(state, issuer, subject):
    parent = principal(issuer, subject)
    receipt = admin(state, 'POST', 'accessKeys:revokeSessions', payload={'provider': 'openid', 'parent': parent})
    require(receipt['revokedCount'].isdecimal(), 'invalid STS revocation receipt')


def policy(state, writable):
    def allow(actions, resource):
        return {'Effect': 'Allow', 'Action': actions, 'Resource': [resource]}

    bucket = 'arn:aws:s3:::' + state['bucket']
    warehouse = 'arn:aws:s3:::' + state['warehouse']
    table = warehouse + '/namespaces/' + state['namespace'] + '/tables/events'
    vector_bucket = state['index_arn'].rsplit('/index/', 1)[0]
    statements = [
        allow(['s3:ListBucket'], bucket),
        allow(['s3:GetObject'] + (['s3:PutObject'] if writable else []), bucket + '/' + fixture.KEY),
        allow(['admin:GetTableBucket'], warehouse),
        allow(['admin:GetTableMetadata'] + (['admin:CommitTable', 'admin:SetTableMetadata'] if writable else []), table),
        allow(['s3:GetObject'], warehouse + '/' + state['data_prefix'] + '*'),
        allow(['s3vectors:GetVectorBucket'], vector_bucket),
        allow(['s3vectors:GetIndex', 's3vectors:GetVectors'] + (['s3vectors:PutVectors'] if writable else []),
              state['index_arn']),
    ]
    if writable:
        metadata = f"{warehouse}/.rustfs-table/warehouses/default/namespaces/{state['namespace']}/tables/events/metadata/*"
        statements.append(allow(['s3:GetObject', 's3:PutObject'], metadata))
    return {'Version': '2012-10-17', 'Statement': statements}


def set_policy(state, name, writable):
    resource = 'policies/' + name
    revisions = state.setdefault('policy_revisions', {})
    body = {'document': policy(state, writable)}
    if name in revisions:
        body.update(name=resource, etag=revisions[name])
        result = admin(state, 'PATCH', resource, {'updateMask': 'document'}, body)
    else:
        result = admin(state, 'POST', 'policies', {'policyId': name}, body)
    require(result['name'] == resource and result['etag'], 'missing policy revision')
    revisions[name] = result['etag']


def remove_policy(state, name):
    admin(state, 'DELETE', 'policies/' + name, {'etag': state['policy_revisions'][name]})


def add_policy(stack, state, name, writable):
    set_policy(state, name, writable)
    stack.callback(remove_policy, state, name)
    return name


def assume(endpoint, grant, report):
    with browser_session() as http:
        response = send(http, 'POST', endpoint + '/', data={'Action': 'AssumeRoleWithWebIdentity',
                        'Version': '2011-06-15', 'DurationSeconds': 900, 'WebIdentityToken': grant['id_token']})
        report['requests'].append({'operation': 'AssumeRoleWithWebIdentity', 'node': endpoint,
                                   'method': 'POST', 'operation_id': uuid4().hex, 'path': '/',
                                   'status': response.status_code, 'request_id': response.headers.get('x-amz-request-id')})
        fields = ElementTree.fromstring(response.content).findall('.//{*}Credentials')
        require(len(fields) == 1, 'expected exactly one STS Credentials element')
        session = {name: fields[0].findtext('{*}' + key) for name, key in
                   [('aws_access_key_id', 'AccessKeyId'), ('aws_secret_access_key', 'SecretAccessKey'),
                    ('aws_session_token', 'SessionToken')]}
        require(all(session.values()), 'incomplete STS session')
        return session


def table_file(state):
    endpoint = state['endpoints'][0]
    with closing(fixture.catalog_for(endpoint, state)) as catalog:
        table = fixture.table_for(catalog, endpoint, state)
        files = list(table.scan().plan_files())
        require(len(files) == 1, 'expected one data file for IAM fixture')
        uri = urlsplit(files[0].file.file_path)
        require(uri.scheme == 's3' and uri.netloc == state['warehouse']
                and uri.path.startswith('/' + state['data_prefix']), 'unexpected Parquet location')
        with table.io.new_input(uri.geturl()).open() as stream:
            digest = sha256(stream.read()).digest()
        return uri.path[1:], digest


class Actor:
    def __init__(self, stack, state, endpoint, session, label, report):
        self.state = state
        self.endpoint = endpoint
        self.session = session
        self.label = label
        self.report = report
        self.stack = stack
        self.clients = {}

    def invoke(self, service, method, *, denied=False, expired=False, **params):
        if service not in self.clients:
            config = Config(connect_timeout=5, read_timeout=20, retries={'total_max_attempts': 1},
                            s3={'addressing_style': 'path'})
            self.clients[service] = self.stack.enter_context(closing(boto3.client(service, endpoint_url=self.endpoint,
                                region_name=self.state['region'], config=config, **self.session)))
        client = self.clients[service]
        observation = {'operation_id': uuid4().hex, 'operation': method, 'service': service, 'node': self.endpoint,
                       'actor': self.label, 'started_ns': time_ns()}

        def observe(request, **kwargs):
            observation.update(method=request.method, path=urlsplit(request.url).path)

        client.meta.events.register('before-send', observe)
        try:
            reply = getattr(client, method)(**params)
        except ClientError as exc:
            reply = exc.response
        finally:
            client.meta.events.unregister('before-send', observe)
            observation['finished_ns'] = time_ns()
        fixture.observe(observation, reply)
        self.report['requests'].append(observation)
        code = reply.get('Error', {}).get('Code')
        if expired:
            expected = (400, 'ExpiredToken')
        elif denied:
            expected = (403, 'AccessDenied' if service == 's3' else 'AccessDeniedException')
        else:
            expected = (200, None)
        require((observation['status'], code) == expected, f'{method} on {self.endpoint}: {http_observation(reply)}')
        return reply

    def s3(self, peer, writable=False, *, write=True):
        own = self.state
        acknowledged = own.setdefault('oidc_versions', [r['version_id'] for r in own['writes']])
        bucket = own['bucket']
        params = {'Bucket': bucket, 'Key': fixture.KEY}
        inventory = self.invoke('s3', 'list_objects_v2', Bucket=bucket)
        require(not inventory['IsTruncated'] and inventory['KeyCount'] == 1 and [r['Key'] for r in inventory['Contents']] == [fixture.KEY],
                'own object inventory differs')
        expected = fixture.body(own, 0)
        before = self.invoke('s3', 'get_object', **params)
        with closing(before['Body']) as stream:
            require(stream.read() == expected and before['VersionId'] == acknowledged[-1],
                    'own object contents or version differ')
        self.invoke('s3', 'list_objects_v2', Bucket=peer['bucket'], denied=True)
        self.invoke('s3', 'get_object', Bucket=peer['bucket'], Key=fixture.KEY, denied=True)
        if write:
            self.invoke('s3', 'delete_object', **params, denied=True)
            result = self.invoke('s3', 'put_object', **params, Body=expected if writable else b'read-only',
                                 denied=not writable)
            if writable:
                version = result.get('VersionId')
                require(isinstance(version, str) and version not in ('', 'null') and version not in acknowledged,
                        'missing or duplicate acknowledged S3 version')
                acknowledged.append(version)
            with closing(fixture.client('s3', self.endpoint, own)) as admin_client:
                after = admin_client.get_object(**params)
                with closing(after['Body']) as stream:
                    require(stream.read() == expected and after['VersionId'] == acknowledged[-1], 'unexpected S3 write effect')
                versions = admin_client.list_object_versions(Bucket=bucket, Prefix=fixture.KEY)
                entries = versions.get('Versions', [])
                require(not versions.get('DeleteMarkers') and versions.get('IsTruncated') is False
                        and len(entries) == len(acknowledged)
                        and all(v.get('Key') == fixture.KEY and v.get('VersionId') == version
                                and v.get('IsLatest') is (i == 0)
                                for i, (v, version) in enumerate(zip(entries, reversed(acknowledged), strict=True))),
                        'unexpected delete marker or S3 version history')
                self.report['requests'].append({'operation': 'verify_side_effects', 'method': 'GET',
                                                'operation_id': uuid4().hex, 'node': self.endpoint, 'actor': 'fixture-owner',
                                                'status': versions['ResponseMetadata']['HTTPStatusCode'],
                                                'request_id': versions['ResponseMetadata'].get('RequestId'),
                                                'version_changed': after['VersionId'] != before['VersionId'],
                                                'delete_markers': 0, 'versions': len(entries),
                                                'version_ids': list(acknowledged), 'current_version': after['VersionId'],
                                                'verified_sha256': sha256(expected).hexdigest()})

    def catalog(self, target, *, write=False, denied=False):
        path = f'/iceberg/v1/{target["warehouse"]}/namespaces/{target["namespace"]}/tables/events'
        body = None
        if write:
            body = {'identifier': {'namespace': [target['namespace']], 'name': 'events'},
                    'requirements': [{'type': 'assert-table-uuid', 'uuid': target['table_uuid']}],
                    'updates': [{'action': 'set-properties', 'updates': {'test-node': self.endpoint}}]}
        method = 'POST' if write else 'GET'
        reply = signed(self.endpoint, target['region'], method, path, actor=self.session, payload=body)
        self.report['requests'].append({'operation': method + ' table', 'node': self.endpoint, 'actor': self.label,
                                        'operation_id': uuid4().hex, 'method': method, 'path': path,
                                        'status': reply.status_code, 'request_id': reply.headers.get('x-amz-request-id')})
        require(reply.status_code == (403 if denied else 200), f'Iceberg {method}: {http_observation(reply)}')
        if denied:
            require(reply.json()['error']['type'] == 'ForbiddenException', 'unexpected Iceberg authorization error')
            return
        metadata = reply.json()['metadata']
        require(metadata['table-uuid'] == target['table_uuid']
                and metadata['current-snapshot-id'] == target['writes'][0]['snapshot_id'],
                'Iceberg returned another table or snapshot')
        return metadata['properties'].get('test-node')

    def services(self, peer, files, writable):
        own = self.state
        arn = buckets.bucket_arn(self.clients['s3'], own['warehouse'])
        details = self.invoke('s3tables', 'get_table_bucket', tableBucketARN=arn)
        require(details['arn'] == arn and details['name'] == own['warehouse'], 'table bucket identity differs')
        self.catalog(own)
        self.catalog(peer, denied=True)
        self.catalog(own, write=True, denied=not writable)
        require(self.catalog(own) == (self.endpoint if writable else None), 'unexpected metadata write effect')
        data_key, digest = files[own['run_id']]
        with closing(self.invoke('s3', 'get_object', Bucket=own['warehouse'], Key=data_key)['Body']) as stream:
            require(sha256(stream.read()).digest() == digest, 'Parquet byte digest differs')
        self.invoke('s3', 'get_object', Bucket=peer['warehouse'], Key=files[peer['run_id']][0], denied=True)
        target = fixture.vector_target(own)
        bucket = self.invoke('s3vectors', 'get_vector_bucket', vectorBucketName=own['vector_bucket'])['vectorBucket']
        require(bucket['vectorBucketArn'] == own['index_arn'].rsplit('/index/', 1)[0], 'wrong vector bucket')
        index = self.invoke('s3vectors', 'get_index', **target)['index']
        require(index['indexArn'] == own['index_arn'], 'wrong vector index')
        self.invoke('s3vectors', 'get_index', **fixture.vector_target(peer), denied=True)
        self.invoke('s3vectors', 'get_vectors', **fixture.vector_target(peer), keys=['left'], denied=True)
        changed = vector('left', [0.5, 0.5], self.endpoint)
        self.invoke('s3vectors', 'put_vectors', **target, vectors=[changed], denied=not writable)
        result = self.invoke('s3vectors', 'get_vectors', **target, keys=['left'], returnData=True, returnMetadata=True)
        check_vectors('OIDC GetVectors', result['vectors'], {'left': changed if writable else fixture.expected_vectors(0)[0]})
