"""SDK and command-line interoperability with an independent boto3 readback."""

import base64
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic_ns
from urllib.parse import quote, urlsplit
from uuid import uuid4

from protocol.cross_node import require
from protocol.data_smoke import now
from protocol.s3.fixture import Node, checksum, read


def virtual(nodes, args, check):
    first = nodes[0]
    with check('virtual/round-trip') as evidence:
        hosted = Node(first.endpoint, first.bucket, args.region, first.log, style='virtual')
        with closing(hosted.client):
            key, body = 'style/data', b'virtual'
            hosted.call('put_object', Key=key, Body=body)
            expected = f'{first.bucket}.{urlsplit(first.endpoint).netloc}'
            require(hosted.local.record['host'] == expected and hosted.local.record['path'] == '/' + key,
                    'client did not use the requested virtual host')
            read(first.call('get_object', Key=key), body)
            require(first.local.record['host'] == urlsplit(first.endpoint).netloc
                    and first.local.record['path'] == f'/{first.bucket}/{key}', 'client did not use path style')
            first.call('put_object', Key=key, Body=b'path')
            read(hosted.call('get_object', Key=key), b'path')
            evidence['host'] = expected


def presign(nodes, args, check):
    import requests
    first = nodes[0]

    def request(method, url, code, *, metadata=None, **options):
        start = monotonic_ns()
        record = {'operation_id': uuid4().hex, 'operation': 'presigned', 'endpoint': first.endpoint,
                  'started_at': now(), 'method': method, 'path': urlsplit(url).path,
                  'expected_status': [code], 'outcome': 'unknown', 'retries': 0}
        if metadata:
            record.update(metadata)
        try:
            require(urlsplit(url).netloc == urlsplit(first.endpoint).netloc, 'unexpected presigned URL origin')
            if method in ('POST', 'PUT'):
                payload = options['data'] if method == 'PUT' else options['files']['file'][1]
                record['body_sha256'] = checksum(payload)
                first.log({**record, 'event': 'intent'})
            with requests.request(method, url, allow_redirects=False, timeout=(5, 30), **options) as reply:
                record.update(http_status=reply.status_code, request_id=reply.headers.get('x-amz-request-id'))
                require(reply.status_code == code and record['request_id'], 'presigned response status or request ID')
                record['outcome'] = 'acknowledged'
                return reply.content
        finally:
            record.update(finished_at=now(), elapsed_ms=(monotonic_ns() - start) / 1e6)
            first.log(record)

    with check('presign/url'):
        params = {'Bucket': first.bucket, 'Key': 'signed/空间 +?#%'}
        body = b'signed bytes'
        put = first.client.generate_presigned_url('put_object', Params=params, ExpiresIn=120)
        request('PUT', put, 200, data=body)
        get = first.client.generate_presigned_url('get_object', Params=params, ExpiresIn=120)
        require(request('GET', get, 200) == body, 'presigned download mismatch')
        read(nodes[-1].call('get_object', Key=params['Key']), body)
    with check('presign/post'):
        key, body = 'form/upload.txt', b'form payload'
        post = first.client.generate_presigned_post(Bucket=first.bucket, Key=key, ExpiresIn=120,
                                                     Fields={'success_action_status': '204'},
                                                     Conditions=[{'success_action_status': '204'}])
        request('POST', post['url'], 204, data=post['fields'], files={'file': ('upload.txt', body)})
        read(nodes[-1].call('get_object', Key=key), body)
    with check('presign/post-aged') as evidence:
        # Regression (rustfs/rustfs#10856): a SigV4 POST form signed >15m ago with an unexpired
        # policy must still upload on node 0 and be readable on peer node -1.
        key, body = 'form/aged-upload.txt', b'aged form payload'
        creds = first.client._request_signer._credentials.get_frozen_credentials()
        signed_at = datetime.now(timezone.utc) - timedelta(minutes=30)
        amz_date = signed_at.strftime('%Y%m%dT%H%M%SZ')
        signed_iso = signed_at.strftime('%Y-%m-%dT%H:%M:%SZ')
        expiration = (signed_at + timedelta(hours=2)).strftime('%Y-%m-%dT%H:%M:%SZ')
        day = amz_date[:8]
        credential = f'{creds.access_key}/{day}/{args.region}/s3/aws4_request'
        conditions = [
            {'bucket': first.bucket},
            {'key': key},
            {'success_action_status': '204'},
            {'x-amz-algorithm': 'AWS4-HMAC-SHA256'},
            {'x-amz-credential': credential},
            {'x-amz-date': amz_date},
        ]
        if creds.token:
            conditions.append({'x-amz-security-token': creds.token})
        policy_doc = {
            'expiration': expiration,
            'conditions': conditions,
        }
        policy_b64 = base64.b64encode(json.dumps(policy_doc, separators=(',', ':')).encode('utf-8')).decode('ascii')
        signing_key = ('AWS4' + creds.secret_key).encode('utf-8')
        for part in (day, args.region, 's3', 'aws4_request'):
            signing_key = hmac.new(signing_key, part.encode('utf-8'), hashlib.sha256).digest()
        signature = hmac.new(signing_key, policy_b64.encode('ascii'), hashlib.sha256).hexdigest()
        fields = {
            'key': key,
            'success_action_status': '204',
            'policy': policy_b64,
            'x-amz-algorithm': 'AWS4-HMAC-SHA256',
            'x-amz-credential': credential,
            'x-amz-date': amz_date,
            'x-amz-signature': signature,
        }
        if creds.token:
            fields['x-amz-security-token'] = creds.token
        meta = {'key': key, 'signed_at': signed_iso, 'policy_expiration': expiration}
        evidence.update(meta)
        request('POST', f'{first.endpoint}/{first.bucket}', 204, metadata=meta,
                data=fields, files={'file': ('aged-upload.txt', body)})
        read(nodes[-1].call('get_object', Key=key), body)


def select(nodes, args, check):
    with check('select/csv') as evidence:
        nodes[0].call('put_object', Key='input.csv', Body=b'id,name\n1,first\n2,second\n3,third\n')
        response = nodes[-1].call('select_object_content', Key='input.csv',
                                  ExpressionType='SQL', Expression='SELECT * FROM S3Object WHERE id > 1',
                                  InputSerialization={'CSV': {'FileHeaderInfo': 'USE'}},
                                  OutputSerialization={'CSV': {}})
        payload = bytearray()
        events = []
        with closing(response['Payload']) as stream:
            for event in stream:
                events.extend(event)
                if 'Records' in event:
                    payload.extend(event['Records']['Payload'])
        require(events and events[-1] == 'End' and events.count('End') == 1, 'incomplete Select event stream')
        require(payload.splitlines() == [b'2,second', b'3,third'], 'incorrect Select rows')
        evidence.update(events=events, rows=2)


CLIENTS = ('aws', 'mc', 'rclone', 'go', 'java', 'javascript')


def external(nodes, args, check):
    first = nodes[0]
    folder = Path(__file__).with_name('sdk')
    selected = os.environ.get('S3CHAOS_CLIENTS', ','.join(CLIENTS)).split(',')
    require(set(selected) <= set(CLIENTS) and len(set(selected)) == len(selected), 'invalid S3CHAOS_CLIENTS')
    for client in selected:
        with check('clients/' + client) as evidence, TemporaryDirectory() as tmp:
            key = f'interoperability/{client}'
            data = f'{first.bucket}/{client}/payload'.encode()
            path = Path(tmp) / 'payload'
            path.write_bytes(data)
            env = dict(os.environ, AWS_MAX_ATTEMPTS='1', AWS_DEFAULT_REGION=args.region, AWS_REGION=args.region,
                       AWS_EC2_METADATA_DISABLED='true')
            dest = f'{first.bucket}/{key}'
            if client == 'aws':
                command = ['aws', '--endpoint-url', first.endpoint, 's3api', 'put-object',
                           '--bucket', first.bucket, '--key', key, '--body', str(path)]
            elif client == 'mc':
                require(not env.get('AWS_SESSION_TOKEN'), 'mc case requires dedicated non-session test credentials')
                url = urlsplit(first.endpoint)
                auth = ':'.join(quote(env[k], safe='') for k in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY'))
                env['MC_HOST_trial'] = f'{url.scheme}://{auth}@{url.netloc}'
                command = ['mc', '--config-dir', tmp, 'cp', str(path), f'trial/{dest}']
            elif client == 'rclone':
                env.update(RCLONE_CONFIG_TRIAL_TYPE='s3', RCLONE_CONFIG_TRIAL_PROVIDER='Other',
                           RCLONE_CONFIG_TRIAL_ENDPOINT=first.endpoint, RCLONE_CONFIG_TRIAL_ENV_AUTH='true',
                           RCLONE_CONFIG_TRIAL_REGION=args.region, RCLONE_CONFIG_TRIAL_NO_CHECK_BUCKET='true')
                # rclone supplies its own HTTP transport. Pass the CA through that transport.
                ca = env.pop('AWS_CA_BUNDLE', None)
                command = ['rclone', '--config', os.devnull, '--retries', '1', '--low-level-retries', '1']
                if ca:
                    command.extend(['--ca-cert', os.path.abspath(ca)])
                command.extend(['copyto', str(path), f'trial:{dest}'])
            else:
                command = {'go': ['go', 'run', '.'], 'java': ['jbang', 'Put.java'],
                           'javascript': ['node', 'put.mjs']}[client] + [first.endpoint, first.bucket, key, str(path)]
            evidence.update(client=client, sha256=checksum(data))
            result = subprocess.run(command, cwd=folder, env=env, timeout=120,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            evidence['exit_code'] = result.returncode
            require(result.returncode == 0, f'{client} upload exited {result.returncode}')
            for node in nodes:
                read(node.call('get_object', Key=key), data)
