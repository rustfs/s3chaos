"""Exchange private objects between a presigned form, AWS CLI, rclone and boto3."""

import os
import re
import subprocess
from time import monotonic_ns
from urllib.parse import urlsplit

from protocol.cross_node import origins, require
from protocol.s3 import external
from protocol.s3.cycles import DENIED, Flow, signed_request
from protocol.s3.evidence import cleanup_receipts
from protocol.s3.fixture import checksum


CASE = 's3-interoperability'
SOURCE, COPY = 'source.bin', 'copy.bin'


def invoke(client, endpoint, region, bucket, operation, key, source):
    # Only the selected credentials enter the child. Never persist CLI diagnostics or signed fields.
    env = {k: os.environ[k] for k in ('PATH', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY',
                                      'AWS_SESSION_TOKEN', 'AWS_CA_BUNDLE') if k in os.environ}
    env.update(AWS_DEFAULT_REGION=region, AWS_REGION=region, AWS_EC2_METADATA_DISABLED='true',
               AWS_MAX_ATTEMPTS='1', AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
               AWS_PAGER='')
    if client == 'aws':
        command = ['aws', '--endpoint-url', endpoint, 's3api', operation, '--bucket', bucket, '--key', key]
        if source:
            command.extend(['--copy-source', f'{bucket}/{source}'])
    else:
        env.update(RCLONE_CONFIG_TRIAL_TYPE='s3', RCLONE_CONFIG_TRIAL_PROVIDER='Other',
                   RCLONE_CONFIG_TRIAL_ENDPOINT=endpoint, RCLONE_CONFIG_TRIAL_REGION=region,
                   RCLONE_CONFIG_TRIAL_ENV_AUTH='true', RCLONE_CONFIG_TRIAL_NO_CHECK_BUCKET='true')
        command = ['rclone', '--config', os.devnull, '--retries', '1', '--low-level-retries', '1']
        ca = env.pop('AWS_CA_BUNDLE', None)
        if ca:
            command.extend(['--ca-cert', os.path.abspath(ca)])
        command.extend([operation, f'trial:{bucket}/{key}'])
    return subprocess.run(command, env=env, timeout=90, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if operation == 'cat' else subprocess.DEVNULL)


def cli(flow, operation, key, *, source=None, body=None):
    client, index = ('aws', 1) if operation in ('copy-object', 'delete-object') else ('rclone', 2)
    endpoint = flow.endpoints[index]
    expected = dict(client=client, endpoint=endpoint, operation=operation, bucket=flow.bucket, key=key, source=source)
    if flow.calls is None:
        probe = dict(expected, sent_ns=monotonic_ns())
        flow.row.setdefault('probes', []).append(probe)
        result = invoke(client, endpoint, flow.nodes[index].client.meta.region_name, flow.bucket, operation, key, source)
        probe.update(finished_ns=monotonic_ns(), exit_code=result.returncode)
        if body is not None and result.returncode == 0:
            probe['body_sha256'] = checksum(result.stdout)
    else:
        probe = next(flow.probes)
    if body is not None:
        expected['body_sha256'] = checksum(body)
    require(probe == dict(expected, exit_code=0, sent_ns=probe['sent_ns'], finished_ns=probe['finished_ns'])
            and flow.previous <= probe['sent_ns'] < probe['finished_ns'], f'{client} {operation} failed or data differs')
    flow.previous = probe['finished_ns']


def exercise(flow):
    original = flow.bucket.encode() + bytes(range(256))
    replacement = b'replaced\x00' + original
    signed_request(flow, 'POST', SOURCE, original)
    cli(flow, 'copy-object', COPY, source=SOURCE)
    cli(flow, 'cat', COPY, body=original)
    flow.read(3, SOURCE, original)
    flow.call(3, 'put_object', Key=SOURCE, Body=replacement)
    cli(flow, 'cat', SOURCE, body=replacement)
    cli(flow, 'delete-object', SOURCE)
    for i in flow.indices:
        flow.call(i, 'get_object', Key=SOURCE, error=(404, 'NoSuchKey'))
        flow.read(i, COPY, original)
        flow.call(i, 'get_object', Key=COPY, anonymous=True, error=DENIED)
    cli(flow, 'deletefile', COPY)
    for i in flow.indices:
        flow.call(i, 'get_object', Key=COPY, error=(404, 'NoSuchKey'))
        page = flow.call(i, 'list_objects_v2')
        require(page['IsTruncated'] is False and page['KeyCount'] == 0 and not page.get('Contents'),
                'unexpected objects after CLI deletions')


def verify(directory):
    external.verify(directory, validate)


def validate(data, history):
    row, = data['checks']
    run_id = data['run_id']
    require(data['status'] == data['cleanup'] == row['status'] == 'passed' and data['case'] == CASE
            and re.fullmatch('[a-f0-9]{32}', run_id)
            and data['bucket'] == 'qualification-' + run_id and origins(data['endpoints']) == data['endpoints']
            and data['requests'] == len(history) and row['name'] == 'interoperability/exchange'
            and row['request_start'] == 3 and row['request_end'] == len(history) - 5, 'invalid interoperability run')
    for r in history:
        require(r['run_id'] == run_id and r['case'] == CASE and r['retries'] == 0 and 'exception' not in r
                and r['host'] == urlsplit(r['endpoint']).netloc and r['sent_ns'] <= r['finished_ns']
                and r['http_status'] in r['expected_status']
                and r['outcome'] == ('acknowledged' if r['http_status'] < 300 else 'rejected')
                and (r['code'] is None) == (r['http_status'] < 300), 'invalid request receipt')
    for field in ('request_id', 'operation_id'):
        ids = [r[field] for r in history]
        require(all(ids) and len(set(ids)) == len(ids), f'missing or reused {field}')
    owner = [checksum(run_id.encode())]
    require(history[2]['owner_sha256'] == history[-5]['owner_sha256'] == owner
            and history[-4]['response'] == history[-3]['response'] == {'IsTruncated': False, 'entries': 0}
            and cleanup_receipts(dict(data, case='secondary', keys=[], reused=False), history),
            'invalid bucket ownership or cleanup evidence')
    flow = Flow(data['endpoints'], data['bucket'], row, calls=history[3:-5])
    flow.previous = history[2]['finished_ns']
    require(flow.previous <= history[3]['issued_ns'] <= history[3]['sent_ns'], 'invalid form issuance time')
    exercise(flow)
    require(flow.previous <= history[-5]['sent_ns'] and not list(flow.calls) and not list(flow.probes),
            'unexpected request or command order')


def run(output):
    return external.run(output, CASE, 'interoperability/exchange', 4, exercise, validate)


if __name__ == '__main__':
    raise SystemExit(external.main(__doc__, run, validate))
