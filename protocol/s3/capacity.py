"""Run storage exhaustion checks only in an empty, small and private tmpfs mount."""

from contextlib import contextmanager
import os
from pathlib import Path
import re

from protocol.cross_node import require
from protocol.s3 import restart
from protocol.s3.cycles import Flow
from protocol.s3.fixture import version


LIMIT = 256 << 20
CASE = 'space-cycle'
KEYS = ('occupied', 'copy', 'source', 'multipart')
DATA = b'preserved'
REPLACE = b'new payload' * 4096


def capacity(path):
    stats = os.statvfs(path)
    return stats.f_blocks * stats.f_frsize, stats.f_bavail * stats.f_frsize


def scratch():
    root = Path(os.environ['S3CHAOS_CAPACITY_ROOT'])
    require(root.is_absolute() and root.resolve(strict=True) == root and not any(root.iterdir()),
            'an empty dedicated scratch mount is required')
    require(os.readlink('/proc/self/ns/mnt') != os.readlink('/proc/1/ns/mnt'), 'use a private mount namespace')
    mounts = Path('/proc/self/mountinfo').read_text().splitlines()
    records = [row for row in mounts if row.split()[4] == str(root)]
    require(len(records) == 1 and ' - tmpfs ' in records[0] and records[0].split()[3] == '/'
            and ' shared:' not in records[0] and root.name == 's3chaos-scratch', 'expected private s3chaos-scratch tmpfs')
    device = records[0].split()[2]
    require(sum(line.split()[2] == device for line in mounts) == 1, 'scratch device has another mount point')
    size, free = capacity(root)
    require(32 << 20 <= size <= LIMIT and free == size, 'expected a dedicated empty tmpfs of 32 to 256 MiB')
    return root


@contextmanager
def private(args, result):
    root = scratch()
    with restart.private(args, result, temp_parent=root) as host:
        yield host


@contextmanager
def exhaust(flow):
    if not flow.nodes:
        yield
    else:
        host = flow.host
        total, available = capacity(host.root)
        require(total <= LIMIT and available > 0 and all(d.stat().st_dev == host.root.stat().st_dev for d in host.disks),
                'unexpected scratch capacity or drive')
        flow.row['total'] = total
        with (host.root / 'reserved').open('xb') as handle:
            try:
                os.posix_fallocate(handle.fileno(), 0, available)
                flow.row['during'] = capacity(host.root)[1]
                require(flow.row['during'] == 0, 'storage exhaustion not observed')
                yield
            finally:
                handle.truncate(0)
                flow.row['after'] = capacity(host.root)[1]
    require(all(type(flow.row[key]) is int for key in ('total', 'during', 'after'))
            and 32 << 20 <= flow.row['total'] <= LIMIT and flow.row['during'] == 0
            and 0 < flow.row['after'] <= flow.row['total'], 'missing capacity evidence')


def exercise(flow):
    flow.call(0, 'put_bucket_versioning', VersioningConfiguration={'Status': 'Enabled'})
    require(flow.call(0, 'get_bucket_versioning')['Status'] == 'Enabled', 'versioning disabled')
    existing = {}
    for key in KEYS:
        body = REPLACE if key == 'source' else DATA
        existing[key] = version(flow.call(0, 'put_object', Key=key, Body=body))
    task = flow.call(0, 'create_multipart_upload', Key='multipart')['UploadId']
    first = b'a' * (5 << 20)
    part = flow.call(0, 'upload_part', Key='multipart', UploadId=task, PartNumber=1, Body=first)
    parts = {'Parts': [{'PartNumber': 1, 'ETag': part['ETag']}]}
    operations = [
        ('put_object', dict(Key='new', Body=REPLACE)),
        ('put_object', dict(Key='occupied', Body=REPLACE)),
        ('copy_object', dict(Key='copy', CopySource={'Bucket': flow.bucket, 'Key': 'source'})),
        ('create_multipart_upload', dict(Key='failed-init')),
        ('upload_part', dict(Key='multipart', UploadId=task, PartNumber=2, Body=REPLACE)),
        ('complete_multipart_upload', dict(Key='multipart', UploadId=task, MultipartUpload=parts)),
    ]
    with exhaust(flow):
        for op, params in operations:
            error = ((500, 'InternalError') if op == 'complete_multipart_upload'
                     else (503, 'ServiceUnavailable'))
            flow.call(0, op, error=error, **params)
    flow.call(0, 'get_object', Key='new', error=(404, 'NoSuchKey'))
    rows = flow.call(0, 'list_object_versions')
    require(not rows['IsTruncated'] and not rows.get('DeleteMarkers') and
            sorted((r['Key'], version(r)) for r in rows['Versions']) == sorted(existing.items()),
            'failed writes changed object history')
    for key in KEYS:
        flow.read(0, key, REPLACE if key == 'source' else DATA, identity=existing[key])
    uploads = flow.call(0, 'list_multipart_uploads')
    require(not uploads['IsTruncated'] and uploads['Uploads'] == [{'Key': 'multipart', 'UploadId': task}],
            'missing upload or unexpected new upload')
    saved = flow.call(0, 'list_parts', Key='multipart', UploadId=task)
    require(not saved['IsTruncated'] and len(saved['Parts']) == 1 and saved['Parts'][0]['ETag'] == part['ETag'],
            'an acknowledged part was changed')
    retried = flow.call(0, 'create_multipart_upload', Key='failed-init')['UploadId']
    require(retried and retried != task, 'retry reused the active upload')
    flow.call(0, 'abort_multipart_upload', Key='failed-init', UploadId=retried, expected=204)
    second = flow.call(0, 'upload_part', Key='multipart', UploadId=task, PartNumber=2, Body=REPLACE)
    parts = {'Parts': [*parts['Parts'], {'PartNumber': 2, 'ETag': second['ETag']}]}
    completed = version(flow.call(0, 'complete_multipart_upload', Key='multipart', UploadId=task, MultipartUpload=parts))
    flow.read(0, 'multipart', first + REPLACE, identity=completed)
    written = version(flow.call(0, 'put_object', Key='new', Body=REPLACE))
    flow.read(0, 'new', REPLACE, identity=written)
    return [[k, v] for k, v in existing.items()] + [['multipart', completed], ['new', written]]


def run(nodes, args, check):
    with check('space-cycle/full') as row:
        flow = Flow([nodes[0].endpoint], nodes[0].bucket, row, nodes=nodes)
        flow.host = args.host
        row['inventory'] = exercise(flow)


def validate(data, row, calls):
    flow = Flow(data['endpoints'], data['bucket'], row, calls=calls)
    return (data['bucket'] == 'qualification-' + data['run_id'] and row['inventory'] == exercise(flow)
            and next(flow.calls, None) is None)


def private_process(data, calls):
    process, = data['processes']
    return (len(data['endpoints']) == 1 and re.fullmatch(r'http://127\.0\.0\.1:[1-9][0-9]{0,4}', data['endpoints'][0])
            and re.fullmatch('[a-f0-9]{64}', data['binary_sha256']) and data['private_disks_removed'] is True
            and process['returncode'] == 0 and 0 < process['start_ns'] < process['ready_ns'] <= calls[0]['sent_ns']
            and calls[-1]['finished_ns'] < process['stopped_ns'])
