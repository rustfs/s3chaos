"""Traverse changing bucket, upload and object inventories across direct endpoints."""

from contextlib import ExitStack

from protocol.cross_node import OWNER, SmokeFailure, require
from protocol.s3.fixture import checksum, etag, version


def bucket_pages(flow, prefix, expected, between=None):
    args, names, seen = {}, [], set()
    for i in range(len(expected) + 1):
        page = flow.call(i % 4, 'list_buckets', Prefix=prefix, MaxBuckets=5, **args)
        keys = page['names']
        require(len(keys) <= 5, 'bucket page too large')
        names.extend(keys)
        token = page.get('cursor_sha256')
        if not token:
            require(names == expected, 'missing, repeated or unrelated bucket name')
            return
        require(keys and token not in seen, 'bucket cursor did not advance')
        seen.add(token)
        args = {'ContinuationToken': flow.cursor if flow.calls is None else token}
        if not i and between:
            between()
    require(False, 'bucket traversal exceeded inventory')


def buckets(flow):
    prefix = flow.bucket + '-page-'
    owner = [{'Key': OWNER, 'Value': flow.bucket.removeprefix('qualification-')}]
    pending, attempted = {}, set()
    if flow.calls is None:
        flow.row['pending_buckets'] = pending
    else:
        # Older reports rely on the full ownership, delete and cross-node absence receipts below.
        require(flow.row.get('pending_buckets', {}) == {}, 'unresolved page bucket cleanup')

    def remove(i, bucket):
        # The between-page deletion also has an exit callback. Never retry an ambiguous deletion.
        if bucket in attempted:
            return
        attempted.add(bucket)
        require(flow.call(i, 'get_bucket_tagging', Bucket=bucket)['TagSet'] == owner, 'bucket owner changed')
        try:
            flow.call(i, 'delete_bucket', Bucket=bucket, expected=204)
        except SmokeFailure:
            if flow.calls is None and flow.nodes[i].local.record['outcome'] == 'rejected':
                pending[bucket] = 'failed'
            raise
        reply = flow.call((i + 1) % 4, 'head_bucket', Bucket=bucket, allow=(404,))
        if reply['http'] == 200:
            pending[bucket] = 'failed'
        require((reply['http'], reply['code']) == (404, '404'), 'page bucket deletion unconfirmed')
        del pending[bucket]

    with ExitStack() as cleanup:
        def create(i, bucket):
            flow.call(i, 'head_bucket', Bucket=bucket, error=(404, '404'))
            region = {} if flow.region == 'us-east-1' else {'CreateBucketConfiguration': {'LocationConstraint': flow.region}}
            pending[bucket] = 'unresolved'
            flow.call(i, 'create_bucket', Bucket=bucket, **region)

            @cleanup.push
            def release(exc_type, exc, traceback):
                try:
                    remove(i, bucket)
                except Exception:
                    # Preserve an earlier error or cancellation while recording every outstanding bucket.
                    if exc is None:
                        raise

            flow.call(i, 'put_bucket_tagging', Bucket=bucket, Tagging={'TagSet': owner})

        keys = [prefix + f'{i:03d}' for i in range(41)]
        for i, bucket in enumerate(keys):
            create(i % 4, bucket)
        bucket_pages(flow, prefix, keys)

        def mutate():
            remove(2, keys[-2])
            create(1, prefix + '100')

        current = keys[:-2] + [keys[-1], prefix + '100']
        bucket_pages(flow, prefix, current, mutate)
        bucket_pages(flow, prefix, current)
    final = flow.call(0, 'list_buckets', Prefix=prefix, MaxBuckets=5)
    pending.update(dict.fromkeys(attempted.intersection(final['names']), 'unresolved'))
    require(not pending and final['names'] == [] and not final.get('cursor_sha256'), 'page buckets left behind')
    return []


def upload_pages(flow, expected, between=None):
    args, seen, listing = {}, set(), []
    for i in range(len(expected) + 1):
        page = flow.call(i % 4, 'list_multipart_uploads', Prefix='task/', MaxUploads=7, **args)
        rows = page.get('Uploads', [])
        require(len(rows) <= 7 and isinstance(page['IsTruncated'], bool), 'wrong upload page metadata')
        listing.extend((r['Key'], r['UploadId']) for r in rows)
        if not page['IsTruncated']:
            require(listing == [(x['Key'], x['UploadId']) for x in expected], 'wrong upload inventory')
            return
        key, upload = page.get('NextKeyMarker'), page.get('NextUploadIdMarker')
        require(rows and key and (key, upload) not in seen, 'missing or repeated upload cursor')
        seen.add((key, upload))
        args = {'KeyMarker': key}
        if upload:
            args['UploadIdMarker'] = upload
        if not i and between:
            between()
    require(False, 'upload traversal exceeded inventory')


def uploads(flow):
    from protocol.s3.cycles import upload_start

    tasks = [upload_start(flow, f'task/{i:03d}', i % 4) for i in range(65)]
    require(len({task['UploadId'] for task in tasks}) == len(tasks), 'reused upload identity')
    upload_pages(flow, tasks)
    completing, aborted = tasks[-2:]
    content = b'completed between pages'
    first = flow.call(0, 'upload_part', **completing, PartNumber=1, Body=content, ChecksumSHA256=checksum(content))
    part = dict(PartNumber=1, ETag=etag(first), ChecksumSHA256=checksum(content))

    def mutate():
        flow.call(2, 'abort_multipart_upload', **aborted, expected=204)
        finished = flow.call(3, 'complete_multipart_upload', **completing, MultipartUpload={'Parts': [part]})
        flow.read(0, completing['Key'], content, tag=etag(finished))
        flow.call(1, 'get_object', Key=aborted['Key'], error=(404, 'NoSuchKey'))

    upload_pages(flow, tasks[:-2], mutate)
    upload_pages(flow, tasks[:-2])
    for i, task in enumerate(tasks[:-2]):
        flow.call(i % 4, 'abort_multipart_upload', **task, expected=204)
    upload_pages(flow, [])
    flow.call(0, 'delete_object', Key=completing['Key'], expected=204)
    flow.call(3, 'get_object', Key=completing['Key'], error=(404, 'NoSuchKey'))
    return []


def object_pages(flow, op, expected, between=None):
    args, seen, listing = {}, set(), []
    for i in range(len(expected) + 1):
        page = flow.call(i % len(flow.endpoints), op, Prefix='bulk/', MaxKeys=73, **args)
        rows = page.get('Contents', [])
        require(len(rows) <= 73 and isinstance(page['IsTruncated'], bool), 'wrong object page metadata')
        if op == 'list_objects_v2':
            require(page['KeyCount'] == len(rows), 'key count mismatch')
        listing.extend((r['Key'], etag(r), r['Size']) for r in rows)
        if not page['IsTruncated']:
            require('cursor_sha256' not in page and listing == sorted(expected.values()), 'wrong object page contents')
            return
        require(rows, 'empty non-terminal object page')
        if op == 'list_objects_v2':
            token = page['cursor_sha256']
            args = {'ContinuationToken': flow.cursor if flow.calls is None else token}
        else:
            token = page.get('NextMarker') or rows[-1]['Key']
            args = {'Marker': token}
        require(token and token not in seen, 'repeated object cursor')
        seen.add(token)
        if not i and between:
            between()
    require(False, 'object traversal exceeded inventory')


def history_pages(flow, expected):
    args, seen, listing = {}, set(), []
    for i in range(len(expected) + 1):
        page = flow.call(i % 4, 'list_object_versions', Prefix='bulk/', MaxKeys=67, **args)
        rows = [(item['Key'], item['VersionId'], marker, item['IsLatest'])
                for group, marker in [('Versions', False), ('DeleteMarkers', True)] for item in page.get(group, [])]
        require(len(rows) <= 67 and isinstance(page['IsTruncated'], bool), 'wrong history page metadata')
        listing.extend(rows)
        if not page['IsTruncated']:
            require(sorted(listing) == sorted(expected), 'paged history does not match writes and delete markers')
            return
        token = (page.get('NextKeyMarker'), page.get('NextVersionIdMarker'))
        require(rows and all(token) and token not in seen, 'missing or repeated version cursor')
        seen.add(token)
        args = dict(zip(('KeyMarker', 'VersionIdMarker'), token))
    require(False, 'history traversal exceeded inventory')


def objects(flow):
    from protocol.s3.cycles import enable_versions

    enable_versions(flow)
    keys = [f'bulk/{i:04d}' for i in range(1003)]
    latest, history = {}, []

    def write(i, key, generation):
        body = f'{key}/{generation}'.encode()
        entry = flow.call(i % 4, 'put_object', Key=key, Body=body)
        latest[key] = (key, etag(entry), len(body))
        return version(entry)

    replaced = keys[800:928]
    for i, key in enumerate(keys):
        history.append((key, write(i, key, 'original'), False, key not in replaced))
    object_pages(flow, 'list_objects', latest)

    def mutate():
        for start in range(0, len(replaced), 64):
            group = replaced[start:start + 64]
            removed = flow.call(2, 'delete_objects', Delete={'Objects': [{'Key': k} for k in group]})
            require(not removed.get('Errors') and sorted(x['Key'] for x in removed['Deleted']) == group,
                    'incomplete batch deletion')
            for item in removed['Deleted']:
                marker = item.get('DeleteMarkerVersionId')
                require(item.get('DeleteMarker') is True and marker and marker != 'null', 'missing delete marker')
                history.append((item['Key'], marker, True, False))
        for i, key in enumerate(replaced):
            identity = write(i, key, 'recreated')
            history.append((key, identity, False, True))
            flow.read((i + 1) % 4, key, f'{key}/recreated'.encode(), identity=identity)

    object_pages(flow, 'list_objects_v2', latest, mutate)
    object_pages(flow, 'list_objects', latest)
    object_pages(flow, 'list_objects_v2', latest)
    require(len({row[:2] for row in history}) == len(history), 'duplicate history identity')
    history_pages(flow, history)
    return [[key, identity] for key, identity, _, _ in history]


def run(flow, step):
    require(len(flow.endpoints) == 4, 'page-cycle requires four direct nodes')
    return {'buckets': buckets, 'uploads': uploads, 'objects': objects}[step](flow)
