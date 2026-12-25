"""Verify a reused bucket and key through an actual expiry pass and a member restart."""

from datetime import datetime
import time

from protocol.cross_node import OWNER, SmokeFailure, require
from protocol.s3 import accounts, member, restart
from protocol.s3.protection import ABSENT, DENIED


CASE = 'recreate-cycle'
DOMAIN = 'website.qualification.test'
SETTINGS = {
    'RUSTFS_WEBSITE_DOMAINS': DOMAIN,
    'RUSTFS_SCANNER_ENABLED': 'true', 'RUSTFS_SCANNER_CYCLE': '1', 'RUSTFS_SCANNER_START_DELAY_SECS': '0',
    'RUSTFS_ILM_DEBUG_DAY_SECS': '4', 'RUSTFS_ILM_PROCESS_TIME': '1',
    'RUSTFS_API_STALE_UPLOADS_CLEANUP_INTERVAL': '1s',
}
EXPIRY = {'ID': 'expired', 'Filter': {'Prefix': 'retired/'}, 'Status': 'Enabled', 'Expiration': {'Days': 2}}


def private(args, result):
    return restart.private(args, result, SETTINGS, host_factory=member.Cluster)


def grant(flow, node, bucket, names):
    from protocol.s3.cycles import canonical

    resources = [f'arn:aws:s3:::{bucket}/{key}' for key in names]
    stmt = dict(Principal='*', Effect='Allow', Action='s3:GetObject', Resource=resources)
    policy = canonical({'Version': '2012-10-17', 'Statement': [stmt]})
    flow.call(node, 'put_bucket_policy', Bucket=bucket, Policy=policy, expected=204)
    return [dict(effect='Allow', actions=['s3:GetObject'], resources=sorted(resources))]


def recreate(flow, peer):
    flow.call(0, 'get_bucket_location', Bucket=peer, error=(404, 'NoSuchBucket'))
    flow.call(0, 'create_bucket', Bucket=peer)
    accounts.claim(flow, peer)
    grant(flow, 0, peer, ['retired/item'])
    rule = dict(EXPIRY, AbortIncompleteMultipartUpload={'DaysAfterInitiation': 1})
    flow.call(0, 'put_bucket_lifecycle_configuration', Bucket=peer, LifecycleConfiguration={'Rules': [rule]})
    target = dict(Key='retired/item', Bucket=peer)
    flow.call(1, 'put_object', **target, Body=b'original')
    flow.read(2, target['Key'], b'original', Bucket=peer, anonymous=True)
    old = flow.call(0, 'create_multipart_upload', **target)['UploadId']
    flow.call(0, 'upload_part', **target, PartNumber=1, UploadId=old, Body=b'old part')
    flow.call(1, 'abort_multipart_upload', **target, UploadId=old, expected=204)
    flow.call(1, 'delete_object', **target, expected=204)
    flow.call(0, 'delete_bucket', Bucket=peer, expected=204)
    flow.call(1, 'get_bucket_location', Bucket=peer, error=(404, 'NoSuchBucket'))
    flow.call(2, 'create_bucket', Bucket=peer)
    flow.call(2, 'get_bucket_tagging', Bucket=peer, error=(404, 'NoSuchTagSet'))
    flow.call(2, 'get_bucket_policy', Bucket=peer, error=(404, 'NoSuchBucketPolicy'))
    flow.call(2, 'get_bucket_lifecycle_configuration', Bucket=peer, error=(404, 'NoSuchLifecycleConfiguration'))
    accounts.claim(flow, peer)
    flow.call(2, 'put_object', **target, Body=b'recreated')
    flow.call(2, 'put_object', Bucket=peer, Key='public', Body=b'fresh')
    new = flow.call(2, 'create_multipart_upload', **target)['UploadId']
    flow.call(2, 'upload_part', **target, UploadId=new, PartNumber=1, Body=b'new part')
    require(old != new, 'recreated upload reused an old ID')
    policy = grant(flow, 2, peer, ['public'])
    return target, old, new, policy


def restored(flow, peer, state):
    from protocol.s3.fixture import checksum

    target, old, new, policy = state
    owner = [{'Key': OWNER, 'Value': flow.bucket.removeprefix('qualification-')}]
    for i in flow.indices:
        require(flow.call(i, 'get_bucket_tagging', Bucket=peer)['TagSet'] == owner, 'wrong new bucket ownership')
        require(flow.call(i, 'get_bucket_policy', Bucket=peer)['statements'] == policy, 'recreated policy changed')
        flow.call(i, 'get_bucket_lifecycle_configuration', Bucket=peer, error=(404, 'NoSuchLifecycleConfiguration'))
        flow.call(i, 'get_object', **target, anonymous=True, error=DENIED)
        flow.read(i, target['Key'], b'recreated', Bucket=peer)
        flow.read(i, 'public', b'fresh', Bucket=peer, anonymous=True)
        flow.call(i, 'list_parts', **target, UploadId=old, error=(404, 'NoSuchUpload'))
        part = flow.call(i, 'get_part', **target, UploadId=new, PartNumber=1)
        require(part['ContentLength'] == len(b'new part') and part['body_sha256'] == checksum(b'new part'),
                'new staged part changed during cleanup')
        page = flow.call(i, 'list_multipart_uploads', Bucket=peer)
        require(page['IsTruncated'] is False and page['Uploads'] == [{'Key': target['Key'], 'UploadId': new}],
                'wrong upload inventory on recreated bucket')
    flow.call(0, 'abort_multipart_upload', **target, UploadId=new, expected=204)
    flow.call(0, 'delete_bucket_policy', Bucket=peer, expected=204)
    for name in (target['Key'], 'public'):
        flow.call(0, 'delete_object', Bucket=peer, Key=name, expected=204)
    flow.call(0, 'delete_bucket', Bucket=peer, expected=204)
    flow.call(0, 'get_bucket_location', Bucket=peer, error=(404, 'NoSuchBucket'))


def verify_expiry(flow, modified):
    # Expiry of a known control proves that a complete cleanup interval has elapsed.
    for _ in range(121):
        record = flow.call(0, 'get_object', Key='retired/control', allow=(404,))
        if record['http'] == 404:
            require(record['code'] == 'NoSuchKey', 'wrong expiry error')
            break
        if flow.calls is None:
            time.sleep(.5)
    else:
        require(False, 'control object did not expire')
    for i in flow.indices:
        rule, = flow.call(i, 'get_bucket_lifecycle_configuration')['Rules']
        require(all(rule.get(k) == v for k, v in EXPIRY.items()), 'wrong lifecycle rule on peer')
        flow.call(i, 'get_object', Key='retired/control', error=ABSENT)
        flow.read(i, 'same', b'replacement')
        current = flow.read(i, 'sentinel', b'worker active')
        require(datetime.fromisoformat(current['LastModified']) >= modified, 'sentinel preceded recreation')


def pages(flow, configuration):
    from protocol.s3.cycles import WEBSITE, website_read

    stale = []
    for i in flow.indices:
        saved = flow.call(i, 'get_bucket_website', allow=(404,))
        flow.read(i, 'index.html', WEBSITE['index.html'])
        flow.read(i, 'new.html', WEBSITE['new.html'])
        try:
            website_read(flow, i, '/', 200, WEBSITE['new.html'])
        except SmokeFailure:
            stale.append(i + 1)
        if any(saved.get(k) != v for k, v in configuration.items()) and i + 1 not in stale:
            stale.append(i + 1)
    require(not stale, f'website or home differs after member restart on nodes {stale}')


def run(flow, step):
    from protocol.s3.cycles import WEBSITE, website_read

    require(len(flow.endpoints) == 4 and step == 'recreated', 'private four-node deployment required')
    if flow.calls is None:
        flow.row.update(domain=DOMAIN, settings=flow.host.settings)
    require(flow.row['domain'] == DOMAIN and flow.row['settings'] == SETTINGS, 'wrong website or scanner settings')
    peer = flow.bucket + '-retired'
    state = recreate(flow, peer)
    for key, body in WEBSITE.items():
        flow.call(3, 'put_object', Key=key, Body=body)
    grant(flow, 3, flow.bucket, ['index.html', 'new.html', 'error.html'])
    original = {'IndexDocument': {'Suffix': 'index.html'}, 'ErrorDocument': {'Key': 'error.html'}}
    updated = dict(original, IndexDocument={'Suffix': 'new.html'})
    flow.call(3, 'put_bucket_website', WebsiteConfiguration=original)
    website_read(flow, 3, '/', 200, WEBSITE['index.html'])
    flow.call(3, 'put_bucket_website', WebsiteConfiguration=updated)
    website_read(flow, 3, '/', 200, WEBSITE['new.html'])
    flow.call(0, 'put_object', Key='same', Body=b'before')
    flow.call(1, 'delete_object', Key='same', expected=204)
    flow.call(2, 'put_object', Key='same', Body=b'replacement')
    modified = datetime.fromisoformat(flow.read(0, 'same', b'replacement')['LastModified'])
    flow.call(0, 'put_bucket_lifecycle_configuration', LifecycleConfiguration={'Rules': [EXPIRY]})
    flow.call(1, 'put_object', Key='retired/control', Body=b'expire')
    flow.read(2, 'retired/control', b'expire')
    if flow.calls is None:
        flow.row['before_loss'] = flow.host.result['requests']
        flow.row['stopped_ns'] = flow.host.shutdown_peer()
    try:
        require(flow.previous < flow.row['stopped_ns'] and flow.row['before_loss'] == flow.row['request_start'] + flow.count,
                'wrong interruption boundary')
        flow.previous = flow.row['stopped_ns']
        flow.call(1, 'put_object', Key='sentinel', Body=b'worker active')
        flow.read(0, 'sentinel', b'worker active')
    finally:
        if flow.calls is None:
            flow.row['after_recovery'] = flow.host.result['requests']
            flow.host.recover()
    require(flow.row['after_recovery'] == flow.row['request_start'] + flow.count, 'wrong recovery boundary')
    verify_expiry(flow, modified)
    restored(flow, peer, state)
    try:
        pages(flow, updated)
    finally:
        flow.call(0, 'delete_bucket_policy', expected=204)
    return [[key, 'null'] for key in [*WEBSITE, 'same', 'sentinel']]
