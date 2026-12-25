"""Hold two independently owned buckets open and compare their settings and objects."""

from protocol.cross_node import OWNER, require
from protocol.s3.fixture import etag


def configuration(flow, peer):
    settings = {}
    for i, bucket in enumerate((flow.bucket, peer)):
        name = ('main', 'peer')[i]
        rules = [{'AllowedMethods': ['GET'], 'AllowedOrigins': [f'https://{name}.qualification.test']}]
        website = {'IndexDocument': {'Suffix': name + '.html'}}
        payment = ('BucketOwner', 'Requester')[i]
        public = {'BlockPublicAcls': bool(i), 'IgnorePublicAcls': True, 'BlockPublicPolicy': True,
                  'RestrictPublicBuckets': True}
        expiration = {'ID': 'temporary', 'Status': 'Enabled', 'Filter': {'Prefix': f'{name}/'},
                      'Expiration': {'Days': 10 + i}}
        settings[bucket] = (rules, website, payment, public, expiration)
        flow.call(0, 'put_bucket_cors', Bucket=bucket, CORSConfiguration={'CORSRules': rules})
        flow.call(0, 'put_public_access_block', Bucket=bucket, PublicAccessBlockConfiguration=public)
        flow.call(0, 'put_bucket_lifecycle_configuration', Bucket=bucket, LifecycleConfiguration={'Rules': [expiration]})
        flow.call(0, 'put_bucket_website', Bucket=bucket, WebsiteConfiguration=website)
        flow.call(0, 'put_bucket_request_payment', Bucket=bucket, RequestPaymentConfiguration={'Payer': payment})
    for bucket in (peer, flow.bucket):
        rules, website, payment, public, expiration = settings[bucket]
        require(flow.call(0, 'get_bucket_website', Bucket=bucket)['IndexDocument'] == website['IndexDocument']
                and flow.call(0, 'get_bucket_request_payment', Bucket=bucket)['Payer'] == payment,
                'website or payment configuration crossed bucket boundaries')
        for i in flow.indices:
            require(flow.call(i, 'get_bucket_cors', Bucket=bucket)['CORSRules'] == rules
                    and flow.call(i, 'get_public_access_block', Bucket=bucket)['PublicAccessBlockConfiguration'] == public,
                    'CORS or access block crossed bucket boundaries')
            returned = flow.call(i, 'get_bucket_lifecycle_configuration', Bucket=bucket)['Rules']
            require(len(returned) == 1 and all(returned[0].get(k) == v for k, v in expiration.items()),
                    'same-ID lifecycle rules not isolated')
    flow.call(0, 'delete_bucket_cors', expected=204)
    flow.call(0, 'delete_public_access_block', expected=204)
    flow.call(0, 'delete_bucket_website', expected=204)
    for i in flow.indices:
        flow.call(i, 'get_bucket_cors', error=(404, 'NoSuchCORSConfiguration'))
        flow.call(i, 'get_public_access_block', error=(404, 'NoSuchPublicAccessBlockConfiguration'))
        require(flow.call(i, 'get_bucket_cors', Bucket=peer)['CORSRules'] == settings[peer][0]
                and flow.call(i, 'get_public_access_block', Bucket=peer)['PublicAccessBlockConfiguration'] == settings[peer][3],
                'peer CORS or access block changed on deletion')
    flow.call(0, 'get_bucket_website', error=(404, 'NoSuchWebsiteConfiguration'))
    require(flow.call(0, 'get_bucket_website', Bucket=peer)['IndexDocument'] == settings[peer][1]['IndexDocument'],
            'deleting one website changed the other')


def data(flow, peer):
    key = 'copy'
    payload = b'content crossing a bucket boundary'
    origin = flow.call(0, 'put_object', Key=key, Body=payload, Metadata={'origin': 'plain'})
    tags = [{'Key': 'label', 'Value': 'private'}]
    flow.call(0, 'put_object_tagging', Key=key, Tagging={'TagSet': tags})
    rules = [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256'}}]
    flow.call(-1, 'put_bucket_encryption', Bucket=peer, ServerSideEncryptionConfiguration={'Rules': rules})
    flow.call(-1, 'put_object', Bucket=peer, Key=key, Body=b'replaced')
    target = flow.call(-1, 'copy_object', Bucket=peer, Key=key, CopySource={'Bucket': flow.bucket, 'Key': key})
    copied = etag(target['CopyObjectResult'])
    for i in flow.indices:
        source = flow.read(i, key, payload, tag=etag(origin))
        require('ServerSideEncryption' not in source, 'copy changed plain source encryption')
        header = flow.call(i, 'head_object', Bucket=peer, Key=key)
        require(etag(header) == copied and header['ContentLength'] == len(payload)
                and header['Metadata'] == {'origin': 'plain'}, 'copy kept the replaced target metadata')
        require(flow.read(i, key, payload, tag=copied, Bucket=peer)['ServerSideEncryption'] == 'AES256',
                'copy did not use the target bucket encryption')
    expected = [{'Key': OWNER, 'Value': flow.bucket.removeprefix('qualification-')}]
    peer_owner = [{'Key': OWNER, 'Value': flow.row['secondary']['run_id']}]
    require(flow.call(0, 'get_bucket_tagging')['TagSet'] == expected, 'source owner mismatch')
    try:
        for writer in (0, -1):
            flow.call(writer, 'delete_bucket_tagging', expected=204)
            for i in flow.indices:
                flow.call(i, 'get_bucket_tagging', error=(404, 'NoSuchTagSet'))
                require(flow.call(i, 'get_bucket_tagging', Bucket=peer)['TagSet'] == peer_owner
                        and flow.call(i, 'get_object_tagging', Key=key)['TagSet'] == tags, 'unrelated tags removed')
                flow.read(i, key, payload, tag=etag(origin))
    finally:
        flow.read(0, key, payload, tag=etag(origin))
        flow.call(0, 'get_bucket_tagging', error=(404, 'NoSuchTagSet'))
        flow.call(0, 'put_bucket_tagging', Tagging={'TagSet': expected})
    flow.call(0, 'delete_object', Key=key, expected=204)
    for i in flow.indices:
        flow.call(i, 'get_object', Key=key, error=(404, 'NoSuchKey'))
        for bucket, wanted in ((flow.bucket, []), (peer, [(key, len(payload), copied)])):
            page = flow.call(i, 'list_objects_v2', Bucket=bucket)
            require(page['IsTruncated'] is False and page['KeyCount'] == len(wanted)
                    and [(r['Key'], r['Size'], r['ETag']) for r in page.get('Contents', [])] == wanted,
                    'wrong cross-bucket listing after source deletion')
        flow.read(i, key, payload, tag=copied, Bucket=peer)


def logging(flow, peer):
    """Check configuration removal and retention of a pre-existing file independently of live delivery."""
    from protocol.s3.cycles import check_all_nodes

    prefix = 'access/' + flow.row['secondary']['run_id'] + '/'
    setting = dict(TargetBucket=peer, TargetPrefix=prefix)
    key = prefix + 'prior-fixture.log'
    content = f'fixture {flow.bucket} [01/Jan/2026:00:00:00 +0000] - - sample REST.GET.OBJECT prior "GET /prior HTTP/1.1" 200 -\n'.encode()
    saved = etag(flow.call(0, 'put_object', Bucket=peer, Key=key, Body=content))
    flow.read(-1, key, content, Bucket=peer, tag=saved)
    for i in flow.indices:
        require('LoggingEnabled' not in flow.call(i, 'get_bucket_logging'), 'unexpected initial log destination')
    try:
        flow.call(-1, 'put_bucket_logging', BucketLoggingStatus={'LoggingEnabled': setting})
        stale_put = check_all_nodes(flow, 'get_bucket_logging', 'LoggingEnabled', setting, [None], record_stale=True)
        if flow.nodes:
            flow.row['stale_after_put'] = stale_put
        require(flow.row['stale_after_put'] == stale_put, 'incorrect logging activation evidence')
        if stale_put:
            # Establish visibility everywhere for the independent DELETE probe. The PUT still fails below.
            for index in stale_put:
                flow.call(index - 1, 'put_bucket_logging', BucketLoggingStatus={'LoggingEnabled': setting})
            check_all_nodes(flow, 'get_bucket_logging', 'LoggingEnabled', setting, [None])
    finally:
        flow.delete_configuration('delete_bucket_logging')
    stale_delete = check_all_nodes(flow, 'get_bucket_logging', 'LoggingEnabled', None, [setting], record_stale=True)
    if flow.nodes:
        flow.row['stale_after_delete'] = stale_delete
    require(flow.row['stale_after_delete'] == stale_delete, 'incorrect logging deletion evidence')
    for i in flow.indices:
        flow.read(i, key, content, Bucket=peer, tag=saved)
    listing = flow.call(0, 'list_objects_v2', Bucket=peer)
    keys = [entry['Key'] for entry in listing['Contents']]
    require(listing['IsTruncated'] is False and listing['KeyCount'] == len(keys) == len(set(keys))
            and key in keys and all(name.startswith(prefix) for name in keys), 'unexpected log destination inventory')
    if flow.nodes:
        flow.row['log_keys'] = keys
    require(flow.row['log_keys'] == keys, 'log cleanup inventory differs from the destination')
    require(not stale_put and not stale_delete,
            f'logging stale after PUT on nodes {stale_put}, after DELETE on nodes {stale_delete}')


def run(flow, step):
    peer = flow.row['secondary']['bucket']
    {'configuration': configuration, 'data': data, 'logging': logging}[step](flow, peer)
    return []
