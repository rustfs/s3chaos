"""Cross-node version history, copy ownership and bucket name reuse."""

from contextlib import closing, contextmanager
import json
from random import Random
from uuid import uuid4

from protocol.cross_node import OWNER, require
from protocol.s3.buckets import check_duplicate, duplicate_params
from protocol.s3.conditional import enable_versioning, put, receipt, verify_history, withheld
from protocol.s3.fixture import (
    Node, assert_deleted, checksum, delete_batch, etag, expected_error, owned_bucket, race, read, status, version,
)
from protocol.s3.objects import check_acl, version_pages


@contextmanager
def secondary(first, region, evidence, bucket=None):
    run_id = uuid4().hex
    state = evidence['secondary'] = {'bucket': bucket or 'qualification-peer-' + run_id, 'run_id': run_id,
                                     'cleanup': 'not_run'}
    peer = Node(first.endpoint, state['bucket'], region, first.log)
    with closing(peer.client), owned_bucket(peer, state, region, reused=bucket is not None):
        yield peer
    require(state['cleanup'] == 'passed', 'secondary bucket cleanup failed')


def attributes(node, key, record, *, current=False):
    identity, tag, body, _ = record
    args = {} if current else {'VersionId': identity}
    reply = node.call('get_object_attributes', Key=key, ObjectAttributes=['ETag', 'ObjectSize', 'ObjectParts'], **args)
    require(version(reply) == identity and etag(reply).strip('"') == tag.strip('"')
            and reply['ObjectSize'] == len(body) and not reply.get('ObjectParts'), 'stale single-object attributes')


def overwrite(nodes, seed, evidence):
    key = 'concurrent'
    original = put(nodes[0], key, b'original')
    rng = Random(seed)
    bodies = [rng.randbytes(8192 + i) for i in range(len(nodes))]
    replies = race([(node, 'put_object', {'Key': key, 'Body': body, 'ChecksumSHA256': checksum(body),
                                         'Metadata': {'writer': str(i)}})
                    for i, (node, body) in enumerate(zip(nodes, bodies))])
    records = [receipt(reply, body) for reply, body in zip(replies, bodies)]
    records.append(original)
    ids = [record[0] for record in records]
    require(len(set(ids)) == len(records), 'concurrent puts reused a version ID')
    order = None
    for node in nodes:
        listing = node.call('list_object_versions', Prefix=key)
        entries = listing['Versions']
        versions = [row['VersionId'] for row in entries]
        require(not listing.get('DeleteMarkers') and listing['IsTruncated'] is False and sorted(versions) == sorted(ids)
                and versions[-1] == original[0] and (order is None or versions == order), 'concurrent history differs from receipts or across nodes')
        order = versions
        for index, row in enumerate(entries):
            writer = ids.index(row['VersionId'])
            identity, tag, body, _ = records[writer]
            require(row['Key'] == key and row['IsLatest'] is (index == 0) and etag(row) == tag
                    and row['Size'] == len(body), 'inconsistent version history')
            attributes(node, key, records[writer])
            get = read(node.call('get_object', Key=key, VersionId=identity), body, identity=identity, tag=tag)
            expected = {} if identity == original[0] else {'writer': str(writer)}
            require(get['Metadata'] == expected, 'version metadata came from another writer')
        winner = ids.index(order[0])
        identity, tag, body, _ = records[winner]
        head = node.call('head_object', Key=key)
        get = read(node.call('get_object', Key=key), body, identity=identity, tag=tag)
        require(version(head) == identity and etag(head) == tag and head['ContentLength'] == len(body)
                and head['Metadata'] == get['Metadata'] == {'writer': str(winner)}, 'inconsistent current object')
    evidence.update(versions=order, latest=order[0])


def deletion(nodes, evidence):
    first, last = nodes[0], nodes[-1]
    key = 'replay'
    a, b, c = [put(nodes[i % len(nodes)], key, value) for i, value in enumerate((b'old', b'middle', b'new'))]
    withheld(last, 'delete_object', Key=key, VersionId=b[0], expected=204)
    for node in nodes:
        verify_history(node, key, [a, c])
    first.call('delete_object', Key=key, VersionId=b[0], expected=204)
    for node in nodes:
        verify_history(node, key, [a, c])
        expected_error(node.call('get_object', Key=key, VersionId=b[0], allow=(404,)), (404, 'NoSuchVersion'))
    markers = [version(node.call('delete_object', Key=key, expected=204)) for node in (first, last)]
    require(len(set(markers + [a[0], b[0], c[0]])) == 5, 'delete marker identity was reused')
    version_pages(nodes, key, [(markers[1], True), (markers[0], True), (c[0], False), (a[0], False)])
    for node in nodes:
        assert_deleted(node.call('get_object', Key=key, allow=(404,)))
        expected_error(node.call('get_object_attributes', Key=key, ObjectAttributes=['ObjectSize'], allow=(404,)),
                       (404, 'NoSuchKey'))
    new = put(last, key, b'recreated')
    delete_batch(first, [{'Key': key, 'VersionId': item} for item in [*markers, c[0]]])
    for node in nodes:
        verify_history(node, key, [a, new])
        attributes(node, key, new, current=True)
    evidence.update(versions=[a[0], b[0], c[0], new[0]], markers=markers)


def tagged_copy(nodes, source, evidence):
    first, last = nodes[0], nodes[-1]
    enable_versioning([source])
    a, b = put(source, 'source', b'historical'), put(source, 'source', b'latest')
    old = {'Bucket': source.bucket, 'Key': 'source', 'VersionId': a[0]}
    current = {**old, 'VersionId': b[0]}
    key = 'independent'
    old_tags = [{'Key': 'revision', 'Value': 'old'}]
    new_tags = [{'Key': 'revision', 'Value': 'new'}]
    first.call('put_object_tagging', **old, Tagging={'TagSet': old_tags})
    last.call('put_object_tagging', **current, Tagging={'TagSet': new_tags})
    copied = last.call('copy_object', Key=key, CopySource=old)
    require(copied.get('CopySourceVersionId') == a[0], 'wrong historical copy source')
    identity, tag = version(copied), etag(copied['CopyObjectResult'])
    for node in nodes:
        require(node.call('get_object_tagging', **old)['TagSet'] == old_tags
                and node.call('get_object_tagging', **current)['TagSet'] == new_tags
                and node.call('get_object_tagging', Key=key)['TagSet'] == old_tags, 'wrong version tags on copy')
    first.call('put_object_tagging', Key=key, Tagging={'TagSet': new_tags})
    require(last.call('get_object_tagging', **old)['TagSet'] == old_tags, 'editing copy tags changed source')
    for node in (first, last):
        node.call('delete_object_tagging', **old, expected=204)
    for node in nodes:
        require(node.call('get_object_tagging', **old)['TagSet'] == []
                and node.call('get_object_tagging', **current)['TagSet'] == new_tags, 'tag deletion affected wrong version')
        read(node.call('get_object', **old), a[2], identity=a[0], tag=a[1])
        read(node.call('get_object', **current), b[2], identity=b[0], tag=b[1])
    delete_batch(source, [{'Key': 'source', 'VersionId': v[0]} for v in (a, b)])
    missing = {'Bucket': source.bucket, 'Key': 'source'}
    expected_error(first.call('copy_object', Key=key, CopySource=missing, allow=(404,)), (404, 'NoSuchKey'))
    for node in nodes:
        assert_deleted(node.call('get_object', **missing, allow=(404,)))
        read(node.call('get_object', Key=key), a[2], identity=identity, tag=tag)
        require(node.call('get_object_tagging', Key=key)['TagSet'] == new_tags, 'source deletion changed copy tags')
        version_pages([node], key, [(identity, False)])
    evidence.update(source_versions=[a[0], b[0]], version=identity)


def versions(nodes, args, check):
    enable_versioning(nodes)
    with check('version-lifecycle/overwrite') as evidence:
        overwrite(nodes, args.seed, evidence)
    with check('version-lifecycle/deletion') as evidence:
        deletion(nodes, evidence)
    with check('version-lifecycle/copy') as evidence, secondary(nodes[0], args.region, evidence) as source:
        tagged_copy(nodes, source, evidence)


def bucket_state(nodes, name, region, present):
    for node in nodes:
        require(status(node.call('head_bucket', Bucket=name, allow=(404,))) == (200 if present else 404),
                'wrong bucket presence')
        listed = node.call('list_buckets', Prefix=name)
        require([row['Name'] for row in listed.get('Buckets', [])] == ([name] if present else []), 'wrong bucket inventory')
        location = node.call('get_bucket_location', Bucket=name, allow=() if present else (404,))
        if present:
            require(location.get('LocationConstraint') == (None if region == 'us-east-1' else region),
                    'wrong bucket location')
            check_acl(node.call('get_bucket_acl', Bucket=name))
        else:
            expected_error(location, (404, 'NoSuchBucket'))


def bucket_reuse(nodes, args, check):
    first, last = nodes[0], nodes[-1]
    with check('bucket-reuse/retire') as retired:
        first.call('put_object', Key='control', Body=b'control')
        with secondary(first, args.region, retired) as peer:
            name = peer.bucket
            target = {'Bucket': name, 'Key': 'item'}
            last.call('put_object', **target, Body=b'original')
            policy = {'Version': '2012-10-17', 'Statement': [
                {'Effect': 'Deny', 'Principal': '*', 'Action': 's3:GetObject', 'Resource': f'arn:aws:s3:::{name}/hidden/*'}]}
            peer.call('put_bucket_policy', Policy=json.dumps(policy), expected=204)
            check_duplicate(last.call('create_bucket', Bucket=name, **duplicate_params(args.region)), args.region)
            bucket_state(nodes, name, args.region, True)
            peer.call('put_bucket_versioning', VersioningConfiguration={'Status': 'Enabled'})
            for node in nodes:
                require(node.call('get_bucket_versioning', Bucket=name)['Status'] == 'Enabled', 'missing versioning')
                rule = json.loads(node.call('get_bucket_policy', Bucket=name)['Policy'])['Statement'][0]
                require(rule['Effect'] == 'Deny' and policy['Statement'][0]['Resource'] in rule['Resource'],
                        'lost policy on duplicate creation')
                read(node.call('get_object', **target, VersionId='null'), b'original')
            marker = version(last.call('delete_object', **target, expected=204))
            expected_error(peer.call('delete_bucket', expected=204, allow=(409,)), (409, 'BucketNotEmpty'))
            first.call('delete_object', **target, VersionId='null', expected=204)
            expected_error(last.call('delete_bucket', Bucket=name, expected=204, allow=(409,)), (409, 'BucketNotEmpty'))
            version_pages([peer], 'item', [(marker, True)])
            retired['marker'] = marker
        bucket_state(nodes, name, args.region, False)
    with check('bucket-reuse/recreate') as fresh:
        require(retired.get('status') == 'passed', 'old bucket removal not confirmed')
        with secondary(first, args.region, fresh, name) as peer:
            bucket_state(nodes, name, args.region, True)
            # The creating node verified both settings before writing the ownership tag.
            for node in nodes[1:]:
                expected_error(node.call('get_bucket_policy', Bucket=name, allow=(404,)), (404, 'NoSuchBucketPolicy'))
                require('Status' not in node.call('get_bucket_versioning', Bucket=name), 'versioning survived recreation')
            for node in nodes:
                listing = node.call('list_object_versions', Bucket=name)
                require(listing.get('IsTruncated') is False and not listing.get('Versions')
                        and not listing.get('DeleteMarkers'), 'old versions survived recreation')
                assert_deleted(node.call('get_object', **target, allow=(404,)))
            last.call('put_object', **target, Body=b'recreated')
            owner = {'Key': OWNER, 'Value': fresh['secondary']['run_id']}
            for value in ('one', 'two'):
                tags = [owner, {'Key': 'generation', 'Value': value}]
                peer.call('put_bucket_tagging', Tagging={'TagSet': tags})
                for node in nodes:
                    actual = node.call('get_bucket_tagging', Bucket=name)['TagSet']
                    require(sorted(actual, key=lambda t: t['Key']) == sorted(tags, key=lambda t: t['Key']),
                            'bucket tag replacement differs across nodes')
                    read(node.call('get_object', **target), b'recreated')
                    read(node.call('get_object', Key='control'), b'control')
        bucket_state(nodes, name, args.region, False)
