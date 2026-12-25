"""Exercise concurrent expiry, retention and restart with RustFS's isolated ILM test clock."""

from datetime import datetime, timedelta
import time

from protocol.cross_node import require
from protocol.s3 import protection, write_crash
from protocol.s3.fixture import version


SETTINGS = {
    **protection.SCANNER, 'RUSTFS_SCANNER_CYCLE': '1', 'RUSTFS_ILM_DEBUG_DAY_SECS': '4',
    'RUSTFS_ILM_PROCESS_TIME': '1', 'RUSTFS_API_STALE_UPLOADS_CLEANUP_INTERVAL': '1s',
    'RUSTFS_API_STALE_UPLOADS_EXPIRY': '24h',
}
OLD = 'NoncurrentVersionExpiration'
ABORT = 'AbortIncompleteMultipartUpload'


def rule(prefix, action, days=1):
    deadline = {OLD: 'NoncurrentDays', ABORT: 'DaysAfterInitiation'}[action]
    return {'ID': prefix + deadline, 'Filter': {'Prefix': prefix}, 'Status': 'Enabled', action: {deadline: days}}


def install(flow, rules):
    flow.call(0, 'put_bucket_lifecycle_configuration', LifecycleConfiguration={'Rules': rules})
    check(flow, rules)


def check(flow, rules):
    actual = flow.call(0, 'get_bucket_lifecycle_configuration')['Rules']
    require(len(actual) == len(rules), 'wrong number of expiry rules')
    for entry in rules:
        saved, = [r for r in actual if r['ID'] == entry['ID']]
        action = OLD if OLD in entry else ABORT
        require(saved['Status'] == 'Enabled' and saved['Filter']['Prefix'] == entry['Filter']['Prefix']
                and saved[action] == entry[action], 'wrong expiry rule')


def two_versions(flow, key):
    return [version(flow.call(0, 'put_object', Key=key, Body=body)) for body in (b'old', b'current')]


def history(flow, prefix, versions):
    page = flow.call(0, 'list_object_versions', Prefix=prefix)
    latest, old = set(), set()
    entries = page.get('Versions', [])
    for entry in entries:
        pair = (entry['Key'], entry['VersionId'])
        (latest if entry['IsLatest'] else old).add(pair)
    require(page['IsTruncated'] is False and not page.get('DeleteMarkers') and len(entries) == len(latest) + len(old)
            and latest == {(k, now) for k, (_, now) in versions.items()}
            and old <= {(k, before) for k, (before, _) in versions.items()}, 'unexpected version or marker during cleanup')
    return {key for key, _ in old}


def wait_for(flow, read, condition, name):
    for attempt in range(320):
        value = read()
        if condition(value):
            return value
        if flow.calls is None:
            time.sleep(.025 if attempt < 100 else .25)
    require(False, f'no evidence of {name}')


def uploads(flow, key, tasks):
    page = flow.call(0, 'list_multipart_uploads', Prefix=key)
    pairs = [(r['Key'], r['UploadId']) for r in page.get('Uploads', [])]
    require(page['IsTruncated'] is False and len(pairs) == len(set(pairs))
            and set(pairs) <= {(key, identity) for identity in tasks}, 'unexpected upload during cleanup')
    return [identity for _, identity in pairs]


def revoke(flow):
    from protocol.s3.cycles import check_versions, purge_versions

    prefix = 'revoke/'
    initial = {prefix + str(i): two_versions(flow, prefix + str(i)) for i in range(64)}
    require(history(flow, prefix, initial) == set(initial), 'lost versions before rule installation')
    if flow.calls is None:
        time.sleep(5.1)
    install(flow, [rule(prefix, OLD)])
    pending = wait_for(flow, lambda: history(flow, prefix, initial), lambda v: len(v) < len(initial), 'active expiry')
    require(pending, 'expiry finished before rule deletion')
    protection.install(flow, [])
    after = history(flow, prefix, initial)
    require(after <= pending, 'expired versions reappeared')
    new = 'revoke/new'
    old, current = two_versions(flow, new)
    control = 'control/item'
    previous, latest = two_versions(flow, control)
    install(flow, [rule('control/', OLD)])
    wait_for(flow, lambda: history(flow, 'control/', {control: [previous, latest]}), lambda v: not v,
             'a later expiry after revocation')
    check_versions(flow, new, [current, old])
    flow.read(0, new, b'old', VersionId=old, identity=old)
    flow.read(0, new, b'current', identity=current)
    flow.read(0, control, b'current', identity=latest)
    all_versions = {**initial, new: [old, current]}
    remaining = history(flow, prefix, all_versions)
    require(new in remaining and remaining - {new} <= after, 'rule deletion changed new or expired versions')
    protection.install(flow, [])
    purge_versions(flow, [(key, identity) for key, (_, identity) in all_versions.items()]
                   + [(key, all_versions[key][0]) for key in sorted(remaining)] + [(control, latest)])


def run(flow):
    from protocol.s3.cycles import check_versions, upload_start, verify_uploads

    if flow.calls is None:
        flow.row['settings'] = {name: flow.host.settings[name] for name in SETTINGS}
    require(flow.row['settings'] == SETTINGS, 'wrong private expiry clock or cleanup interval')
    key, protected = 'parts/live', 'history/retained'
    published = version(flow.call(0, 'put_object', Key=key, Body=b'published'))
    pending = {}
    for _ in range(48):
        t = upload_start(flow, key)
        write_crash.upload(flow, t, 1, b'staged')
        pending[t['UploadId']] = t
    require(len(pending) == 48, 'duplicate task identity')
    verify_uploads(flow, key, pending.values())
    versions = {name: two_versions(flow, name) for name in ('history/remove', protected)}
    hold = dict(Key=protected, VersionId=versions[protected][0])
    modified = datetime.fromisoformat(flow.read(0, protected, b'old', VersionId=hold['VersionId'])['LastModified'])
    until = modified + timedelta(hours=1)
    flow.call(0, 'put_object_retention', **hold, Retention={'Mode': 'GOVERNANCE', 'RetainUntilDate': until})
    try:
        if flow.calls is None:
            time.sleep(5.1)
        slow = 'later/object'
        delayed = two_versions(flow, slow)
        late = upload_start(flow, 'later/queued')
        write_crash.upload(flow, late, 1, b'later')
        configs = [rule('history/', OLD), rule('parts/', ABORT), rule('later/', OLD, 3), rule('later/', ABORT, 3)]
        install(flow, configs)
        remaining = wait_for(flow, lambda: uploads(flow, key, pending), lambda v: len(v) < len(pending),
                             'automatic multipart cleanup')
        require(len(remaining) > 1, 'no active tasks left for manual abort and restart')
        aborted = flow.call(0, 'abort_multipart_upload', **pending[remaining[-1]], expected=204, allow=(404,))
        require(aborted['http'] == 204 or aborted['code'] == 'NoSuchUpload', 'unexpected abort result')
        verify_uploads(flow, late['Key'], [late])
        check_versions(flow, slow, delayed[::-1])
        protection.reboot(flow)
        check(flow, configs)
        fresh = upload_start(flow, 'keep/new')
        part = write_crash.upload(flow, fresh, 1, b'new upload')
        wait_for(flow, lambda: uploads(flow, key, pending), lambda v: not v, 'stale task cleanup after restart')
        wait_for(flow, lambda: history(flow, 'history/', versions), lambda v: v == {protected},
                 'noncurrent expiry and retention')
        wait_for(flow, lambda: history(flow, 'later/', {slow: delayed}), lambda v: not v,
                 'delayed version expiry after restart')
        wait_for(flow, lambda: uploads(flow, late['Key'], [late['UploadId']]), lambda v: not v,
                 'delayed task cleanup after restart')
        verify_uploads(flow, fresh['Key'], [fresh])
        write_crash.staged(flow, fresh, [part], [b'new upload'])
        for task in [late, pending[remaining[-1]], *pending.values()]:
            flow.call(0, 'list_parts', **task, error=(404, 'NoSuchUpload'))
        for task in [late, pending[remaining[-1]], pending[next(i for i in pending if i not in remaining)]]:
            flow.call(0, 'get_part', **task, PartNumber=1, error=(404, 'NoSuchUpload'))
        flow.read(0, key, b'published', identity=published)
        check_versions(flow, key, [published])
        final = version(flow.call(0, 'complete_multipart_upload', **fresh, MultipartUpload={'Parts': [part]}))
        flow.read(0, fresh['Key'], b'new upload', identity=final)
        verify_uploads(flow, fresh['Key'], [])
        saved = flow.call(0, 'get_object_retention', **hold)['Retention']
        require(saved['Mode'] == 'GOVERNANCE' and datetime.fromisoformat(saved['RetainUntilDate']) == until,
                'lifecycle changed the protected version')
        flow.call(0, 'delete_object', **hold, error=protection.DENIED, expected=204)
        flow.read(0, protected, b'old', VersionId=hold['VersionId'], identity=hold['VersionId'])
        for name, (previous, current) in {**versions, slow: delayed}.items():
            flow.read(0, name, b'current', identity=current)
            if name != protected:
                flow.call(0, 'get_object', Key=name, VersionId=previous, error=(404, 'NoSuchVersion'))
        protection.install(flow, [])
    finally:
        flow.call(0, 'delete_object', **hold, expected=204, BypassGovernanceRetention=True)
    revoke(flow)
    return [[key, published], [fresh['Key'], final], [slow, delayed[1]]] + [[k, v[1]] for k, v in versions.items()]
