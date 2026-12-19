"""Qualify an operator-controlled rolling change of a four-node RustFS deployment."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time
from uuid import uuid4

from fault.distributed_recovery import complete, wait_members
from protocol import cross_node as cross
from protocol.cross_node import origins, require, save
from protocol.data_smoke import now, sdk_versions
from protocol.s3.conditional import enable_versioning, put, verify_history
from protocol.s3.fixture import describe, expected_error, fixture, read, status


AUTH = ('iam', 'sts', 'oidc')
FIELDS = ('endpoint', 'binary_sha256', 'commit', 'version', 'machine_id', 'pid')


def check_builds(report, deployment, endpoints, expected, builds, previous=None, target=None):
    require(report['deployment_id'] == deployment and deployment, 'deployment identity changed')
    rows = report['nodes']
    require(isinstance(rows, list) and len(rows) == len(endpoints) == 4, 'expected four node identities')
    require(origins([row['endpoint'] for row in rows]) == endpoints, 'identity endpoint order changed')
    nodes = [{key: row[key] for key in FIELDS} for row in rows]
    for number, (row, digest) in enumerate(zip(nodes, expected, strict=True), 1):
        require(row['binary_sha256'] == digest, f'node {number} has the wrong executable')
        require(re.fullmatch('[0-9a-f]{40}', row['commit']) and int(row['commit'], 16), 'invalid Git revision')
        require(type(row['pid']) is int and row['pid'] > 0, 'invalid process identity')
        for field in ('machine_id', 'version'):
            value = row[field]
            require(isinstance(value, str) and value.isprintable() and len(value) <= 256 and
                    value.strip().lower() not in ('', '-', 'unknown', 'null', 'n/a', 'none'), f'invalid {field}')
        build = (row['commit'], row['version'])
        require(builds.setdefault(digest, build) == build, 'build metadata changed for one executable')
        require(len({v[0] for v in builds.values()}) == len(builds), 'upgrade reused the same Git revision')
        if previous:
            old = previous[number - 1]
            require(row['machine_id'] == old['machine_id'], 'machine identity changed')
            if number == target:
                require(row['pid'] != old['pid'], 'switched node did not restart')
            else:
                require(row == old, f'node {number} changed outside its transition')
    require(len({n['machine_id'] for n in nodes}) == 4, 'machine identities are not distinct')
    return nodes


def identity(args, expected, builds, membership, previous, target):
    raw = subprocess.run([args.identity], check=True, timeout=args.timeout, stdout=subprocess.PIPE,
                         stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL).stdout
    return check_builds(json.loads(raw), membership['deployment_id'], args.endpoint, expected, builds, previous, target)


def access_probe(kind, node, region):
    """Read a pre-provisioned policy fixture. Persist only status and request identifiers."""
    import boto3
    from botocore.config import Config
    from botocore.exceptions import ClientError

    env = os.environ
    prefix = 'S3CHAOS_UPGRADE_'
    bucket = env[prefix + 'ACCESS_BUCKET']
    allowed = env[prefix + 'READ_KEY']
    denied = env[prefix + 'DENIED_KEY']
    digest = env[prefix + 'READ_SHA256']
    require(bucket and allowed and denied and allowed != denied and re.fullmatch('[0-9a-f]{64}', digest),
            'invalid access fixture')
    # Absence or a generic failure must not count as authorization enforcement.
    node.call('head_object', Bucket=bucket, Key=denied)
    prefix += kind.upper() + '_'
    key = env[prefix + 'ACCESS_KEY_ID']
    secret = env[prefix + 'SECRET_ACCESS_KEY']
    token = env[prefix + 'SESSION_TOKEN'] if kind != 'iam' else None
    require(key and secret and (kind == 'iam' or token), 'incomplete access credentials')
    actor = boto3.client('s3', endpoint_url=node.endpoint, region_name=region,
                         aws_access_key_id=key, aws_secret_access_key=secret, aws_session_token=token,
                         config=Config(connect_timeout=5, read_timeout=15, retries={'total_max_attempts': 1},
                                       s3={'addressing_style': 'path'}))
    with closing(actor):
        reply = actor.get_object(Bucket=bucket, Key=allowed)
        with closing(reply['Body']) as body:
            require(status(reply) == 200 and reply['ContentLength'] <= 1024 * 1024 and
                    sha256(body.read(1024 * 1024 + 1)).hexdigest() == digest, 'allowed probe read differs')
        try:
            wrong = actor.get_object(Bucket=bucket, Key=denied)
        except ClientError as exc:
            refusal = exc.response
            expected_error(refusal, (403, 'AccessDenied'))
        else:
            wrong['Body'].close()
            require(False, 'actor could read the denied fixture')
        ids = [value['ResponseMetadata']['RequestId'] for value in (reply, refusal)]
        require(all(ids), 'missing access request identity')
        return {'actor': kind, 'endpoint': node.endpoint, 'allowed': 200, 'denied': 403, 'request_ids': ids}


def change(args, direction, number, nodes, histories, stage):
    """Overlap the synchronous operator command with writes through surviving members."""
    alive = [n for i, n in enumerate(nodes, 1) if i != number]
    stage.update(direction=direction, node=number, started_at=now(), overlapping_pairs=0, writes=0)

    running = threading.Event()

    def switch():
        with subprocess.Popen([args.transition, direction, str(number)], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL) as child:
            start = time.monotonic_ns()
            running.set()
            try:
                code = child.wait(timeout=args.timeout)
            except BaseException:
                child.kill()
                child.wait()
                raise
            return start, time.monotonic_ns(), code

    spans = []
    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(switch)
        while not pending.done():
            if not running.wait(0.1):
                continue
            index = len(spans)
            writer, reader = alive[index % 3], alive[(index + 1) % 3]
            key = f'{direction}/{number}/{index // 128:06d}/writes'
            data = f'{writer.bucket}/{key}/{index}'.encode()
            before = time.monotonic_ns()
            receipt = put(writer, key, data)
            histories.setdefault(key, []).append(receipt)
            stage['writes'] += 1
            read(reader.call('get_object', Key=key), data, identity=receipt[0], tag=receipt[1])
            spans.append((before, time.monotonic_ns()))
            time.sleep(0.25)
        start, end, code = pending.result()
    overlap = sum(start <= before and after <= end for before, after in spans)
    stage.update(overlapping_pairs=overlap, command_start_ns=start, command_end_ns=end,
                 exit_code=code, finished_at=now())
    require(code == 0, f'{direction} helper exited {code}')
    require(overlap, 'no complete write and peer read overlapped the transition command')


def verified_versions(check, history, endpoints, writes, actors):
    """Match the complete history and latest read at a checkpoint to each prior receipt."""
    from collections import Counter
    from datetime import datetime

    start, end = (datetime.fromisoformat(check[field]) for field in ('started_at', 'finished_at'))
    if not start.tzinfo or not end.tzinfo or end <= start or not writes:
        return False
    versions, current = {}, {}
    for put in writes:
        key, response = put['params']['Key'], put['response']
        version = response['VersionId']
        if (not version or (key, version) in versions or not response['ChecksumSHA256']
                or not response['ETag'] or put['http_status'] != 200 or datetime.fromisoformat(put['finished_at']) > start):
            return False
        versions[key, version] = response
        current[key] = version

    expected = Counter((node, key, version) for node in endpoints for key, version in versions)
    expected.update((node, key, None) for node in endpoints for key in current)
    inventory = Counter((node, key) for node in endpoints for key in current)
    for row in history:
        if not start <= datetime.fromisoformat(row['started_at']) <= end:
            continue
        if row['http_status'] != 200 or datetime.fromisoformat(row['finished_at']) > end:
            return False
        node, params = row['endpoint'], row['params']
        if row['operation'] == 'list_object_versions':
            inventory[node, params['Prefix']] -= 1
        if row['operation'] == 'get_object':
            key, version = params['Key'], params.get('VersionId')
            expected[node, key, version] -= 1
            receipt = versions[key, version if version is not None else current[key]]
            if any(row['response'][k] != receipt[k] for k in ('VersionId', 'ETag', 'ChecksumSHA256')):
                return False
    probes = check['access']
    return (not any(expected.values()) and not any(inventory.values())
            and sorted((r['endpoint'], r['actor']) for r in probes)
            == sorted((node, actor) for node in endpoints for actor in actors)
            and all(r['allowed'] == 200 and r['denied'] == 403 and len(set(r['request_ids'])) == 2
                    and all(r['request_ids']) for r in probes))


def verified_bucket(data, history, writes):
    """Require a tagged fixture, its exact version deletion set and a final absence check."""
    bucket = data['bucket']
    if ([r['operation'] for r in history[:4]] != ['head_bucket', 'create_bucket', 'put_bucket_tagging', 'put_bucket_versioning']
            or history[0]['http_status'] != 404 or history[1]['http_status'] != 200
            or [r['operation'] for r in history[-3:]] != ['list_object_versions', 'delete_bucket', 'head_bucket']
            or [r['http_status'] for r in history[-3:]] != [200, 204, 404]
            or any(r['params']['Bucket'] != bucket for r in history if r['operation'] != 'head_object')):
        return False
    removed = [(obj['Key'], obj['VersionId']) for row in history if row['operation'] == 'delete_objects'
               for obj in row['params']['Delete']['Objects']]
    return sorted(removed) == sorted((r['params']['Key'], r['response']['VersionId']) for r in writes)


def reconcile_versions(nodes, histories, report):
    """Check independent transition writes on every endpoint while the owned bucket still exists."""
    if not histories:
        report.update(status='no_confirmed_writes', nodes=[])
        return
    report.update(status='passed', nodes=[])
    for node in nodes:
        row = {'endpoint': node.endpoint, 'status': 'passed', 'keys': []}
        report['nodes'].append(row)
        for key, history in histories.items():
            check = {'key': key, 'version_ids': [item[0] for item in history], 'status': 'passed'}
            row['keys'].append(check)
            try:
                verify_history(node, key, history)
            except Exception as exc:
                report['status'] = row['status'] = check['status'] = 'failed'
                check.update(error=describe(exc), individual_reads=[])
                # An inventory failure or a bad first version must not hide later writes.
                for identity, tag, data, digest in history:
                    item = {'version_id': identity, 'status': 'failed'}
                    check['individual_reads'].append(item)
                    try:
                        obj = node.call('get_object', Key=key, VersionId=identity, ChecksumMode='ENABLED')
                        read(obj, data, identity=identity, tag=tag)
                        require(obj.get('ChecksumSHA256') == digest, 'historical checksum mismatch')
                        item['status'] = 'passed'
                    except Exception as read_error:
                        item['error'] = describe(read_error)


@contextmanager
def verify_on_failure(nodes, histories, result, summary):
    try:
        yield
    except BaseException as original:
        report = result['s3_reconciliation'] = {'original_error': describe(original), 'started_at': now()}
        try:
            reconcile_versions(nodes, histories, report)
        except Exception as exc:
            report.update(status='failed', error=describe(exc))
        report['finished_at'] = now()
        try:
            save(summary, result)
        except OSError as exc:
            report['save_error'] = describe(exc)
        raise


def execute(args, root, result):
    state = root / 'fixture.json'
    summary = root / 'summary.json'
    expected = [args.old_sha256] * 4
    builds, histories = {}, {}
    previous = baseline = None

    def checkpoint(name, nodes=(), target=None, action=None):
        nonlocal previous, baseline
        row = {'name': name, 'started_at': now(), 'status': 'running'}
        result['checks'].append(row)
        save(summary, result)
        try:
            for endpoint in args.endpoint:
                baseline = wait_members(endpoint, args.endpoint, None, baseline, args.timeout)
            row['membership'] = baseline
            row['nodes'] = identity(args, expected, builds, baseline, previous, target)
            previous = row['nodes']
            if action == 'prepare':
                row['prepare'] = cross.run('prepare', state, args.endpoint)
            if action == 'advance':
                row['advance'] = cross.run('advance', state, nodes=[target])
            journal = json.loads(state.read_text())
            all_nodes = [1, 2, 3, 4]
            if action:
                require(complete(row[action], journal, action, all_nodes), 'incomplete fixture receipts')
            row['readback'] = cross.run('verify', state)
            require(complete(row['readback'], journal, 'verify', all_nodes), 'cross-node fixture verification failed')
            row['access'] = []
            for node in nodes:
                for key, history in histories.items():
                    verify_history(node, key, history)
                for actor in args.access:
                    row['access'].append(access_probe(actor, node, result['region']))
            row['versions_per_node'] = sum(map(len, histories.values()))
            row['status'] = 'passed'
        except BaseException:
            row['status'] = 'failed'
            raise
        finally:
            row['finished_at'] = now()
            save(summary, result)

    try:
        checkpoint('baseline', action='prepare')
        with fixture(result, root, args.endpoint) as nodes, verify_on_failure(nodes, histories, result, summary):
            enable_versioning(nodes)
            # Two versions established before the first switch survive every restart.
            for node, value in zip(nodes[:2], (b'first', b'second'), strict=True):
                receipt = put(node, 'baseline', value)
                histories.setdefault('baseline', []).append(receipt)
            changes = [('upgrade', n, args.new_sha256) for n in range(1, 5)]
            if args.rollback:
                changes.extend(('rollback', n, args.old_sha256) for n in range(4, 0, -1))
            for direction, number, digest in changes:
                checkpoint(f'before-{direction}-{number}', nodes)
                stage = {'direction': direction, 'node': number, 'status': 'running'}
                result['transitions'].append(stage)
                save(summary, result)
                try:
                    change(args, direction, number, nodes, histories, stage)
                    stage['status'] = 'passed'
                except BaseException:
                    stage['status'] = 'failed'
                    raise
                expected[number - 1] = digest
                action = 'advance' if direction == 'upgrade' and number == 1 else None
                checkpoint(f'after-{direction}-{number}', nodes, number, action)
            require(len(builds) == 2, 'only one build observed')
        require(result['cleanup'] == 'passed', 'S3 cleanup incomplete')
    except BaseException:
        if state.exists():
            try:
                result['reconciliation'] = cross.run('reconcile', state)
            except Exception as exc:
                result['reconciliation'] = {'status': 'failed', 'reason': describe(exc)}
        raise
    finally:
        if state.exists():
            try:
                removed = cross.run('cleanup', state)
                require(complete(removed, json.loads(state.read_text()), 'cleanup', []), 'invalid cleanup result')
                result['fixture_cleanup'] = removed['status']
            except Exception as exc:
                result.update(fixture_cleanup='failed', fixture_cleanup_error=describe(exc))
        save(summary, result)
    require(result['fixture_cleanup'] == 'passed', 'cross-node cleanup incomplete')


def run(args):
    run_id = uuid4().hex
    root = args.output.resolve() / run_id
    root.mkdir(parents=True, exist_ok=False)
    print(root, flush=True)
    result = {'run_id': run_id, 'case': 'upgrade', 'started_at': now(), 'status': 'running',
              'path': str(root), 'sdk_versions': sdk_versions(), 'region': os.getenv('AWS_DEFAULT_REGION') or 'us-east-1',
              'bucket': 'qualification-' + run_id, 'requests': 0, 'cleanup': 'not_run', 'fixture_cleanup': 'not_run',
              'checks': [], 'transitions': [], 'rollback': args.rollback,
              'access': {kind: 'requested' if kind in args.access else 'not_run' for kind in AUTH}}
    try:
        args.endpoint = result['endpoints'] = origins(args.endpoint)
        for name in ('S3CHAOS_TABLE_WAREHOUSE', 'S3CHAOS_VECTOR_BUCKET', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY'):
            require(os.getenv(name), f'{name} is required')
        require(args.old_sha256 != args.new_sha256 and
                all(re.fullmatch('[0-9a-f]{64}', digest) and int(digest, 16)
                    for digest in (args.old_sha256, args.new_sha256)), 'invalid or identical binary hashes')
        require(args.timeout > 0 and len(set(args.access)) == len(args.access), 'invalid timeout or duplicate actor')
        require(all(p.is_file() and os.access(p, os.X_OK) for p in (args.identity, args.transition)),
                'supply executable identity and transition helpers')
        args.identity, args.transition = args.identity.resolve(), args.transition.resolve()
        result.update(old_sha256=args.old_sha256, new_sha256=args.new_sha256)
        execute(args, root, result)
        result.update(status='passed', access={kind: 'passed' if kind in args.access else 'not_run' for kind in AUTH})
    except KeyboardInterrupt:
        result.update(status='interrupted')
    except Exception as exc:
        result.update(status='failed', error=describe(exc))
    finally:
        result['finished_at'] = now()
        save(root / 'summary.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', required=True, action='append')
    parser.add_argument('--output', type=Path, default=Path('target/upgrade'))
    parser.add_argument('--identity', type=Path, required=True)
    parser.add_argument('--transition', type=Path, required=True)
    parser.add_argument('--old-sha256', required=True)
    parser.add_argument('--new-sha256', required=True)
    parser.add_argument('--rollback', action='store_true', help='only when the product supports this reverse transition')
    parser.add_argument('--access', choices=AUTH, action='append', default=[])
    parser.add_argument('--timeout', type=int, default=180)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    result = run(args)
    print(json.dumps({'status': result['status'], 'path': result['path'], 'error': result.get('error')}))
    return 0 if result['status'] == 'passed' else (130 if result['status'] == 'interrupted' else 1)


if __name__ == '__main__':
    sys.exit(main())
