"""Run selected S3 SDK cases against an isolated RustFS deployment."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import sys
from uuid import uuid4

from protocol.cross_node import origins, require, save
from protocol.data_smoke import now, sdk_versions
from protocol.s3 import buckets, clients, conditional, extensions, kv_cache, lifecycle, multipart, objects
from protocol.s3.fixture import describe, fixture

CASES = {
    'conditional': conditional.run, 'multipart': multipart.multipart, 'multipart-race': multipart.complete_abort,
    'objects': objects.objects, 'versioning': objects.versioning, 'listing': objects.listing, 'listing-large': objects.listing,
    'bucket': buckets.bucket, 'bucket-race': buckets.bucket_race, 'retention': buckets.retention,
    'encryption': buckets.encryption, 'kms': buckets.encryption, 'sse-c': buckets.encryption, 'expiry': buckets.expiry,
    'presign': clients.presign, 'virtual': clients.virtual, 'select': clients.select, 'clients': clients.external,
    'extensions': extensions.run, 'version-lifecycle': lifecycle.versions,
    'multipart-isolation': multipart.isolation, 'bucket-reuse': lifecycle.bucket_reuse,
    'kv-cache': kv_cache.run,
}
DISTRIBUTED = {'conditional', 'multipart-race', 'bucket-race', 'versioning',
               'extensions', 'version-lifecycle', 'multipart-isolation', 'bucket-reuse'}


def run(args):
    run_id = uuid4().hex
    directory = args.output.resolve() / run_id
    directory.mkdir(parents=True, exist_ok=False)
    result = {'case': f's3-{args.case}', 'run_id': run_id, 'status': 'running', 'started_at': now(),
              'evidence_path': str(directory), 'bucket': f'qualification-{run_id}', 'sdk_versions': sdk_versions(),
              'region': args.region, 'seed': args.seed, 'rounds': args.rounds,
              'observe_noncurrent': getattr(args, 'observe_noncurrent', False), 'checks': [], 'requests': 0,
              'cleanup': 'not_run'}
    summary = directory / 'summary.json'

    @contextmanager
    def check(name):
        row = {'name': name, 'status': 'running', 'started_at': now(), 'request_start': result['requests']}
        result['checks'].append(row)
        save(summary, result)
        try:
            yield row
            require(result['requests'] > row['request_start'], 'missing request evidence')
            row['status'] = 'passed'
        except Exception as exc:
            row.update(status='timeout' if isinstance(exc, TimeoutError) else 'failed', reason=describe(exc))
        finally:
            row.update(finished_at=now(), request_end=result['requests'])
            save(summary, result)

    try:
        require(1 <= len(args.endpoint) <= 4, 'use one to four endpoints')
        result['endpoints'] = origins(args.endpoint, count=len(args.endpoint))
        save(summary, result)
        require(args.case not in DISTRIBUTED or len(result['endpoints']) >= 2, 'case requires multiple direct nodes')
        require(os.getenv('AWS_ACCESS_KEY_ID') and os.getenv('AWS_SECRET_ACCESS_KEY'), 'explicit test credentials required')
        options = {'lock': args.case == 'retention'}
        if args.case == 'kv-cache':
            require(len(result['endpoints']) == 4, 'kv-cache requires four direct nodes')
            options['bucket_factory'] = kv_cache.owned_bucket
        with fixture(result, directory, result['endpoints'], **options) as nodes:
            CASES[args.case](nodes, args, check)
        require(result['checks'] and all(row['status'] == 'passed' for row in result['checks']), 'incomplete checks')
        require(result['cleanup'] == 'passed', 'cleanup unverified')
        result['status'] = 'passed'
    except KeyboardInterrupt:
        result['status'] = 'interrupted'
    except Exception as exc:
        result.update(status='failed', error=describe(exc))
    finally:
        result['finished_at'] = now()
        save(summary, result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--list', action='store_true')
    parser.add_argument('--case', choices=['all', *CASES], action='append')
    parser.add_argument('--endpoint', action='append', help='one direct endpoint per node')
    parser.add_argument('--output', type=Path, default=Path('target/protocol-s3'))
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--seed', type=int, default=17)
    parser.add_argument('--observe-noncurrent', action='store_true', help='observe one-day lifecycle rules in expiry')
    parser.add_argument('--expiry-timeout', type=int, default=120)
    args = parser.parse_args()
    if args.list:
        print(json.dumps(list(CASES)))
        return 0
    if min(args.rounds, args.expiry_timeout) < 1 or not args.case:
        parser.error('choose --case and positive --rounds and --expiry-timeout')
    args.endpoint = args.endpoint or [os.getenv('S3CHAOS_ENDPOINT', '')]
    args.region = os.getenv('AWS_DEFAULT_REGION') or 'us-east-1'
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    selected = args.case
    if 'all' in selected:
        selected = [case for case in CASES if case != 'kv-cache' or case in selected]
    passed = True
    for case in selected:
        args.case = case
        result = run(args)
        print(json.dumps(result), flush=True)
        if result['status'] == 'interrupted':
            return 130
        passed &= result['status'] == 'passed'
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
