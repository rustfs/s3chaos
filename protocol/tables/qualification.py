"""Qualify table bucket and catalog behavior, distributed commits or SQL engines."""

import argparse
from contextlib import closing, contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import signal
import sys
from urllib.parse import urlsplit
from uuid import uuid4

from protocol.cross_node import OWNER, client, empty_prefix, require, save
from protocol.data_smoke import now, sdk_versions
from . import (activation, backup_integrity, boundaries, catalog, commits, compaction, conflicts, directory, discovery, extensions, heartbeat,
               mixed_commits, namespace_churn, namespace_races, operators, revisions, scheduler, scope, worker_takeover)
from .buckets import bucket_arn, check_status, defer_mutation_interrupt, delete_bucket, finish_mutation, run as bucket_smoke
from .smoke import SmokeFailure, make_catalog, step


PAIRED_CASES = {'discovery': discovery, 'directory': directory, 'scope': scope}
TABLE_CASES = {'mixed-commits': mixed_commits,
               'worker-takeover': worker_takeover,
               'compaction': compaction, 'boundaries': boundaries, 'catalog-conflicts': conflicts, 'backup-integrity': backup_integrity,
               'namespace-churn': namespace_churn, 'namespace-races': namespace_races, 'revisions': revisions, 'scheduler': scheduler,
               'heartbeat': heartbeat, 'heartbeat-ownership': heartbeat}
PRIVATE_CASES = (
    'auto-quarantine', 'backup-files', 'catalog-retirement', 'index-recovery', 'write-interruption',
    'bucket-access', 'bucket-races', 'catalog-restart', 'disaster-recovery', 'expired-heartbeat',
    'expiry', 'file-cleanup', 'imports', 'missing-files', 'parallel-queues',
    'permissions', 'publication', 'quarantine', 'records', 'restart',
    'rolling', 'staged-cleanup', 'unpublished', 'worker-recovery',
)
FOUR_NODE_CASES = ('operators', 'activation', *PAIRED_CASES, *TABLE_CASES)


def endpoints(values, race):
    result = []
    for value in values:
        url = urlsplit(value)
        require(url.scheme in ('http', 'https') and url.hostname and url.username is None and url.password is None
                and url.path in ('', '/') and not url.query and not url.fragment and not any(c.isspace() for c in value),
                'use a direct HTTP(S) endpoint origin')
        host = f'[{url.hostname}]' if ':' in url.hostname else url.hostname
        port = url.port if url.port is not None else (443 if url.scheme == 'https' else 80)
        require(port > 0, 'invalid port')
        result.append(f'{url.scheme}://{host}:{port}')
    require(len(set(result)) == len(result) and (3 <= len(result) <= 4 if race else len(result) == 1),
            'specify three or four distinct direct nodes for race, one endpoint otherwise')
    return result


def expect_error(method, status, code, **params):
    from botocore.exceptions import ClientError

    try:
        method(**params)
    except ClientError as exc:
        check_status(exc.response, status, method.__name__)
        require(exc.response['Error']['Code'] == code, f'{method.__name__} did not return {code}')
        return
    raise SmokeFailure(f'{method.__name__} unexpectedly succeeded')


def bucket_race(tables, state, creating):
    def call(i):
        from botocore.exceptions import ClientError

        try:
            if creating:
                reply = tables.create_table_bucket(name=state['warehouse'])
            else:
                reply = tables.delete_table_bucket(tableBucketARN=state['arn'])
        except ClientError as exc:
            reply = exc.response
        receipt = {'worker': i, 'status': reply['ResponseMetadata']['HTTPStatusCode'],
                   'error_code': reply.get('Error', {}).get('Code'), 'request_id': reply['ResponseMetadata'].get('RequestId')}
        if creating and receipt['status'] == 200 and not receipt['error_code']:
            receipt['identity_verified'] = reply.get('arn') == state['arn']
            if receipt['identity_verified']:
                state['bucket_owned'] = True
            else:
                receipt['error'] = 'concurrent CreateTableBucket returned wrong identity'
        if not creating and receipt['status'] == 204 and not receipt['error_code']:
            state['bucket_owned'] = False
        return receipt

    records = commits.overlap([lambda: call(1), lambda: call(2)], collect_errors=True)
    state['create_race' if creating else 'delete_race'] = records
    failures = [r['error'] for r in records if 'error' in r]
    require(not failures, ' / '.join(failures))
    expected = [(200, None), (409, 'ConflictException')] if creating else [(204, None), (404, 'NotFoundException')]
    observed = sorted([(r['status'], r['error_code']) for r in records], key=lambda pair: pair[0])
    action = 'CreateTableBucket' if creating else 'DeleteTableBucket'
    require(observed == expected, f'concurrent {action}: expected {expected}, observed {observed}')


def access_checks(tables, state, denied):
    name, arn = state['warehouse'], state['arn']
    expect_error(tables.create_table_bucket, 409, 'ConflictException', name=name)
    expect_error(tables.get_table_bucket, 400, 'BadRequestException',
                 tableBucketARN=arn.replace(':123456789012:', ':999999999999:'))
    state['limited_iam'] = 'not_run'
    if denied:
        import boto3
        from botocore.config import Config

        with closing(boto3.client('s3tables', endpoint_url=state['endpoints'][0], region_name=state['region'],
                     aws_access_key_id=os.environ['S3CHAOS_TABLE_DENIED_ACCESS_KEY_ID'],
                     aws_secret_access_key=os.environ['S3CHAOS_TABLE_DENIED_SECRET_ACCESS_KEY'],
                     aws_session_token=os.environ.get('S3CHAOS_TABLE_DENIED_SESSION_TOKEN'),
                     config=Config(retries={'total_max_attempts': 1}, connect_timeout=5, read_timeout=20))) as limited:
            for method, params in [(limited.get_table_bucket, {'tableBucketARN': arn}),
                                   (limited.list_table_buckets, {'prefix': name}),
                                   (limited.list_table_buckets, {'type': 'aws'}),
                                   (limited.create_table_bucket, {'name': name}),
                                   (limited.delete_table_bucket, {'tableBucketARN': arn})]:
                expect_error(method, 403, 'AccessDeniedException', **params)
        state['limited_iam'] = 'five_denials'
        extensions.restricted_routes(state)
    require(tables.get_table_bucket(tableBucketARN=arn)['arn'] == arn, 'bucket changed during rejection checks')


def blocked_delete(tables, state):
    expect_error(tables.delete_table_bucket, 409, 'ConflictException', tableBucketARN=state['arn'])
    require(tables.get_table_bucket(tableBucketARN=state['arn'])['name'] == state['warehouse'],
            'failed bucket deletion changed identity')
    state['blocked_deletes'] = state.get('blocked_deletes', 0) + 1


def failure_message(exc):
    return str(exc) if isinstance(exc, SmokeFailure) else type(exc).__name__


@contextmanager
def managed_bucket(tables, state, denied):
    """Clean up any verified successful create even if its peer or the race check fails."""
    name = state['warehouse']
    state.update(arn=bucket_arn(tables, name), bucket_owned=False, cleanup='pending')
    try:
        with finish_mutation():
            bucket_race(tables, state, True)
        access_checks(tables, state, denied)
        yield
        if 'retirement' in state:
            from . import fresh_bucket

            with step('concurrent deletion and recreation of an empty bucket'):
                empty = state['empty_bucket'] = dict(warehouse='table-empty-' + state['run_id'])
                with managed_bucket(tables, empty, False):
                    require(empty['bucket_owned'], 'missing independent empty bucket')
            with step('nonempty table bucket after dropping the registrations'):
                fresh_bucket.protected_deletes(tables, state)
            # Require final cleanup below even when both expected protection checks succeeded.
            return
        with step('table bucket deletion and recreation'):
            state['cleanup'] = 'pending'
            with finish_mutation():
                bucket_race(tables, state, False)
            expect_error(tables.get_table_bucket, 404, 'NotFoundException', tableBucketARN=state['arn'])
            with finish_mutation():
                created = tables.create_table_bucket(name=name)
                check_status(created, 200, 'CreateTableBucket')
                require(created.get('arn') == state['arn'], 'recreated bucket identity differs')
                state['bucket_owned'] = True
    except (Exception, KeyboardInterrupt) as exc:
        state.setdefault('primary_failure', failure_message(exc))
        raise
    finally:
        if state['bucket_owned']:
            try:
                with step('table bucket cleanup'):
                    if state['cleanup'] != 'failed':
                        state['cleanup'] = 'running'
                    if 'retirement' in state:
                        from . import fresh_bucket
                        fresh_bucket.cleanup(tables, state)
                    else:
                        delete_bucket(tables, state['arn'])
                state['bucket_owned'] = False
                if state['cleanup'] != 'failed':
                    state['cleanup'] = 'passed'
            except (SmokeFailure, KeyboardInterrupt) as exc:
                state.update(cleanup='failed', bucket_cleanup_failure=failure_message(exc))
                if 'primary_failure' not in state or isinstance(exc, KeyboardInterrupt):
                    raise
        elif state['cleanup'] == 'pending':
            state['cleanup'] = 'not_run'


def bucket_lifecycle(tables, state, denied):
    name = state['warehouse']
    with managed_bucket(tables, state, denied):
        with closing(make_catalog(state['endpoints'][0], name, state['region'])) as c:
            catalog.instrument(c, state['requests'])
            extensions.bucket_toggle(c, state)
            ns = state['namespace']
            created = False
            try:
                with finish_mutation():
                    c.create_namespace(ns, {OWNER: state['run_id']})
                    created = True
                blocked_delete(tables, state)
            finally:
                if created:
                    with finish_mutation():
                        owner = c.load_namespace_properties(ns).get(OWNER)
                        require(owner == state['run_id'], 'namespace ownership lost')
                        c.drop_namespace(ns)
        with closing(client('s3', state['endpoints'][0], state)) as s3:
            control = {'Bucket': name, 'Key': state['control']}
            created = False
            try:
                with finish_mutation():
                    s3.put_object(**control, Body=b'preserved')
                    created = True
                blocked_delete(tables, state)
                with closing(s3.get_object(**control)['Body']) as body:
                    require(body.read() == b'preserved', 'failed deletion changed object contents')
            finally:
                if created:
                    with finish_mutation():
                        s3.delete_object(**control)


def cleanup(c, state):
    ns = state['namespace']
    require(c.load_namespace_properties(ns).get(OWNER) == state['run_id'], 'cannot verify namespace ownership')
    if state['case'] in ('catalog', 'discovery', 'catalog-conflicts', 'backup-integrity') or (
            state['case'] == 'scope' and 'sibling' in state):
        views = ns + '/views'
        for entry in catalog.rest(c, views)['identifiers']:
            require(entry['namespace'] == [ns] and entry['name'] in ('view_a', 'view_b'), 'foreign view in namespace')
            path = views + '/' + entry['name']
            require(catalog.rest(c, path)['metadata']['properties'].get(OWNER) == state['run_id'], 'foreign view')
            catalog.rest(c, path, 'DELETE', status=204)
    for target in c.list_tables(ns):
        require(len(target) == 2 and target[0] == ns, 'foreign namespace in table listing')
        if target[1] in ('events', 'renamed'):
            catalog.load(c, state, target[1])
        else:
            owned = {name + '_created': result.get('created_table_uuid') for name, result in state.get('engines', {}).items()}
            require(owned.get(target[1]) == str(c.load_table(target).metadata.table_uuid), 'foreign table')
        c.drop_table(target)
        require(not c.table_exists(target), 'table still visible after cleanup')
    with closing(client('s3', state['endpoints'][0], state)) as s3:
        empty_prefix(s3, state['warehouse'], state['prefix'])
    c.drop_namespace(ns)
    require(not c.namespace_exists(ns), 'namespace still visible after cleanup')


def run(args, state):
    if args.case in PRIVATE_CASES:
        from importlib import import_module
        module = 'worker_recovery' if args.case == 'expired-heartbeat' else args.case.replace("-", "_")
        import_module("protocol.tables." + module).run(args, state)
        return
    if args.case in FOUR_NODE_CASES:
        nodes = catalog.operator_endpoints(args.endpoint or [])
    else:
        nodes = endpoints(args.endpoint or [os.environ.get('S3CHAOS_ENDPOINT', '')], args.case == 'race')
    restoring = args.stage in ('resume', 'cleanup')
    if restoring:
        saved = json.loads(args.state.read_text())
        phases = ('prepared', 'sending', 'creating') if args.stage == 'cleanup' else ('prepared', 'sending')
        require(saved['phase'] in phases and saved['case'] == 'race'
                and saved['endpoints'] == nodes and saved['region'] == args.region
                and saved['warehouse'] == args.warehouse, 'saved workload target or phase mismatch')
        run_id = saved['run_id']
        require(re.fullmatch('[0-9a-f]{32}', run_id), 'invalid saved run ID')
        state.update(saved)
    else:
        run_id = uuid4().hex
    dedicated = args.case == 'catalog' and args.fresh_bucket
    warehouse = f'table-test-{run_id}' if dedicated or args.case == 'activation' else args.warehouse
    require(warehouse and re.fullmatch('[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', warehouse), 'a table bucket is required')
    prefix = f'test-{run_id}/'
    state.update(run_id=run_id, namespace='s3chaos_' + run_id, endpoints=nodes, region=args.region, warehouse=warehouse,
                 prefix=prefix, location=f's3://{warehouse}/{prefix}events', control=prefix + 'control')
    if args.stage == 'resume':
        require(state['scenario'] in ('full', 'replay'), 'invalid saved workload')
        commits.validate_replay(state)
    print(f'Tables run {run_id} warehouse={warehouse}', file=sys.stderr, flush=True)
    if not restoring:
        state.update(history=[], requests=[], phase='creating')
    state.update(status='running', cleanup='pending')

    if args.case == 'activation':
        activation.run(nodes, state)
        return
    if args.case in PAIRED_CASES:
        PAIRED_CASES[args.case].run(state, args.peer_warehouse, cleanup)
        state.update(status='passed', phase='finished')
        return

    def checkpoint():
        if args.state:
            save(args.state, state)

    def check_interrupt():
        if getattr(args, 'signal', None):
            raise KeyboardInterrupt

    first = None
    owned_namespace = interrupted = False
    with ExitStack() as stack:
        try:
            if args.case == 'catalog':
                tables = stack.enter_context(closing(client('s3tables', nodes[0], state)))
                state['bucket_smoke'] = progress = {}
                state['bucket_smoke'] = bucket_smoke(tables, progress=progress)
                check_interrupt()
                if dedicated:
                    stack.enter_context(managed_bucket(tables, state, args.check_denied))
                else:
                    state['bucket_lifecycle'] = fixture = dict(warehouse=f'table-test-{run_id}', run_id=run_id,
                        region=args.region, namespace=state['namespace'], control=state['control'], endpoints=nodes,
                        requests=[], cleanup='pending')
                    bucket_lifecycle(tables, fixture, args.check_denied)
                    check_interrupt()
            catalogs = []
            for endpoint in nodes:
                c = stack.enter_context(closing(make_catalog(endpoint, warehouse, args.region)))
                catalog.instrument(c, state['requests'])
                catalogs.append(c)
            first = catalogs[0]
            if args.case == 'operators':
                operators.preflight(catalogs)
            elif args.case == 'backup-integrity':
                backup_integrity.empty(catalogs, state)
            if not restoring:
                with finish_mutation():
                    first.create_namespace(state['namespace'], {OWNER: run_id, 'initial': 'yes'})
            require(first.load_namespace_properties(state['namespace']).get(OWNER) == run_id, 'namespace owner mismatch')
            owned_namespace = True
            if args.case == 'catalog':
                check = (lambda: blocked_delete(tables, state)) if dedicated else None
                if dedicated:
                    from . import fresh_bucket
                    fresh_bucket.watch(first, state)
                catalog.lifecycle(first, state, check, args.require_vended)
                extensions.native_checks(first, state)
                if dedicated:
                    fresh_bucket.capture(first, state)
            elif args.case in TABLE_CASES:
                TABLE_CASES[args.case].run(catalogs, state)
            elif args.case == 'operators':
                operators.run(catalogs, state, args.directory)
            elif args.case == 'maintenance':
                catalog.seed(first, state)
                catalog.maintenance(first, state)
            elif args.case == 'race':
                if not restoring:
                    state['scenario'] = getattr(args, 'scenario', None) or 'full'
                    commits.start(catalogs, state, checkpoint)
                if args.stage == 'prepare':
                    state.update(status='prepared', cleanup='deferred')
                    checkpoint()
                    return
                if args.stage != 'cleanup':
                    commits.resume(catalogs, state)
                    if state['scenario'] == 'full':
                        commits.maintenance_race(catalogs, state)
            elif args.case == 'engine-mutations':
                from . import engine_mutations
                engine_mutations.run(first, state)
            else:
                from .engines import engine_matrix
                engine_matrix(first, state, args.engines)
        except (Exception, KeyboardInterrupt) as exc:
            interrupted = isinstance(exc, KeyboardInterrupt)
            state['primary_failure'] = failure_message(exc)
            raise
        finally:
            preserve = args.stage == 'prepare' and state['phase'] in ('prepared', 'sending') and args.state.is_file()
            if preserve:
                state['cleanup'] = 'deferred'
            else:
                try:
                    with step('fixture cleanup'):
                        # A create may have committed before the interrupted client saw the response.
                        # cleanup() verifies the owner before deleting anything.
                        if interrupted and first is not None and not owned_namespace:
                            owned_namespace = first.namespace_exists(state['namespace'])
                        if owned_namespace:
                            state['cleanup'] = 'running'
                            cleanup(first, state)
                            state['cleanup'] = operators.cleanup_status(state)
                        elif state['cleanup'] == 'pending':
                            fixture = state.get('bucket_lifecycle', state.get('bucket_smoke', {}))
                            state['cleanup'] = fixture.get('cleanup', 'not_run')
                except (SmokeFailure, KeyboardInterrupt) as exc:
                    state.update(cleanup='failed', cleanup_failure=failure_message(exc))
                    if 'primary_failure' not in state or isinstance(exc, KeyboardInterrupt):
                        raise
                    if not interrupted:
                        raise SmokeFailure(state['primary_failure'] + ' / ' + str(exc)) from exc
                if 'primary_failure' not in state:
                    check_interrupt()
    if dedicated:
        with step('verify retirement of the catalog after native cleanup'):
            fresh_bucket.verify_retirement(state)
    state.update(status='cleaned' if args.stage == 'cleanup' else 'passed', phase='finished')
    checkpoint()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', choices=['catalog', *FOUR_NODE_CASES, *PRIVATE_CASES, 'race', 'maintenance', 'engines', 'engine-mutations'])
    parser.add_argument('--endpoint', action='append')
    parser.add_argument('--binary', help='RustFS executable for the private restart case')
    parser.add_argument('--region', default=os.environ.get('AWS_DEFAULT_REGION', 'us-east-1'))
    parser.add_argument('--warehouse')
    parser.add_argument('--peer-warehouse')
    parser.add_argument('--scenario', choices=['full', 'replay'], help='race workload, default full')
    parser.add_argument('--stage', choices=['run', 'prepare', 'resume', 'cleanup'], default='run')
    parser.add_argument('--state', type=Path)
    parser.add_argument('--fresh-bucket', action='store_true')
    parser.add_argument('--directory', action='store_true', help='exercise directory activation on an enabled fleet')
    parser.add_argument('--require-vended', action='store_true')
    parser.add_argument('--check-denied', action='store_true')
    parser.add_argument('--engines', nargs='+', choices=['duckdb', 'spark', 'trino'], default=['duckdb', 'spark', 'trino'])
    args = parser.parse_args()
    if args.case in PRIVATE_CASES:
        args.binary = args.binary or os.environ.get('RUSTFS_BINARY')
        if not args.binary or args.endpoint or args.warehouse:
            parser.error(f'{args.case} requires --binary or RUSTFS_BINARY and no supplied endpoint or warehouse')
    elif args.binary:
        parser.error('--binary requires a private server case')
    if args.case == 'activation' and args.warehouse:
        parser.error('activation generates its own bucket')
    if args.warehouse is None and args.case not in (*PRIVATE_CASES, 'activation'):
        key = 'S3CHAOS_OPERATOR_WAREHOUSE' if args.case in ('operators', 'backup-integrity') else 'S3CHAOS_TABLE_WAREHOUSE'
        args.warehouse = os.environ.get(key)
    if args.case in PAIRED_CASES:
        args.peer_warehouse = args.peer_warehouse or os.environ.get('S3CHAOS_OPERATOR_WAREHOUSE')
    elif args.peer_warehouse:
        parser.error('--peer-warehouse requires discovery, directory or scope')
    if args.directory and args.case != 'operators':
        parser.error('--directory requires operators')
    if args.scenario and (args.case != 'race' or args.stage not in ('prepare', 'run')):
        parser.error('--scenario requires race --stage run or prepare. Resume uses the saved scenario.')
    if (args.stage != 'run') != bool(args.state) or args.state and args.case != 'race':
        parser.error('use --state with race --stage prepare, resume or cleanup')
    if args.stage == 'prepare' and args.state.exists():
        parser.error('prepare requires a fresh state path')
    if args.case != 'catalog' and (args.require_vended or args.check_denied or args.fresh_bucket):
        parser.error('credential checks require catalog')
    result = {'case': args.case, 'started_at': now(), 'cleanup': 'not_run'}
    args.signal = None
    finalizing = False

    def cancel(signum, _frame):
        # Finish active cleanup and ignore a second interrupt forwarded by the launcher.
        if args.signal:
            return
        args.signal = signal.Signals(signum).name
        stages = (result, result.get('bucket_smoke', {}), result.get('bucket_lifecycle', {}))
        if not finalizing and not defer_mutation_interrupt() and not any(stage.get('cleanup') == 'running' for stage in stages):
            raise KeyboardInterrupt

    with ExitStack() as handlers:
        for signum in (signal.SIGINT, signal.SIGTERM):
            handlers.callback(signal.signal, signum, signal.signal(signum, cancel))
        try:
            with step('Iceberg ' + args.case):
                result['sdk_versions'] = sdk_versions()
                run(args, result)
        except KeyboardInterrupt:
            args.signal = args.signal or 'SIGINT'
        except SmokeFailure as exc:
            result.update(status='failed', failure={'message': str(exc)})
        finalizing = True
        if args.signal:
            result.update(status='interrupted', signal=args.signal)
        result['finished_at'] = now()
        print(json.dumps(result, allow_nan=False), flush=True)
        return 130 if args.signal else int(result['status'] == 'failed')


if __name__ == '__main__':
    sys.exit(main())
