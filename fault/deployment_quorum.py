"""Verify quorum on a dedicated four-member deployment with one erasure set."""

import argparse
from contextlib import closing, ExitStack
import json
import os
from pathlib import Path
import signal
from time import time_ns
from uuid import uuid4

from fault import service_quorum
from fault.distributed_recovery import (check_view, cluster_view, ObserveWindow, readiness, timestamp, transition,
                                        wait_members, wait_state)
from fault.recovery_data import client, make_catalog, REGION, require, RecoveryFailure
from protocol.cross_node import origins, save
from protocol.vectors.smoke import check_status


def layout(view, nodes):
    baseline = check_view(view, nodes, None, None)
    backend = view['backend']
    width = backend['onlineDisks']
    require(backend['totalSets'] == [1] and backend['totalDrivesPerSet'] == [width]
            and all(len(ids) * 4 == width for ids in baseline['drives'].values())
            and 0 < backend['standardSCParity'] <= width // 2,
            'requires four equal members of one erasure set')
    return baseline


def validate_survivors(nodes, observations):
    # Loss of write quorum may also withdraw readiness. Require live HTTP processes
    # and record readiness separately before issuing the actual storage operations.
    require(set(observations) == set(nodes[:2]) and all(
        row['live'] == 'ready' and row['ready'] in ('ready', 'http-503')
        for row in observations.values()), 'could not verify both surviving HTTP servers')


def verify(report):
    nodes = origins(report['endpoints'])
    require(report['status'] == 'passed' and not report['failures'] and report['cleanup'] == 'passed'
            and report['case'] == 'deployment-quorum', 'incomplete deployment trial')
    baseline = layout(report['initial'], nodes)
    require(report['recovered'] == baseline and report['stopped'] == [4, 3] and report['started'] == [3, 4],
            'recovery of the original cluster not confirmed')
    validate_survivors(nodes, report['survivors'])
    probes = report['probes']
    service_quorum.validate(probes, nodes)
    windows = report['windows']
    require(set(windows) == set(nodes[2:]) and all(
        w['samples'] >= 2 and w['first_mismatch'] is None
        and 0 < w['start_ns'] <= probes['operations'][0]['started_ns']
        and w['end_ns'] >= probes['operations'][-1]['finished_ns'] for w in windows.values()),
        'incomplete observation of quorum loss')


def cleanup(endpoint, probes, failure):
    ns = probes['namespace']
    owner = probes['owner']['s3chaos-owner']
    observations = probes['observations']
    if probes.get('namespace_requested') and not probes.get('owns_namespace'):
        # An interrupted CreateNamespace precedes every table and index request.
        from pyiceberg.exceptions import NoSuchNamespaceError
        try:
            with closing(make_catalog(endpoint, probes['warehouse'], REGION)) as catalog:
                try:
                    properties = catalog.load_namespace_properties(ns)
                except NoSuchNamespaceError:
                    probes['namespace_recovery'] = 'absent'
                    return
                require(properties.get('s3chaos-owner') == owner, 'namespace owner changed')
                catalog.drop_namespace(ns)
                require((ns,) not in catalog.list_namespaces(), 'namespace still visible')
                probes['namespace_recovery'] = 'removed'
        except (Exception, KeyboardInterrupt) as exc:
            failure('cleanup-namespace', exc)
        return
    if probes.get('owns_namespace'):
        try:
            with closing(make_catalog(endpoint, probes['warehouse'], REGION)) as catalog:
                require(catalog.load_namespace_properties(ns).get('s3chaos-owner') == owner, 'namespace owner changed')
                for key in ('append', 'metadata', 'drop', 'created'):
                    try:
                        target = (ns, key)
                        if key not in probes and not catalog.table_exists(target):
                            require(not any(key in row for row in observations), 'inconsistent table visibility')
                            continue
                        table = catalog.load_table(target)
                        require(table.properties.get('s3chaos-owner') == owner, 'table owner changed')
                        versions = [row[key]['uuid'] for row in [probes, *observations] if key in row]
                        require(all(str(table.metadata.table_uuid) == v for v in versions), 'table identity changed')
                        catalog.drop_table(target)
                        require(not catalog.table_exists(target), 'table still visible')
                    except (Exception, KeyboardInterrupt) as exc:
                        failure('cleanup-table-' + key, exc)
                catalog.drop_namespace(ns)
                require((ns,) not in catalog.list_namespaces(), 'namespace still visible')
        except (Exception, KeyboardInterrupt) as exc:
            failure('cleanup-namespace', exc)
    with closing(client('s3vectors', endpoint)) as vectors:
        for key in ('data', 'config', 'drop', 'created'):
            try:
                target = service_quorum.index(probes, key)
                try:
                    current = check_status(vectors.get_index(**target))['index']
                except vectors.exceptions.NotFoundException as exc:
                    require(exc.response['ResponseMetadata']['HTTPStatusCode'] == 404
                            and 'arn_' + key not in probes
                            and not any('index_' + key in row for row in observations), 'inconsistent index visibility')
                    continue
                arn = current['indexArn']
                require(arn == probes.get('arn_' + key, arn) and current['indexName'] == target['indexName']
                        and current['vectorBucketName'] == target['vectorBucketName'], 'index identity changed')
                if key == 'created':
                    require(all(row.get('index_created', arn) == arn for row in observations), 'index ARN changed')
                tags = check_status(vectors.list_tags_for_resource(resourceArn=arn))['tags']
                require(tags.get('s3chaos-owner') == owner, 'index owner changed')
                check_status(vectors.delete_index(indexArn=arn))
                try:
                    vectors.get_index(indexArn=arn)
                except vectors.exceptions.NotFoundException as exc:
                    require(exc.response['ResponseMetadata']['HTTPStatusCode'] == 404, 'invalid index absence')
                else:
                    raise RecoveryFailure('index still visible')
            except (Exception, KeyboardInterrupt) as exc:
                failure('cleanup-index-' + key, exc)


def run(nodes, root):
    probes = {}
    path = root / 'summary.json'
    report = dict(case='deployment-quorum', status='failed', run_id=root.name, path=str(path),
                  started_at=timestamp(), endpoints=nodes, stopped=[], started=[], windows={}, failures=[],
                  probes=probes, cleanup='not_run')

    def checkpoint():
        try:
            save(path, report)
        except (OSError, KeyboardInterrupt) as exc:
            if not recovering:
                raise
            report['failures'].append(dict(phase='recovery-evidence', error=type(exc).__name__))

    def failure(phase, exc):
        item = dict(phase=phase, error=type(exc).__name__)
        if isinstance(exc, RecoveryFailure):
            item['reason'] = str(exc)
        report['failures'].append(item)
        checkpoint()

    endpoint = nodes[0]
    baseline = None
    requested = []
    recovering = False
    observers = {}
    try:
        report['initial'] = cluster_view(endpoint)
        baseline = layout(report['initial'], nodes)
        service_quorum.stage(endpoint, os.environ['S3CHAOS_TABLE_WAREHOUSE'],
                             os.environ['S3CHAOS_VECTOR_BUCKET'], probes, checkpoint)
        with ExitStack() as stack:
            catalog = stack.enter_context(closing(make_catalog(endpoint, probes['warehouse'], REGION)))
            vectors = stack.enter_context(closing(client('s3vectors', endpoint, read_timeout=35)))
            for n in (4, 3):
                requested.append(n)
                transition('stop', n, 90)
                wait_state(nodes[n-1], 'refused', 60)
                report['stopped'].append(n)
                observer = stack.enter_context(ObserveWindow(nodes[n-1], 'refused'))
                report['windows'][nodes[n-1]] = dict(start_ns=time_ns())
                observers[nodes[n-1]] = observer
                checkpoint()
            report['survivors'] = {url: dict(live=readiness(url, '/health'), ready=readiness(url))
                                   for url in nodes[:2]}
            checkpoint()
            validate_survivors(nodes, report['survivors'])
            service_quorum.writers(catalog, vectors, probes, endpoint, checkpoint)
    except (Exception, KeyboardInterrupt) as exc:
        recovering = True
        failure('trial', exc)
    finally:
        recovering = True
        for node, observer in observers.items():
            try:
                report['windows'][node].update(end_ns=time_ns(), samples=observer.samples,
                                               first_mismatch=observer.first_mismatch)
            except (Exception, KeyboardInterrupt) as exc:
                failure('window', exc)
        for n in reversed(requested):
            try:
                transition('start', n, 120)
                report['started'].append(n)
            except (Exception, KeyboardInterrupt) as exc:
                failure('restart-' + str(n), exc)
        if baseline:
            try:
                report['recovered'] = wait_members(endpoint, nodes, None, baseline, 180)
            except (Exception, KeyboardInterrupt) as exc:
                failure('recovery', exc)
        if probes:
            for node in nodes:
                try:
                    service_quorum.inspect(node, probes, checkpoint)
                except (Exception, KeyboardInterrupt) as exc:
                    failure('inspect', exc)
            checkpoint()
            before = len(report['failures'])
            try:
                cleanup(endpoint, probes, failure)
            except (Exception, KeyboardInterrupt) as exc:
                failure('cleanup', exc)
            report['cleanup'] = 'passed' if len(report['failures']) == before else 'failed'
    report.update(finished_at=timestamp(), status='passed' if not report['failures'] else 'failed')
    try:
        verify(report)
    except (Exception, KeyboardInterrupt) as exc:
        report['status'] = 'failed'
        failure('verification', exc)
    if any(item['error'] == 'KeyboardInterrupt' for item in report['failures']):
        report['status'] = 'interrupted'
    save(path, report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', action='append', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    control = Path(os.environ.get('S3CHAOS_FAULT_CONTROL', ''))
    if not control.is_absolute() or not control.is_file() or not os.access(control, os.X_OK):
        parser.error('S3CHAOS_FAULT_CONTROL must be an executable absolute path')
    nodes = origins(args.endpoint)
    root = args.output.resolve() / uuid4().hex
    root.mkdir(parents=True)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    report = run(nodes, root)
    print(json.dumps({key: report[key] for key in ('case', 'status', 'path', 'run_id')}))
    return 130 if report['status'] == 'interrupted' else int(report['status'] != 'passed')


if __name__ == '__main__':
    raise SystemExit(main())
