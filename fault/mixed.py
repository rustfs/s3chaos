"""Run seeded S3, Iceberg and vector operations concurrently against one deployment."""

import argparse
from base64 import b64encode
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import random
import signal
import sys
import threading
import time
from urllib.parse import urlsplit
from uuid import uuid4

from fault import distributed_recovery as recovery, mixed_metrics as metrics
from protocol import cross_node as cross
from protocol.cross_node import require, save
from protocol.data_smoke import now, sdk_versions
from protocol.s3.fixture import checksum, describe, read, version
from protocol.tables.smoke import verify_rows, verify_snapshots
from protocol.vectors.smoke import check_absent, check_arn, check_contents, check_query, check_status, vector


SERVICES = ('s3', 'iceberg', 'vectors')
# Keep each table well inside the single-page warehouse cleanup limit.
EPOCH_SIZE = 32


def _valid_large_mib(mib):
    # The extra seven bytes must fit RustFS's 5 GiB single PUT limit.
    return type(mib) is int and 0 < mib < 5 * 1024


def payload_size(index, mib):
    return mib * 1024 ** 2 + 7 if index % 2 else 1021


def body(seed, index, mib):
    return random.Random(f'{seed}/{index}').randbytes(payload_size(index, mib))


def payload_checksum(seed, index, mib):
    remaining = payload_size(index, mib)
    generator = random.Random(f'{seed}/{index}')
    digest = sha256()
    while remaining > 0:
        # randbytes consumes 32-bit words. Only the final block can end in a partial word.
        size = min(remaining, 64 * 1024)
        digest.update(generator.randbytes(size))
        remaining -= size
    return b64encode(digest.digest()).decode()


def rows(seed, index):
    return [{'id': i, 'value': f'row-{seed}-{i}'} for i in range(index + 1)]


def vectors(index):
    return [vector('first', [1.0, 0.0], 'sample'), vector('second', [0.0, 1.0], 'sample'),
            vector('latest', [-1.0, float(index + 1)], 'updated')]


def probe(client, target):
    reply = client.query_vectors(**target, topK=2, queryVector={'float32': [1.0, 0.0]},
                                 filter={'group': {'$eq': 'sample'}}, returnDistance=True, returnMetadata=True)
    result = {'ranking': check_query(reply, 'cosine', [('first', 0.0), ('second', 1.0)])}
    cross.observe(result, reply)
    return result


def vector_batch(index):
    return [*vectors(index), vector('temporary', [1.0, 0.0], 'temporary')]


def check_index(client, state, index):
    target = cross.vector_target(state)
    deletion = state['temporary_delete']
    present = deletion == 'not_attempted'
    if deletion == 'unknown':
        result = check_status(client.get_vectors(**target, keys=['temporary'], returnData=True, returnMetadata=True))
        present = bool(result['vectors'])
    rows_by_key = {r['key']: r for r in (vector_batch(index) if present else vectors(index))}
    inventory = check_contents(client, target, rows_by_key)
    if not present:
        check_absent(client, target, ['temporary'])
    inventory.update(temporary_delete=deletion, temporary_present=present)
    inventory.update(probe(client, target))
    return inventory


def reconcile_append(table, state, report):
    """Compare an unresolved POST with its exact staged snapshot and row, independently on each node."""
    pending = state['pending_append']
    current = table.current_snapshot()
    head = current.snapshot_id if current else None
    snapshots, rows = list(state['snapshots']), list(state['rows'])
    report.update(base=pending['base'], observed_head=head,
                  ancestry=[[s.snapshot_id, s.parent_snapshot_id] for s in table.snapshots()],
                  operation_id=pending['operation_id'])
    report['observed_rows'] = sorted(table.scan().to_arrow().to_pylist(), key=lambda r: r['id'])
    receipts = pending.get('attempts', [])
    accepted = [i for i, attempt in enumerate(receipts) if attempt.get('status') == 200]
    require(len(accepted) <= 1, 'multiple acknowledged appends at the same base')
    require(pending['base'] == (snapshots[-1] if snapshots else None), 'changed base for pending append')
    if accepted:
        i = accepted[0]
        require(receipts[i].get('snapshot_id') == pending['writers'][i]['snapshot_id'] == head,
                'acknowledged append differs from staged or observed snapshot')
    if head == pending['base']:
        report['decision'] = 'unchanged'
    else:
        matches = [i for i, writer in enumerate(pending['writers']) if writer['snapshot_id'] == head]
        require(len(matches) == 1, 'current snapshot matches no unique submitted append')
        index = matches[0]
        status = receipts[index].get('status') if index < len(receipts) else None
        writer = pending['writers'][index]
        report.update(decision='acknowledged' if accepted else 'observed-without-acknowledgement',
                      writer=writer, writer_status=status)
        require(status is None or status == 200 or status >= 500, 'rejected append became visible')
        snapshots.append(head)
        rows.append(writer['row'])
    require(report['observed_rows'] == rows, 'current rows differ from submitted and acknowledged appends')
    return snapshots, rows


def check_table(table, state, report=None):
    snapshots, rows = state['snapshots'], state['rows']
    if 'pending_append' in state:
        snapshots, rows = reconcile_append(table, state, report if report is not None else {})
    require(snapshots, 'missing Iceberg receipts')
    verify_snapshots(table, state['table_uuid'], dict(zip(snapshots, [None, *snapshots[:-1]], strict=True)), snapshots[-1])
    require(len(snapshots) == len(rows), 'missing accepted Iceberg row')
    verify_rows(table, rows)
    history = range(len(snapshots)) if 'pending_append' in state else sorted({0, len(snapshots) // 2, len(snapshots) - 1})
    for i in history:
        verify_rows(table, rows[:i + 1], snapshots[i])
    return {'snapshots': snapshots, 'rows': len(snapshots)}


def check_s3(client, state):
    target = {'Bucket': state['bucket'], 'Key': cross.KEY}
    versions = state['versions']
    require(versions, 'missing S3 receipts')
    history = client.list_object_versions(Bucket=state['bucket'], Prefix=cross.KEY)
    require(history.get('IsTruncated') is False, 'truncated final history')
    for kind in ('Versions', 'DeleteMarkers'):
        listed = [(v['Key'], v['VersionId'], v['IsLatest']) for v in history.get(kind, [])]
        expected = [(cross.KEY, item['id'], item == versions[-1]) for item in reversed(versions) if item['kind'] == kind]
        require(listed == expected, f'{kind} differ from confirmed operations')
    for item in versions:
        if item['kind'] == 'Versions':
            data = body(state['seed'], item['index'], state['large_mib'])
            require(checksum(data) == item['sha256'], 'unexpected seed or payload')
            read(client.get_object(**target, VersionId=item['id']), data, identity=item['id'], tag=item['etag'])
    if versions[-1]['kind'] == 'Versions':
        data = body(state['seed'], versions[-1]['index'], state['large_mib'])
        read(client.get_object(**target), data, identity=versions[-1]['id'], tag=versions[-1]['etag'])
    else:
        from botocore.exceptions import ClientError
        try:
            reply = client.get_object(**target)
        except ClientError as exc:
            require(exc.response['ResponseMetadata']['HTTPStatusCode'] == 404
                    and exc.response['Error']['Code'] == 'NoSuchKey', 'wrong marker read status')
        else:
            reply['Body'].close()
            require(False, 'deleted object remains visible')
    return {'entries': len(versions)}


def verify(state, endpoint, service, report=None):
    if service == 's3':
        with closing(cross.client('s3', endpoint, state)) as client:
            return check_s3(client, state)
    if service == 'iceberg':
        with closing(cross.catalog_for(endpoint, state)) as catalog:
            return check_table(cross.table_for(catalog, endpoint, state), state, report)
    with closing(cross.client('s3vectors', endpoint, state)) as client:
        index = check_status(client.get_index(**cross.vector_target(state)))['index']
        require(index['indexArn'] == state['index_arn'], 'index identity changed')
        require(state['last_vector'] >= 0, 'missing vector receipts')
        return check_index(client, state, state['last_vector'])


def competing_append(catalog, table, peer, state, index, entry, persist=None):
    from protocol.tables import commits
    from protocol.tables.catalog import COMPACTION, rest

    path = state['namespace'] + '/tables/events'
    base = state['snapshots'][-1]
    with closing(cross.catalog_for(peer, state)) as second, closing(cross.catalog_for(peer, state)) as maintenance:
        tables = [table, cross.table_for(second, peer, state)]
        require(all(t.current_snapshot().snapshot_id == base for t in tables), 'different append bases')
        intents = [commits.prepare(t, 'append', index * 2 + n) for n, t in enumerate(tables)]
        writers = []
        for client, intent in zip((catalog, second), intents, strict=True):
            staged = [u['snapshot'] for u in intent['payload']['updates'] if u['action'] == 'add-snapshot']
            require(len(staged) == 1 and staged[0].get('parent-snapshot-id') == base, 'wrong staged ancestry')
            writers.append({'node': client.uri, 'idempotency_key': intent['key'], 'row': intent['row'],
                            'snapshot_id': staged[0]['snapshot-id']})
        require(len({w['snapshot_id'] for w in writers}) == 2, 'duplicate staged snapshot')
        pending = state['pending_append'] = {'operation_id': entry['id'], 'base': base, 'writers': writers}
        entry.update(base=base, writers=writers)
        if persist:
            persist(pending)

        def plan():
            report = rest(maintenance, path + '/maintenance/metadata', 'POST', {'compaction': COMPACTION})['compaction']
            return {'snapshot': report['current_snapshot_id'], 'candidates': report['candidate_file_count']}

        requests = [lambda c=c, intent=intent: commits.submit(c, path, intent)
                    for c, intent in zip((catalog, second), intents, strict=True)]
        if index >= 2:
            requests.append(plan)
        attempts = entry['attempts'] = commits.overlap(requests, collect_errors=True)
        pending['attempts'] = attempts[:2]
        failures = [attempt['error'] for attempt in attempts if 'error' in attempt]
        require(not failures, ' / '.join(failures))
        require(sorted(a['status'] for a in attempts[:2]) == [200, 409], 'one append must conflict')
        winner = 0 if attempts[0]['status'] == 200 else 1
        identity = attempts[winner]['snapshot_id']
        require(identity == writers[winner]['snapshot_id'], 'acknowledged the wrong staged snapshot')
        if index >= 2:
            require(attempts[2]['snapshot'] in (base, identity) and attempts[2]['candidates'] >= 2,
                    'maintenance returned the wrong snapshot or file count')
        snapshot = cross.table_for(second, peer, state).current_snapshot()
        require(snapshot.snapshot_id == identity, 'wrong accepted snapshot')
        return intents[winner]['row'], snapshot


def cycle(service, endpoint, state, index, operation, peer=None, persist=None):
    if service == 's3':
        key = {'Bucket': state['bucket'], 'Key': cross.KEY}
        data = body(state['seed'], index, state['large_mib'])
        digest = checksum(data)
        with closing(cross.client('s3', endpoint, state)) as s3:
            with operation('put', sha256=digest, size=len(data)) as entry:
                reply = s3.put_object(**key, Body=data, ChecksumSHA256=digest)
                cross.observe(entry, reply)
                identity = version(reply)
                require(reply.get('ChecksumSHA256') == digest and entry['status'] == 200, 'PUT checksum/status changed')
                require(identity not in {v['id'] for v in state['versions']}, 'duplicate VersionId')
                state['versions'].append({'id': identity, 'kind': 'Versions', 'index': index,
                                          'sha256': digest, 'etag': reply['ETag']})
                entry['version'] = identity
            with operation('read', version=identity) as entry:
                reply = s3.get_object(**key)
                cross.observe(entry, reply)
                read(reply, data, identity=identity, tag=state['versions'][-1]['etag'])
            if index % 3 == 1:
                with operation('delete') as entry:
                    reply = s3.delete_object(**key)
                    cross.observe(entry, reply)
                    identity = version(reply)
                    require(reply['DeleteMarker'] is True and entry['status'] == 204
                            and identity not in {v['id'] for v in state['versions']}, 'invalid delete marker')
                    state['versions'].append({'id': identity, 'kind': 'DeleteMarkers'})
                    entry['version'] = identity
    elif service == 'iceberg':
        import pyarrow as arrow
        with closing(cross.catalog_for(endpoint, state)) as catalog:
            table = cross.table_for(catalog, endpoint, state)
            row = rows(state['seed'], index)[-1]
            competing = bool(peer and index)
            with operation('competing-appends' if competing else 'append') as entry:
                if competing:
                    row, current = competing_append(catalog, table, peer, state, index, entry, persist)
                else:
                    def observe(response, **kwargs):
                        if response.request.method == 'POST':
                            entry.setdefault('commits', []).append({'method': 'POST', 'status': response.status_code,
                                                                     'request_id': response.headers.get('x-amz-request-id')})
                    catalog._session.hooks['response'].append(observe)
                    table.append(arrow.Table.from_pylist([row], schema=table.schema().as_arrow()))
                    require(len(entry.get('commits', [])) == 1 and entry['commits'][0]['status'] == 200,
                            'missing or repeated Iceberg commit')
                    current = table.current_snapshot()
                previous = state['snapshots'][-1] if state['snapshots'] else None
                require(current and current.snapshot_id not in state['snapshots']
                        and current.parent_snapshot_id == previous, 'invalid append ancestry')
                state['snapshots'].append(current.snapshot_id)
                state['rows'].append(row)
                state.pop('pending_append', None)
                entry.update(row=row, snapshot_id=current.snapshot_id, parent=previous)
            with operation('scan'):
                verify_rows(cross.table_for(catalog, endpoint, state), state['rows'])
    else:
        target = cross.vector_target(state)
        with closing(cross.client('s3vectors', endpoint, state)) as client:
            batch = vector_batch(index)
            with operation('upsert', keys=[row['key'] for row in batch]) as entry:
                def upsert():
                    reply = check_status(client.put_vectors(**target, vectors=batch))
                    receipt = {}
                    cross.observe(receipt, reply)
                    entry.update(receipt, write_outcome='acknowledged')
                    state.update(last_vector=index, temporary_delete='not_attempted',
                                 vector_write={'index': index, 'endpoint': endpoint, **receipt})
                    if persist:
                        persist(state['vector_write'])
                    require(receipt['request_id'] and receipt['retries'] == 0, 'missing vector write receipt or retried')
                    return receipt

                if peer and index:
                    from protocol.tables.commits import overlap
                    with closing(cross.client('s3vectors', peer, state)) as reader:
                        entry['reader'] = peer
                        attempts = overlap([upsert, lambda: probe(reader, target)], collect_errors=True)
                        entry.update(writer=attempts[0], concurrent_query=attempts[1])
                        failures = [attempt['error'] for attempt in attempts if 'error' in attempt]
                        require(not failures, ' / '.join(failures))
                else:
                    upsert()
            with operation('delete', keys=['temporary']) as entry:
                state['temporary_delete'] = 'unknown'
                reply = client.delete_vectors(**target, keys=['temporary'])
                cross.observe(entry, reply)
                check_status(reply)
                state['temporary_delete'] = 'acknowledged'
            with operation('query-and-readback') as entry:
                entry.update(check_index(client, state, index))


def workload(state, path, active, args, deadline, records, samples):
    lock = threading.Lock()
    journal = path.with_name('operations.jsonl')

    def record(row):
        with lock, journal.open('a') as stream:
            stream.write(json.dumps(row, allow_nan=False) + '\n')
            stream.flush()
            os.fsync(stream.fileno())

    def worker(service, endpoint, index):
        @contextmanager
        def operation(action, **fields):
            entry = {'id': uuid4().hex, 'service': service, 'operation': action, 'endpoint': endpoint,
                     'index': index, 'seed': state['seed'], 'run_id': state['run_id'], 'started_at': now(), 'outcome': 'unknown', **fields}
            record(entry)
            start = time.monotonic()
            try:
                yield entry
                entry['outcome'] = 'acknowledged'
            except BaseException as exc:
                entry['error'] = type(exc).__name__
                if isinstance(getattr(exc, 'response', None), dict):
                    cross.observe(entry, exc.response)
                    if entry['status'] in (400, 403, 404, 409, 412, 422):
                        entry['outcome'] = 'rejected'
                raise
            finally:
                entry.update(elapsed_ms=1000 * (time.monotonic() - start), finished_at=now())
                record(entry)
                with lock:
                    records.append(entry)

        peer = active[(active.index(endpoint) + 1) % len(active)] if args.contend else None
        label = 'append' if service == 'iceberg' else 'vectors'
        cycle(service, endpoint, state, index, operation, peer,
              lambda pending: save(path.with_name(f'{label}-{index}.json'), pending))

    with ThreadPoolExecutor(max_workers=3) as pool:
        for index in range(EPOCH_SIZE):
            if index and time.monotonic() >= deadline:
                break
            started = time.monotonic()
            pending = [pool.submit(worker, service, active[(index + j) % len(active)], index)
                       for j, service in enumerate(SERVICES)]
            errors = []
            for service, future in zip(SERVICES, pending):
                try:
                    future.result()
                except Exception as exc:
                    errors.append(f'{service}: {describe(exc)}')
            save(path, state)
            require(not errors, ', '.join(errors))
            if index == 0 or time.monotonic() - samples[-1]['at_seconds'] >= 5:
                samples.append({'at_seconds': time.monotonic(), **metrics.sample(args.metrics_url)})
            delay = min(started + args.interval, deadline) - time.monotonic()
            if delay > 0:
                time.sleep(delay)


def epoch(args, directory, seed, duration, records, samples, publish):
    run_id = uuid4().hex
    directory.mkdir()
    path = directory / 'fixtures.json'
    state = {'schema_version': 2, 'run_id': run_id, **cross.fixtures(run_id), 'endpoints': args.endpoint,
             'region': os.environ.get('AWS_DEFAULT_REGION') or 'us-east-1',
             'warehouse': os.environ['S3CHAOS_TABLE_WAREHOUSE'], 'vector_bucket': os.environ['S3CHAOS_VECTOR_BUCKET'],
             'seed': seed, 'large_mib': args.large_mib, 'versions': [], 'snapshots': [], 'rows': [],
             'last_vector': -1, 'resources': {}}
    save(path, state)
    report = {'run_id': run_id, 'seed': seed, 'verified': [], 'failures': [], 'cleanup': {}, 'workload_seconds': 0}
    fault = args.endpoint[args.fault_node - 1] if args.fault_node else None
    active = [node for node in args.endpoint if node != fault]
    offline = None
    waiting = False
    window = None
    interrupted = False
    try:
        if fault:
            report['baseline'] = recovery.wait_members(active[0], args.endpoint, None, None, args.transition_timeout)
        cross.create(path, state, active[0])
        if fault:
            publish('awaiting-outage')
            waiting = True
            recovery.transition('stop', args.fault_node, args.transition_timeout)
            recovery.wait_state(fault, 'refused', args.transition_timeout)
            offline = time.monotonic()
            report['degraded'] = recovery.wait_members(active[0], args.endpoint, urlsplit(fault).netloc,
                                                       report['baseline'], args.transition_timeout)
            window = recovery.ObserveWindow(fault, 'refused')
        publish('workload')
        samples.append({'at_seconds': time.monotonic(), **metrics.sample(args.metrics_url)})
        started = time.monotonic()
        try:
            with window if window else nullcontext():
                require(not window or not window.first_mismatch, 'node was reachable before the workload')
                workload(state, path, active, args, started + duration, records, samples)
        finally:
            report['workload_seconds'] = time.monotonic() - started
            if window:
                report['outage_samples'] = window.samples
                report['first_mismatch'] = window.first_mismatch
        samples.append({'at_seconds': time.monotonic(), **metrics.sample(args.metrics_url)})
        require(not window or (window.samples >= 2 and not window.first_mismatch), 'outage did not cover the workload')
    except (Exception, KeyboardInterrupt) as exc:
        report['failures'].append(describe(exc))
        interrupted = isinstance(exc, KeyboardInterrupt)
    finally:
        def checkpoint(write, *values):
            nonlocal interrupted
            try:
                write(*values)
            except (OSError, KeyboardInterrupt) as exc:
                interrupted |= isinstance(exc, KeyboardInterrupt)
                report['failures'].append('recovery evidence: ' + describe(exc))

        if waiting:
            checkpoint(publish, 'awaiting-recovery')
            try:
                requested = time.monotonic()
                recovery.transition('start', args.fault_node, args.transition_timeout)
                recovery.wait_state(fault, 'ready', args.transition_timeout)
                if offline is not None:
                    report['observed_outage_seconds'] = time.monotonic() - offline
                report['restored'] = recovery.wait_members(active[0], args.endpoint, None, report['baseline'],
                                                          args.transition_timeout)
                report['membership_recovery_seconds'] = time.monotonic() - requested
            except (Exception, KeyboardInterrupt) as exc:
                interrupted |= isinstance(exc, KeyboardInterrupt)
                report['failures'].append('recovery: ' + describe(exc))
        checkpoint(publish, 'verification')
        checkpoint(save, path, state)
        for endpoint in args.endpoint:
            for service in SERVICES:
                inspection = {'endpoint': endpoint, 'service': service, 'status': 'failed'}
                audit = None
                if service == 'iceberg' and 'pending_append' in state:
                    audit = inspection['reconciliation'] = {}
                try:
                    inspection.update(data=verify(state, endpoint, service, audit), status='passed')
                except (Exception, KeyboardInterrupt) as exc:
                    interrupted |= isinstance(exc, KeyboardInterrupt)
                    inspection.update(error=describe(exc))
                    report['failures'].append(service + ' readback: ' + describe(exc))
                report['verified'].append(inspection)
                checkpoint(save, directory / 'readback.json', report)
        if 'pending_append' in state:
            heads = [check['reconciliation'].get('observed_head') for check in report['verified']
                     if check['service'] == 'iceberg']
            if len(set(heads)) != 1:
                report['failures'].append('Iceberg nodes disagree on the pending append')
        if waiting and 'membership_recovery_seconds' in report:
            report['recovery_to_readback_seconds'] = time.monotonic() - requested
            report['data_verified'] = all(check['status'] == 'passed' for check in report['verified'])
        for service, cleanup in [('vectors', cross.cleanup_vectors), ('iceberg', cross.cleanup_table),
                                 ('s3', cross.cleanup_bucket)]:
            try:
                cleanup(path, state, active[0])
                report['cleanup'][service] = 'passed'
            except (Exception, KeyboardInterrupt) as exc:
                interrupted |= isinstance(exc, KeyboardInterrupt)
                report['cleanup'][service] = 'failed'
                report['failures'].append(service + ' cleanup: ' + describe(exc))
        save(directory / 'readback.json', report)
    if interrupted:
        raise KeyboardInterrupt
    return report


def trial(args, root, seed):
    directory = root / str(seed)
    directory.mkdir()
    result = {'seed': seed, 'status': 'running', 'started_at': now(), 'epochs': [], 'samples': [], 'statistics': {}}

    def publish(phase):
        result['phase'] = phase
        save(directory / 'summary.json', result)

    records = []
    elapsed = 0
    publish('preparing')
    try:
        while elapsed < args.duration:
            index = len(result['epochs'])
            report = epoch(args, directory / f'epoch-{index}', f'{seed}/{index}', args.duration - elapsed,
                           records, result['samples'], publish)
            result['epochs'].append(report)
            elapsed += report['workload_seconds']
            if report['failures']:
                break
            require(report['workload_seconds'] > 0, 'empty workload')
            if args.fault_node:
                break
        result['elapsed_seconds'] = elapsed
        if records:
            for service in (*SERVICES, 'all'):
                selected = [r for r in records if service == 'all' or r['service'] == service]
                if selected:
                    result['statistics'][service] = metrics.measure(selected, elapsed)
        require(elapsed >= args.duration and result['samples'] and result['epochs']
                and not any(r['failures'] for r in result['epochs']), 'incomplete or failed trial')
        for service in SERVICES:
            stats = result['statistics'][service]
            require(stats['failed'] == 0 and (args.max_p99_ms is None or stats['p99_ms'] <= args.max_p99_ms),
                    f'{service} operation failure or latency threshold exceeded')
        require(any(r['service'] == 's3' and r['operation'] == 'delete' for r in records),
                'duration was too short to exercise overwrite and deletion')
        if args.contend:
            require(any('concurrent_query' in r for r in records) and
                    any(r['operation'] == 'competing-appends' and len(r['attempts']) == 3 for r in records),
                    'duration was too short for append competition, compaction planning and concurrent queries')
        result['status'] = 'passed'
    except KeyboardInterrupt:
        result['status'] = 'interrupted'
    except Exception as exc:
        result.update(status='failed', error=describe(exc))
    finally:
        result['finished_at'] = now()
        publish('finished')
    return result


def _time(value):
    stamp = datetime.fromisoformat(value)
    require(stamp.tzinfo is not None, 'missing timestamp offset')
    return stamp


def _positive(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _receipt(entry, status=200):
    require(entry['status'] == status and entry['request_id'] and entry['retries'] == 0 and 'error' not in entry,
            'missing or failed service receipt')


def _ranking(entry):
    _receipt(entry)
    expected = [('first', 0.0), ('second', 1.0)]
    for row, (key, distance) in zip(entry['ranking'], expected, strict=True):
        require(row['key'] == key and type(row['distance']) in (float, int)
                and math.isclose(row['distance'], distance, abs_tol=1e-6), 'wrong vector ranking')


def _vector_readback(entry, state):
    _ranking(entry)
    require(entry['get_count'] == entry['list_count'] == len(vectors(state['last_vector']))
            and 1 <= entry['list_pages'] <= entry['list_count'], 'vector inventory differs')
    if 'temporary_delete' in state:
        require(entry['temporary_delete'] == 'acknowledged' and entry['temporary_present'] is False,
                'missing temporary vector deletion')


def _overlap(attempts):
    require(all(type(a['start_ns']) is int and type(a['end_ns']) is int and 'error' not in a for a in attempts)
            and 0 < max(a['start_ns'] for a in attempts) < min(a['end_ns'] for a in attempts),
            'missing concurrent request interval')


def _append_evidence(folder, entry, peer, state):
    i = entry['index']
    parent = state['snapshots'][i - 1] if i else None
    require(entry['parent'] == parent and entry['snapshot_id'] == state['snapshots'][i]
            and entry['row'] == state['rows'][i], 'wrong append history')
    if entry['operation'] == 'append':
        commit, = entry['commits']
        require(commit['status'] == 200 and commit['method'] == 'POST' and entry['row'] == rows(state['seed'], i)[-1],
                'invalid append receipt')
        return
    attempts = entry['attempts']
    _overlap(attempts)
    require(len(attempts) == (3 if i >= 2 else 2) and entry['base'] == parent
            and sorted(a['status'] for a in attempts[:2]) == [200, 409], 'wrong append competition')
    candidates = [{'id': j, 'value': f'writer-{j}'} for j in (2*i, 2*i + 1)]
    if 'writers' in entry:
        writers = entry['writers']
        staged = json.loads((folder / f'append-{i}.json').read_text())
        require(staged == {'base': parent, 'operation_id': entry['id'], 'writers': writers}
                and [w['row'] for w in writers] == candidates and len({w['snapshot_id'] for w in writers}) == 2,
                'changed prepared append')
    else:
        # Older journals embedded both rows before separate intent files were introduced.
        require(entry['candidates'] == candidates, 'changed candidate rows')
    for j, endpoint in enumerate((entry['endpoint'], peer)):
        attempt = attempts[j]
        require(attempt['node'] == endpoint + '/iceberg' and attempt['kind'] == 'append'
                and attempt['idempotency_key'], 'wrong writer')
        if 'writers' in entry:
            writer = entry['writers'][j]
            require(all(writer[k] == attempt[k] for k in ('node', 'idempotency_key'))
                    and (attempt['status'] == 409 or writer['snapshot_id'] == entry['snapshot_id']),
                    'writer does not match staged request')
        if attempt['status'] == 200:
            require(attempt['snapshot_id'] == entry['snapshot_id'] and candidates[j] == entry['row'],
                    'wrong winning append')
    if i >= 2:
        require(attempts[2]['snapshot'] in (parent, entry['snapshot_id']) and attempts[2]['candidates'] >= 2,
                'invalid maintenance result')


def _journal(folder, state, active, bounds, seen):
    pending, completed = {}, {}
    with (folder / 'operations.jsonl').open(encoding='utf-8') as source:
        for line in source:
            row = json.loads(line)
            op, index, service = row['id'], row['index'], row['service']
            require(row['run_id'] == state['run_id'] and row['seed'] == state['seed'] and
                    type(index) is int and 0 <= index < EPOCH_SIZE and
                    row['endpoint'] == active[(index + SERVICES.index(service)) % len(active)], 'wrong operation origin')
            if row['outcome'] == 'unknown':
                require(op and op not in seen and 'finished_at' not in row, 'duplicate operation')
                seen.add(op)
                pending[op] = row
                continue
            intent = pending.pop(op)
            require(row['outcome'] == 'acknowledged' and 'error' not in row
                    and all(row[k] == v for k, v in intent.items() if k != 'outcome')
                    and bounds[0] <= _time(row['started_at']) <= _time(row['finished_at']) <= bounds[1]
                    and _positive(row['elapsed_ms']), 'invalid operation completion')
            completed.setdefault((index, service), []).append(row)
    require(not pending, 'unresolved operation')
    return completed


def _cycle_evidence(folder, state, active, contend, bounds, seen):
    operations = _journal(folder, state, active, bounds, seen)
    snapshots = state['snapshots']
    require(1 <= len(snapshots) <= EPOCH_SIZE and len(set(snapshots)) == len(snapshots) == len(state['rows'])
            and all(type(v) is int and v > 0 for v in snapshots) and state['last_vector'] == len(snapshots) - 1
            and 'pending_append' not in state, 'incomplete epoch fixtures')
    records, versions = [], []
    for i in range(len(snapshots)):
        compete = contend and i > 0
        plan = (['put', 'read'] + (['delete'] if i % 3 == 1 else []),
                ['competing-appends' if compete else 'append', 'scan'], ['upsert', 'delete', 'query-and-readback'])
        for service, names in zip(SERVICES, plan, strict=True):
            items = operations.pop((i, service))
            require([r['operation'] for r in items] == names
                    and all(_time(a['finished_at']) <= _time(b['started_at']) for a, b in zip(items, items[1:])),
                    'missing or unordered cycle operations')
            records.extend(items)
            first = items[0]
            peer = active[(active.index(first['endpoint']) + 1) % len(active)]
            if service == 's3':
                for item in items:
                    _receipt(item, 204 if item['operation'] == 'delete' else 200)
                require(first['version'] == items[1]['version'] and first['etag'] == items[1]['etag'] and first['etag']
                        and first['size'] == payload_size(i, state['large_mib'])
                        and first['sha256'] == payload_checksum(state['seed'], i, state['large_mib']),
                        'S3 write/read mismatch')
                versions.append(dict(kind='Versions', id=first['version'], index=i, sha256=first['sha256'], etag=first['etag']))
                if len(items) == 3:
                    versions.append(dict(kind='DeleteMarkers', id=items[2]['version']))
            elif service == 'iceberg':
                _append_evidence(folder, first, peer, state)
            else:
                _receipt(first)
                _receipt(items[1])
                require(first['keys'] == [v['key'] for v in vector_batch(i)] and items[1]['keys'] == ['temporary'],
                        'wrong vector keys')
                _vector_readback(items[2], state)
                if 'vector_write' in state or 'write_outcome' in first:
                    receipt = json.loads((folder / f'vectors-{i}.json').read_text())
                    require(first['write_outcome'] == 'acknowledged' and state['temporary_delete'] == 'acknowledged'
                            and receipt == {k: first[k] for k in ('index', 'endpoint', 'status', 'request_id', 'retries', 'etag')}
                            and (i != state['last_vector'] or state['vector_write'] == receipt), 'wrong vector receipt')
                if compete:
                    writer = first.get('writer', first)
                    require(first['reader'] == peer and writer['request_id'] == first['request_id'], 'wrong vector peer')
                    _receipt(writer)
                    _ranking(first['concurrent_query'])
                    _overlap([writer, first['concurrent_query']])
    require(not operations and versions == state['versions'] and len({v['id'] for v in versions}) == len(versions)
            and all(v['id'] and v['id'] != 'null' for v in versions), 'version history differs')
    return records


def _outage_evidence(epoch, endpoints, fault):
    if fault is None:
        require(not {'baseline', 'degraded', 'restored', 'outage_samples', 'first_mismatch',
                     'observed_outage_seconds', 'data_verified'}.intersection(epoch), 'unexpected outage evidence')
        return endpoints
    baseline, degraded = epoch['baseline'], epoch['degraded']
    target = urlsplit(endpoints[fault - 1]).netloc
    members = {urlsplit(url).netloc for url in endpoints}
    live = members - {target}
    drives = baseline['drives']
    ids = [drive for group in drives.values() for drive in group]
    require(epoch['restored'] == baseline and baseline['deployment_id'] == degraded['deployment_id']
            and baseline['deployment_id'] and baseline['members'] == dict.fromkeys(members, 'online')
            and set(drives) == members and all(isinstance(g, list) and g for g in drives.values())
            and all(ids) and len(set(ids)) == len(ids) and degraded['drives'] == {n: drives[n] for n in live}
            and degraded['members'][target] in ('offline', 'absent')
            and degraded['members'] == {**dict.fromkeys(live, 'online'), target: degraded['members'][target]},
            'incorrect outage inventory')
    require(type(epoch['outage_samples']) is int and epoch['outage_samples'] >= 2
            and epoch['first_mismatch'] is None and epoch['data_verified'] is True
            and _positive(epoch['observed_outage_seconds']) and epoch['observed_outage_seconds'] >= epoch['workload_seconds']
            and _positive(epoch['membership_recovery_seconds']) and _positive(epoch['recovery_to_readback_seconds'])
            and epoch['membership_recovery_seconds'] <= epoch['recovery_to_readback_seconds'], 'incomplete outage window')
    return [url for i, url in enumerate(endpoints, 1) if i != fault]


def _epoch_evidence(folder, epoch, summary, seed, bounds, seen):
    state = json.loads((folder / 'fixtures.json').read_text())
    endpoints = summary['endpoints']
    require(epoch == json.loads((folder / 'readback.json').read_text()) and epoch['failures'] == []
            and epoch['cleanup'] == dict.fromkeys(SERVICES, 'passed') and _positive(epoch['workload_seconds'])
            and state['resources'] == dict.fromkeys(('s3', 'namespace', 'table', 'vectors'), 'deleting')
            and epoch['run_id'] == state['run_id'] and epoch['seed'] == state['seed'] == seed
            and state['endpoints'] == endpoints and type(state['large_mib']) is int
            and state['large_mib'] == summary['large_mib']
            and all(state[key] == value for key, value in cross.fixtures(epoch['run_id'], state['schema_version']).items())
            and state['table_uuid'] and state['warehouse'] and state['vector_bucket'], 'invalid mixed fixtures')
    check_arn(state['index_arn'], state['region'], f"bucket/{state['vector_bucket']}/index/{state['index']}")
    active = _outage_evidence(epoch, endpoints, summary['fault_node'])
    records = _cycle_evidence(folder, state, active, summary['contend'], bounds, seen)
    expected = {(node, service) for node in endpoints for service in SERVICES}
    for result in epoch['verified']:
        service, data = result['service'], result['data']
        expected.remove((result['endpoint'], service))
        require(result['status'] == 'passed' and 'error' not in result, 'failed readback')
        if service == 's3':
            require(data['entries'] == len(state['versions']), 'wrong version count')
        elif service == 'iceberg':
            require(data['snapshots'] == state['snapshots'] and data['rows'] == len(state['rows']), 'wrong table readback')
        else:
            _vector_readback(data, state)
    require(not expected, 'missing service readback')
    return records


def validate_trial_evidence(root, summary):
    """Reconstruct completed trials from their journals, fixtures and per-node observations."""
    try:
        endpoints, fault = summary['endpoints'], summary['fault_node']
        require(summary['case'] == 'mixed' and summary['status'] == 'passed' and type(summary['contend']) is bool
                and 1 <= len(endpoints) <= 4 and endpoints == cross.origins(endpoints, len(endpoints))
                and (fault is None or (type(fault) is int and 1 <= fault <= len(endpoints) == 4))
                and _valid_large_mib(summary['large_mib']) and _positive(summary['duration'])
                and summary['seeds'] == [t['seed'] for t in summary['trials']]
                and len(set(summary['seeds'])) == len(summary['trials'])
                and summary['reliability'] == metrics.aggregate(summary['trials']), 'incomplete mixed trial set')
        seen = set()
        for trial in summary['trials']:
            require(type(trial['seed']) is int and trial['status'] == 'passed', 'invalid trial')
            directory = root / str(trial['seed'])
            detail = json.loads((directory / 'summary.json').read_text())
            epochs, samples = detail['epochs'], detail['samples']
            elapsed = detail['elapsed_seconds']
            require(all(detail[k] == trial[k] for k in ('seed', 'status', 'statistics')) and detail['phase'] == 'finished'
                    and epochs and (not fault or len(epochs) == 1) and len(samples) >= 3 * len(epochs)
                    and _positive(elapsed) and elapsed >= summary['duration']
                    and elapsed == sum(e['workload_seconds'] for e in epochs), 'incomplete workload')
            previous = -1
            for sample in samples:
                client = sample['client']
                require(_positive(sample['at_seconds']) and sample['at_seconds'] > previous
                        and _time(detail['started_at']) <= _time(sample['at']) <= _time(detail['finished_at'])
                        and all(_positive(client[k]) for k in ('cpu_seconds', 'peak_rss_bytes', 'open_descriptors'))
                        and bool(sample['servers']) == (summary['server_metrics'] == 'sampled')
                        and all(values and all(math.isfinite(v) for v in values.values())
                                for values in sample['servers'].values()), 'invalid workload sample')
                previous = sample['at_seconds']
            bounds = (_time(samples[0]['at']), _time(samples[-1]['at']))
            records = []
            for index, epoch in enumerate(epochs):
                require(epoch['run_id'] not in seen, 'duplicate epoch')
                seen.add(epoch['run_id'])
                records.extend(_epoch_evidence(directory / f'epoch-{index}', epoch, summary,
                                              f"{trial['seed']}/{index}", bounds, seen))
            require(any(r['service'] == 's3' and r['operation'] == 'delete' for r in records)
                    and (not summary['contend'] or any(r['operation'] == 'competing-appends'
                                                      and len(r['attempts']) == 3 for r in records)),
                    'missing workload coverage')
            for service in (*SERVICES, 'all'):
                selected = [r for r in records if service == 'all' or r['service'] == service]
                stats = metrics.measure(selected, elapsed)
                limit = summary['max_p99_ms']
                require(stats == trial['statistics'][service] and
                        (service == 'all' or limit is None or stats['p99_ms'] <= limit), 'wrong workload statistics')
        return True
    except (AttributeError, TypeError, KeyError, ValueError, IndexError, OverflowError, OSError, cross.SmokeFailure):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', action='append', required=True)
    parser.add_argument('--output', type=Path, default=Path('target/mixed'))
    parser.add_argument('--trials', type=int, default=3)
    parser.add_argument('--seed', type=int, default=17)
    parser.add_argument('--duration', type=int, default=120)
    parser.add_argument('--interval', type=float, default=1, help='minimum cycle period in seconds')
    parser.add_argument('--large-mib', type=int, default=8)
    parser.add_argument('--contend', action='store_true', help='overlap competing commits, planning and vector mutations')
    parser.add_argument('--metrics-url', action='append', default=[])
    parser.add_argument('--max-p99-ms', type=float)
    parser.add_argument('--fault-node', type=int, choices=range(1, 5))
    parser.add_argument('--transition-timeout', type=int, default=180)
    args = parser.parse_args()
    if (min(args.trials, args.duration, args.transition_timeout) < 1 or not _valid_large_mib(args.large_mib)
            or not 0 <= args.interval < args.duration or not 1 <= len(args.endpoint) <= 4
            or (args.max_p99_ms is not None and not 0 < args.max_p99_ms < math.inf)):
        parser.error('check duration, trials, interval, latency threshold, object size, and topology')
    try:
        args.endpoint = cross.origins(args.endpoint, count=4 if args.fault_node else len(args.endpoint))
    except (ValueError, cross.SmokeFailure):
        parser.error('specify distinct HTTP(S) node origins, four nodes for an outage')
    for name in ('S3CHAOS_TABLE_WAREHOUSE', 'S3CHAOS_VECTOR_BUCKET', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY'):
        if not os.getenv(name):
            parser.error(f'{name} required')
    if args.fault_node:
        args.interval = max(args.interval, args.duration / EPOCH_SIZE)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    run_id = uuid4().hex
    root = args.output.resolve() / run_id
    root.mkdir(parents=True)
    result = {'case': 'mixed', 'run_id': run_id, 'started_at': now(), 'status': 'running', 'path': str(root),
              'sdk_versions': sdk_versions(), 'endpoints': args.endpoint, 'duration': args.duration,
              'interval': args.interval, 'large_mib': args.large_mib, 'fault_node': args.fault_node, 'contend': args.contend,
              'server_metrics': 'requested' if args.metrics_url else 'not_run', 'max_p99_ms': args.max_p99_ms,
              'seeds': list(range(args.seed, args.seed + args.trials)), 'trials': []}
    save(root / 'summary.json', result)
    print(root, flush=True)
    for seed in result['seeds']:
        completed = trial(args, root, seed)
        result['trials'].append({'seed': seed, 'status': completed['status'], 'statistics': completed['statistics']})
        result['reliability'] = metrics.aggregate(result['trials'])
        save(root / 'summary.json', result)
        if completed['status'] == 'interrupted':
            break
    result['status'] = 'passed' if result['reliability']['passed'] == args.trials else 'failed'
    if any(t['status'] == 'interrupted' for t in result['trials']):
        result['status'] = 'interrupted'
    if args.metrics_url:
        result['server_metrics'] = 'sampled' if all(t['status'] == 'passed' for t in result['trials']) else 'incomplete'
    result['finished_at'] = now()
    save(root / 'summary.json', result)
    print(json.dumps(result))
    return {'passed': 0, 'failed': 1, 'interrupted': 130}[result['status']]


if __name__ == '__main__':
    sys.exit(main())
