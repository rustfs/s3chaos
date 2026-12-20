"""Measure cross-service recovery around an externally controlled fault on node four."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
from random import Random
import re
import signal
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit
from uuid import uuid4

from fault import distributed_recovery as recovery
from protocol.cross_node import origins, require, save
from protocol.data_smoke import now, sdk_versions
from protocol.evidence import interrupted_exit
from protocol.s3.conditional import (enable_versioning, observe_after_failure, part_checksum, prepare_part, put,
                                     receipt, resolve, verify_history)
from protocol.s3.evidence import cleanup_receipts
from protocol.s3.fixture import checksum, describe, fixture, race
from protocol.s3.multipart import MIB, upload


FAULTS = ('pause', 'disk-offline', 'partition', 'delay')
ALL = [1, 2, 3, 4]
MATCH_KEY = 'fault/if-match'


def match_payloads(seed):
    random = Random(f'if-match-{seed}')
    return random.randbytes(512), [random.randbytes(4096 + i) for i in range(2)]


def match_writes(records):
    return [r for r in records if r['operation'] == 'put_object' and r['params'].get('Key') == MATCH_KEY
            and 'IfMatch' in r['params']]


def compete(nodes, root, evidence, history, payloads):
    writers = nodes[:2]
    operations = [(node, 'put_object', dict(Key=MATCH_KEY, Body=data, ChecksumSHA256=checksum(data),
                                            IfMatch=history[0][1], allow=(409, 412)))
                  for node, data in zip(writers, payloads, strict=True)]
    try:
        replies = race(operations)
        winners, _ = resolve('match', replies, payloads)
        history.extend(winners)
    except (Exception, KeyboardInterrupt):
        # A peer may time out after the other writer committed. Its durable receipt is still authoritative.
        try:
            records = [json.loads(row) for row in (root / 'requests.jsonl').read_text().splitlines()]
            data = {n.endpoint: p for n, p in zip(writers, payloads, strict=True)}
            for row in match_writes(records):
                if row.get('http_status') == 200:
                    try:
                        history.append(receipt(row['response'], data[row['endpoint']]))
                    except Exception as exc:
                        evidence['receipt_error'] = describe(exc)
        except Exception as exc:
            evidence['receipt_error'] = describe(exc)
        raise
    finally:
        evidence['versions'] = [r[0] for r in history]


def measurement(raw, expected, fault, target, baseline, previous=None):
    """Accept only direct observations from the trusted test host controller."""
    require(raw['fault'] == fault and type(raw['target']) is int and raw['target'] == 4
            and raw['endpoint'] == target and raw['active'] is expected, 'unexpected fault identity or state')
    require(type(raw['observed_ns']) is int and raw['observed_ns'] > 0 and type(raw['pid']) is int and raw['pid'] > 0
            and re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', raw['machine_id'])
            and raw['machine_id'].lower() not in ('unknown', 'none', 'null', '-'), 'invalid identity or observation time')
    if previous:
        require(raw['observed_ns'] > previous['observed_ns'] and raw['machine_id'] == previous['machine_id']
                and raw['pid'] == previous['pid'], 'stale probe or changed process')
    result = {k: raw[k] for k in ('fault', 'target', 'endpoint', 'machine_id', 'pid', 'active', 'observed_ns')}
    details = raw['details']
    if fault == 'pause':
        # macOS reports U while an active process waits for disk I/O.
        running = ('R', 'S', 'I', 'U') if sys.platform == 'darwin' else ('R', 'S', 'I')
        require(details['state'] in (('T',) if expected else running), 'process state differs from requested pause')
        keys = ['state']
    elif fault == 'disk-offline':
        drives = baseline['drives'][urlsplit(target).netloc]
        require(details['drive_id'] in drives and details['online'] is (not expected)
                and Path(details['path']).is_absolute() and Path(details['path']).name == 'data1'
                and '..' not in Path(details['path']).parts, 'wrong drive, mount or online state')
        if previous:
            require(all(details[k] == previous['details'][k] for k in ('path', 'drive_id')), 'disk target changed')
        keys = ['drive_id', 'path', 'online']
    else:
        packets = details['packets']
        require(type(packets) is int and packets >= 0, 'invalid packet counter')
        if expected and previous and previous['active']:
            require(packets >= previous['details']['packets'], 'counter reset within the fault')
        if fault == 'partition':
            require(details['peers'] == [1, 2, 3] and all(type(n) is int for n in details['peers'])
                    and type(details['rules']) is int and details['rules'] == (2 if expected else 0),
                    'unexpected partition peers or rule count')
            keys = ['peers', 'rules', 'packets']
        else:
            require(fault == 'delay' and re.fullmatch('[a-zA-Z0-9_.-]{1,32}', details['interface']),
                    'unknown fault or invalid delay interface')
            delay = details['delay_ms']
            require(type(delay) is int and (delay > 0 if expected else delay == 0), 'unexpected delay configuration')
            if previous:
                require(details['interface'] == previous['details']['interface'], 'interface changed')
                if expected and previous['active']:
                    require(delay == previous['details']['delay_ms'], 'delay changed within the fault')
            keys = ['interface', 'delay_ms', 'packets']
    result['details'] = {k: details[k] for k in keys}
    return result


class Controller:
    def __init__(self, args, root, baseline):
        self.args, self.root, self.baseline = args, root, baseline
        self.samples = []
        self.lock = threading.Lock()

    def observe(self, operation, active, *, stop=None):
        # A signal can interrupt join() while a probe still owns the controller.
        with self.lock:
            if stop is not None and stop.is_set():
                return
            return self._observe(operation, active)

    def _observe(self, operation, active):
        record = {'action': operation, 'started_at': now(), 'start_ns': time.monotonic_ns(), 'status': 'failed'}
        args = self.args
        try:
            process = subprocess.run([args.control, operation, args.fault], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=args.transition_timeout)
            record['exit_code'] = process.returncode
            if interrupted_exit(process.returncode):
                raise KeyboardInterrupt(f'control {operation} interrupted')
            require(process.returncode == 0, f'control {operation} failed')
            raw = json.loads(process.stdout)
            state = raw.get('details', {}).get('state')
            if isinstance(state, str) and re.fullmatch('[A-Za-z]', state):
                record['observed_process_state'] = state
            previous = self.samples[-1] if self.samples else None
            sample = measurement(raw, active, args.fault, args.endpoint[3], self.baseline, previous)
            require(abs(time.time_ns() - sample['observed_ns']) < (args.transition_timeout + 30) * 10 ** 9,
                    'stale controller timestamp')
            sample['received_ns'] = time.monotonic_ns()
            self.samples.append(sample)
            record.update(sample=sample, status='passed')
            return sample
        except BaseException as exc:
            record['error'] = describe(exc)
            raise
        finally:
            record.update(finished_at=now(), end_ns=time.monotonic_ns())
            with (self.root / 'observations.jsonl').open('a') as stream:
                stream.write(json.dumps(record) + '\n')
                stream.flush()
                os.fsync(stream.fileno())

    @contextmanager
    def window(self, report):
        done = threading.Event()
        live = not self.args.healthy
        failures = []
        first = self.observe('probe', live)
        before = len(self.samples)

        def monitor():
            while not done.wait(self.args.probe_interval):
                try:
                    self.observe('probe', live, stop=done)
                except (Exception, KeyboardInterrupt) as exc:
                    if isinstance(exc, KeyboardInterrupt):
                        report['interrupted'] = True
                    failures.append(describe(exc))
                    return

        worker = threading.Thread(target=monitor)
        window = report['window'] = {'active': live, 'started_at': now(), 'start_ns': time.monotonic_ns(),
                                     'status': 'running', 'errors': failures}
        try:
            worker.start()
            yield
        finally:
            done.set()
            end = time.monotonic_ns()
            if worker.ident is not None:
                worker.join()
            completed = sum(s['received_ns'] <= end for s in self.samples[before:])
            window.update(finished_at=now(), end_ns=end, periodic_samples=completed, status='failed')
            try:
                final = self.observe('probe', live)
            except Exception as exc:
                failures.append(describe(exc))
        require(not failures and window['periodic_samples'] >= 1, 'missing or invalid periodic fault evidence')
        if live and self.args.fault in ('partition', 'delay'):
            packets = final['details']['packets'] - first['details']['packets']
            window['affected_packets'] = packets
            require(packets > 0, 'no traffic crossed the selected rules during the workload')
        window['status'] = 'passed'


def checkpoint(path, report, *, recovering):
    try:
        save(path, report)
    except (OSError, KeyboardInterrupt) as exc:
        if not recovering:
            raise
        report['failures'].append({'phase': 'recovery-evidence', 'error': describe(exc)})
        if isinstance(exc, KeyboardInterrupt):
            report['interrupted'] = True


def invoke(args, root, report, action, nodes=()):
    path = root / 'fixtures.json'
    flags = [value for u in args.endpoint for value in ('--endpoint', u)] if action == 'prepare' else []
    flags += [value for n in nodes for value in ('--node', str(n))]
    row = {'action': action, 'nodes': nodes or ALL, 'started_at': now(), 'status': 'running'}
    report['steps'].append(row)
    recovering = report['phase'] == 'recover' or action in ('reconcile', 'cleanup')
    checkpoint(root / 'summary.json', report, recovering=recovering)
    try:
        command = [sys.executable, '-m', 'protocol.cross_node', action, '--state', str(path), *flags]
        result = subprocess.run(command, capture_output=True, text=True, timeout=args.phase_timeout)
        row['exit_code'] = result.returncode
        if interrupted_exit(result.returncode):
            raise KeyboardInterrupt(f'{action} interrupted')
        if result.stdout.splitlines():
            row['result'] = json.loads(result.stdout.splitlines()[-1])
        require(result.returncode == 0 and recovery.complete(row.get('result'), json.loads(path.read_text()),
                                                             action, nodes or ALL), f'incomplete {action} evidence')
        row['status'] = 'passed'
    except KeyboardInterrupt:
        report['interrupted'] = True
        row['status'] = 'interrupted'
        raise
    except BaseException:
        row['status'] = 'failed'
        raise
    finally:
        row['finished_at'] = now()
        checkpoint(root / 'summary.json', report, recovering=recovering or report.get('interrupted'))


def member_trial(args, root, report, nodes):
    summary = root / 'summary.json'
    baseline = report['baseline']
    controller = Controller(args, root, baseline)
    controller.observe('probe', False)
    enable_versioning(nodes)
    random = Random(args.seed)
    key = 'fault/multipart'
    history = [put(nodes[3], key, random.randbytes(512))]
    bodies = [random.randbytes(5 * MIB), random.randbytes(513)]
    target = prepare_part(nodes[3], key, bodies[0])
    report['multipart'] = {'key': key, 'upload_id': target['UploadId'], 'versions': [history[0][0]]}
    seed, payloads = match_payloads(args.seed)
    match_history = [put(nodes[3], MATCH_KEY, seed)]
    conditional = report['conditional'] = {'key': MATCH_KEY, 'participants': [1, 2], 'baseline_readers': [],
                                            'versions': [match_history[0][0]], 'survivors': [], 'readers': []}
    requested = False

    def attempt(name, run):
        try:
            run()
        except (Exception, KeyboardInterrupt) as exc:
            report['failures'].append({'phase': name, 'error': describe(exc)})
            if isinstance(exc, KeyboardInterrupt):
                report['interrupted'] = True
        checkpoint(summary, report, recovering=report['phase'] == 'recover')

    def check_interruption():
        if report.get('interrupted'):
            raise KeyboardInterrupt

    def complete_upload():
        check_interruption()
        options = {'Key': key, 'UploadId': target['UploadId']}
        target['MultipartUpload']['Parts'].append(upload(nodes[1], options, 2, bodies[1]))
        check_interruption()
        result = nodes[2].call('complete_multipart_upload', **target, IfMatch=history[0][1])
        history.append(receipt(result, b''.join(bodies), part_checksum(bodies)))
        report['multipart']['versions'].append(history[1][0])
        for node in nodes[:3]:
            check_interruption()
            verify_history(node, key, history)

    def verify_match(i, stage):
        verify_history(nodes[i - 1], MATCH_KEY, match_history)
        conditional[stage].append(i)

    def restored():
        recovery.wait_state(args.endpoint[3], 'ready', args.transition_timeout)
        current = baseline
        for url in args.endpoint:
            current = recovery.wait_members(url, args.endpoint, None, current, args.transition_timeout)
        report['restored'] = current
        report['membership_restored_ns'] = time.monotonic_ns()
        report['membership_recovery_seconds'] = time.monotonic() - recovery_start

    for node in nodes:
        verify_history(node, key, history)
    for i in ALL:
        verify_match(i, 'baseline_readers')
    try:
        if not args.healthy:
            report.update(phase='begin', fault_requested_at=now())
            save(summary, report)
            requested = True
            report['begin'] = controller.observe('begin', True)
        report['phase'] = 'workload'
        with controller.window(report):
            save(summary, report)
            check_interruption()
            attempt('if-match-race', lambda: compete(nodes, root, conditional, match_history, payloads))
            for i in ALL[:3]:
                check_interruption()
                attempt(f'if-match-survivor-{i}', lambda: verify_match(i, 'survivors'))
            check_interruption()
            invoke(args, root, report, 'advance', [2])
            complete_upload()
            require(len(history) == 2, 'missing multipart completion receipt')
            check_interruption()
            invoke(args, root, report, 'verify', [1, 2, 3])
    except (Exception, KeyboardInterrupt) as exc:
        report['failures'].append({'phase': report['phase'], 'error': describe(exc)})
        if isinstance(exc, KeyboardInterrupt):
            report['interrupted'] = True
    finally:
        recovery_start = time.monotonic()
        report.update(phase='recover', recovery_started_at=now())
        if requested:
            attempt('end', lambda: report.update(end=controller.observe('end', False)))
        attempt('post-recovery-probe', lambda: report.update(recovered=controller.observe('probe', False)))
        if 'begin' in report and 'end' in report:
            report['observed_fault_seconds'] = (report['end']['observed_ns'] - report['begin']['observed_ns']) / 1e9
        attempt('membership', restored)
        action = 'reconcile' if report['failures'] else 'verify'
        attempt('readback', lambda: invoke(args, root, report, action))
        readers = report['multipart']['readers'] = []
        for i, node in enumerate(nodes, 1):
            def verify_reader():
                verify_history(node, key, history)
                readers.append(i)
            attempt(f'multipart-readback-{i}', verify_reader)
            attempt(f'if-match-readback-{i}', lambda: verify_match(i, 'readers'))
        if any(f['phase'].startswith('if-match') for f in report['failures']):
            attempt('if-match-observations',
                    lambda: conditional.update(observations=observe_after_failure(nodes, MATCH_KEY)))
        report['readback_finished_at'] = now()
        report['recovery_to_readback_seconds'] = time.monotonic() - recovery_start


def validate_window(report, observations):
    active = not report['healthy']
    window = report['window']
    start, end = window['start_ns'], window['end_ns']
    require(start < end and window['status'] == 'passed' and not window['errors'] and window['active'] is active,
            'invalid fault window')
    prefix = ['probe', 'begin'] if active else ['probe']
    suffix = ['end', 'probe'] if active else ['probe']
    actions = [r['action'] for r in observations]
    probes = observations[len(prefix):-len(suffix)]
    require(actions == prefix + ['probe'] * len(probes) + suffix and len(probes) >= 3,
            'incomplete control sequence')
    prior = None
    for i, row in enumerate(observations):
        current = active and 0 < i < len(observations) - 2
        require(row['status'] == 'passed' and row['exit_code'] == 0
                and row['start_ns'] <= row['sample']['received_ns'] <= row['end_ns'], 'invalid probe evidence')
        prior = measurement(row['sample'], current, report['fault'], report['endpoints'][3], report['baseline'], prior)
    completed = sum(start <= row['start_ns'] and row['sample']['received_ns'] <= end for row in probes[1:-1])
    require(probes[0]['end_ns'] <= start and probes[-1]['start_ns'] >= end
            and completed == window['periodic_samples'] > 0 and observations[-1]['sample'] == report['recovered'],
            'fault evidence does not cover workload')
    if active:
        require(observations[1]['sample'] == report['begin'] and observations[-2]['sample'] == report['end']
                and report['observed_fault_seconds'] > 0, 'wrong begin or end receipt')
        if report['fault'] in ('partition', 'delay'):
            difference = probes[-1]['sample']['details']['packets'] - probes[0]['sample']['details']['packets']
            require(difference == window['affected_packets'] > 0, 'missing traffic evidence')


def validate_match(report, requests):
    case = report['conditional']
    endpoints = report['endpoints']
    old, new = case['versions']
    window = report['window']
    start, end = window['start_ns'], window['end_ns']
    restored = report['membership_restored_ns']
    require(case['key'] == MATCH_KEY and case['participants'] == [1, 2] and case['survivors'] == ALL[:3]
            and case['baseline_readers'] == case['readers'] == ALL and not case.get('receipt_error')
            and not case.get('observations') and end <= report['recovered']['received_ns'] <= restored,
            'incomplete conditional recovery')
    records = [r for r in requests if MATCH_KEY in (r['params'].get('Key'), r['params'].get('Prefix'))]
    require(all(r['params']['Bucket'] == report['bucket'] and r['sent_ns'] < r['finished_ns']
                and r['host'] == urlsplit(r['endpoint']).netloc for r in records), 'incorrect conditional target')
    base, values = match_payloads(report['seed'])
    writes = [r for r in records if r['operation'] == 'put_object']
    first, left, right = writes
    tag = first['response']['ETag']
    require(first['endpoint'] == endpoints[3] and first['method'] == 'PUT' and first['http_status'] == 200
            and first['outcome'] == 'acknowledged' and first['finished_ns'] < start
            and first['params'] == {'Bucket': report['bucket'], 'Key': MATCH_KEY, 'ChecksumSHA256': checksum(base)}
            and first['body_sha256'] == checksum(base) and receipt(first['response'], base)[0] == old,
            'incorrect conditional baseline')
    require({r['endpoint'] for r in (left, right)} == set(endpoints[:2])
            and start <= min(left['sent_ns'], right['sent_ns'])
            and max(left['sent_ns'], right['sent_ns']) < min(left['finished_ns'], right['finished_ns'])
            and max(left['finished_ns'], right['finished_ns']) <= end, 'conditional writers did not overlap in the window')
    winner, = [r for r in (left, right) if r['http_status'] == 200]
    for r in (left, right):
        payload = values[endpoints.index(r['endpoint'])]
        require(r['method'] == 'PUT' and r['params'] == {'Bucket': report['bucket'], 'Key': MATCH_KEY,
                'IfMatch': tag, 'ChecksumSHA256': checksum(payload)} and r['body_sha256'] == checksum(payload),
                'wrong conditional payload or ETag')
        if r is winner:
            identity, updated, _, _ = receipt(r['response'], payload)
            require(r['outcome'] == 'acknowledged' and not r.get('code') and identity == new != old
                    and updated != tag, 'wrong winning receipt')
        else:
            require(r['outcome'] == 'rejected' and (r['http_status'], r['code']) in
                    ((409, 'ConditionalRequestConflict'), (412, 'PreconditionFailed')), 'wrong conditional rejection')

    validate_reads(records, endpoints, MATCH_KEY, {old: len(base), new: len(values[endpoints.index(winner['endpoint'])])}, [
        (ALL, first['finished_ns'], start, [first]),
        (ALL[:3], max(left['finished_ns'], right['finished_ns']), end, [winner, first]),
        (ALL, restored, None, [winner, first])])


def validate_reads(records, endpoints, key, sizes, stages):
    """Check the newest-first history and the current version on every designated reader."""
    reads = [r for r in records if r['operation'] in ('list_object_versions', 'get_object')]
    cursor = 0
    for readers, after, before, versions in stages:
        for i in readers:
            group = reads[cursor:cursor + len(versions) + 2]
            cursor += len(versions) + 2
            require(all(r['endpoint'] == endpoints[i - 1] and r['method'] == 'GET' and r['http_status'] == 200
                        and r['outcome'] == 'acknowledged' and after <= r['sent_ns']
                        and (before is None or r['finished_ns'] <= before) for r in group),
                    'wrong version read endpoint or phase')
            require(group[0]['operation'] == 'list_object_versions' and group[0]['params']['Prefix'] == key,
                    'missing version listing')
            for index, (read, source) in enumerate(zip(group[1:], [*versions, versions[0]], strict=True)):
                expected = source['response']
                version = expected['VersionId']
                size = sizes[version]
                require(read['operation'] == 'get_object' and read['params']['Key'] == key
                        and read['params'].get('VersionId') == (version if index < len(versions) else None)
                        and read['response']['ContentLength'] == size
                        and all(read['response'][k] == expected[k] for k in ('VersionId', 'ETag', 'ChecksumSHA256')),
                        'version read differs from the acknowledged write')
    require(cursor == len(reads), 'unexpected version request')


def validate_multipart(report, requests):
    key, case = 'fault/multipart', report['multipart']
    endpoints, window = report['endpoints'], report['window']
    start, end = window['start_ns'], window['end_ns']
    records = [r for r in requests if key in (r['params'].get('Key'), r['params'].get('Prefix'))]
    writes = [r for r in records if r['operation'] not in ('list_object_versions', 'get_object')]
    first, create, left, right, complete = writes
    require(case['key'] == key and case['readers'] == ALL and all(
        r['params']['Bucket'] == report['bucket'] and r['sent_ns'] < r['finished_ns']
        and r['http_status'] == 200 and r['outcome'] == 'acknowledged' for r in records),
        'incorrect multipart target or result')
    require([(r['operation'], r['method'], r['endpoint']) for r in writes] == [
        ('put_object', 'PUT', endpoints[3]), ('create_multipart_upload', 'POST', endpoints[3]),
        ('upload_part', 'PUT', endpoints[3]), ('upload_part', 'PUT', endpoints[1]),
        ('complete_multipart_upload', 'POST', endpoints[2])]
        and all(a['finished_ns'] <= b['sent_ns'] for a, b in zip(writes, writes[1:]))
        and left['finished_ns'] <= start <= right['sent_ns'] and complete['finished_ns'] <= end,
        'wrong multipart operation, writer or phase')
    random = Random(report['seed'])
    base = random.randbytes(512)
    bodies = [random.randbytes(5 * MIB), random.randbytes(513)]
    old, tag, _, _ = receipt(first['response'], base)
    new, _, _, _ = receipt(complete['response'], b''.join(bodies), part_checksum(bodies))
    require(first['body_sha256'] == checksum(base) and case['versions'] == [old, new] and old != new
            and tag == complete['params']['IfMatch'] and case['upload_id'] == create['response']['UploadId']
            and all(r['params']['UploadId'] == case['upload_id'] for r in (left, right, complete)),
            'incorrect multipart versions, upload ID or precondition')
    parts = []
    for number, (r, body) in enumerate(zip((left, right), bodies), 1):
        digest = checksum(body)
        require(r['params']['PartNumber'] == number and r['body_sha256'] == r['params']['ChecksumSHA256']
                == r['response']['ChecksumSHA256'] == digest, 'incorrect multipart bytes')
        parts.append(dict(PartNumber=number, ETag=r['response']['ETag'], ChecksumSHA256=digest))
    require(complete['params']['MultipartUpload']['Parts'] == parts, 'incorrect completed parts')
    validate_reads(records, endpoints, key, {old: len(base), new: sum(map(len, bodies))}, [
        (ALL, left['finished_ns'], start, [first]),
        (ALL[:3], complete['finished_ns'], end, [complete, first]),
        (ALL, report['membership_restored_ns'], None, [complete, first])])


def validate_cleanup(report, requests):
    # Each key has two confirmed versions and no delete marker.
    expected = {(c['key'], v) for c in (report['conditional'], report['multipart']) for v in c['versions']}
    remove, = [r for r in requests if r['operation'] == 'delete_objects']
    entries = remove['params']['Delete']['Objects']
    require(len(entries) == len(expected) == 4
            and {(e['Key'], e['VersionId']) for e in entries} == expected, 'unexpected cleanup inventory')
    require(cleanup_receipts(report, requests, remove), 'incomplete object or bucket cleanup')


def validate_mutations(report, requests, intents):
    starts = [r for r in intents if r['event'] == 'intent']
    completed = [r for r in requests if r['method'] in ('PUT', 'POST', 'DELETE')]
    version = report.get('evidence_version', 1)
    require(type(version) is int and version in (1, 2), 'unknown evidence version')
    if version == 2:
        validate_match(report, requests)
        # Only the two overlapping If-Match mutations may finish in reverse order.
        pair = {r['operation_id'] for r in match_writes(requests)}
        require(len(pair) == 2 and len({r['operation_id'] for r in starts}) == len(starts), 'duplicate intent')
        by_id = {r['operation_id']: r for r in starts}
        for row in completed:
            intent = by_id[row['operation_id']]
            require(all(intent.get(k) == row.get(k) for k in
                        ('operation', 'endpoint', 'method', 'path', 'params', 'body_sha256', 'run_id')),
                    'mutation intent differs from request')
    else:
        require('conditional' not in report and 'membership_restored_ns' not in report
                and not any(MATCH_KEY in (r['params'].get('Key'), r['params'].get('Prefix')) for r in requests),
                'missing conditional evidence version')
        pair = set()

    def order(rows):
        return [None if r['operation_id'] in pair else r['operation_id'] for r in rows]

    require(order(starts) == order(completed), 'unresolved mutation intent')


def validate_evidence(root, report):
    """Recheck saved observations, mutation receipts, survivor reads and recovery evidence."""
    def records(name):
        return [json.loads(line) for line in (Path(root) / name).read_text().splitlines()]

    try:
        require(report['case'] == 'member-recovery' and report['status'] == 'passed' and not report['failures']
                and report['baseline'] == report['restored'] and len(report['baseline']['drives']) == 4
                and report['cleanup'] == report['fixture_cleanup'] == 'passed'
                and origins(report['endpoints']) == report['endpoints'], 'invalid summary or membership')
        validate_window(report, records('observations.jsonl'))
        journal = json.loads((Path(root) / 'fixtures.json').read_text())
        require(journal['endpoints'] == report['endpoints'] and journal['phase'] == 'cleaned'
                and len(journal['writes']) == 2 and journal['writes'][1]['writer_node'] == 2
                and recovery.acknowledged_stages(journal, report['steps'][0], report['steps'][2]),
                'incomplete mutation history')
        phases = [('prepare', ALL, 'prepared'), ('verify', ALL, 'prepared'), ('advance', [2], 'advanced'),
                  ('verify', [1, 2, 3], 'advanced'), ('verify', ALL, 'advanced'), ('cleanup', [1], 'cleaned')]
        for step, (action, nodes, phase) in zip(report['steps'], phases, strict=True):
            state = dict(journal, phase=phase, writes=journal['writes'][:1] if phase == 'prepared' else journal['writes'])
            require(step['status'] == 'passed' and step['exit_code'] == 0 and step['action'] == action
                    and step['nodes'] == nodes and recovery.complete(step['result'], state, action, nodes),
                    'incomplete service verification')
        requests = records('requests.jsonl')
        intents = records('events.jsonl')
        require(len({r['operation_id'] for r in requests}) == len(requests) == report['requests'] > 0
                and all(r['run_id'] == report['run_id'] and r['request_id'] and r['retries'] == 0
                        and r['http_status'] in r['expected_status'] and r['outcome'] in ('acknowledged', 'rejected')
                        for r in requests), 'incomplete S3 requests')
        validate_mutations(report, requests, intents)
        if report.get('evidence_version') == 2:
            validate_multipart(report, requests)
            validate_cleanup(report, requests)
            return True
        # Older runs did not record conditional competition or membership timestamps.
        multipart, window = report['multipart'], report['window']
        old, new = multipart['versions']
        complete, = [r for r in requests if r['operation'] == 'complete_multipart_upload']
        require(old and new and old != new and complete['params']['UploadId'] == multipart['upload_id']
                and complete['response']['VersionId'] == new and multipart['readers'] == ALL
                and window['start_ns'] <= complete['sent_ns'] < complete['finished_ns'] <= window['end_ns'],
                'missing conditional multipart completion')
        for endpoint in report['endpoints']:
            observed = {(r['params'].get('VersionId'), r['response']['VersionId']) for r in requests
                        if r['operation'] == 'get_object' and r['endpoint'] == endpoint
                        and r['params']['Key'] == multipart['key'] and r['sent_ns'] > window['end_ns']}
            require(observed == {(old, old), (new, new), (None, new)}, 'incomplete recovered multipart versions')
        return True
    except (AttributeError, KeyError, ValueError, TypeError, IndexError, OSError, recovery.SmokeFailure):
        return False


def run(args, root):
    report = {'case': 'member-recovery', 'evidence_version': 2, 'run_id': root.name, 'status': 'running', 'phase': 'preflight',
              'started_at': now(), 'path': str(root), 'fault': args.fault, 'healthy': args.healthy,
              'endpoints': args.endpoint, 'seed': args.seed, 'sdk_versions': sdk_versions(),
              'steps': [], 'failures': [], 'fixture_cleanup': 'not_run', 'cleanup': 'not_run', 'requests': 0,
              'region': os.getenv('AWS_DEFAULT_REGION') or 'us-east-1', 'bucket': 'qualification-' + root.name}
    summary = root / 'summary.json'
    save(summary, report)
    try:
        baseline = None
        for url in args.endpoint:
            recovery.wait_state(url, 'ready', args.transition_timeout)
            baseline = recovery.wait_members(url, args.endpoint, None, baseline, args.transition_timeout)
        report.update(baseline=baseline, phase='preparing')
        invoke(args, root, report, 'prepare')
        invoke(args, root, report, 'verify')
        with fixture(report, root, args.endpoint) as nodes:
            member_trial(args, root, report, nodes)
        require(report['cleanup'] == 'passed', 'incomplete multipart cleanup')
    except (Exception, KeyboardInterrupt) as exc:
        report['failures'].append({'phase': report['phase'], 'error': describe(exc)})
        if isinstance(exc, KeyboardInterrupt):
            report['interrupted'] = True
    finally:
        if (root / 'fixtures.json').exists():
            if report['failures'] and not any(s['action'] == 'reconcile' for s in report['steps']):
                try:
                    invoke(args, root, report, 'reconcile')
                except (Exception, KeyboardInterrupt) as exc:
                    if isinstance(exc, KeyboardInterrupt):
                        report['interrupted'] = True
                    report['failures'].append({'phase': 'reconcile', 'error': describe(exc)})
            try:
                invoke(args, root, report, 'cleanup', [1])
                report['fixture_cleanup'] = 'passed'
            except (Exception, KeyboardInterrupt) as exc:
                if isinstance(exc, KeyboardInterrupt):
                    report['interrupted'] = True
                report['fixture_cleanup'] = 'failed'
                report['failures'].append({'phase': 'cleanup', 'error': describe(exc)})
        passed = (not report['failures'] and report['fixture_cleanup'] == report['cleanup'] == 'passed'
                  and report.get('window', {}).get('status') == 'passed' and report.get('recovered')
                  and report.get('restored') == report.get('baseline') and report['multipart']['readers'] == ALL
                  and (args.healthy or report.get('observed_fault_seconds', 0) > 0))
        report.update(status='interrupted' if report.get('interrupted') else ('passed' if passed else 'failed'),
                      phase='finished', finished_at=now())
        if report['status'] == 'passed' and not validate_evidence(root, report):
            report.update(status='failed')
            report['failures'].append({'phase': 'evidence', 'error': 'incomplete saved evidence'})
        try:
            save(summary, report)
        except OSError as exc:
            if not report.get('interrupted'):
                raise
            print(f'Cannot save interrupted recovery summary: {type(exc).__name__}', file=sys.stderr)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', required=True, action='append')
    parser.add_argument('--fault', choices=FAULTS, required=True)
    parser.add_argument('--control', type=Path, required=True)
    parser.add_argument('--healthy', action='store_true', help='perform a paired healthy control without begin or end')
    parser.add_argument('--output', type=Path, default=Path('target/member-recovery'))
    parser.add_argument('--seed', type=int, default=17)
    parser.add_argument('--phase-timeout', type=int, default=180)
    parser.add_argument('--transition-timeout', type=int, default=60)
    parser.add_argument('--probe-interval', type=float, default=1.0)
    args = parser.parse_args()
    args.endpoint = origins(args.endpoint)
    if not args.control.is_absolute() or not args.control.is_file() or not os.access(args.control, os.X_OK):
        parser.error('control must be an absolute executable path')
    if min(args.phase_timeout, args.transition_timeout) < 1 or not 0 < args.probe_interval < args.phase_timeout:
        parser.error('invalid command timeout or probe interval')
    for key in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'S3CHAOS_TABLE_WAREHOUSE', 'S3CHAOS_VECTOR_BUCKET'):
        if not os.environ.get(key):
            parser.error(f'{key} required')
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    root = args.output.resolve() / uuid4().hex
    root.mkdir(parents=True)
    print(root, flush=True)
    report = run(args, root)
    print(json.dumps({k: report[k] for k in ('case', 'status', 'fault', 'healthy', 'run_id', 'path', 'failures')}))
    return {'passed': 0, 'failed': 1, 'interrupted': 130}[report['status']]


if __name__ == '__main__':
    sys.exit(main())
