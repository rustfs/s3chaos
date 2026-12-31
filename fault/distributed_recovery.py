"""Check S3, Iceberg and Vectors across a four-node deployment and an observed outage."""
import argparse
import errno
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPSConnection, HTTPException
from pathlib import Path
from urllib.parse import urlsplit

from protocol.cross_node import ROWS, SmokeFailure, body, expected_vectors, origins, validate_writes
from protocol.evidence import interrupted_exit


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def readiness(endpoint, path='/health/ready'):
    url = urlsplit(endpoint)
    connection = (HTTPSConnection if url.scheme == 'https' else HTTPConnection)(url.hostname, url.port, timeout=2)
    try:
        connection.request('GET', path)
        response = connection.getresponse()
        return 'ready' if response.status == 200 else f'http-{response.status}'
    except OSError as exc:
        return 'refused' if exc.errno == errno.ECONNREFUSED else type(exc).__name__
    except HTTPException as exc:
        return type(exc).__name__
    finally:
        connection.close()


def wait_state(endpoint, expected, timeout):
    deadline = time.monotonic() + timeout
    while True:
        actual = readiness(endpoint)
        if actual == expected:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f'expected {expected} on {endpoint}, last observed {actual}')
        time.sleep(0.5)


def management_origin(endpoint):
    """Use a direct node's standard port or the explicitly allocated management origin."""
    node, = origins([endpoint], 1)
    parsed = urlsplit(node)
    configured = os.environ.get('S3CHAOS_RUSTFS_ADMIN_ENDPOINT')
    if configured is None:
        if parsed.port != 9000:
            raise ValueError('set S3CHAOS_RUSTFS_ADMIN_ENDPOINT for a nonstandard S3 listener')
        return node.rsplit(':', 1)[0] + ':9001'
    admin, = origins([configured], 1)
    target = urlsplit(admin)
    if ((parsed.hostname, parsed.port) == (target.hostname, target.port)
            or (parsed.scheme == 'https' and target.scheme != 'https')):
        raise ValueError('expected a separate management listener without a TLS downgrade')
    return admin


def cluster_view(endpoint):
    import boto3
    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    import requests

    request = AWSRequest(method='GET', url=management_origin(endpoint) + '/rustfs/admin/v5/cluster?view=DETAIL')
    credentials = boto3.Session().get_credentials().get_frozen_credentials()
    S3SigV4Auth(credentials, 's3', os.environ.get('AWS_DEFAULT_REGION') or 'us-east-1').add_auth(request)
    with requests.Session() as session:
        session.trust_env = False
        with session.get(request.url, headers=dict(request.headers), timeout=(3, 20), allow_redirects=False) as response:
            if response.status_code != 200:
                raise RuntimeError(f'cluster information returned HTTP {response.status_code}')
            info = response.json()['info']
    return {'deployment_id': info['deploymentID'], 'backend': info['backend'], 'members': [
        {'address': server['endpoint'], 'state': server['state'],
         'drives': [{'id': drive.get('uuid'), 'state': drive['state']} for drive in server.get('drives', [])]}
        for server in info['servers']]}


def check_view(view, endpoints, offline, baseline):
    addresses = {urlsplit(url).netloc for url in endpoints}
    members = {member['address']: member for member in view['members']}
    available = {address for address, member in members.items() if member['state'] == 'online'}
    expected = addresses - ({offline} if offline else set())
    if (not view['deployment_id'] or len(members) != len(view['members']) or not members.keys() <= addresses
            or available != expected or (offline in members and members[offline]['state'] != 'offline')):
        raise ValueError('cluster membership differs from the requested node state')
    drives = {}
    seen = set()
    for address in available:
        rows = members[address]['drives']
        ids = {r['id'] for r in rows}
        if (not ids or len(ids) != len(rows) or not all(ids) or seen.intersection(ids)
                or any(r['state'] != 'ok' for r in rows)):
            raise ValueError('online member has missing or unhealthy drives')
        seen.update(ids)
        drives[address] = sorted(ids)
    if not offline:
        backend = view['backend']
        sizes = list(zip(backend['totalSets'], backend['totalDrivesPerSet'], strict=True))
        if (not sizes or not all(type(x) is int and x > 0 for pair in sizes for x in pair)
                or sum(sets * width for sets, width in sizes) != len(seen)
                or backend['onlineDisks'] != len(seen) or backend['offlineDisks'] != 0):
            raise ValueError('drive inventory differs from the configured erasure layout')
    if baseline and (view['deployment_id'] != baseline['deployment_id']
                     or any(ids != baseline['drives'][addr] for addr, ids in drives.items())):
        raise ValueError('deployment identity or drive membership changed')
    return {'deployment_id': view['deployment_id'], 'drives': drives,
            'members': {address: members.get(address, {}).get('state', 'absent') for address in sorted(addresses)}}


def wait_members(endpoint, endpoints, offline, baseline, timeout):
    deadline = time.monotonic() + timeout
    class DeadlineExpired(BaseException):
        # Socket libraries catch OSError and may move on to another resolved address.
        pass

    def expired(*_):
        raise DeadlineExpired

    previous = signal.signal(signal.SIGALRM, expired)
    try:
        while True:
            # Bound credential lookup and a slowly streamed response, as well as the socket reads.
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError('cluster membership deadline elapsed')
            signal.setitimer(signal.ITIMER_REAL, remaining)
            try:
                view = cluster_view(endpoint)
                result = check_view(view, endpoints, offline, baseline)
                if time.monotonic() >= deadline:
                    raise DeadlineExpired
                return result
            except DeadlineExpired:
                raise RuntimeError('cluster membership deadline elapsed') from None
            except Exception as exc:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    reason = str(exc) if type(exc) in (ValueError, RuntimeError) else type(exc).__name__
                    raise RuntimeError(f'could not confirm cluster membership: {reason}') from None
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
            time.sleep(min(0.5, remaining))
    finally:
        signal.signal(signal.SIGALRM, previous)


class ObserveWindow:
    def __init__(self, endpoint, expected):
        self.endpoint, self.expected = endpoint, expected
        self.samples = 0
        self.first_mismatch = None
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.sample_periodically)

    def sample(self):
        actual = readiness(self.endpoint)
        self.samples += 1
        if actual != self.expected and self.first_mismatch is None:
            self.first_mismatch = {'at': timestamp(), 'observed': actual}

    def sample_periodically(self):
        while not self.done.wait(0.5):
            self.sample()

    def __enter__(self):
        self.sample()
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.done.set()
        self.thread.join()
        self.sample()


def expected_readback(journal):
    writes = journal['writes']
    objects = [{'version_id': receipt['version_id'], 'current': False,
                'sha256': hashlib.sha256(body(journal, i)).hexdigest()} for i, receipt in enumerate(writes)]
    objects.append({**objects[-1], 'current': True})
    ranking = [('left', 0.0), ('right', 1.0)] if len(writes) == 1 else [('right', 1.0), ('left', 2.0)]
    return {
        's3': objects,
        'iceberg': {'table_uuid': journal['table_uuid'], 'snapshot_ids': [w['snapshot_id'] for w in writes],
                    'current_rows': ROWS[:len(writes)]},
        'vectors': {'index_arn': journal['index_arn'], 'keys': ['left', 'right', 'excluded'],
                    'ranking': [{'key': key, 'distance': distance} for key, distance in ranking]},
    }


def complete(result, journal, action, nodes):
    if (not isinstance(result, dict) or not journal.get('run_id') or result.get('run_id') != journal['run_id']
            or result.get('phase') != journal.get('phase') or result.get('action') != action
            or result.get('status') != 'passed'):
        return False
    try:
        if action == 'cleanup':
            return result['phase'] == 'cleaned' and result['writes'] == journal['writes']
        if action != 'reconcile':
            validate_writes(journal)
        if action in ('prepare', 'advance'):
            return (result['phase'] == ('prepared' if action == 'prepare' else 'advanced')
                    and result['writes'] == journal['writes'])
        rows = result['nodes']
        if not (result['consistent'] is True and len(rows) == len(nodes) and journal['writes']):
            return False
        expected = expected_readback(journal) if action == 'verify' else None
        for row, n in zip(rows, nodes, strict=True):
            if (row['node'] != n or row['status'] != 'passed' or row['endpoint'] != journal['endpoints'][n-1]
                    or row.get('errors')):
                return False
            if expected is not None:
                if not journal['table_uuid'] or not journal['index_arn'] or any(row[k] != v for k, v in expected.items()):
                    return False
            else:
                for service, key in [('s3', 'version_id'), ('iceberg', 'snapshot_id'), ('vectors', 'vector_keys_written')]:
                    receipt = row[service]
                    count = sum(key in w for w in journal['writes'])
                    if (receipt != rows[0][service] or 'readback' not in receipt
                            or receipt['verified_writes'] != count + int(receipt['unknown_observed'] is True)):
                        return False
        return True
    except (AttributeError, KeyError, IndexError, TypeError, ValueError, SmokeFailure):
        return False


def write_digest(journal, service, stage):
    if service == 's3':
        payload = body(journal, stage)
    else:
        rows = expected_vectors(stage)
        value = ROWS[stage] if service == 'iceberg' else rows[:1] if stage else rows
        payload = json.dumps(value, sort_keys=True).encode()
    return hashlib.sha256(payload).hexdigest()


def acknowledged_stages(journal, prepare, advance):
    """Require three completed service writes within each of the recorded stages."""
    def in_window(op, step):
        times = [datetime.fromisoformat(t) for t in (step['started_at'], op['started'], op['finished'], step['finished_at'])]
        return all(t.tzinfo is not None for t in times) and times[0] <= times[1] < times[2] <= times[3]

    windows = (prepare, advance)
    try:
        operations = journal['operations']
        if (len(operations) != 6 or len({op['id'] for op in operations}) != 6
                or {(op['stage'], op['service']) for op in operations} !=
                   {(stage, service) for stage in (0, 1) for service in ('s3', 'iceberg', 'vectors')}
                or not all(op['outcome'] == 'acknowledged' and op['node'] == journal['writes'][op['stage']]['writer_node']
                           and op['elapsed_ns'] > 0 and in_window(op, windows[op['stage']])
                           and op['expected_sha256'] == write_digest(journal, op['service'], op['stage'])
                           and (op['service'] == 'iceberg' or (op['status'] == 200 and op['request_id']
                                                               and op['retries'] == 0))
                           for op in operations)):
            return False
        return True
    except (AttributeError, KeyError, IndexError, TypeError, ValueError):
        return False


def verify_report(report, journal):
    """Bind each observation to its stage of the persisted, cleaned journal."""
    try:
        nodes = origins(report['endpoints'])
        fault = report['fault_node']
        survivors = [n for n in range(1, 5) if n != fault]
        window = report['window']
        outage = report['mode'] == 'outage'
        target = urlsplit(nodes[fault-1]).netloc
        baseline = report['baseline']
        during = report['during']
        expected = {urlsplit(url).netloc for url in nodes}
        live = expected - ({target} if outage else set())
        drives = [drive for ids in baseline['drives'].values() for drive in ids]
        if (report['mode'] not in ('control', 'outage') or report['status'] != 'passed'
                or report['phase'] != 'finished' or report['recovery'] != 'ready' or len(survivors) != 3
                or any(report.get(k) for k in ('error', 'recovery_error', 'cleanup_error',
                                               'reconciliation_error', 'evidence_errors'))
                or report['restored'] != baseline or not baseline['deployment_id']
                or baseline['members'] != dict.fromkeys(expected, 'online')
                or during['deployment_id'] != baseline['deployment_id']
                or set(baseline['drives']) != expected or not all(baseline['drives'].values())
                or not all(isinstance(ids, list) for ids in baseline['drives'].values())
                or len(set(drives)) != len(drives) or not all(isinstance(d, str) and d for d in drives)
                or during['drives'] != {k: baseline['drives'][k] for k in live}
                or set(during['members']) != expected
                or not all(during['members'][k] == 'online' for k in live)
                or (outage and during['members'][target] not in ('offline', 'absent'))
                or window['node'] != fault or window['expected'] != ('refused' if outage else 'ready')
                or window['samples'] < 2 or window['first_mismatch'] is not None
                or journal['endpoints'] != nodes or journal['phase'] != 'cleaned'
                or journal['writes'][1]['writer_node'] != next(n for n in survivors if n != 1)):
            return False
        if journal['resources'] != dict.fromkeys(('s3', 'namespace', 'table', 'vectors'), 'deleting'):
            return False
        steps = report['steps']
        times = [datetime.fromisoformat(step[field]) for step in steps for field in ('started_at', 'finished_at')]
        start, end = (datetime.fromisoformat(window[field]) for field in ('started_at', 'finished_at'))
        if (any(t.tzinfo is None for t in times) or times != sorted(times)
                or not times[3] <= start <= times[4] or not times[7] <= end <= times[8] or start >= end):
            return False
        if not acknowledged_stages(journal, steps[0], steps[2]):
            return False
        plan = [('prepare', 'prepared'), ('verify', 'prepared'), ('advance', 'advanced'),
                ('verify', 'advanced'), ('verify', 'advanced'), ('cleanup', 'cleaned')]
        for i, (step, (action, phase)) in enumerate(zip(report['steps'], plan, strict=True)):
            snapshot = dict(journal, phase=phase, writes=journal['writes'][:1 if phase == 'prepared' else 2])
            if (step['action'] != action or step['exit_code'] != 0
                    or not complete(step['result'], snapshot, action, survivors if i == 3 else list(range(1, 5)))):
                return False
        return True
    except (AttributeError, KeyError, IndexError, TypeError, ValueError, SmokeFailure):
        return False


def transition(operation, node, timeout):
    command = os.getenv('S3CHAOS_FAULT_CONTROL')
    if not command:
        return
    if not Path(command).is_absolute():
        raise ValueError('S3CHAOS_FAULT_CONTROL must be an absolute path')
    result = subprocess.run([command, f'{operation}-node-{node}'], timeout=timeout, stdout=subprocess.DEVNULL)
    if interrupted_exit(result.returncode):
        raise KeyboardInterrupt(f'{operation} interrupted')
    result.check_returncode()


def run(args, directory):
    state = directory / 'fixtures.json'
    report = {'mode': args.mode, 'endpoints': args.endpoint, 'fault_node': args.fault_node,
              'started_at': timestamp(), 'status': 'running', 'steps': []}

    def fail(exc, field):
        report['status'] = 'failed'
        report[field] = str(exc) or type(exc).__name__
        if isinstance(exc, KeyboardInterrupt):
            report['interrupted'] = True

    def publish(phase):
        report['phase'] = phase
        pending = directory / 'summary.tmp'
        try:
            pending.write_text(json.dumps(report, indent=2) + '\n')
            pending.replace(directory / 'summary.json')
        except (OSError, KeyboardInterrupt) as exc:
            # Fail closed before an outage. Once recovery starts, keep attempting
            # restoration and readback even if the controller cannot write.
            if not report.get('interrupted') and (not recovering or phase == 'finished'):
                raise
            if phase == 'finished':
                print(f'Cannot save interrupted recovery summary: {type(exc).__name__}', file=sys.stderr)
                return
            report['status'] = 'failed'
            if isinstance(exc, KeyboardInterrupt):
                report['interrupted'] = True
            report.setdefault('evidence_errors', []).append({'phase': phase, 'error': type(exc).__name__})

    def invoke(action, flags=()):
        step = {'action': action, 'started_at': timestamp(), 'arguments': list(flags)}
        report['steps'].append(step)
        publish(action)
        try:
            process = subprocess.run([sys.executable, '-m', 'protocol.cross_node', action, '--state', str(state), *flags],
                                     capture_output=True, text=True, timeout=args.phase_timeout)
            step['exit_code'] = process.returncode
            if interrupted_exit(process.returncode):
                raise KeyboardInterrupt(f'{action} interrupted')
            result = json.loads(process.stdout.splitlines()[-1]) if process.stdout.splitlines() else {}
            step['result'] = result
            nodes = [int(n) for n in flags[1::2]] if flags and flags[0] == '--node' else list(range(1, 5))
            if (process.returncode != 0 or not state.exists()
                    or not complete(result, json.loads(state.read_text()), action, nodes)):
                raise RuntimeError(f'{action} did not report successful verification')
        except KeyboardInterrupt:
            report['interrupted'] = True
            raise
        finally:
            step['finished_at'] = timestamp()
            publish(action)

    target = args.endpoint[args.fault_node - 1]
    survivors = [str(n) for n in range(1, 5) if n != args.fault_node]
    expected = 'refused' if args.mode == 'outage' else 'ready'
    observer = args.endpoint[int(survivors[0]) - 1]
    outage_requested = False
    recovering = False
    try:
        publish('preflight')
        for endpoint in args.endpoint:
            wait_state(endpoint, 'ready', args.transition_timeout)
        report['baseline'] = wait_members(observer, args.endpoint, None, None, args.transition_timeout)
        invoke('prepare', [item for url in args.endpoint for item in ('--endpoint', url)])
        invoke('verify')
        if args.mode == 'outage':
            publish('awaiting-outage')
            outage_requested = True
            transition('stop', args.fault_node, args.transition_timeout)
            wait_state(target, expected, args.transition_timeout)
        missing = urlsplit(target).netloc if outage_requested else None
        report['during'] = wait_members(observer, args.endpoint, missing, report['baseline'], args.transition_timeout)
        window_started = timestamp()
        window = ObserveWindow(target, expected)
        try:
            with window:
                if window.first_mismatch:
                    raise RuntimeError('selected endpoint changed state before the write')
                invoke('advance', ['--node', next(node for node in survivors if node != '1')])
                invoke('verify', [item for node in survivors for item in ('--node', node)])
        finally:
            report['window'] = {'node': args.fault_node, 'expected': expected, 'samples': window.samples,
                                'first_mismatch': window.first_mismatch, 'started_at': window_started,
                                'finished_at': timestamp()}
        if window.first_mismatch:
            raise RuntimeError('selected endpoint changed state during the workload')
    except (Exception, KeyboardInterrupt) as exc:
        fail(exc, 'error')
    finally:
        recovering = True
        if outage_requested or 'window' in report:
            try:
                if outage_requested:
                    publish('awaiting-recovery')
                    transition('start', args.fault_node, args.transition_timeout)
                    wait_state(target, 'ready', args.transition_timeout)
                report['restored'] = wait_members(observer, args.endpoint, None, report['baseline'], args.transition_timeout)
                report['recovery'] = 'ready'
                invoke('verify' if report['status'] == 'running' else 'reconcile')
            except (Exception, KeyboardInterrupt) as exc:
                fail(exc, 'recovery_error')
        if state.exists() and report['status'] == 'failed' and not any(
                s['action'] == 'reconcile' for s in report['steps']):
            try:
                invoke('reconcile')
            except (Exception, KeyboardInterrupt) as exc:
                fail(exc, 'reconciliation_error')
        if state.exists():
            try:
                invoke('cleanup', ['--node', survivors[0]])
            except (Exception, KeyboardInterrupt) as exc:
                fail(exc, 'cleanup_error')
        if report.get('interrupted'):
            report['status'] = 'interrupted'
        elif report['status'] == 'running':
            report['status'] = 'passed'
        report['finished_at'] = timestamp()
        publish('finished')
    return {'passed': 0, 'failed': 1, 'interrupted': 130}[report['status']]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', action='append', required=True, help='direct node origin, four in membership order')
    parser.add_argument('--mode', required=True, choices=('control', 'outage'))
    parser.add_argument('--fault-node', type=int, choices=range(1, 5), default=4)
    parser.add_argument('--output', type=Path, default=Path('target/distributed-recovery'))
    parser.add_argument('--transition-timeout', type=int, default=180)
    parser.add_argument('--phase-timeout', type=int, default=180)
    args = parser.parse_args()
    try:
        args.endpoint = origins(args.endpoint)
    except (SmokeFailure, ValueError) as exc:
        parser.error(str(exc))
    if min(args.transition_timeout, args.phase_timeout) < 1:
        parser.error('timeouts must be positive')
    args.output.mkdir(exist_ok=True, parents=True)
    directory = Path(tempfile.mkdtemp(prefix=args.mode + '-', dir=args.output)).resolve()
    print(directory, flush=True)
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    return run(args, directory)


if __name__ == '__main__':
    sys.exit(main())
