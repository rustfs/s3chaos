"""Check S3, Iceberg and Vectors across a four-node deployment and an observed outage."""
import argparse
import errno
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

from protocol.cross_node import SmokeFailure, origins


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def readiness(endpoint):
    url = urlsplit(endpoint)
    connection = (HTTPSConnection if url.scheme == 'https' else HTTPConnection)(url.hostname, url.port, timeout=2)
    try:
        connection.request('GET', '/health/ready')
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


def cluster_view(endpoint):
    import boto3
    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    import requests

    request = AWSRequest(method='GET', url=endpoint + '/rustfs/admin/v3/info')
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


def run(args, directory):
    state = directory / 'fixtures.json'
    report = {'mode': args.mode, 'endpoints': args.endpoint, 'fault_node': args.fault_node,
              'started_at': timestamp(), 'status': 'running', 'steps': []}

    def publish(phase):
        report['phase'] = phase
        pending = directory / 'summary.tmp'
        pending.write_text(json.dumps(report, indent=2) + '\n')
        pending.replace(directory / 'summary.json')

    def invoke(action, flags=()):
        step = {'action': action, 'started_at': timestamp(), 'arguments': list(flags)}
        report['steps'].append(step)
        publish(action)
        try:
            process = subprocess.run([sys.executable, '-m', 'protocol.cross_node', action, '--state', str(state), *flags],
                                     capture_output=True, text=True, timeout=args.phase_timeout)
            result = json.loads(process.stdout.splitlines()[-1]) if process.stdout.splitlines() else {}
            step.update(exit_code=process.returncode, result=result)
            if (process.returncode != 0 or not isinstance(result, dict) or result.get('action') != action
                    or result.get('status') != 'passed'):
                raise RuntimeError(f'{action} did not report successful verification')
        finally:
            step['finished_at'] = timestamp()
            publish(action)

    target = args.endpoint[args.fault_node - 1]
    survivors = [str(n) for n in range(1, 5) if n != args.fault_node]
    expected = 'refused' if args.mode == 'outage' else 'ready'
    observer = args.endpoint[int(survivors[0]) - 1]
    outage_requested = False
    try:
        publish('preflight')
        for endpoint in args.endpoint:
            wait_state(endpoint, 'ready', args.transition_timeout)
        report['baseline'] = wait_members(observer, args.endpoint, None, None, args.transition_timeout)
        invoke('prepare', [item for url in args.endpoint for item in ('--endpoint', url)])
        invoke('verify')
        if args.mode == 'outage':
            outage_requested = True
            publish('awaiting-outage')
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
        report.update(status='failed', error=str(exc) or type(exc).__name__)
    finally:
        if outage_requested or 'window' in report:
            try:
                if outage_requested:
                    publish('awaiting-recovery')
                    wait_state(target, 'ready', args.transition_timeout)
                report['restored'] = wait_members(observer, args.endpoint, None, report['baseline'], args.transition_timeout)
                report['recovery'] = 'ready'
                if report['status'] == 'running':
                    invoke('verify')
            except (Exception, KeyboardInterrupt) as exc:
                report.update(status='failed', recovery_error=str(exc) or type(exc).__name__)
        if state.exists():
            try:
                invoke('cleanup', ['--node', survivors[0]])
            except (Exception, KeyboardInterrupt) as exc:
                report.update(status='failed', cleanup_error=str(exc) or type(exc).__name__)
        if report['status'] == 'running':
            report['status'] = 'passed'
        report['finished_at'] = timestamp()
        publish('finished')
    return 0 if report['status'] == 'passed' else 1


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
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    return run(args, directory)


if __name__ == '__main__':
    sys.exit(main())
