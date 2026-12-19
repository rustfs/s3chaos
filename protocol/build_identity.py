"""Bind each live run to a single observed RustFS build and a fixed membership."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess

from protocol.cross_node import origins, require, save


def verify(observed, endpoints, expected, *, before=None):
    endpoints = origins(endpoints, count=len(endpoints))
    nodes = observed['nodes']
    require(nodes and len(nodes) == len(endpoints)
            and set(origins([n['endpoint'] for n in nodes], count=len(nodes))) == set(endpoints),
            'observed node inventory differs from configured endpoints')
    require(observed.get('deployment_id') and all(n.get('machine_id') for n in nodes)
            and len({n['machine_id'] for n in nodes}) == len(nodes), 'missing or repeated node identity')
    require(any(expected.get(k) for k in ('version', 'commit', 'binary_sha256', 'image_digest')), 'missing candidate')
    for key, pattern in [('commit', r'[0-9a-f]{40}'), ('binary_sha256', r'[0-9a-f]{64}'),
                         ('image_digest', r'sha256:[0-9a-f]{64}'), ('version', r'[a-zA-Z0-9.+_:@-]{1,128}')]:
        values = {node.get(key) for node in nodes}
        require(len(values) == 1, f'mixed RustFS {key}')
        value = values.pop()
        if key != 'image_digest' or value:
            require(isinstance(value, str) and re.fullmatch(pattern, value), f'missing or invalid {key}')
        if expected.get(key):
            require(value == expected[key], f'observed {key} differs from candidate')
    identity = {node['endpoint']: {k: node.get(k) for k in
                ('machine_id', 'version', 'commit', 'binary_sha256', 'image_digest')} for node in nodes}
    if before is not None:
        require(before['deployment_id'] == observed['deployment_id'] and before['identity'] == identity,
                'deployment, membership or build changed during the test')
    return dict(deployment_id=observed['deployment_id'], identity=identity)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--observe', type=Path, required=True, help='trusted local inventory command')
    parser.add_argument('--endpoint', action='append', required=True, help='one direct origin per member')
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--before', type=Path)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--public-url', required=True, help='the actual protocol suite origin')
    for key in ('version', 'commit', 'binary_sha256', 'image_digest'):
        parser.add_argument('--' + key.replace('_', '-'), default=os.getenv('RUSTFS_TARGET_' + key.upper()))
    args = parser.parse_args()
    expected = {k: getattr(args, k) for k in ('version', 'commit', 'binary_sha256', 'image_digest')}
    require(args.run_id and args.observe.is_absolute() and not args.output.exists(), 'invalid run, command or output')
    from fault.distributed_recovery import cluster_view, check_view

    before = None
    if args.before:
        before = json.loads(args.before.read_text())
        require(before['run_id'] == args.run_id and before['expected'] == expected and before['phase'] == 'start',
                'start record belongs to another run or candidate')
    endpoints = origins(args.endpoint, len(args.endpoint))
    process = subprocess.run([str(args.observe)], stdout=subprocess.PIPE, timeout=90, check=True)
    observed = json.loads(process.stdout)
    result = verify(observed, endpoints, expected, before=before)
    view = check_view(cluster_view(endpoints[0]), endpoints, None, before)
    require(view['deployment_id'] == result['deployment_id'], 'inventory belongs to another deployment')
    public = origins([args.public_url], 1)[0]
    require(before is None or before['public_url'] == public, 'suite endpoint changed')
    for endpoint in [*endpoints[1:], public]:
        check_view(cluster_view(endpoint), endpoints, None, view)
    result.update(run_id=args.run_id, public_url=public, phase='end' if before else 'start', expected=expected,
                  drives=view['drives'], timestamp=datetime.now(timezone.utc).isoformat())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    save(args.output, result)


if __name__ == '__main__':
    main()
