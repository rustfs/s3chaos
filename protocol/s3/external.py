"""Run an external client workflow with a temporary bucket and a replayable request log."""

import argparse
from contextlib import ExitStack, nullcontext
import json
import os
from pathlib import Path
import signal
from uuid import uuid4

from protocol.cross_node import origins, require, save
from protocol.data_smoke import now, sdk_versions
from .cycles import Flow
from .fixture import defer_cancellation, describe, fixture


def verify(directory, validate):
    data = json.loads((directory / 'summary.json').read_text())
    history = [json.loads(line) for line in (directory / 'requests.jsonl').read_text().splitlines()]
    require(data['run_id'] == directory.name, 'run directory does not match the report')
    validate(data, history)


def run(output, case, name, count, exercise, validate, *, resource=None):
    run_id = uuid4().hex
    directory = output.resolve() / run_id
    directory.mkdir(parents=True, exist_ok=False)
    row = dict(name=name, status='running')
    data = dict(case=case, status='running', started_at=now(), run_id=run_id, bucket='qualification-' + run_id,
                region=os.getenv('AWS_DEFAULT_REGION') or 'us-east-1', sdk_versions=sdk_versions(), checks=[row],
                requests=0, cleanup='not_run', evidence_path=str(directory))
    summary = directory / 'summary.json'
    try:
        data['endpoints'] = origins([os.getenv(f'NODE_{n}', '') for n in range(1, count + 1)], count)
        require(os.getenv('AWS_ACCESS_KEY_ID') and os.getenv('AWS_SECRET_ACCESS_KEY'), 'test credentials required')
        save(summary, data)
        with resource(row) if resource else nullcontext() as handle:
            stack = ExitStack()
            try:
                # Register cleanup before delivering cancellation during bucket creation.
                with defer_cancellation():
                    nodes = stack.enter_context(fixture(data, directory, data['endpoints']))
                row['request_start'] = data['requests']
                flow = Flow(data['endpoints'], data['bucket'], row, nodes=nodes)
                if resource:
                    exercise(flow, handle)
                else:
                    exercise(flow)
                row.update(status='passed', request_end=data['requests'])
            finally:
                with defer_cancellation():
                    stack.close()
        require(data['cleanup'] == 'passed', 'bucket cleanup failed')
        data.update(status='passed', finished_at=now())
        save(summary, data)
        verify(directory, validate)
    except (Exception, KeyboardInterrupt) as exc:
        status = 'interrupted' if isinstance(exc, KeyboardInterrupt) else 'failed'
        if row['status'] == 'running':
            row['status'] = status
        data.update(status=status, error=describe(exc), finished_at=now())
        save(summary, data)
    return data


def main(description, run_case, validate):
    parser = argparse.ArgumentParser(description=description)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--output', type=Path)
    group.add_argument('--verify', type=Path)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    if args.verify:
        try:
            verify(args.verify, validate)
        except Exception as exc:
            print(json.dumps(dict(status='failed', error=describe(exc))))
            return 1
        print(json.dumps(dict(status='passed')))
        return 0
    data = run_case(args.output)
    print(json.dumps({k: data[k] for k in ('status', 'cleanup', 'evidence_path', 'error') if k in data}))
    return 130 if data['status'] == 'interrupted' else int(data['status'] != 'passed')
