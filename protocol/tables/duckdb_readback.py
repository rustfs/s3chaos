"""Verify PyIceberg snapshots with DuckDB and read a DuckDB REST append with PyIceberg."""

from contextlib import contextmanager, ExitStack, suppress
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from . import smoke
from protocol.data_smoke import wait_for_worker


CASE = 'iceberg-duckdb-interoperability'
VERSION = 'v1.5.5'
EXTENSIONS = 'SET autoinstall_known_extensions=false; LOAD httpfs; LOAD avro; LOAD iceberg;'


def literal(value):
    return "'" + value.replace("'", "''") + "'"


def execute(sql, phase, *, with_credentials=False):
    executable = os.environ.get('DUCKDB_BIN') or 'duckdb'
    names = ('PATH', 'HOME', 'SSL_CERT_FILE', 'SSL_CERT_DIR')
    if with_credentials:
        names += ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN')
    env = {name: os.environ[name] for name in names if name in os.environ}
    with smoke.step(phase):
        process = subprocess.run([executable, '-batch', '-bail', '-init', os.devnull, '-json', ':memory:'],
                                 input=EXTENSIONS + '\n' + sql, capture_output=True, text=True, timeout=90, env=env)
        if process.returncode:
            # DuckDB errors may contain requests or credential fields.
            http = re.search(r'\bHTTP(?: Error)?(?: code)?[: ]+(\d{3})\b', process.stderr, re.IGNORECASE)
            status = f", HTTP {http.group(1)}" if http else ''
            raise smoke.SmokeFailure(f'{phase} failed (DuckDB exit {process.returncode}{status})')
        decoder = json.JSONDecoder()
        remaining = process.stdout.strip()
        batches = []
        while remaining:
            batch, end = decoder.raw_decode(remaining)
            batches.append(batch)
            remaining = remaining[end:].lstrip()
        return batches


def connection_sql(endpoint, warehouse, region):
    origin = urlsplit(endpoint)
    if (origin.scheme not in ('http', 'https') or not origin.hostname or origin.path not in ('', '/')
            or origin.username is not None or origin.password is not None or origin.query or origin.fragment):
        raise smoke.SmokeFailure('DuckDB requires an HTTP(S) endpoint origin')
    token = ", SESSION_TOKEN getenv('AWS_SESSION_TOKEN')" if os.environ.get('AWS_SESSION_TOKEN') else ''
    secret = (
        "CREATE SECRET rustfs_s3 (TYPE s3, KEY_ID getenv('AWS_ACCESS_KEY_ID'), "
        f"SECRET getenv('AWS_SECRET_ACCESS_KEY'){token}, REGION {literal(region)}, "
        f"ENDPOINT {literal(origin.netloc)}, URL_STYLE 'path', USE_SSL {str(origin.scheme == 'https').lower()}, "
        f"SCOPE {literal('s3://' + warehouse + '/')});\n"
    )
    attach = (
        f'ATTACH {literal(warehouse)} AS rustfs (TYPE iceberg, ENDPOINT {literal(endpoint + "/iceberg")}, '
        f"AUTHORIZATION_TYPE 'sigv4', SECRET 'rustfs_s3', SIGV4_REGION {literal(region)}, SIGV4_SERVICE 's3', "
        "ACCESS_DELEGATION_MODE 'none', DISABLE_MULTI_TABLE_COMMIT true, SUPPORT_NESTED_NAMESPACES false);\n"
    )
    return secret, attach


def cross_engine(reload_table, identifier, endpoint, warehouse, region, scans):
    secret, attach = connection_sql(endpoint, warehouse, region)
    table = reload_table()
    metadata_file = literal(table.metadata_location)
    evidence = {'duckdb_version': VERSION, 'reads': []}
    try:
        for snapshot_id, rows in scans:
            options = '' if snapshot_id is None else f', snapshot_from_id={int(snapshot_id)}'
            batches = execute(secret + f'SELECT * FROM iceberg_scan({metadata_file}{options}) ORDER BY id;',
                              f'DuckDB read of snapshot {snapshot_id or "current"}', with_credentials=True)
            if batches != [[{'Success': True}], rows]:
                raise smoke.SmokeFailure(f'DuckDB rows differ at snapshot {snapshot_id or "current"}')
            evidence['reads'].append({'snapshot_id': snapshot_id or table.current_snapshot().snapshot_id,
                                      'mode': 'current' if snapshot_id is None else 'historical', 'rows': len(rows)})

        qualified = 'rustfs.' + '.'.join('"' + part.replace('"', '""') + '"' for part in identifier)
        current_rows = scans[-1][1]
        select = f'SELECT * FROM {qualified} ORDER BY id;\n'
        extra = {'id': 8, 'value': 'duckdb-append', 'origin': 'duckdb'}
        insert = f"INSERT INTO {qualified} (id, value, origin) VALUES (8, 'duckdb-append', 'duckdb');\n"
        batches = execute(secret + attach + select + insert + select, 'DuckDB REST catalog read and append', with_credentials=True)
        if batches != [[{'Success': True}], current_rows, current_rows + [extra]]:
            raise smoke.SmokeFailure('DuckDB REST catalog returned unexpected rows before or after its append')
        with smoke.step('PyIceberg readback of DuckDB append'):
            updated = reload_table()
            latest = updated.current_snapshot()
            if latest is None or latest.parent_snapshot_id != table.current_snapshot().snapshot_id:
                raise smoke.SmokeFailure('DuckDB append did not produce a child of the PyIceberg snapshot')
            smoke.verify_rows(updated, current_rows + [extra])
            smoke.verify_rows(updated, current_rows, latest.parent_snapshot_id)
            evidence.update(duckdb_snapshot_id=latest.snapshot_id, pyiceberg_current_rows=len(current_rows) + 1)
    except smoke.SmokeFailure as exc:
        raise smoke.SmokeFailure(str(exc), {'cross_engine': evidence}) from None
    return evidence


@contextmanager
def protect_catalog_cleanup():
    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)


def worker():
    args = smoke.parse_args(__doc__)
    def cancel(signum, frame):
        raise smoke.SmokeFailure('interrupted')
    signal.signal(signal.SIGINT, cancel)
    try:
        if execute('SELECT version() AS version;', 'load DuckDB and local extensions') != [[{'version': VERSION}]]:
            raise smoke.SmokeFailure(f'DuckDB {VERSION} is required')
    except smoke.SmokeFailure as exc:
        print(json.dumps({'case': CASE, 'status': 'failed', 'failure': {'message': str(exc)}}))
        return 1
    return smoke.main(args=args, cross_engine=cross_engine, case=CASE, cleanup_guard=protect_catalog_cleanup)


def main():
    signum = None

    def cancel(received, frame):
        nonlocal signum
        signum = signum or received

    command = [sys.executable, '-m', 'protocol.tables.duckdb_readback', '--worker', *sys.argv[1:]]
    with ExitStack() as handlers, tempfile.TemporaryFile(mode='w+') as output:
        for watched in (signal.SIGINT, signal.SIGTERM):
            handlers.callback(signal.signal, watched, signal.signal(watched, cancel))
        with subprocess.Popen(command, start_new_session=True, stdout=output) as process:
            wait_for_worker(process, float('inf'), lambda: signum)
            forced = False
            if signum is not None:
                # Let subprocess.run reap DuckDB before the worker cleans the catalog.
                with suppress(ProcessLookupError):
                    process.send_signal(signal.SIGINT)
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    pass
                forced = process.poll() is None
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            output.seek(0)
            result = output.read()
            if signum is None:
                sys.stdout.write(result)
                return process.returncode
            try:
                evidence = json.loads(result)
            except ValueError:
                evidence = {}
            evidence.update(case=CASE, status='interrupted', signal=signal.Signals(signum).name,
                            cleanup_deadline_expired=forced)
            print(json.dumps(evidence))
            return 128 + signum


if __name__ == '__main__':
    if sys.argv[1:2] == ['--worker']:
        del sys.argv[1]
        sys.exit(worker())
    sys.exit(main())
