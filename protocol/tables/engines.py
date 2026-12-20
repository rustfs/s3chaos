"""Run real Iceberg SQL clients against a shared REST table and compare native values."""

from contextlib import ExitStack, closing
from datetime import date, datetime
from decimal import Decimal
import os
import re
from urllib.parse import urlsplit

from protocol.cross_node import OWNER, require
from . import duckdb_readback as duckdb
from .catalog import load, row_table
from .smoke import check_table_target, step, verify_rows, verify_snapshots


def verify_empty_create(name, table, previous_ids):
    uuid = str(table.metadata.table_uuid)
    require(uuid not in previous_ids, 'SQL CREATE reused an existing table UUID')
    snapshots = list(table.snapshots())
    # Trino 477 IcebergMetadata.finishCreateTable commits newFastAppend even for zero fragments.
    if name == 'trino':
        require(len(snapshots) == 1, 'expected one initial Trino snapshot')
        snapshot = snapshots[0]
        verify_snapshots(table, uuid, {snapshot.snapshot_id: None}, snapshot.snapshot_id)
        require(snapshot.summary.operation.value == 'append', 'unexpected initial Trino operation')
    else:
        require(not snapshots and table.current_snapshot() is None, 'unexpected initial SQL snapshot')
    require(not list(table.scan().plan_files()), 'SQL CREATE published unexpected data files')
    verify_rows(table, [])
    return [s.snapshot_id for s in snapshots]


def engine(name, state, stack):
    endpoint = state['endpoints'][0]
    region, warehouse = state['region'], state['warehouse']
    if name == 'duckdb':
        secret, attach = duckdb.connection_sql(endpoint, warehouse, region)
        require(duckdb.execute('SELECT version() AS version;', 'DuckDB version') == [[{'version': duckdb.VERSION}]],
                'DuckDB version mismatch')

        def execute(sql):
            batches = duckdb.execute(secret + attach + sql + ';', 'DuckDB ' + sql.split()[0], with_credentials=True)
            require(batches[0] == [{'Success': True}], 'DuckDB secret was not created')
            if sql.startswith('SELECT'):
                require(len(batches) == 2, 'missing DuckDB result')
                return [tuple(row.values()) for row in batches[1]]
            return []

        return execute, 'rustfs', duckdb.VERSION
    if name == 'spark':
        from pyspark.sql import SparkSession

        builder = (SparkSession.builder.master('local[2]').appName('s3chaos-iceberg')
                   .config('spark.ui.enabled', 'false').config('spark.driver.host', '127.0.0.1')
                   .config('spark.sql.session.timeZone', 'UTC').config('spark.sql.shuffle.partitions', '2')
                   .config('spark.sql.extensions', 'org.apache.iceberg.spark.extensions.IcebergSparkSessionExtensions')
                   .config('spark.sql.catalog.rustfs', 'org.apache.iceberg.spark.SparkCatalog'))
        for key, value in {'type': 'rest', 'uri': endpoint + '/iceberg', 'prefix': warehouse, 'warehouse': warehouse,
                           'cache-enabled': 'false', 'io-impl': 'org.apache.iceberg.aws.s3.S3FileIO', 's3.endpoint': endpoint,
                           's3.path-style-access': 'true', 'rest.sigv4-enabled': 'true', 'rest.signing-name': 's3',
                           'rest.signing-region': region, 'client.region': region}.items():
            builder = builder.config('spark.sql.catalog.rustfs.' + key, value)
        spark = builder.getOrCreate()
        stack.callback(spark.stop)
        return lambda sql: [tuple(row) for row in spark.sql(sql).collect()], 'rustfs', spark.version
    if name == 'trino':
        import trino.dbapi

        origin = urlsplit(os.environ['S3CHAOS_TRINO_URL'])
        catalog = os.environ.get('S3CHAOS_TRINO_CATALOG', 'rustfs')
        require(origin.scheme in ('http', 'https') and origin.hostname and not origin.username and not origin.password
                and not origin.query and not origin.fragment and origin.path in ('', '/')
                and re.fullmatch('[a-zA-Z_][a-zA-Z_0-9]*', catalog), 'invalid Trino URL or catalog')
        conn = stack.enter_context(closing(trino.dbapi.connect(
            host=origin.hostname, port=origin.port or (443 if origin.scheme == 'https' else 8080), http_scheme=origin.scheme,
            user=os.environ.get('S3CHAOS_TRINO_USER', 's3chaos'), catalog=catalog, max_attempts=1, request_timeout=90)))

        def execute(sql):
            with closing(conn.cursor()) as cursor:
                cursor.execute(sql)
                return [tuple(row) for row in cursor.fetchall()]

        return execute, catalog, execute('SELECT version()')[0][0]
    raise ValueError('unsupported SQL client')


def sample(number, label):
    return dict(id=number, ratio=0.125, amount=Decimal('9007199254740.1234'), event_day=date(2024, 2, 29),
                sent_at=datetime(2024, 2, 29, 12, 34, 56, 123456), label=label, payload={'city': '東京', 'score': 17})


def insert_sql(name, target, row):
    nested = {'spark': "named_struct('city', '東京', 'score', CAST(17 AS BIGINT))",
              'trino': "CAST(ROW('東京', 17) AS ROW(city VARCHAR, score BIGINT))",
              'duckdb': "{'city':'東京','score':17::BIGINT}"}[name]
    timestamp = 'TIMESTAMP_NTZ' if name == 'spark' else 'TIMESTAMP'
    return (f"INSERT INTO {target} (id, ratio, amount, event_day, sent_at, origin, payload) VALUES "
            f"({row['id']}, 0.125, {row['amount']}, DATE '2024-02-29', {timestamp} '2024-02-29 12:34:56.123456', "
            f"{duckdb.literal(row['origin'])}, {nested})")


def compare(name, sql_rows, expected):
    require(all(type(row[0]) is int and type(row[1]) is float and type(row[7]) is int
                and type(row[2]) is (str if name == 'duckdb' else Decimal) for row in sql_rows),
            f'{name} returned incorrectly typed values')
    actual = [(i, ratio, Decimal(str(amount)), date.fromisoformat(str(day)), datetime.fromisoformat(str(instant)),
               label, city, score) for i, ratio, amount, day, instant, label, city, score in sql_rows]
    columns = [(row['id'], row['ratio'], row['amount'], row['event_day'], row['sent_at'], row['origin'],
                row['payload']['city'], row['payload']['score']) for row in expected]
    require(actual == columns, f'{name} returned different typed values or row order')


def engine_matrix(c, state, names):
    import pyarrow as arrow

    require(names and len(set(names)) == len(names), 'duplicate or missing engines')
    ns = state['namespace']
    schema = arrow.schema([('id', arrow.int64()), ('ratio', arrow.float64()), ('amount', arrow.decimal128(18, 4)),
                           ('event_day', arrow.date32()), ('sent_at', arrow.timestamp('us')), ('label', arrow.string()),
                           ('payload', arrow.struct([('city', arrow.string()), ('score', arrow.int64())]))])
    with ExitStack() as stack:
        clients = {}
        state['engines'] = {}
        for name in names:
            with step(f'configure {name}'):
                execute, catalog, version = engine(name, state, stack)
            clients[name] = execute, f'{catalog}.{ns}'
            state['engines'][name] = {'version': version, 'checks': []}

        table = c.create_table((ns, 'events'), schema=schema, location=state['location'], properties={OWNER: state['run_id']})
        state['table_uuid'] = str(table.metadata.table_uuid)
        table = load(c, state)
        original = [sample(-9007199254740993, '雪/🍵'), sample(2, None)]
        table.append(row_table(table, original))
        first = table.current_snapshot().snapshot_id
        field_id = table.schema().find_field('label').field_id
        table.update_schema().rename_column('label', 'origin').commit()
        table.update_spec().add_identity('event_day').commit()
        rows = [dict(row) for row in original]
        for row in rows:
            row['origin'] = row.pop('label')
        parents = {first: None}
        expected_schema = table.schema()

        def verify(writer):
            table = load(c, state)
            require(table.schema() == expected_schema and table.schema().find_field('origin').field_id == field_id and
                    table.spec().fields[0].source_id == table.schema().find_field('event_day').field_id,
                    'schema evolution or partition identity was lost')
            if writer != 'pyiceberg':
                current = table.current_snapshot().snapshot_id
                require(current not in parents, 'SQL append did not advance the snapshot')
                parents[current] = next(reversed(parents))
            verify_snapshots(table, state['table_uuid'], parents, next(reversed(parents)))
            verify_rows(table, original, first)
            verify_rows(table, rows)
            state['history'].append({'id': next(reversed(parents)), 'writer': writer, 'rows': len(rows)})
            for name, (execute, prefix) in clients.items():
                with step(f'{name} reading {writer}'):
                    # Preserve all decimal digits across the CLI JSON boundary.
                    amount = 'CAST(amount AS VARCHAR) AS amount' if name == 'duckdb' else 'amount'
                    result = execute(f'SELECT id, ratio, {amount}, event_day, sent_at, origin, payload.city, payload.score '
                                     f'FROM {prefix}.events ORDER BY id')
                    compare(name, result, rows)
                    state['engines'][name]['checks'].append({'writer': writer, 'rows': len(result)})

        verify('pyiceberg')
        for number, (name, (execute, prefix)) in enumerate(clients.items(), 3):
            row = sample(number, name + '-é')
            row['origin'] = row.pop('label')
            with step(f'{name} append'):
                execute(insert_sql(name, prefix + '.events', row))
            rows.append(row)
            verify(name)

        # Isolate each SQL client's CREATE from the shared data history.
        for name, (execute, prefix) in clients.items():
            with step(f'{name} CREATE'):
                target = (ns, name + '_created')
                identifier = '.'.join([prefix, target[-1]])
                using = ' USING iceberg' if name == 'spark' else ''
                execute(f'CREATE TABLE {identifier} (id BIGINT){using}')
                created = check_table_target(c.load_table(target), state['endpoints'][0], state['warehouse'])
                uuid = str(created.metadata.table_uuid)
                used = {e.get('created_table_uuid') for e in state['engines'].values()} | {state['table_uuid']}
                state['engines'][name]['created_table_uuid'] = uuid
                state['engines'][name]['initial_snapshots'] = verify_empty_create(name, created, used)
                for reader, (read, catalog) in clients.items():
                    require(read(f'SELECT COUNT(*) AS n FROM {catalog}.{target[-1]}') == [(0,)],
                            f'{reader} saw rows in fresh {name} table')
                c.drop_table(target)
                require(not c.table_exists(target), 'SQL-created table remains registered after drop')
