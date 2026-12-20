# S3 Tables and Iceberg qualification

Run against a dedicated RustFS deployment with an existing, test-only table
bucket. Install `protocol/requirements-data.txt` with Python 3.12. Set
`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optionally `AWS_SESSION_TOKEN`,
`AWS_DEFAULT_REGION`, `S3CHAOS_ENDPOINT` and `S3CHAOS_TABLE_WAREHOUSE`.
The principal needs S3 Tables bucket management, catalog administration and
S3 access to test data. Use a fresh working directory for each set of JSON
outputs. All examples below run from the repository root.

```sh
python -m unittest protocol.tables.test_buckets protocol.tables.test_smoke \
  protocol.tables.test_duckdb_readback protocol.tables.test_qualification
python -m protocol.tables.qualification catalog > catalog.json
python -m protocol.tables.qualification maintenance > maintenance.json
```

The catalog case compares the complete ARN and account, walks one-entry
pages, races bucket creation and deletion and verifies a namespace and a
regular object each prevent deletion. It recreates a deleted empty bucket.
A separate generated namespace in the supplied warehouse exercises register
and rename, namespaces, views, reference changes, partition evolution,
catalog pointers, scheduler settings and Iceberg credentials. The catalog
case disables and re-enables its own empty bucket. It checks stale metadata
version rejection, export and diagnostics, queues a dry-run maintenance job,
inspects it and verifies the worker removed zero objects. Run on a deployment
where no external scheduler claims the generated table's job. Retained
snapshots must preserve their files and exact rows.

### Table import and metadata publication

The catalog case also exercises the RustFS table-level import, rollback and
metadata-location operations. It requires `RegisterTable`, `CommitTable`
and `SetTableMetadataLocation` permissions for its generated table. To
run the case on a direct endpoint with credential vending enabled, use

```sh
python -B -m protocol.tables.qualification catalog --endpoint "$NODE_1" \
  --warehouse "$S3CHAOS_TABLE_WAREHOUSE" --require-vended > catalog.json
```

The runner reuses only metadata read from its own `events` table. It checks
the generated namespace, owner, table UUID, data location and metadata
directory before dropping the registration. After confirming that the
namespace is empty, the runner imports the same metadata twice. Both
responses must match the original Iceberg metadata and an independent load.
The second call must preserve the catalog identity, generation and version.
The result records both observations under `table_import.reads`.

After partition evolution and the maintenance dry run, a property-only
commit creates a second metadata revision with the same snapshot history.
The runner rolls back to the first revision. The original version token
must now fail with HTTP 409 `CommitFailedException` even though the original
location is current again. A PUT with the new token must publish the second
revision. Each transition must advance the generation once and issue a
distinct token. The runner checks both the returned metadata and a new
catalog load, then verifies every historical row and file inventory.
`metadata_publication.revisions` records four observations. Their metadata
locations alternate between the two generated revisions, and the current
snapshot ID remains unchanged. The report omits version tokens.

The runner uses public requests scoped to its table. It does not modify
warehouse directory settings, backup state or external catalog connections.
The maintenance worker completes its dry run synchronously, so the case has
no active lease for a successful heartbeat request.

### Catalog options and committed compaction

* `catalog --require-vended` requires credentials with table-specific scopes
  and verifies reads of a Parquet file and the exact metadata URI, writes
  and deletes an owned probe and verifies denial on a control object. With
  vending disabled, the default run checks the advertised client credential
  mode. Vending tests use `RUSTFS_TABLE_CATALOG_CREDENTIAL_VENDING=true`.
* `catalog --check-denied` adds a dedicated, signed principal without table
  or administrative grants. Supply `S3CHAOS_TABLE_DENIED_ACCESS_KEY_ID`,
  `S3CHAOS_TABLE_DENIED_SECRET_ACCESS_KEY` and optionally
  `S3CHAOS_TABLE_DENIED_SESSION_TOKEN`. The case checks access denials for
  bucket management and RustFS extension routes on the generated bucket.
  A denial exercises authorization only.
* `catalog --fresh-bucket` runs the entire namespace, populated table,
  conflict, history verification and deletion sequence in a disposable
  bucket. Use an isolated, replaceable deployment. Retained private catalog
  objects can prevent final deletion. This leaves a failed cleanup result
  and the generated bucket name for investigation. The test never deletes
  RustFS internal metadata directly. A successful create with the expected
  ARN establishes ownership even if another creator also succeeds. Cleanup
  records any deletion failure separately from the original race failure.
* `maintenance` expires the older snapshot and reads the shared files through
  the retained snapshot. Committed compaction must produce fewer files with
  unchanged contents, usable manifest URIs and preserved history.

## Concurrent and interrupted commits

Set N1, N2 and N3 to three distinct direct node origins from the same
deployment, with an optional fourth `--endpoint`. Do not point them at a
load balancer. Verify the physical mapping using the deployment inventory.

```sh
python -m protocol.tables.qualification race \
  --endpoint "$N1" --endpoint "$N2" --endpoint "$N3" > race.json
```

Each round stages real PyIceberg updates at a common UUID, head and schema.
The clients synchronize their POSTs, require overlapping calls, one success
and a 409 CommitFailedException for each loser. Retries use newly loaded
state. The case includes two and multiple appends, overwrite, delete,
schema reorder and concurrent compaction **planning** during an append.
The maintenance case separately verifies committed compaction. After each
accepted change, every node checks UUID, field IDs, snapshot ancestry,
current and historical rows, manifest paths, lengths and data files.
For an unexpected HTTP result the race records each writer's status,
request ID when available, error type, node and idempotency key. A 503
fails the round even if the other writer's snapshot can be read back.
Retry failures identify whether the client was preparing files or
submitting the catalog POST. Each race retains its staged requests and
receipts. If several writers receive success or the recorded head differs
from the staged snapshot, `reconciliation` reports each node's visible
head, missing snapshots, ancestry and row checks before cleanup.

Use a controller-managed restart between these two commands to verify the
idempotency record survives a restart. Use the same trusted, private state
file and endpoints in order. The file contains replayable generated requests.

```sh
python -m protocol.tables.qualification race \
  --endpoint "$N1" --endpoint "$N2" --endpoint "$N3" \
  --stage prepare --state "$STATE" > prepared.json
# After restarting the committing node and checking readiness
python -m protocol.tables.qualification race \
  --endpoint "$N1" --endpoint "$N2" --endpoint "$N3" \
  --stage resume --state "$STATE" > resumed.json
```

For an isolated idempotency check, add `--scenario replay` to the prepare
command. Resume uses the saved workload. The full run performs compaction
planning during another append after replay.

The prepare phase records the request before sending, discards the successful
reply before the caller receives it and leaves the namespace intact.
A controller can interrupt the committing node while the checkpoint reports
`phase=sending`. Record independent fault timing to establish overlap.
Resume reconciles a pending operation with catalog history, retries the
original payload and key through node two and checks HTTP 422 on changed
content through node three. Replays must preserve the metadata pointer and
history. A fresh append verifies continued operation. A prepared result is
intermediate. For a cancelled staged run, use the same command with
`--stage cleanup`. Cleanup validates namespace ownership, location and UUID
before mutating tables. The supplied warehouse is preserved.

## Interoperability

```sh
python -m protocol.tables.qualification engines --engines duckdb > duckdb.json
python -m protocol.tables.qualification engines --engines duckdb spark trino > engines.json
```

The following packages match the RustFS engine compatibility profiles.
Install them on the client host in the same environment as the worker.

```sh
python -m pip install duckdb-cli==1.5.5 pyspark==3.5.4 trino==0.340.0
duckdb -batch -bail -c 'INSTALL httpfs; INSTALL avro; INSTALL iceberg;'
export PYSPARK_SUBMIT_ARGS='--packages org.apache.iceberg:iceberg-spark-runtime-3.5_2.12:1.7.1,org.apache.iceberg:iceberg-aws-bundle:1.7.1 pyspark-shell'
```

Use Java 17 for the Spark 3.5.4 client. A standalone
[Trino 477 server](https://trinodb.github.io/docs.trino.io/477/installation/deployment.html)
requires Java 24.0.1 or a later patch release of Java 24. In a RustFS source
checkout, generate the write-enabled catalog file as follows. Supply
`RUSTFS_ACCESS_KEY` and `RUSTFS_SECRET_KEY` to the Trino process through
its protected environment. The generated file contains variable references.

```sh
python scripts/table-catalog/engine_compatibility.py --print-trino-config \
  --endpoint "$S3CHAOS_ENDPOINT" --warehouse "$S3CHAOS_TABLE_WAREHOUSE" \
  --region "$AWS_DEFAULT_REGION" --rest-path /iceberg --trino-profile write > rustfs.properties
```

* Provide DuckDB CLI v1.5.5 in `DUCKDB_BIN` or on PATH with matching
  [httpfs, avro and iceberg](https://duckdb.org/docs/stable/core_extensions/iceberg/iceberg_rest_catalogs)
  extensions installed in advance.
* Install PySpark and a compatible JDK. Set `PYSPARK_SUBMIT_ARGS` with
  matching [Iceberg Spark runtime](https://iceberg.apache.org/docs/latest/spark-configuration/)
  and iceberg-aws-bundle artifacts and a trailing `pyspark-shell`. Spark
  uses local mode and UTC. The Iceberg REST and S3 endpoints are explicit.
* Install the Python `trino` package and configure a dedicated
  [Trino Iceberg REST catalog](https://trino.io/docs/current/connector/iceberg.html)
  with the same warehouse, prefix, SigV4 signing service `s3`, region and
  path-style S3 endpoint. Supply `S3CHAOS_TRINO_URL`, optionally
  `S3CHAOS_TRINO_CATALOG` (default `rustfs`) and `S3CHAOS_TRINO_USER`
  (default `s3chaos`).

Each selected SQL engine creates a separate empty table visible to all
readers, appends to the same PyIceberg-created table and reads every writer's
result. The checks compare integers, doubles, decimals, dates, microsecond
timestamps, nulls, Unicode and nested fields after rename and partition
changes. PyIceberg checks the first snapshot again after each append.
Missing clients, extensions or results fail the selected run. Record the
exact selected engines when reporting a subset.

The [AWS S3 Tables API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_s3Buckets_CreateTableBucket.html)
and the [Iceberg REST specification](https://iceberg.apache.org/rest-catalog-spec/)
define the public operations. RustFS registers additional administrative
routes in `rustfs/src/admin/handlers/table_catalog/routes.rs`. Evidence for
those routes is separate from Iceberg compatibility.
