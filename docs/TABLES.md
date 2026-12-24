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
  protocol.tables.test_duckdb_readback protocol.tables.test_qualification \
  protocol.tables.test_operators protocol.tables.test_heartbeat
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
Use the four-node `heartbeat` case to renew a lease during a maintenance run.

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

## Four-node catalog administration

Use four distinct direct endpoints on a single deployment. Set
`S3CHAOS_OPERATOR_WAREHOUSE` to an empty table bucket reserved exclusively
for this run. Keep other clients and periodic workers
out until cleanup finishes. The principal needs catalog migration, registration,
metadata publication, maintenance and S3 read, write, delete and
`ListBucket` permissions. The run principal verifies HTTP 404 for absent
files. A table-scoped session cannot reliably distinguish a missing object
from denied access.
Use four distinct host and port pairs so each REST receipt identifies one
node. The case refuses to start if any node lists a namespace or an active directory.
Enable both `RUSTFS_TABLE_CATALOG_DIRECTORY_INDEX=true` and
`RUSTFS_TABLE_CATALOG_DIRECTORY_INDEX_FLEET_CONFIRMED=true` on every node
before running the directory checks.

```sh
python -B -m protocol.tables.qualification operators --directory \
  --warehouse "$S3CHAOS_OPERATOR_WAREHOUSE" \
  --endpoint "$NODE_1" --endpoint "$NODE_2" \
  --endpoint "$NODE_3" --endpoint "$NODE_4" > operators.json
```

The scheduled `tables-operators` case requires the directory checks. A direct
run without `--directory` omits directory activation, advancement and rollback.
Both modes backfill the warehouse index twice and compare the metadata pointer,
table inventory, snapshot ancestry, manifest files and exact rows across nodes.
The directory checks cancel an in-progress build, complete a second build and
disable it. After the build and again after disabling it, the case compares
the table listing with HEAD on every node and reads both snapshots.

The case creates two snapshots, a tag, a branch and a second namespace. It
checks the v2 backup against the original metadata, manifests and Parquet
bytes. RustFS restricts S3 reads of reserved metadata to the current
revision. The case captures each revision's size and SHA-256 while it is
current and compares all four records with the exported inventory. It
drops the second namespace, rejects a truncated import, imports the
same saved bytes twice and compares a new export byte for byte. It checks
that an unlisted Parquet key in the table data directory is absent before
and after its rejected preparation, temporarily removes one generated
Parquet file, prepares it twice and verifies the bytes after both requests.
The missing namespace must stay absent until restore. Restore uses
`allow-replace=false` and a run-specific ID, then repeats that request and
checks both namespaces, references and data through all four nodes.

External catalog checks use an operator-supplied metadata location from the
generated table. They register the same association twice, publish a property
revision, reject a stale sync and read back the bridge and table. No external
service credentials are needed. A synchronous dry run supplies a completed
job for a late heartbeat. The request must return HTTP 409 and leave the
job unchanged.

Cleanup checks ownership before removing each generated namespace and the
table. It removes object versions under the run-specific data prefix and
verifies absence. The report tracks directory rollback and the second
namespace separately under `operator_cleanup`. A failure in either step
fails cleanup. A timed-out mutation can finish after an absence check, so
an uncertain outcome leaves cleanup `pending`. The supplied bucket,
server-managed metadata and saved backup remain under RustFS administration.
Use a disposable deployment for
this workload. Reports contain request digests and receipts, snapshot and
file observations, directory scan counts and backup identifiers. Backup
bytes, version tokens and worker leases stay out of the report.

## Renew a running maintenance lease

Run `tables-heartbeat` explicitly on a dedicated test warehouse. Use four
distinct direct host and port pairs on the same deployment, synchronized
node clocks and a low-latency client. The principal needs permission to run
maintenance and read job reports. Keep other maintenance clients off the
generated table.

```sh
python -B -m protocol.tables.qualification heartbeat \
  --warehouse "$S3CHAOS_TABLE_WAREHOUSE" \
  --endpoint "$NODE_1" --endpoint "$NODE_2" \
  --endpoint "$NODE_3" --endpoint "$NODE_4" > heartbeat.json
```

If jobs finish too quickly for the polling client, an isolated test
deployment can add a small delay to requests from node 2 to its peers.
For example, delay outbound TCP traffic from node 2 to the other three
nodes on destination port 9000 by 4 ms. Remove the delay after testing.
The runner leaves network settings unchanged.

The case creates two snapshots and checks that an initial maintenance dry
run completes without deletions. Node 2 then plans snapshot expiration
with both snapshots retained.
Node 1 polls `jobs/latest` during the maintenance request. On observing a
new `RUNNING` job it posts the current worker and lease IDs to that job's
`/heartbeat` endpoint. A successful renewal requires HTTP 200, the same
running job, a new `WORKER_HEARTBEAT` audit event and a strictly increasing
heartbeat time. The event must record the worker, the new timestamp and a
`RUNNING` to `RUNNING` transition.

A published job can briefly report `RUNNING` after the worker has recorded
its finish time. The case compares server timestamps at nanosecond precision
and requires `started_at < heartbeat_at < finished_at`. The client also
checks that the maintenance request was still pending when it sent the
heartbeat. Offline verification reconstructs the overlap from HTTP request
durations and completion times. The case records attempts in `heartbeat_jobs`,
including HTTP 200 replies outside that interval
(`in_window=false`). After a missed window or a concurrent HTTP 409, the
case starts a fresh job. It fails after 32 attempts without an in-flight
renewal. The report contains request digests and omits lease values.

For every attempt, both the named job and `jobs/current` must match the
worker's `SUCCESSFUL` response, with zero deletions. The heartbeat response
provides the audit event. The worker can publish its own completion report
without that event. `heartbeat_retained` records whether the same action,
actor, timestamp and status transition appear in `terminal_heartbeats`.
Node 3 repeats every accepted heartbeat after completion and must receive
HTTP 409. Node 4 compares the named job before and after the rejection.
All four nodes verify the original snapshots, files and rows before cleanup
removes the generated table and namespace. On cancellation, the runner
waits for requests in progress and stops issuing polls and renewals.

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
